# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pass/fail logic for SRA-SECURITYHUBs.

NOT exposed as @tool functions. Eleven predicates over one evidence bundle per region, gathered by
``_evidence``. Every row is regional -- Security Hub is enabled, configured and delegated per
region -- so each verdict reports the region it was handed.

Every predicate is a pure function of a ``SecurityHubEvidence``, which is what makes them
table-testable without an AWS mock: no predicate here makes a call.

Four things about the shape are worth knowing before reading them.

**Only SRA-SECURITYHUB-01 reports a missing hub.** ``require_hub`` skips every other check when the
region has no hub, which is why -05's variant 0 ("Enable Security Hub in region {region} first")
and -02's variant 0 ("Ensure Security Hub is enabled and this account has organization admin
permissions") are never used here: the first would restate -01's finding in a second row, and the
second is upstream's branch for a call it could not make, which is a SKIP in this package rather
than a finding.

**-03 and -06 read the same two sources and differ in what they do about a disagreement.** Both
compare Security Hub's ``ListOrganizationAdminAccounts`` against Organizations'
``ListDelegatedAdministrators``; the registry gives -03 a branch for a registration that has not
finished and a three-command branch for a mismatch, and gives -06 a branch that names both observed
accounts. So -03 is written as the *account-level* question -- is this region's administrator the
registered one, and has its registration completed -- and -06 as the *organization-level* one --
does the organization have an administrator that Organizations agrees with. They can both fail, and
when they do they say different things.

**-08 and -09 quantify over a bounded list, so a truncated one skips them both.** ``list_members``
and ``list_accounts`` are paginated under a cap, and both checks conclude something about *every*
entry: that no active account is absent from the member list, and that every member reports Enabled.
A prefix cannot support either, in either direction -- the members past the cap are dropped, which
-08 reads as accounts that were never enrolled and -09 reads as an organization with nothing wrong
with it. So ``require_members`` guards completeness unconditionally rather than per branch, which is
where this differs from ``OuTree.require_complete``: there a truncated tree still proves what it
contains, and only the absence branches need the guard.

**The `{*admin_id}` placeholders come from the predicate, never from the run-wide context.** Each
names an account a deregister command has to *remove*, so ``findings._remediation._SYNONYMS``
deliberately refuses to alias them: only the predicate that read the two administrator lists knows
which account that is.
"""

import logging
from types import MappingProxyType
from typing import List, Mapping, Tuple

from sra_agent_core.assess._delegation import (
    audit_account_purpose,
    nothing_delegated_gap,
    wrong_account_delegated_gap,
)
from sra_agent_core.assess._evidence import organization_intent
from sra_agent_core.assess._securityhub._evidence import (
    AUTO_ENABLE_STANDARDS_DEFAULT,
    CONFIGURATION_ENABLED,
    CONFIGURATION_LOCAL,
    MEMBER_ENABLED,
    SECURITYHUB,
    SecurityHubEvidence,
)
from sra_agent_core.assess._verdict import (
    PredicateEntry,
    PredicateTable,
    Unassessable,
    Verdict,
    failed,
    passed,
)
from sra_agent_core.helpers import ErrorType
from sra_agent_core.tools.findings import REGION_GLOBAL

logger = logging.getLogger(__name__)

# The registry's service string for these checks.
SERVICE = "SecurityHub"

_SECURITYHUB_01 = "SRA-SECURITYHUB-01"
_SECURITYHUB_02 = "SRA-SECURITYHUB-02"
_SECURITYHUB_03 = "SRA-SECURITYHUB-03"
_SECURITYHUB_04 = "SRA-SECURITYHUB-04"
_SECURITYHUB_05 = "SRA-SECURITYHUB-05"
_SECURITYHUB_06 = "SRA-SECURITYHUB-06"
_SECURITYHUB_07 = "SRA-SECURITYHUB-07"
_SECURITYHUB_08 = "SRA-SECURITYHUB-08"
_SECURITYHUB_09 = "SRA-SECURITYHUB-09"
_SECURITYHUB_10 = "SRA-SECURITYHUB-10"
_SECURITYHUB_11 = "SRA-SECURITYHUB-11"
_SECURITYHUB_12 = "SRA-SECURITYHUB-12"
_SECURITYHUB_13 = "SRA-SECURITYHUB-13"
_SECURITYHUB_14 = "SRA-SECURITYHUB-14"

# The Region-independent tail of the AI Security Best Practices standard's ARN, which embeds the
# Region, so a subscription or a policy identifier is matched on its ending.
AI_STANDARD_SUFFIX = "standards/ai-security-best-practices/v/1.0.0"
# Subscription statuses a standard passes through rather than settles in, which earn the
# wait-and-re-run remediation rather than the re-enable one.
_TRANSIENT_STANDARD_STATUSES = frozenset({"PENDING", "DELETING"})

# Nothing is deliberately unassessable here: every Security Hub check's evidence is retrievable
# with the tools this package already has. Declared and empty because the service contract carries
# the name, and an absent one would read as an omission.
UNASSESSABLE: Mapping[str, str] = MappingProxyType({})


def _standards_enabled(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-01: Security Hub is enabled with at least one standard evaluating.

    The one check that reports a missing hub, which is why it reads ``hub`` directly instead of
    calling ``require_hub``. Variant 0 is "Enable Security Hub in at least one region", a statement
    about the whole account that a regional verdict cannot make, so a region without a hub uses
    variant 1 and speaks only for itself.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When Security Hub's status or its standards could not be read.
    """
    ev.hub.require("Security Hub's status")

    if not ev.hub_enabled:
        return failed(
            _SECURITYHUB_01,
            ev.region,
            "Security Hub is not enabled in this region",
            "Nothing evaluates this account's resources against a security standard in this "
            "region, and findings from GuardDuty, Inspector and Macie have nowhere to be "
            "aggregated to",
            variant=1,
            remediation_context=ev.context(),
        )

    ev.standards.require("Security Hub's enabled standards")

    if ev.ready_standards:
        return passed(
            _SECURITYHUB_01,
            ev.region,
            f"Security Hub is enabled in this region and {len(ev.ready_standards)} standard(s) are "
            f"evaluating the account: {ev.standards_listed}",
        )

    observed = (
        f"the only subscription(s) present are {ev.standards_listed}"
        if ev.standard_subscriptions
        else "no standard is subscribed"
    )
    return failed(
        _SECURITYHUB_01,
        ev.region,
        f"Security Hub is enabled in this region but no standard is READY: {observed}",
        "A hub with no standard evaluating it aggregates findings from other services but "
        "generates none of its own, so misconfigured resources produce no control findings",
        variant=2,
        remediation_context=ev.context(),
    )


def _auto_enable_standards(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-02: new member accounts receive the default standards.

    Two settings decide it under local configuration, and both have to hold: AutoEnable, which
    gives a joining account a hub at all, and AutoEnableStandards, which decides what that hub
    evaluates. AutoEnableStandards DEFAULT with AutoEnable off describes a hub that is never
    created, so reading the standards setting alone passed an organization whose new accounts get
    nothing. Under central configuration AWS forces AutoEnableStandards to NONE and a configuration
    policy decides the standards instead, so the standards setting is not read there at all; this
    matches upstream sraverify and SRA-SECURITYHUB-10, which apply the same rule to AutoEnable.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the organization configuration could not be read.
    """
    ev.require_organization_configuration()

    if ev.is_central:
        return passed(
            _SECURITYHUB_02,
            ev.region,
            organization_intent(
                "Security Hub uses central configuration in this region, so configuration policies "
                "rather than AutoEnableStandards decide the standards new member accounts receive"
            ),
        )

    setting = ev.auto_enable_standards
    if not ev.auto_enable:
        return failed(
            _SECURITYHUB_02,
            ev.region,
            organization_intent(
                f"Security Hub uses local configuration in this region with AutoEnable off, so an "
                f"account that joins gets no hub and AutoEnableStandards "
                f"({setting or 'unset'}) never applies to it"
            ),
            "An account that joins the organization gets neither a hub nor the default standards, "
            "so it produces no control findings until someone enables both by hand",
            variant=1,
            remediation_context=ev.context(),
        )
    if setting == AUTO_ENABLE_STANDARDS_DEFAULT:
        return passed(
            _SECURITYHUB_02,
            ev.region,
            organization_intent(
                "Security Hub auto-enables for new member accounts in this region and enables the "
                "default standards in them"
            ),
        )
    return failed(
        _SECURITYHUB_02,
        ev.region,
        organization_intent(
            f"Security Hub reports AutoEnableStandards as {setting or 'unset'} in this region"
        ),
        "An account that joins the organization gets a hub with no standard evaluating it, so it "
        "produces no control findings until someone enables the standards by hand",
        variant=1,
        remediation_context=ev.context(),
    )


def _admin_matches_delegation(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-03: this region's administrator is the registered one, and is ENABLED.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When either administrator list could not be read.
    """
    ev.admins.require()
    ev.delegated.require()

    if not ev.delegated.accounts:
        return failed(
            _SECURITYHUB_03,
            ev.region,
            f"No delegated administrator is registered for {ev.delegated.principal}",
            "Security Hub administration has not been delegated in Organizations, so it is "
            "performed from the management account and everyone who triages findings needs access "
            "to the account that can change the organization itself",
            variant=0,
            remediation_context=ev.context(),
        )

    if not ev.admins.accounts:
        return failed(
            _SECURITYHUB_03,
            ev.region,
            f"{ev.delegated.label(ev.delegated.admin)} is registered for "
            f"{ev.delegated.principal}, but Security Hub reports no administrator account in this "
            f"region",
            "The Organizations registration alone does not make an account Security Hub's "
            "administrator, so in this region no account can enroll members or see their findings",
            variant=1,
            remediation_context=ev.context(),
        )

    if ev.admins.admin != ev.delegated.admin:
        # {delegated_admin_id} names the account this variant's deregister command removes, which
        # is the Organizations registration rather than Security Hub's own administrator.
        return failed(
            _SECURITYHUB_03,
            ev.region,
            f"Security Hub's administrator in this region is {ev.admins.listed}, but "
            f"{ev.delegated.label(ev.delegated.admin)} is what Organizations has registered for "
            f"{ev.delegated.principal}",
            "Two accounts each hold part of the delegation, so neither is fully administering "
            "Security Hub and a change made in one place does not take effect in the other",
            variant=2,
            remediation_context=ev.context({"delegated_admin_id": ev.delegated.admin}),
        )

    if ev.admins.admin not in ev.admins.enabled:
        return failed(
            _SECURITYHUB_03,
            ev.region,
            f"Security Hub's administrator in this region is {ev.admins.listed}, which matches the "
            f"Organizations registration but does not report ENABLED",
            "A registration that has not finished administers nothing, so member accounts are "
            "neither enrolled nor centrally visible even though an administrator is registered",
            variant=1,
            remediation_context=ev.context(),
        )
    return passed(
        _SECURITYHUB_03,
        ev.region,
        f"Security Hub's administrator in this region is {ev.admins.listed}, which is the account "
        f"Organizations has registered for {ev.delegated.principal}",
    )


def _central_configuration_enabled(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-04: central configuration is in use and has applied.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the organization configuration could not be read.
    """
    ev.require_organization_configuration()

    if ev.is_central and ev.configuration_status == CONFIGURATION_ENABLED:
        return passed(
            _SECURITYHUB_04,
            ev.region,
            organization_intent(
                "Security Hub manages member accounts in this region through central "
                "configuration, which reports ENABLED"
            ),
        )

    observed = organization_intent(
        f"Security Hub reports configuration type "
        f"{ev.configuration_type or 'none'} and status {ev.configuration_status or 'none'} in this "
        f"region"
    )
    return failed(
        _SECURITYHUB_04,
        ev.region,
        observed,
        "Without central configuration each account's standards and controls are set locally, so "
        "the organization has no single place that decides what every account is evaluated "
        "against and drift between accounts goes unnoticed",
        variant=0,
        remediation_context=ev.context(),
    )


def _product_integrations_exist(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-05: findings-generating products are integrated with Security Hub.

    Judged from ListEnabledProductsForImport, the hub's own list of product subscriptions, which is
    what upstream sraverify reads. This check used to infer the integrations from the products
    named on the active findings, which could only show an integration that had already sent
    something: every newly enabled hub failed, and so did any quiet environment.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the product integrations could not be read.
    """
    ev.require_hub()
    ev.products.require("Security Hub's product integrations")

    if ev.product_integrations:
        return passed(
            _SECURITYHUB_05,
            ev.region,
            f"Security Hub in this region is subscribed to import findings from "
            f"{len(ev.product_integrations)} product(s): {', '.join(ev.product_integrations)}",
        )
    return failed(
        _SECURITYHUB_05,
        ev.region,
        "Security Hub in this region has no product integration enabled for import",
        "Findings from GuardDuty, Inspector, Macie and the other detection services are not "
        "reaching the aggregation point, so whoever triages security findings has to visit each "
        "service in each account separately",
        variant=1,
        remediation_context=ev.context(),
    )


def _organization_admin_registered(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-06: the organization has an administrator Organizations agrees on.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When either administrator list could not be read.
    """
    ev.admins.require()
    ev.delegated.require()

    if not ev.admins.accounts:
        return failed(
            _SECURITYHUB_06,
            ev.region,
            "Security Hub reports no administrator account for the organization in this region",
            "Every account manages its own hub, so there is no organization-wide view of security "
            "findings and no account able to enroll the others",
            variant=0,
            remediation_context=ev.context(),
        )

    if not ev.delegated.accounts:
        # Variant 0 rather than the mismatch branch, which would emit a deregister command naming
        # an account Organizations has not registered. ``enable-organization-admin-account`` is
        # what creates the Organizations registration in the first place, so re-running it against
        # the account Security Hub already reports is what re-creates the missing half.
        return failed(
            _SECURITYHUB_06,
            ev.region,
            f"Security Hub reports {ev.admins.listed} as its administrator in this region, but "
            f"Organizations has no delegated administrator registered for "
            f"{ev.delegated.principal}",
            "Only half the delegation exists, so a service that reads the Organizations "
            "registration to find Security Hub's administrator cannot find one",
            variant=0,
            remediation_context=ev.context(),
        )

    if ev.admins.admin != ev.delegated.admin:
        # Both ids are observations: {org_admin_id} is the registration this variant removes and
        # {sh_admin_id} the account it registers in its place.
        return failed(
            _SECURITYHUB_06,
            ev.region,
            f"Security Hub reports {ev.admins.listed} as its administrator in this region, while "
            f"Organizations has {ev.delegated.label(ev.delegated.admin)} registered for "
            f"{ev.delegated.principal}",
            "The organization has two accounts each holding part of the Security Hub delegation, "
            "so which one administers the organization's findings depends on which record a "
            "service happens to read",
            variant=1,
            remediation_context=ev.context(
                {"org_admin_id": ev.delegated.admin, "sh_admin_id": ev.admins.admin}
            ),
        )
    return passed(
        _SECURITYHUB_06,
        ev.region,
        f"Security Hub's administrator for the organization in this region is "
        f"{ev.admins.listed}, which Organizations has registered for {ev.delegated.principal}",
    )


def _admin_is_audit_account(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-07: Security Hub's delegated administrator is the audit account.

    Reads only the Organizations registration, which is what the check logic names, SRA-
    SECURITYHUB-03 and -06 are the rows that compare it against Security Hub's own view.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When no audit account is recorded, or the registration could not be read.
    """
    audit = ev.scope.require_audit_account(audit_account_purpose(SECURITYHUB))

    ev.delegated.require()

    if not ev.delegated.accounts:
        return failed(
            _SECURITYHUB_07,
            ev.region,
            f"No delegated administrator is registered for {ev.delegated.principal}",
            nothing_delegated_gap(
                SECURITYHUB, audit, "so it is still performed from the management account"
            ),
            variant=0,
            remediation_context=ev.context(),
        )

    if audit in ev.delegated.accounts:
        return passed(
            _SECURITYHUB_07,
            ev.region,
            f"Security Hub's delegated administrator is the security tooling account "
            f"{ev.delegated.label(audit)}",
        )

    # {delegated_admin_id} names the account this variant's deregister command removes, which is
    # the one observed here rather than any designated account.
    return failed(
        _SECURITYHUB_07,
        ev.region,
        f"Security Hub's delegated administrator(s) {ev.delegated.listed} are not the security "
        f"tooling account {audit}",
        wrong_account_delegated_gap(
            SECURITYHUB,
            "which spreads security tooling across accounts that are not managed for it",
        ),
        variant=1,
        remediation_context=ev.context({"delegated_admin_id": ev.delegated.admin}),
    )


def _all_accounts_are_members(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-08: every active organization account is a Security Hub member.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or either account list could not be read or came back
            incomplete. Both lists are quantified over here, so a prefix of either produces a wrong
            verdict rather than a missing one: a short member list reads as accounts that are not
            enrolled, and a short account list narrows what is examined to the accounts that
            happened to fit.
    """
    ev.require_members()
    ev.accounts.require_complete("the organization's account list")

    # The administrator is not one of its own members, and the gate this check runs behind means
    # the account under test is that administrator.
    administrator = ev.scope.audit_account_id or ev.scope.caller_id
    enrolled = {account for account, _ in ev.member_accounts}
    missing = tuple(
        account
        for account in ev.active_organization_accounts
        if account != administrator and account not in enrolled
    )

    if not missing:
        return passed(
            _SECURITYHUB_08,
            ev.region,
            f"All {len(ev.active_organization_accounts)} active organization account(s) other than "
            f"the administrator {administrator} are Security Hub members in this region",
        )

    # The registry's remediation carries the leaked f-string fragment
    # {missing_accounts_list.replace(...)}, which the bounded substitution pattern does not match
    # and so leaves literal, deliberately, and asserted by test_remediation. The accounts are
    # named in the evidence text instead, which is where a reader will find them.
    return failed(
        _SECURITYHUB_08,
        ev.region,
        f"{len(missing)} active organization account(s) are not Security Hub members in this "
        f"region: {', '.join(missing)}",
        "Resources in those accounts are evaluated by nothing and their findings reach no "
        "aggregation point, so the organization's security posture is unknown for exactly the "
        "accounts nobody is watching",
        variant=0,
        remediation_context=ev.context(),
    )


def _members_are_enabled(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-09: every Security Hub member account reports Enabled.

    An organization with no members passes: whether accounts are missing is
    SRA-SECURITYHUB-08's question, and failing both rows for one cause would report the same gap
    twice.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the member list could not be read or came back
            incomplete.
    """
    ev.require_members()

    not_enabled = tuple(
        (account, status) for account, status in ev.member_accounts if status != MEMBER_ENABLED
    )
    if not not_enabled:
        return passed(
            _SECURITYHUB_09,
            ev.region,
            f"All {len(ev.member_accounts)} Security Hub member account(s) in this region report "
            f"Enabled",
        )
    return failed(
        _SECURITYHUB_09,
        ev.region,
        f"{len(not_enabled)} Security Hub member account(s) in this region do not report Enabled: "
        f"{_listed(not_enabled)}",
        "A member that never finished enrolling sends no findings to the administrator, so those "
        "accounts appear on the member list while being no more monitored than accounts that were "
        "never added",
        variant=0,
        remediation_context=ev.context(),
    )


def _auto_enable_configured(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-10: accounts that join the organization get Security Hub.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the organization configuration could not be read.
    """
    ev.require_organization_configuration()

    # AWS forces AutoEnable false under central configuration, where a configuration policy
    # onboards new accounts instead, so reading AutoEnable alone would fail the stronger posture.
    if ev.is_central:
        return passed(
            _SECURITYHUB_10,
            ev.region,
            organization_intent(
                "Security Hub uses central configuration in this region, so a configuration policy "
                "onboards accounts that join the organization"
            ),
        )
    if ev.auto_enable:
        return passed(
            _SECURITYHUB_10,
            ev.region,
            organization_intent(
                "Security Hub auto-enables for new organization member accounts in this region"
            ),
        )
    return failed(
        _SECURITYHUB_10,
        ev.region,
        organization_intent(
            "Security Hub uses local configuration in this region with AutoEnable off"
        ),
        "An account that joins the organization is not evaluated by Security Hub until someone "
        "notices and enables it, so new accounts are unmonitored for as long as that takes",
        variant=0,
        remediation_context=ev.context(),
    )


def _member_limit_not_reached(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-11: the administrator can still enroll member accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When there is no hub, or the organization configuration could not be read.
    """
    ev.require_organization_configuration()

    if not ev.member_limit_reached:
        return passed(
            _SECURITYHUB_11,
            ev.region,
            "Security Hub reports the organization is below its member account limit in this "
            "region",
        )
    return failed(
        _SECURITYHUB_11,
        ev.region,
        "Security Hub reports the member account limit has been reached in this region",
        "No further account can be enrolled, so every account added to the organization from now "
        "on is silently left out of Security Hub however the auto-enable settings are configured",
        variant=0,
        remediation_context=ev.context(),
    )


def _listed(members: Tuple[Tuple[str, str], ...]) -> str:
    """Render member accounts with their statuses for evidence text.

    Args:
        members: The ``(account_id, member_status)`` pairs to render.

    Returns:
        The accounts with their statuses, comma separated.
    """
    return ", ".join(f"{account} ({status or 'no status reported'})" for account, status in members)


def _ai_standard_enabled(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-12: the AI Security Best Practices standard is enabled and READY.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict. Variant 3 when the standard is not subscribed, 1 while its subscription is in
        transition and 2 for any other status that is not READY. Variant 0 speaks for the whole
        account and variant 4 for a region with no hub; neither is used, since a missing hub is
        SRA-SECURITYHUB-01's finding, as it is for -02 to -11.

    Raises:
        Unassessable: When Security Hub's status or its standards could not be read, or there is no
            hub in the region.
    """
    ev.require_hub()
    gap = (
        "Amazon Bedrock, AgentCore and SageMaker AI resources in this region are not evaluated for "
        "encryption, network isolation and access configuration"
    )
    ev.standards.require("Security Hub's enabled standards")
    subscription = next(
        (
            entry
            for entry in ev.standards.get("standards") or ()
            if isinstance(entry, dict)
            and str(entry.get("standards_arn") or "").endswith(AI_STANDARD_SUFFIX)
        ),
        None,
    )
    if subscription is None:
        return failed(
            _SECURITYHUB_12,
            ev.region,
            f"The AI Security Best Practices standard is not enabled in this region; enabled "
            f"standards: {ev.standards_listed or 'none'}",
            gap,
            variant=3,
            remediation_context=ev.context(),
        )
    status = str(subscription.get("status") or "UNKNOWN")
    if status == "READY":
        return passed(
            _SECURITYHUB_12,
            ev.region,
            "The AI Security Best Practices standard is enabled and READY in this region",
        )
    code = str(subscription.get("status_reason") or "")
    reason = f", reason {code}" if code else ""
    return failed(
        _SECURITYHUB_12,
        ev.region,
        f"The AI Security Best Practices standard is subscribed in this region with status "
        f"{status}{reason}, not READY, so it is not evaluating",
        gap,
        variant=1 if status in _TRANSIENT_STANDARD_STATUSES else 2,
        remediation_context=ev.context({"status": status, "reason": reason}),
    )


def _policies_enable_ai_standard(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-13: every configuration policy enables the AI Security Best Practices one.

    One verdict for the organization, where upstream reports one per policy. A failure names every
    policy that leaves the standard out; with exactly one, it selects that policy's own remediation.

    Args:
        ev: The first assessed region's evidence; the row is scoped global by _SCOPE_OVERRIDES.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the aggregators, the policy list or a policy could not be read, or the
            home Region is not among the approved Regions.
    """
    gap = (
        "Accounts central configuration manages do not receive the AI Security Best Practices "
        "standard from the delegated administrator, so their AI resources go unevaluated unless "
        "each enables it itself"
    )
    if not ev.aggregators.ok and ev.aggregators.error_type == ErrorType.NOT_ENABLED.value:
        return failed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            f"Security Hub is not enabled in any approved Region "
            f"({', '.join(ev.scope.approved_regions)}), so no configuration policy enables the AI "
            f"Security Best Practices standard",
            gap,
            variant=3,
            remediation_context=ev.context(),
        )
    ev.aggregators.require("Security Hub's finding aggregators")
    home = ev.aggregators.text("home_region")
    if not home:
        return failed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            "No Security Hub finding aggregator exists, so there is no home Region and central "
            "configuration is not in use",
            gap,
            variant=1,
            remediation_context=ev.context(),
        )
    context = ev.context({"home_region": home})
    # A configuration policy applies only under central configuration. Read when this region's
    # organization configuration says LOCAL, and otherwise left to the policy list: this row is
    # about the home Region, so a missing hub or an unreported type here must not decide it.
    if ev.organization.ok and ev.configuration_type == CONFIGURATION_LOCAL:
        return failed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            "Security Hub uses LOCAL configuration rather than central configuration, so no "
            "configuration policy applies to member accounts",
            gap,
            variant=4,
            remediation_context=context,
        )
    policies = ev.configuration_policies
    if not policies.ok and policies.error_type == ErrorType.NOT_ENABLED.value:
        # Security Hub's InvalidAccessException: no hub in the home Region, not local configuration.
        return failed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            f"Security Hub is not enabled in home Region {home} for this account, so no "
            f"configuration policy can be read there",
            gap,
            variant=3,
            remediation_context=context,
        )
    policies.require(f"the configuration policies in home Region {home}")
    listed = [p for p in policies.get("policies") or () if isinstance(p, dict)]
    if not listed:
        return failed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            f"No Security Hub configuration policy exists in home Region {home}",
            gap,
            variant=2,
            remediation_context=context,
        )
    lacking: List[Tuple[str, bool]] = []
    for policy in listed:
        key = str(policy.get("arn") or policy.get("id") or "")
        name = str(policy.get("name") or key)
        detail = ev.policy_details.get(key)
        if detail is None:
            raise Unassessable(f"configuration policy {name} was not read")
        detail.require(f"configuration policy {name}")
        enabled = bool(detail.get("service_enabled"))
        identifiers = [str(i) for i in detail.get("enabled_standard_identifiers") or ()]
        if not enabled or not any(i.endswith(AI_STANDARD_SUFFIX) for i in identifiers):
            lacking.append((name, enabled))
    if not lacking:
        return passed(
            _SECURITYHUB_13,
            REGION_GLOBAL,
            f"All {len(listed)} configuration policy(ies) in home Region {home} enable the AI "
            f"Security Best Practices standard",
        )
    names = ", ".join(name for name, _ in lacking)
    if len(lacking) == 1:
        name, enabled = lacking[0]
        variant = 6 if enabled else 5
        context = ev.context({"home_region": home, "policy_name": name})
    else:
        variant = 7
    return failed(
        _SECURITYHUB_13,
        REGION_GLOBAL,
        f"{len(lacking)} of {len(listed)} configuration policy(ies) in home Region {home} do not "
        f"enable the AI Security Best Practices standard: {names}",
        gap,
        variant=variant,
        remediation_context=context,
    )


def _hub_v2_enabled(ev: SecurityHubEvidence) -> Verdict:
    """SRA-SECURITYHUB-14: Security Hub V2 is enabled in this region.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict. Variant 1 names the region; variant 0 speaks for the whole account and is left
        unused, as for -01.

    Raises:
        Unassessable: When DescribeSecurityHubV2 could not be read.
    """
    ev.hub_v2.require("Security Hub V2's status")
    if ev.hub_v2.configured:
        return passed(
            _SECURITYHUB_14,
            ev.region,
            f"Security Hub V2 is enabled in this region ({ev.hub_v2.text('hub_v2_arn')})",
        )
    return failed(
        _SECURITYHUB_14,
        ev.region,
        "Security Hub V2 is not enabled in this region",
        "The unified Security Hub does not correlate findings or expose exposures in this region",
        variant=1,
        remediation_context=ev.context(),
    )


# The registration table. A check absent from here is reported as unassessed, never as a pass.
PREDICATES: PredicateTable = (
    PredicateEntry(_SECURITYHUB_01, _standards_enabled),
    PredicateEntry(_SECURITYHUB_02, _auto_enable_standards),
    PredicateEntry(_SECURITYHUB_03, _admin_matches_delegation),
    PredicateEntry(_SECURITYHUB_04, _central_configuration_enabled),
    PredicateEntry(_SECURITYHUB_05, _product_integrations_exist),
    PredicateEntry(_SECURITYHUB_06, _organization_admin_registered),
    PredicateEntry(_SECURITYHUB_07, _admin_is_audit_account),
    PredicateEntry(_SECURITYHUB_08, _all_accounts_are_members),
    PredicateEntry(_SECURITYHUB_09, _members_are_enabled),
    PredicateEntry(_SECURITYHUB_10, _auto_enable_configured),
    PredicateEntry(_SECURITYHUB_11, _member_limit_not_reached),
    PredicateEntry(_SECURITYHUB_12, _ai_standard_enabled),
    PredicateEntry(_SECURITYHUB_13, _policies_enable_ai_standard),
    PredicateEntry(_SECURITYHUB_14, _hub_v2_enabled),
)
