# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pass/fail logic for SRA-ORGANIZATIONS-01 through -09.

NOT exposed as @tool functions. Nine predicates over the one evidence bundle ``_evidence``
gathers, all of them global rows: Organizations is a global service, so each check reports
``REGION_GLOBAL`` and the engine evaluates it once.

Every predicate is a pure function of an ``OrganizationsEvidence``, which is what makes them
table-testable without an AWS mock: no predicate here makes a call.

Three things about the shape are worth knowing before reading them.

**"No organization exists" arrives as an error, and is a FAIL.** Everywhere else a failed lookup
skips the checks that needed it, because AccessDenied says nothing about the customer's
configuration. ``AWSOrganizationsNotInUseException`` is the exception: ``helpers.safe_call``
classifies it as ``not_enabled``, so it reaches SRA-ORGANIZATIONS-01 as a failed ``Lookup`` but
it is a definite answer rather than ignorance. AWS looked and there is no organization, which is
exactly what the check asks. Skipping it would report "not looked at" about the one environment
where the gap is certain.

**An absence is only reportable from a complete tree.** -02, -03, -04, -08 and -09 all conclude
that something is *not* in the OU layout, and ``get_organization_structure`` is bounded. Each calls
``OuTree.require_complete`` on the branch where it is about to report the absence, so a truncated
response skips rather than failing a correctly structured organization. The branches that find what
they were looking for need no such guard: a truncated tree still proves what it does contain.

**-08 and -09 never use remediation variant 0.** That variant is an upstream CLI artifact: "Run
check with --audit-account parameter", addressed to an operator who forgot a command-line flag.
Here the equivalent situation is that context.json records no audit or log archive account, which
is reported as unassessed with the field to set. So the real branches are variant 1 (no Security OU
exists at all) and variant 2 (it exists and the account sits elsewhere).
"""

import logging
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional

from sra_agent_core.assess._organizations._evidence import (
    INFRASTRUCTURE_OU,
    SECURITY_OU,
    SECURITY_TOOLING_PRINCIPALS,
    WORKLOADS_OU,
    OrganizationsEvidence,
    active_account_ids,
)
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import (
    MemberPredicateEntry,
    PredicateEntry,
    PredicateTable,
    Unassessable,
    Verdict,
    failed,
    passed,
    skipped,
)
from sra_agent_core.checks import VARIANT_ACCOUNT_ABSENT, added_variant
from sra_agent_core.tools._context_io import (
    AUDIT_ACCOUNT,
    DESIGNATED_ACCOUNTS,
    LOG_ARCHIVE_ACCOUNT,
    DesignatedAccount,
)
from sra_agent_core.tools.findings import REGION_GLOBAL
from sra_agent_core.tools.organizations import (
    BEDROCK_POLICY,
    RESOURCE_CONTROL_POLICY,
    SERVICE_CONTROL_POLICY,
)

logger = logging.getLogger(__name__)

# The registry's service string for these checks.
SERVICE = "Organizations"

_ORGANIZATIONS_01 = "SRA-ORGANIZATIONS-01"
_ORGANIZATIONS_02 = "SRA-ORGANIZATIONS-02"
_ORGANIZATIONS_03 = "SRA-ORGANIZATIONS-03"
_ORGANIZATIONS_04 = "SRA-ORGANIZATIONS-04"
_ORGANIZATIONS_05 = "SRA-ORGANIZATIONS-05"
_ORGANIZATIONS_06 = "SRA-ORGANIZATIONS-06"
_ORGANIZATIONS_07 = "SRA-ORGANIZATIONS-07"
_ORGANIZATIONS_08 = AUDIT_ACCOUNT.placement_check_id
_ORGANIZATIONS_09 = LOG_ARCHIVE_ACCOUNT.placement_check_id
_ORGANIZATIONS_10 = "SRA-ORGANIZATIONS-10"
_ORGANIZATIONS_11 = "SRA-ORGANIZATIONS-11"
_ORGANIZATIONS_12 = "SRA-ORGANIZATIONS-12"

# The placeholder three of the Bedrock rows' remediations name the policy type by, as upstream
# spells the module constant it interpolated.
_BEDROCK_PLACEHOLDER = {"BEDROCK_POLICY_TYPE": BEDROCK_POLICY}

# A policy type's status on the root once it is usable.
_ENABLED = "ENABLED"

# Every check the registry lists for this service is evaluated, so nothing is declared unassessable
# here. Kept as an empty mapping rather than removed: the runner reads it per service module, and a
# check that ever needs declaring belongs here with its reason rather than being silently absent
# from PREDICATES.
UNASSESSABLE: Mapping[str, str] = MappingProxyType({})

# The error code AWS returns when the caller's account is not in an organization at all. Compared
# against the code the lookup carries.
_NOT_IN_USE = "AWSOrganizationsNotInUseException"

# The feature set SRA requires. A consolidated-billing-only organization cannot attach SCPs or
# enable trusted access, so most of the rest of the SRA is unreachable from it.
_ALL_FEATURES = "ALL"


def _no_organization(ev: OrganizationsEvidence) -> bool:
    """Whether AWS reported that this account is in no organization.

    Args:
        ev: The evidence bundle.

    Returns:
        True when ``describe_organization`` failed specifically because there is no organization,
        which is an answer rather than ignorance.
    """
    return not ev.organization.ok and ev.organization.code == _NOT_IN_USE


def _foundational_ou(
    ev: OrganizationsEvidence, check_id: str, ou_name: str, purpose: str
) -> Verdict:
    """Decide one of the three foundational-OU checks.

    -02, -03 and -04 differ only in the OU they look for and in what that OU is for, so the one
    shape is written once: an OU of that name directly under the root, found case-insensitively.

    Args:
        ev: The evidence bundle.
        check_id: The check being decided.
        ou_name: The OU name the SRA gives it.
        purpose: What that OU holds, for the gap text.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the OU structure could not be read, or was returned incomplete and the
            OU was not among the part that came back.
    """
    ev.tree.require()

    found = ev.tree.find(ou_name)
    if found is not None:
        return passed(
            check_id,
            REGION_GLOBAL,
            f"Organizational unit '{found.name}' ({found.id}) exists directly under the "
            f"organization root",
        )

    ev.tree.require_complete(f"an organizational unit named '{ou_name}'")
    return failed(
        check_id,
        REGION_GLOBAL,
        f"No organizational unit named '{ou_name}' exists directly under the organization root "
        f"({ev.tree.names})",
        f"Without a {ou_name} OU there is no boundary to attach {purpose}, so those accounts are "
        f"governed one at a time rather than by where they sit in the organization",
        variant=0,
        remediation_context=ev.context(),
    )


def _account_in_security_ou(
    ev: OrganizationsEvidence, check_id: str, account_id: str, role: str
) -> Verdict:
    """Decide one of the two "this account belongs in the Security OU" checks.

    Args:
        ev: The evidence bundle.
        check_id: The check being decided.
        account_id: The account that should be in the Security OU.
        role: What that account is, for the evidence and gap text, e.g. "audit".

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the OU structure could not be read, or was returned incomplete on a
            branch about to report that the OU or the account is absent from it.
    """
    ev.tree.require()
    label = ev.account_label(account_id)

    security = ev.tree.find(SECURITY_OU)
    if security is None:
        ev.tree.require_complete(f"the {SECURITY_OU} OU")
        # Variant 1 creates the OU and moves the account in one instruction; variant 2 assumes the
        # OU is already there. Variant 0 is the upstream CLI artifact and is never used here.
        return failed(
            check_id,
            REGION_GLOBAL,
            f"No {SECURITY_OU} OU exists under the organization root ({ev.tree.names}), so the "
            f"{role} account {label} cannot be in it",
            f"The {role} account is governed by whatever policies apply where it currently sits "
            f"rather than by the {SECURITY_OU} OU's, so the guardrails meant to protect the "
            f"organization's security tooling are not applied to it",
            variant=1,
            remediation_context=ev.context(),
        )

    if security.holds(account_id):
        return passed(
            check_id,
            REGION_GLOBAL,
            f"The {role} account {label} is in the {SECURITY_OU} OU ({security.id})",
        )

    ev.tree.require_complete(f"the {role} account {account_id} from the {SECURITY_OU} OU")
    return failed(
        check_id,
        REGION_GLOBAL,
        f"The {role} account {label} is not in the {SECURITY_OU} OU ({security.id})",
        f"Policies attached to the {SECURITY_OU} OU do not reach the {role} account, so the "
        f"controls the SRA places on the organization's security accounts are not applied to it",
        variant=2,
        remediation_context=ev.context(),
    )


def _registered_security_tooling_admins(ev: OrganizationsEvidence) -> str:
    """Name the accounts registered as GuardDuty or Security Hub delegated administrator.

    Read from ``ev.security_tooling_admins``, which both Organizations gatherers fill while the
    security tooling account is recorded absent: ``gather_organizations_evidence`` in a run that
    selects Organizations, and ``gather_absent_placement_evidence`` in one that leaves it out. A
    list that could not be read holds no account, so it names none.

    Args:
        ev: The evidence bundle.

    Returns:
        The sentence to append to SRA-ORGANIZATIONS-08's evidence, beginning ". ", or "" when no
        readable list names an account.
    """
    services: Dict[str, List[str]] = {}
    labels: Dict[str, str] = {}
    for admins in ev.security_tooling_admins:
        for account_id in admins.accounts:
            labels.setdefault(account_id, admins.label(account_id))
            services.setdefault(account_id, []).append(
                SECURITY_TOOLING_PRINCIPALS[admins.principal]
            )
    if not labels:
        return ""
    named = "; ".join(
        f"{labels[account_id]} for {' and '.join(names)}" for account_id, names in services.items()
    )
    which = "that" if len(labels) == 1 else "one of them"
    return (
        f". The organization's delegated-administrator registrations name {named}. If {which} is "
        f"its {AUDIT_ACCOUNT.role} account, save its id with save_sra_context, which replaces the "
        f"recorded absence"
    )


def _no_such_account(ev: OrganizationsEvidence, account: DesignatedAccount) -> Verdict:
    """FAIL one of the two "this account belongs in the Security OU" checks for a missing account.

    The customer recorded that the organization has no such account, so the requirement is
    definitively unmet: there is no account to be in the Security OU. Decided without the OU
    tree, which says nothing about an account that does not exist.

    Args:
        ev: The evidence bundle.
        account: The designated account the customer said the organization does not have.

    Returns:
        The verdict, reporting REGION_GLOBAL, with the remediation that creates the account.
    """
    evidence = (
        f"The organization has no {account.role} account: the customer recorded that none exists"
    )
    if account is AUDIT_ACCOUNT:
        evidence += _registered_security_tooling_admins(ev)
    return failed(
        account.placement_check_id,
        REGION_GLOBAL,
        evidence,
        f"The SRA keeps this function in a dedicated {account.role} account in the {SECURITY_OU} "
        f"OU; without that account it either runs somewhere the {SECURITY_OU} OU's controls do "
        f"not reach or is not done at all",
        variant=added_variant(account.placement_check_id, VARIANT_ACCOUNT_ABSENT),
        remediation_context=ev.context(),
    )


def _organization_exists(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-01: the account is part of an AWS Organization.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the organization could not be read for any reason other than there
            being none.
    """
    if _no_organization(ev):
        return failed(
            _ORGANIZATIONS_01,
            REGION_GLOBAL,
            "AWS reported that this account is not a member of an organization",
            "Nothing in the SRA is reachable without an organization: no OU boundaries, no "
            "service control policies, and no delegated administration of the security services, "
            "so every account has to be secured and audited on its own",
            variant=0,
            remediation_context=ev.context(),
        )

    ev.organization.require("the AWS Organization")
    organization_id = ev.organization.text("id") or "unknown"
    return passed(
        _ORGANIZATIONS_01,
        REGION_GLOBAL,
        f"Organization {organization_id} exists, managed by account "
        f"{ev.organization.text('master_account_id') or 'unknown'}",
    )


def _security_ou_exists(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-02: a Security OU exists directly under the organization root.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the OU structure could not be read or proves nothing about an absence.
    """
    return _foundational_ou(
        ev,
        _ORGANIZATIONS_02,
        SECURITY_OU,
        "the guardrails that protect the accounts running the organization's security tooling",
    )


def _infrastructure_ou_exists(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-03: an Infrastructure OU exists directly under the organization root.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the OU structure could not be read or proves nothing about an absence.
    """
    return _foundational_ou(
        ev,
        _ORGANIZATIONS_03,
        INFRASTRUCTURE_OU,
        "the policies that govern shared network and infrastructure accounts",
    )


def _workloads_ou_exists(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-04: a Workloads OU exists directly under the organization root.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the OU structure could not be read or proves nothing about an absence.
    """
    return _foundational_ou(
        ev,
        _ORGANIZATIONS_04,
        WORKLOADS_OU,
        "the policies that separate application workloads from the accounts that govern them",
    )


def _all_features_enabled(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-05: the organization has all features enabled.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the organization could not be read. An account in no organization has
            no feature set to judge, so this check reports that rather than failing it a second
            time, SRA-ORGANIZATIONS-01 already carries that gap.
    """
    if _no_organization(ev):
        raise Unassessable(
            "this account is not a member of an organization, so there is no feature set to "
            "read; SRA-ORGANIZATIONS-01 reports the missing organization itself"
        )

    ev.organization.require("the AWS Organization")
    feature_set = ev.organization.text("feature_set") or "unknown"
    organization_id = ev.organization.text("id") or "unknown"
    if feature_set == _ALL_FEATURES:
        return passed(
            _ORGANIZATIONS_05,
            REGION_GLOBAL,
            f"Organization {organization_id} has feature set {_ALL_FEATURES}",
        )

    # From the root rather than from the organization's own AvailablePolicyTypes, which AWS
    # documents as deprecated and incomplete. It is only a clause in this sentence, but quoting an
    # inaccurate field to a customer reading a finding is its own small lie -- and the root is a
    # second lookup, which the organization's own field was not, so it can be missing while the
    # feature set that decides this verdict is in hand. Omitted rather than required: the gap is the
    # feature set, and skipping a sound FAIL because a parenthetical could not be read would lose
    # the finding to protect the colour. Truncation is not the same thing and does not disqualify
    # it, the policy types come from the root itself and only the OUs below it get cut.
    types = (
        f" (enabled policy types: {', '.join(ev.tree.policy_types) or 'none'})"
        if ev.tree.readable
        else ""
    )
    return failed(
        _ORGANIZATIONS_05,
        REGION_GLOBAL,
        f"Organization {organization_id} has feature set {feature_set}{types}",
        "A consolidated-billing-only organization cannot attach service control policies or "
        "enable trusted access for the security services, so the preventative controls and the "
        "delegated administration the SRA is built on are unavailable",
        variant=0,
        remediation_context=ev.context(),
    )


def _audit_account_in_security_ou(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-08: the audit account is in the Security OU.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict.

    Raises:
        Unassessable: When no audit account is recorded, or the OU structure could not be read.
            An organization the customer says has no audit account FAILs instead.
    """
    if ev.scope.audit_account_absent:
        return _no_such_account(ev, AUDIT_ACCOUNT)
    audit = ev.scope.require_audit_account("no account to look for in the Security OU")
    return _account_in_security_ou(ev, _ORGANIZATIONS_08, audit, "audit")


def _log_archive_account_in_security_ou(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-09: the log archive account is in the Security OU.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict.

    Raises:
        Unassessable: When no log archive account is recorded, or the OU structure could not be
            read. An organization the customer says has no log archive account FAILs instead.
    """
    if ev.scope.log_archive_account_absent:
        return _no_such_account(ev, LOG_ARCHIVE_ACCOUNT)
    log_archive = ev.scope.require_log_archive_account("no account to look for in the Security OU")
    return _account_in_security_ou(ev, _ORGANIZATIONS_09, log_archive, "log archive")


def _policies_configured(
    ev: OrganizationsEvidence,
    check_id: str,
    policy_type: str,
    name: str,
    buys: str,
    disabled_variant: int = 1,
    uncustomized_variant: int = 2,
    extra_context: Optional[Mapping[str, Any]] = None,
) -> Verdict:
    """Decide one "the organization has policies of this type" check.

    Two facts, two findings, and telling them apart is the point. A policy type has to be *enabled*
    on the root before a policy of it can exist, and enabling it makes AWS attach one policy of its
    own that cannot be detached. So "a policy exists" is true of every organization with the type
    on, and the question is whether anybody wrote one.

    Enablement is read from the root rather than from the organization's
    ``AvailablePolicyTypes``, which AWS documents as deprecated and incomplete. Existence is read
    from ``list_policies``, which the gatherer only calls for an enabled type -- AWS answers
    PolicyTypeNotEnabledException
    otherwise, and that is a finding rather than an unreadable lookup.

    Args:
        ev: The evidence bundle.
        check_id: The check being decided.
        policy_type: The policy type as ListPolicies spells it.
        name: What to call it in the evidence text, e.g. "service control policies".
        buys: What writing one gets the customer, phrased to follow "so the organization has no".
        disabled_variant: The remediation for a type the root has not enabled. Variant 1 for -06
            and -07; variant 0 there restates it in upstream's own wording and is left unused.
        uncustomized_variant: The remediation for an enabled type with no custom policy. Variant 2
            for -06 and -07.
        extra_context: Placeholder values the check's remediation text needs beyond the defaults.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When there is no organization, when its feature set rules the policy type out
            entirely, or when the root or the policy list could not be read.
    """
    if _no_organization(ev):
        raise Unassessable(
            "this account is not a member of an organization, so there are no organization "
            "policies to read; SRA-ORGANIZATIONS-01 reports the missing organization itself"
        )
    ev.organization.require("the AWS Organization")
    if ev.organization.text("feature_set") != _ALL_FEATURES:
        # One cause, one finding. A consolidated-billing-only organization cannot attach a policy of
        # any type, so failing here would report the same fix three times over.
        raise Unassessable(
            f"this organization's feature set does not allow {name} at all, so whether any exists "
            f"is not the gap; SRA-ORGANIZATIONS-05 reports the feature set itself"
        )
    # Before concluding the type is off: an unreadable root says nothing about whether it is.
    ev.tree.require()

    if policy_type not in ev.tree.policy_types:
        return failed(
            check_id,
            REGION_GLOBAL,
            f"The organization root has {policy_type} disabled",
            f"A policy type that is not enabled cannot be attached to anything, so the "
            f"organization has no {buys}",
            variant=disabled_variant,
            remediation_context=ev.context(extra_context),
        )

    listed = ev.policies.get(policy_type)
    if listed is None:
        # Only reachable if the gatherer and this predicate disagreed about enablement, which they
        # read from the same tree. Reported rather than assumed either way.
        raise Unassessable(
            f"the organization's {policy_type} policies were not read, so whether any custom one "
            f"exists could not be established"
        )
    listed.require(f"the organization's {policy_type} policies")

    custom = int(listed.get("custom_count") or 0)
    total = int(listed.get("count") or 0)
    if custom:
        return passed(
            check_id,
            REGION_GLOBAL,
            f"The organization has {custom} custom {policy_type} policy(ies)",
        )
    # About to report the absence of a custom policy, which is a claim about every policy of this
    # type, and a prefix cannot support one. The PASS above can: a custom policy found in a
    # truncated read is still a custom policy, and the entries past the cap cannot unfind it. The
    # same asymmetry -02, -03, -04, -08 and -09 apply to the OU tree, for the same reason.
    listed.require_complete(f"the organization's {policy_type} policies")
    seen = (
        f"The organization has {policy_type} enabled and {total} policy(ies), none of them custom "
        f"-- only the AWS-managed default, which allows everything and cannot be detached"
        if total
        else f"The organization has {policy_type} enabled and no policy of that type"
    )
    return failed(
        check_id,
        REGION_GLOBAL,
        seen,
        f"Nothing narrows what the organization permits, so the organization has no {buys}",
        variant=uncustomized_variant,
        remediation_context=ev.context(extra_context),
    )


def _service_control_policies_configured(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-06: the organization has service control policies configured.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the organization, its root, or its policy list could not be read.
    """
    return _policies_configured(
        ev,
        _ORGANIZATIONS_06,
        SERVICE_CONTROL_POLICY,
        "service control policies",
        "permission guardrails: no account is prevented from disabling a security service, "
        "using an unapproved region, or acting as root",
    )


def _resource_control_policies_configured(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-07: the organization has resource control policies configured.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When the organization, its root, or its policy list could not be read.
    """
    return _policies_configured(
        ev,
        _ORGANIZATIONS_07,
        RESOURCE_CONTROL_POLICY,
        "resource control policies",
        "data perimeter: nothing centrally restricts which principals may reach its resources, "
        "so a resource policy in any one account is the only thing standing in the way",
    )


def _require_policy_capable_organization(ev: OrganizationsEvidence, name: str) -> None:
    """Assert there is an organization whose feature set allows policies, with a readable root.

    The three preconditions ``_policies_configured`` checks, for the Bedrock rows that read the root
    or each account's effective policy rather than the policy list.

    Args:
        ev: The evidence bundle.
        name: What the check is about, for the SKIP reason, e.g. "Amazon Bedrock policies".

    Raises:
        Unassessable: When there is no organization, when its feature set rules policies out, or
            when the organization or its root could not be read.
    """
    if _no_organization(ev):
        raise Unassessable(
            "this account is not a member of an organization, so there are no organization "
            "policies to read; SRA-ORGANIZATIONS-01 reports the missing organization itself"
        )
    ev.organization.require("the AWS Organization")
    if ev.organization.text("feature_set") != _ALL_FEATURES:
        raise Unassessable(
            f"this organization's feature set does not allow {name} at all, so whether any is in "
            f"place is not the gap; SRA-ORGANIZATIONS-05 reports the feature set itself"
        )
    ev.tree.require()


def _bedrock_status(ev: OrganizationsEvidence) -> str:
    """Read BEDROCK_POLICY's status on the root.

    Args:
        ev: The evidence bundle.

    Returns:
        The status the root reports, "ENABLED" for a type listed as enabled without one, or "" when
        the root does not list the type at all.
    """
    status = ev.tree.policy_type_statuses.get(BEDROCK_POLICY, "")
    if not status and BEDROCK_POLICY in ev.tree.policy_types:
        return _ENABLED
    return status


def _bedrock_policy_type_enabled(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-10: the Bedrock policy type is enabled on the organization root.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL. Variant 1 while the type is in transition, which
        needs waiting for rather than doing, and variant 2 when the root does not list it, which
        needs enabling. Variant 0 is the default the regeneration added and is left unused.

    Raises:
        Unassessable: When there is no organization, its feature set rules policies out, or the
            root could not be read.
    """
    _require_policy_capable_organization(ev, "Amazon Bedrock policies")
    status = _bedrock_status(ev)
    root = ev.tree.root_id or "the root"
    context = ev.context(_BEDROCK_PLACEHOLDER)
    if status == _ENABLED:
        return passed(
            _ORGANIZATIONS_10,
            REGION_GLOBAL,
            f"{BEDROCK_POLICY} is {_ENABLED} on organization root {root}",
        )
    if status:
        return failed(
            _ORGANIZATIONS_10,
            REGION_GLOBAL,
            f"{BEDROCK_POLICY} is {status} on organization root {root}, not {_ENABLED}",
            "A policy type that has not finished enabling cannot be attached, so no Amazon Bedrock "
            "policy yet holds the organization's model invocations to a Guardrail",
            variant=1,
            remediation_context=context,
        )
    listed = ", ".join(sorted(ev.tree.policy_type_statuses) or ev.tree.policy_types) or "none"
    return failed(
        _ORGANIZATIONS_10,
        REGION_GLOBAL,
        f"{BEDROCK_POLICY} is not enabled on organization root {root}; the root lists: {listed}",
        "Without the policy type no Amazon Bedrock policy can be attached, so nothing centrally "
        "requires a Guardrail on the organization's model invocations",
        variant=2,
        remediation_context=context,
    )


def _bedrock_policies_configured(ev: OrganizationsEvidence) -> Verdict:
    """SRA-ORGANIZATIONS-11: the organization has a customer-managed Amazon Bedrock policy.

    Args:
        ev: The evidence bundle.

    Returns:
        The verdict, reporting REGION_GLOBAL. Variant 1 when the type is not enabled, variant 0
        when it is and no customer policy exists.

    Raises:
        Unassessable: When the organization, its root, or its policy list could not be read.
    """
    return _policies_configured(
        ev,
        _ORGANIZATIONS_11,
        BEDROCK_POLICY,
        "Amazon Bedrock policies",
        "Amazon Bedrock policy naming a Guardrail: model invocations anywhere in it are held to "
        "whatever each account configures for itself",
        disabled_variant=1,
        uncustomized_variant=0,
        extra_context=_BEDROCK_PLACEHOLDER,
    )


def _active_accounts(ev: OrganizationsEvidence) -> List[str]:
    """List the organization's ACTIVE accounts, from a complete account list.

    Args:
        ev: The evidence bundle.

    Returns:
        The account ids, sorted.

    Raises:
        Unassessable: When the list could not be read, was truncated, or names no ACTIVE account.
    """
    ev.accounts.require("the organization's accounts")
    ev.accounts.require_complete("the organization's accounts")
    active = active_account_ids(ev.accounts)
    if not active:
        raise Unassessable("the organization's account list names no ACTIVE account")
    return active


def _effective_bedrock_guardrails(ev: OrganizationsEvidence) -> List[Verdict]:
    """SRA-ORGANIZATIONS-12: every ACTIVE account's effective Bedrock policy names a Guardrail.

    One verdict per account, filed against that account, where upstream files one row per account
    against the management account. The finding is about the account whose invocations are
    unguarded, and that is where a customer acts on it.

    Args:
        ev: The evidence bundle.

    Returns:
        One verdict per ACTIVE account. When BEDROCK_POLICY is not enabled on the root, every
        account fails without a read: no Bedrock policy can be in effect anywhere.

    Raises:
        Unassessable: When the organization, its root or its account list could not be read, or the
            per-account reads were not made.
    """
    _require_policy_capable_organization(ev, "Amazon Bedrock policies")
    accounts = _active_accounts(ev)
    gap = (
        "Model invocations in this account are not held to an organization Guardrail, so whether "
        "they are filtered depends on each workload configuring one itself"
    )
    context = ev.context()
    if _bedrock_status(ev) != _ENABLED:
        return [
            failed(
                _ORGANIZATIONS_12,
                REGION_GLOBAL,
                f"{BEDROCK_POLICY} is not enabled on the organization root, so no Amazon Bedrock "
                f"policy is in effect for this account; SRA-ORGANIZATIONS-10 reports the type",
                gap,
                variant=0,
                remediation_context=context,
            ).about(account_id)
            for account_id in accounts
        ]
    if ev.bedrock_accounts_error:
        raise Unassessable(
            f"the effective Amazon Bedrock policies were not read: {ev.bedrock_accounts_error}"
        )
    verdicts: List[Verdict] = []
    for account_id in accounts:
        lookup = ev.effective_bedrock.get(account_id)
        if lookup is None or not lookup.ok:
            reason = lookup.error if lookup is not None else "it was not read"
            verdicts.append(
                skipped(
                    _ORGANIZATIONS_12,
                    REGION_GLOBAL,
                    f"the effective {BEDROCK_POLICY} for this account could not be read: {reason}",
                    lookup.error_type if lookup is not None else "",
                ).about(account_id)
            )
            continue
        named = [str(i) for i in lookup.get("guardrail_identifiers") or () if i]
        if named:
            verdicts.append(
                passed(
                    _ORGANIZATIONS_12,
                    REGION_GLOBAL,
                    f"The effective {BEDROCK_POLICY} for this account names {len(named)} "
                    f"Guardrail(s): {', '.join(named)}",
                ).about(account_id)
            )
            continue
        seen = (
            f"The effective {BEDROCK_POLICY} for this account names no Guardrail"
            if lookup.configured
            else f"No {BEDROCK_POLICY} is in effect for this account"
        )
        verdicts.append(
            failed(
                _ORGANIZATIONS_12, REGION_GLOBAL, seen, gap, variant=0, remediation_context=context
            ).about(account_id)
        )
    return verdicts


# The registration table. A check absent from here is reported as unassessed, never as a pass.
PREDICATES: PredicateTable = (
    PredicateEntry(_ORGANIZATIONS_01, _organization_exists),
    PredicateEntry(_ORGANIZATIONS_02, _security_ou_exists),
    PredicateEntry(_ORGANIZATIONS_03, _infrastructure_ou_exists),
    PredicateEntry(_ORGANIZATIONS_04, _workloads_ou_exists),
    PredicateEntry(_ORGANIZATIONS_05, _all_features_enabled),
    PredicateEntry(_ORGANIZATIONS_06, _service_control_policies_configured),
    PredicateEntry(_ORGANIZATIONS_07, _resource_control_policies_configured),
    PredicateEntry(_ORGANIZATIONS_08, _audit_account_in_security_ou),
    PredicateEntry(_ORGANIZATIONS_09, _log_archive_account_in_security_ou),
    PredicateEntry(_ORGANIZATIONS_10, _bedrock_policy_type_enabled),
    PredicateEntry(_ORGANIZATIONS_11, _bedrock_policies_configured),
    MemberPredicateEntry(_ORGANIZATIONS_12, _effective_bedrock_guardrails),
)


def absent_placement_checks(scope: AssessmentScope) -> FrozenSet[str]:
    """The placement checks owed by a run that leaves Organizations out.

    SRA-ORGANIZATIONS-08 or -09 FAILs on the customer's recorded answer alone when that designated
    account is recorded absent, and the shared SKIP reason of every check that needs the account
    names that finding. Both are global, so the runner keeps them to the home Region's run
    (``_owed_by``).

    Args:
        scope: The resolved assessment scope.

    Returns:
        The placement check id of each designated account the scope records absent.
    """
    return frozenset(
        account.placement_check_id
        for account in DESIGNATED_ACCOUNTS
        if scope.account_absent(account)
    )
