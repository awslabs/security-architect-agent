# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._securityhub the Security Hub verdicts.

Table-driven over synthetic SecurityHubEvidence bundles, the same style as test_assess_config: the
frozen evidence dataclass makes every predicate a pure function of it, so a PASS, a FAIL per
remediation branch and a SKIP per skip reason are all expressible without an AWS mock.

Two properties are asserted over the whole table rather than only per branch, because they are what
turns a verdict into a usable finding: every FAIL selects a variant the registry actually has, and
every verdict reports the region it was handed. Every Security Hub row is regional, so the second
is simpler here than it is for Config and worth keeping, because a predicate reporting
REGION_GLOBAL would have the engine reject it as a bug and record no finding at all.
"""

import pytest
from assess_shape import (
    assert_a_healthy_environment_passes_every_check,
    assert_every_check_fails_in_at_least_one_bundle,
    assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap,
    assert_every_fail_resolves_every_placeholder_it_knew,
    assert_every_fail_selects_a_variant_the_registry_has,
    assert_every_verdict_reports_the_registrys_scope,
    assert_no_check_reaches_a_verdict_on_an_unreadable_environment,
    assert_the_bundle_is_frozen,
    assert_the_table_is_well_formed,
    denied_for,
    evaluate_or_none,
    fails,
    ok,
)

from sra_agent_core.assess._delegation import (
    DelegatedAdminList,
    ServiceAdmins,
)
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._securityhub import (
    PREDICATES,
    SERVICE,
    UNASSESSABLE,
    SecurityHubEvidence,
    gather_securityhub_evidence,
)
from sra_agent_core.assess._verdict import VERDICT_FAIL, VERDICT_PASS, Unassessable
from sra_agent_core.checks import checks_for_service, get_check
from sra_agent_core.helpers import ErrorType
from sra_agent_core.helpers.constants import SECURITYHUB_PRINCIPAL
from sra_agent_core.tools.findings import REGION_GLOBAL
from sra_agent_core.tools.findings._remediation import substitute, unresolved_placeholders
from sra_agent_core.tools.organizations import MAX_ACCOUNTS_FOR_ASSESSMENT
from sra_agent_core.tools.securityhub import MAX_MEMBERS_FOR_ASSESSMENT

# The modules that import the tool objects, which is where a monkeypatch has to land: patching the
# facade, or tools.securityhub, would replace a name nothing calls. The Organizations delegation
# lookup is made by _delegation.fetch_delegated_admins, so its tool is patched there.
SECURITYHUB_MODULE = "sra_agent_core.assess._securityhub._evidence"
DELEGATION_MODULE = "sra_agent_core.assess._delegation"

MGMT = "111111111111"
AUDIT = "222222222222"
MEMBER = "333333333333"
OTHER = "444444444444"
SUSPENDED = "555555555555"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"

FSBP = f"arn:aws:securityhub:{REGION}::standards/aws-foundational-security-best-practices/v/1.0.0"
CIS = f"arn:aws:securityhub:{REGION}::standards/cis-aws-foundations-benchmark/v/1.4.0"
AI_STANDARD = f"arn:aws:securityhub:{REGION}::standards/ai-security-best-practices/v/1.0.0"
POLICY_ARN = f"arn:aws:securityhub:{REGION}:222222222222:configuration-policy/p-1"

BY_ID = {entry.check_id: entry.evaluate for entry in PREDICATES}

# A Security Hub call in a Region with no hub: InvalidAccessException, typed not_enabled.
_NO_HUB = {
    "status": "error",
    "error_type": ErrorType.NOT_ENABLED.value,
    "message": "Account is not subscribed to AWS Security Hub",
}


denied = denied_for("securityhub:Describe")


def standards(*subscriptions):
    """Build an enabled-standards Lookup, defaulting to one READY standard.

    Args:
        *subscriptions: ``(arn, status)`` pairs. Omit for one READY FSBP subscription.

    Returns:
        The Lookup.
    """
    entries = subscriptions or ((FSBP, "READY"), (AI_STANDARD, "READY"))
    return ok(
        configured=True,
        standards=[{"standards_arn": arn, "status": status} for arn, status in entries],
    )


def organization(
    auto_enable=True,
    auto_enable_standards="DEFAULT",
    configuration_type="CENTRAL",
    configuration_status="ENABLED",
    member_account_limit_reached=False,
):
    """Build an organization configuration Lookup for a correctly configured hub.

    Args:
        auto_enable: Whether Security Hub turns itself on in new member accounts.
        auto_enable_standards: DEFAULT or NONE.
        configuration_type: CENTRAL or LOCAL.
        configuration_status: Whether central configuration has applied.
        member_account_limit_reached: Whether more members may be enrolled.

    Returns:
        The Lookup.
    """
    return ok(
        auto_enable=auto_enable,
        auto_enable_standards=auto_enable_standards,
        configuration_type=configuration_type,
        configuration_status=configuration_status,
        member_account_limit_reached=member_account_limit_reached,
    )


def members(*entries, truncated=False):
    """Build a member list Lookup, defaulting to one Enabled member.

    Args:
        *entries: ``(account_id, member_status)`` pairs. Omit for one Enabled member.
        truncated: Whether ``list_members`` hit its pagination cap, so these are the first N
            members of an unknown number rather than all of them.

    Returns:
        The Lookup.
    """
    listed = entries if entries else ((MEMBER, "Enabled"),)
    data = {
        "members": [{"account_id": account, "member_status": status} for account, status in listed],
        "member_count": len(listed),
    }
    if truncated:
        # As ToolResponseBuilder.truncated writes it: the key is absent when the list is whole,
        # never present and false.
        data["truncated"] = True
    return ok(**data)


def products(*labels):
    """Build a product integrations Lookup, defaulting to the GuardDuty integration.

    Args:
        *labels: The ``company/product`` labels the hub is subscribed to. Omit for GuardDuty
            alone; use ``no_products`` for a hub subscribed to nothing.

    Returns:
        The Lookup.
    """
    names = labels or ("amazon/guardduty",)
    return ok(configured=True, products=list(names), product_count=len(names))


def no_products():
    """Build a product integrations Lookup for a hub subscribed to no product.

    Returns:
        The Lookup. Successful and empty, which is what makes SRA-SECURITYHUB-05 a FAIL rather
        than a SKIP.
    """
    return ok(configured=True, products=[], product_count=0)


def accounts(*entries, truncated=False):
    """Build an organization account list Lookup.

    Defaults to the audit account, one member and one suspended account, the suspended one is
    there so SRA-SECURITYHUB-08 has something it must *not* count as missing.

    Args:
        *entries: ``(account_id, status)`` pairs.
        truncated: Whether ``list_accounts`` hit its pagination cap.

    Returns:
        The Lookup.
    """
    listed = entries or ((AUDIT, "ACTIVE"), (MEMBER, "ACTIVE"), (SUSPENDED, "SUSPENDED"))
    data = {
        "accounts": [{"account_id": account, "status": status} for account, status in listed],
        "count": len(listed),
    }
    if truncated:
        data["truncated"] = True
    return ok(**data)


def service_admins(*entries):
    """Build Security Hub's own administrator record, defaulting to an ENABLED audit account.

    Args:
        *entries: ``(account_id, status)`` pairs. Pass nothing for the healthy default; pass an
            explicit empty tuple by calling ``ServiceAdmins(service=...)`` instead.

    Returns:
        The record.
    """
    listed = entries or ((AUDIT, "ENABLED"),)
    registered = [{"account_id": account, "status": status} for account, status in listed]
    return ServiceAdmins.of(
        "Security Hub",
        ok(configured=True, admin_accounts=registered, admin_count=len(registered)),
    )


def no_service_admin():
    """Build a readable administrator record reporting no administrator.

    Returns:
        The record. Readable and empty is evidence that Security Hub has no administrator, which
        is a FAIL; unreadable and empty would be a SKIP.
    """
    return ServiceAdmins.of("Security Hub", ok(configured=False, admin_accounts=[]))


def delegated(*account_ids):
    """Build the Organizations delegated administrator record, defaulting to the audit account.

    Args:
        *account_ids: The registered accounts. Pass nothing for the audit account alone.

    Returns:
        The record.
    """
    listed = account_ids or (AUDIT,)
    return DelegatedAdminList(
        principal=SECURITYHUB_PRINCIPAL,
        accounts=listed,
        names={AUDIT: "Audit", MEMBER: "Workload", OTHER: "Other"},
    )


def scope(**overrides):
    """Build a scope whose caller is the audit account, with management elsewhere.

    Most Security Hub rows are audit-account rows, so this is the account most predicates are
    evaluated from.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": AUDIT,
        "caller_name": "Audit",
        "regions": [REGION],
        "management_account_id": MGMT,
        "audit_account_id": AUDIT,
        "log_archive_account_id": OTHER,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def gathering_scope(**overrides):
    """Build a scope whose caller holds every SRA role, so no lookup is gated out.

    The gatherer declines the management- and audit-gated calls from an account they would be
    denied from, so a scope for testing what it *does* call must pass every gate.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {"management_account_id": AUDIT, "log_archive_account_id": AUDIT}
    kwargs.update(overrides)
    return scope(**kwargs)


def evidence(**overrides):
    """Build a healthy evidence bundle, overriding one lookup at a time.

    Args:
        **overrides: SecurityHubEvidence fields to replace.

    Returns:
        The evidence bundle.
    """
    kwargs = {
        "region": REGION,
        "scope": scope(),
        "hub": ok(configured=True, hub_arn=f"arn:aws:securityhub:{REGION}:{AUDIT}:hub/default"),
        "standards": standards(),
        "organization": organization(),
        "members": members(),
        "products": products(),
        "admins": service_admins(),
        "delegated": delegated(),
        "accounts": accounts(),
        "hub_v2": ok(configured=True, hub_v2_arn=f"arn:aws:securityhub:{REGION}:{AUDIT}:hubv2/x"),
        "aggregators": ok(configured=True, home_region=REGION),
        "configuration_policies": policy_list(("ai-baseline", POLICY_ARN)),
        "policy_details": {POLICY_ARN: policy_detail("ai-baseline")},
    }
    kwargs.update(overrides)
    return SecurityHubEvidence(**kwargs)


def policy_list(*policies):
    """Build a get_securityhub_configuration_policies Lookup.

    Args:
        *policies: ``(name, arn)`` pairs.

    Returns:
        The Lookup.
    """
    return ok(
        configured=bool(policies),
        policies=[
            {"id": arn.rsplit("/", 1)[-1], "arn": arn, "name": name, "service_enabled": True}
            for name, arn in policies
        ],
    )


def policy_detail(name, enabled=True, standards=(AI_STANDARD, FSBP)):
    """Build a get_securityhub_configuration_policy Lookup.

    Args:
        name: The policy's name.
        enabled: Whether it enables Security Hub.
        standards: The standards it enables.

    Returns:
        The Lookup.
    """
    return ok(
        configured=enabled and bool(standards),
        name=name,
        service_enabled=enabled,
        enabled_standard_identifiers=list(standards),
    )


def unreadable():
    """Build a bundle in which every Security Hub lookup failed.

    Distinct from the no-hub bundle, where ``describe_hub`` succeeded and reported no hub, which is
    evidence Security Hub is off. Here nothing answered, so no check may reach a verdict -- not even
    SRA-SECURITYHUB-01, which owns the missing hub when the absence is known.

    Returns:
        The bundle.
    """
    return evidence(
        hub=denied(),
        standards=denied(),
        organization=denied(),
        members=denied(),
        products=denied(),
        admins=ServiceAdmins.of("Security Hub", denied()),
        delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL, error="denied"),
        accounts=denied(),
        hub_v2=denied(),
        aggregators=denied(),
        configuration_policies=denied(),
        policy_details={},
    )


def verdict_for(check_id, **overrides):
    """Evaluate one check against an otherwise-healthy bundle.

    Args:
        check_id: The check to evaluate.
        **overrides: SecurityHubEvidence fields to replace.

    Returns:
        The verdict.
    """
    return BY_ID[check_id](evidence(**overrides))


class TestTable:
    """The registration table itself, before any predicate runs."""

    def test_the_table_is_well_formed(self):
        assert_the_table_is_well_formed(PREDICATES, BY_ID, SERVICE, UNASSESSABLE)

    def test_nothing_is_declared_unassessable(self):
        # Stronger than the well-formedness property, which accepts an UNASSESSABLE entry as an
        # explanation: every Security Hub row has a predicate, and demoting one to a declared skip
        # should be a deliberate edit here rather than a quiet way to pass a test.
        assert dict(UNASSESSABLE) == {}

    def test_every_check_but_the_home_region_read_is_regional_in_the_registry(self):
        # Security Hub is enabled, configured and delegated per region, which is why almost every
        # predicate reports ev.region. SRA-SECURITYHUB-13 reads the configuration policies once,
        # in the home Region, and is scoped global by _SCOPE_OVERRIDES.
        for check in checks_for_service(SERVICE):
            assert check.is_regional is (check.check_id != "SRA-SECURITYHUB-13"), check.check_id


class TestStandardsEnabled:
    """SRA-SECURITYHUB-01."""

    def test_a_hub_with_a_ready_standard_passes(self):
        assert verdict_for("SRA-SECURITYHUB-01").verdict == VERDICT_PASS

    def test_the_passing_evidence_names_the_standard(self):
        assert "aws-foundational-security" in verdict_for("SRA-SECURITYHUB-01").evidence

    def test_a_disabled_hub_fails_on_the_enable_in_this_region_branch(self):
        # Variant 0 is "enable Security Hub in at least one region", which is a statement about
        # the whole account that a regional verdict cannot make; see the predicate's docstring.
        result = verdict_for("SRA-SECURITYHUB-01", hub=ok(configured=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "not enabled in this region" in result.evidence

    def test_no_subscribed_standard_fails_on_the_enable_standards_branch(self):
        result = verdict_for("SRA-SECURITYHUB-01", standards=ok(configured=False, standards=[]))
        assert result.variant == 2
        assert "no standard is subscribed" in result.evidence

    def test_a_standard_that_is_not_ready_fails_and_says_what_state_it_is_in(self):
        # A subscription that exists but is PENDING or FAILED is not evaluating anything, so the
        # evidence names the status rather than claiming no standard is enabled.
        result = verdict_for("SRA-SECURITYHUB-01", standards=standards((CIS, "PENDING")))
        assert result.variant == 2
        assert "cis-aws-foundations-benchmark" in result.evidence
        assert "PENDING" in result.evidence

    def test_a_ready_standard_alongside_a_pending_one_passes(self):
        result = verdict_for("SRA-SECURITYHUB-01", standards=standards((FSBP, "READY"), (CIS, "X")))
        assert result.verdict == VERDICT_PASS

    def test_an_unreadable_hub_skips_rather_than_reporting_it_disabled(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-SECURITYHUB-01", hub=denied())

    def test_an_unreadable_standards_list_skips(self):
        with pytest.raises(Unassessable, match="enabled standards"):
            verdict_for("SRA-SECURITYHUB-01", standards=denied())


class TestAutoEnableStandards:
    """SRA-SECURITYHUB-02."""

    def test_local_with_auto_enable_and_default_standards_passes(self):
        result = verdict_for(
            "SRA-SECURITYHUB-02", organization=organization(configuration_type="LOCAL")
        )
        assert result.verdict == VERDICT_PASS

    def test_none_fails_naming_what_aws_reported(self):
        result = verdict_for(
            "SRA-SECURITYHUB-02",
            organization=organization(configuration_type="LOCAL", auto_enable_standards="NONE"),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "NONE" in result.evidence

    def test_default_standards_with_auto_enable_off_fails(self):
        # DEFAULT standards applied to a hub that AutoEnable never creates. Passing this
        # told the customer new accounts get the default standards when they get no hub at all.
        result = verdict_for(
            "SRA-SECURITYHUB-02",
            organization=organization(configuration_type="LOCAL", auto_enable=False),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "AutoEnable off" in result.evidence
        assert "DEFAULT" in result.evidence

    def test_central_configuration_passes_whatever_auto_enable_standards_says(self):
        # AWS forces AutoEnableStandards to NONE and AutoEnable to false under central
        # configuration, where a configuration policy decides the standards instead.
        result = verdict_for(
            "SRA-SECURITYHUB-02",
            organization=organization(auto_enable=False, auto_enable_standards="NONE"),
        )
        assert result.verdict == VERDICT_PASS
        assert "central configuration" in result.evidence

    def test_an_unreported_setting_says_unset_rather_than_naming_a_value(self):
        result = verdict_for("SRA-SECURITYHUB-02", organization=ok())
        assert "unset" in result.evidence

    def test_a_disabled_hub_skips_and_points_at_the_check_that_reports_it(self):
        with pytest.raises(Unassessable, match="SRA-SECURITYHUB-01"):
            verdict_for("SRA-SECURITYHUB-02", hub=ok(configured=False))

    def test_an_unreadable_organization_configuration_skips(self):
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-SECURITYHUB-02", organization=denied())


class TestAdminMatchesDelegation:
    """SRA-SECURITYHUB-03."""

    def test_a_matching_enabled_administrator_passes(self):
        assert verdict_for("SRA-SECURITYHUB-03").verdict == VERDICT_PASS

    def test_no_organizations_registration_fails_on_the_register_branch(self):
        result = verdict_for(
            "SRA-SECURITYHUB-03", delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_registration_security_hub_does_not_know_about_fails_on_the_enable_branch(self):
        result = verdict_for("SRA-SECURITYHUB-03", admins=no_service_admin())
        assert result.variant == 1
        assert "no administrator account in this region" in result.evidence

    def test_two_different_accounts_fail_on_the_deregister_and_re_register_branch(self):
        result = verdict_for("SRA-SECURITYHUB-03", admins=service_admins((OTHER, "ENABLED")))
        assert result.variant == 2
        assert OTHER in result.evidence
        assert AUDIT in result.evidence

    def test_the_mismatch_branch_names_the_organizations_registration_to_deregister(self):
        # {delegated_admin_id} is the account this variant's deregister command removes, and only
        # the predicate that read the two lists knows which that is.
        result = verdict_for("SRA-SECURITYHUB-03", admins=service_admins((OTHER, "ENABLED")))
        assert result.remediation_context["delegated_admin_id"] == AUDIT

    def test_a_matching_administrator_that_is_not_enabled_fails(self):
        # The half of the answer Organizations cannot report: registered, but the registration
        # never finished, so the account administers nothing.
        result = verdict_for(
            "SRA-SECURITYHUB-03", admins=service_admins((AUDIT, "DISABLE_IN_PROGRESS"))
        )
        assert result.variant == 1
        assert "DISABLE_IN_PROGRESS" in result.evidence

    def test_an_administrator_list_that_was_not_looked_up_skips(self):
        with pytest.raises(Unassessable, match="not looked up"):
            verdict_for(
                "SRA-SECURITYHUB-03",
                admins=ServiceAdmins.not_looked_up("Security Hub", "not the management account"),
            )

    def test_an_unreadable_organizations_list_skips(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for(
                "SRA-SECURITYHUB-03",
                delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL, error="AccessDenied"),
            )


class TestCentralConfiguration:
    """SRA-SECURITYHUB-04."""

    def test_central_and_enabled_passes(self):
        assert verdict_for("SRA-SECURITYHUB-04").verdict == VERDICT_PASS

    def test_local_configuration_fails(self):
        result = verdict_for(
            "SRA-SECURITYHUB-04", organization=organization(configuration_type="LOCAL")
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "LOCAL" in result.evidence

    def test_central_configuration_that_has_not_applied_fails(self):
        # Both halves are required: a CENTRAL type whose status is still PENDING is not yet
        # deciding anything about the member accounts.
        result = verdict_for(
            "SRA-SECURITYHUB-04", organization=organization(configuration_status="PENDING")
        )
        assert result.verdict == VERDICT_FAIL
        assert "PENDING" in result.evidence

    def test_an_unreported_type_says_none_rather_than_naming_a_value(self):
        result = verdict_for("SRA-SECURITYHUB-04", organization=ok())
        assert "type none" in result.evidence


class TestProductIntegrations:
    """SRA-SECURITYHUB-05."""

    def test_an_enabled_integration_passes_and_is_named(self):
        result = verdict_for("SRA-SECURITYHUB-05")
        assert result.verdict == VERDICT_PASS
        assert "amazon/guardduty" in result.evidence

    def test_an_integration_that_has_sent_nothing_yet_still_passes(self):
        # Judged from the subscriptions, not from findings. A newly enabled hub holds no
        # findings, and the old inference failed it even though its integrations were enabled.
        result = verdict_for(
            "SRA-SECURITYHUB-05", products=products("amazon/route-53-resolver-dns")
        )
        assert result.verdict == VERDICT_PASS
        assert "route-53-resolver-dns" in result.evidence

    def test_each_product_is_named_once(self):
        result = verdict_for(
            "SRA-SECURITYHUB-05", products=products("amazon/guardduty", "amazon/guardduty")
        )
        assert result.evidence.count("amazon/guardduty") == 1

    def test_no_integration_fails_on_the_enable_integration_branch(self):
        # Variant 0 is "enable Security Hub in this region first", which is SRA-SECURITYHUB-01's
        # finding; a region with no hub never reaches this predicate.
        result = verdict_for("SRA-SECURITYHUB-05", products=no_products())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "no product integration" in result.evidence

    def test_unreadable_integrations_skip(self):
        with pytest.raises(Unassessable, match="product integrations"):
            verdict_for("SRA-SECURITYHUB-05", products=denied())

    def test_a_disabled_hub_skips_and_points_at_the_check_that_reports_it(self):
        with pytest.raises(Unassessable, match="SRA-SECURITYHUB-01"):
            verdict_for("SRA-SECURITYHUB-05", hub=ok(configured=False))


class TestOrganizationAdminRegistered:
    """SRA-SECURITYHUB-06."""

    def test_an_administrator_both_sources_agree_on_passes(self):
        assert verdict_for("SRA-SECURITYHUB-06").verdict == VERDICT_PASS

    def test_no_security_hub_administrator_fails_on_the_enable_branch(self):
        result = verdict_for("SRA-SECURITYHUB-06", admins=no_service_admin())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_security_hub_administrator_organizations_has_not_registered_fails(self):
        # Variant 0 rather than the mismatch branch, which would emit a deregister command naming
        # an account Organizations has not registered.
        result = verdict_for(
            "SRA-SECURITYHUB-06", delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL)
        )
        assert result.variant == 0
        assert "no delegated administrator" in result.evidence

    def test_two_different_accounts_fail_on_the_realign_branch(self):
        result = verdict_for("SRA-SECURITYHUB-06", admins=service_admins((OTHER, "ENABLED")))
        assert result.variant == 1

    def test_the_realign_branch_names_both_observed_accounts(self):
        # {org_admin_id} is the registration to remove and {sh_admin_id} the account to register
        # in its place; findings._remediation aliases neither, so both must come from here.
        result = verdict_for("SRA-SECURITYHUB-06", admins=service_admins((OTHER, "ENABLED")))
        assert result.remediation_context["org_admin_id"] == AUDIT
        assert result.remediation_context["sh_admin_id"] == OTHER


class TestAdminIsAuditAccount:
    """SRA-SECURITYHUB-07."""

    def test_the_audit_account_registered_passes(self):
        result = verdict_for("SRA-SECURITYHUB-07")
        assert result.verdict == VERDICT_PASS
        assert "Audit" in result.evidence

    def test_nothing_registered_fails_on_the_register_branch(self):
        result = verdict_for(
            "SRA-SECURITYHUB-07", delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_different_account_fails_on_the_deregister_branch(self):
        result = verdict_for("SRA-SECURITYHUB-07", delegated=delegated(OTHER))
        assert result.variant == 1
        assert result.remediation_context["delegated_admin_id"] == OTHER

    def test_the_audit_account_alongside_another_registration_passes(self):
        # AWS permits several registrations; what this row asks is whether the audit account is
        # one of them, which SRA-SECURITYHUB-03 and -06 then judge more strictly.
        assert verdict_for("SRA-SECURITYHUB-07", delegated=delegated(OTHER, AUDIT)).verdict == (
            VERDICT_PASS
        )

    def test_no_recorded_audit_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="security_tooling_account_id"):
            verdict_for("SRA-SECURITYHUB-07", scope=scope(audit_account_id=""))

    def test_an_audit_account_nobody_confirmed_skips_rather_than_passing_by_construction(self):
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            verdict_for(
                "SRA-SECURITYHUB-07",
                scope=scope(
                    audit_account_unconfirmed=(
                        "the security tooling (audit) account recorded in .sra/context.json is a "
                        "value this package derived, which nobody has confirmed"
                    )
                ),
            )

    def test_the_missing_context_is_reported_before_the_admin_list_is_required(self):
        # Otherwise an unreadable list would mask the actionable reason.
        with pytest.raises(Unassessable, match="context.json"):
            verdict_for(
                "SRA-SECURITYHUB-07",
                scope=scope(audit_account_id=""),
                delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL, error="AccessDenied"),
            )

    def test_an_unreadable_list_skips_rather_than_reporting_nothing_delegated(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for(
                "SRA-SECURITYHUB-07",
                delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL, error="AccessDenied"),
            )


class TestAllAccountsAreMembers:
    """SRA-SECURITYHUB-08."""

    def test_every_active_account_enrolled_passes(self):
        assert verdict_for("SRA-SECURITYHUB-08").verdict == VERDICT_PASS

    def test_a_suspended_account_is_not_expected_to_be_a_member(self):
        # It is being closed and cannot be enrolled, which is why the check's title says "active".
        result = verdict_for("SRA-SECURITYHUB-08")
        assert SUSPENDED not in result.evidence

    def test_the_administrator_is_not_expected_to_be_its_own_member(self):
        assert verdict_for("SRA-SECURITYHUB-08", members=members()).verdict == VERDICT_PASS

    def test_a_missing_account_fails_and_is_named_in_the_evidence(self):
        result = verdict_for("SRA-SECURITYHUB-08", members=ok(members=[]))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert MEMBER in result.evidence

    def test_the_leaked_registry_fragment_survives_substitution_unchanged(self):
        # The registry's remediation for this row carries {missing_accounts_list.replace(...)},
        # an upstream f-string fragment. The bounded substitution pattern does not match it and
        # must leave it literal rather than raising or blanking the step.
        result = verdict_for("SRA-SECURITYHUB-08", members=ok(members=[]))
        text = get_check("SRA-SECURITYHUB-08").remediation_variants[result.variant]
        rendered = substitute(text, result.remediation_context, account_id=AUDIT)
        assert "{missing_accounts_list.replace(', ', ',AccountId=')}" in rendered
        assert unresolved_placeholders(rendered) == ()

    def test_an_unreadable_organization_account_list_skips(self):
        # Without it there is no way to tell a member that is missing from one that does not
        # exist, so reporting either would be a guess.
        with pytest.raises(Unassessable, match="organization's account list"):
            verdict_for("SRA-SECURITYHUB-08", accounts=denied())

    def test_an_unreadable_member_list_skips(self):
        with pytest.raises(Unassessable, match="member account list"):
            verdict_for("SRA-SECURITYHUB-08", members=denied())

    def test_a_truncated_member_list_skips_rather_than_reporting_members_unenrolled(self):
        # The members past the cap are dropped from the list, so accounts that *are* enrolled read
        # as missing: a FAIL naming specific accounts that would send an operator to enroll
        # accounts already enrolled.
        with pytest.raises(Unassessable, match="member account list was returned incomplete"):
            verdict_for("SRA-SECURITYHUB-08", members=members(truncated=True))

    def test_a_truncated_account_list_skips_rather_than_passing_on_a_prefix(self):
        # The other direction, and the quieter one: a short account list narrows what is examined
        # to whatever fit, so an organization whose unenrolled accounts are past the cap passes.
        with pytest.raises(Unassessable, match="account list was returned incomplete"):
            verdict_for("SRA-SECURITYHUB-08", accounts=accounts(truncated=True))

    def test_a_malformed_account_entry_is_dropped_rather_than_raising(self):
        result = verdict_for(
            "SRA-SECURITYHUB-08", accounts=ok(accounts=["not-a-dict", {"status": "ACTIVE"}])
        )
        assert result.verdict == VERDICT_PASS


class TestMembersAreEnabled:
    """SRA-SECURITYHUB-09."""

    def test_every_member_enabled_passes(self):
        assert verdict_for("SRA-SECURITYHUB-09").verdict == VERDICT_PASS

    def test_a_member_that_never_finished_enrolling_fails(self):
        result = verdict_for("SRA-SECURITYHUB-09", members=members((MEMBER, "Created")))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "Created" in result.evidence

    def test_the_status_comparison_is_case_sensitive_as_aws_spells_it(self):
        # Security Hub spells this one status mixed-case, unlike every other status in the
        # package; upper-casing it here would pass an account reporting something else entirely.
        assert verdict_for("SRA-SECURITYHUB-09", members=members((MEMBER, "ENABLED"))).verdict == (
            VERDICT_FAIL
        )

    def test_an_organization_with_no_members_passes(self):
        # Whether accounts are missing is SRA-SECURITYHUB-08's question; failing both rows for
        # one cause would report the same gap twice.
        assert verdict_for("SRA-SECURITYHUB-09", members=ok(members=[])).verdict == VERDICT_PASS

    def test_an_unreadable_member_list_skips(self):
        with pytest.raises(Unassessable, match="member account list"):
            verdict_for("SRA-SECURITYHUB-09", members=denied())

    def test_a_truncated_member_list_skips_rather_than_reporting_every_member_enabled(self):
        # This is the false PASS: the predicate returns passed on an empty not_enabled, so a member
        # past the cap that never finished enrolling reads as "all members report Enabled". Every
        # entry in the prefix being Enabled is what makes it look like an answer.
        with pytest.raises(Unassessable, match="member account list was returned incomplete"):
            verdict_for("SRA-SECURITYHUB-09", members=members(truncated=True))


class TestAutoEnableConfigured:
    """SRA-SECURITYHUB-10."""

    def test_central_configuration_passes_whatever_auto_enable_says(self):
        # AWS forces AutoEnable false under central configuration, where a configuration policy
        # onboards new accounts instead so reading AutoEnable alone would fail the *stronger*
        # posture.
        result = verdict_for("SRA-SECURITYHUB-10", organization=organization(auto_enable=False))
        assert result.verdict == VERDICT_PASS

    def test_local_configuration_with_auto_enable_passes(self):
        result = verdict_for(
            "SRA-SECURITYHUB-10",
            organization=organization(configuration_type="LOCAL", auto_enable=True),
        )
        assert result.verdict == VERDICT_PASS

    def test_local_configuration_without_auto_enable_fails(self):
        result = verdict_for(
            "SRA-SECURITYHUB-10",
            organization=organization(configuration_type="LOCAL", auto_enable=False),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_organization_configuration_skips(self):
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-SECURITYHUB-10", organization=denied())


class TestMemberLimitNotReached:
    """SRA-SECURITYHUB-11."""

    def test_below_the_limit_passes(self):
        assert verdict_for("SRA-SECURITYHUB-11").verdict == VERDICT_PASS

    def test_the_limit_reached_fails(self):
        result = verdict_for(
            "SRA-SECURITYHUB-11", organization=organization(member_account_limit_reached=True)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_organization_configuration_skips(self):
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-SECURITYHUB-11", organization=denied())


# Bundles broken one way each, used to sweep every predicate's FAIL branches at once.
BROKEN_BUNDLES = {
    "nothing configured": evidence(
        standards=ok(configured=False, standards=[]),
        organization=organization(
            auto_enable=False,
            auto_enable_standards="NONE",
            configuration_type="LOCAL",
            configuration_status="",
            member_account_limit_reached=True,
        ),
        members=ok(members=[]),
        products=no_products(),
        admins=no_service_admin(),
        delegated=DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL),
        hub_v2=ok(configured=False),
        aggregators=ok(configured=False, home_region=""),
    ),
    "delegated to the wrong account": evidence(
        admins=service_admins((OTHER, "ENABLED")),
        delegated=delegated(MEMBER),
        members=members((MEMBER, "Created")),
        standards=standards((CIS, "FAILED")),
        policy_details={POLICY_ARN: policy_detail("ai-baseline", standards=(FSBP,))},
    ),
    "registered but never finished": evidence(
        admins=service_admins((AUDIT, "DISABLE_IN_PROGRESS")),
        organization=organization(configuration_status="PENDING", auto_enable=False),
    ),
}


class TestAiStandardEnabled:
    """SRA-SECURITYHUB-12."""

    def test_a_ready_subscription_passes(self):
        assert verdict_for("SRA-SECURITYHUB-12").verdict == VERDICT_PASS

    def test_no_subscription_fails_on_the_enable_branch(self):
        result = verdict_for("SRA-SECURITYHUB-12", standards=standards((FSBP, "READY")))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 3
        assert "not enabled" in result.evidence

    @pytest.mark.parametrize("status,variant", [("PENDING", 1), ("DELETING", 1), ("FAILED", 2)])
    def test_a_subscription_that_is_not_ready_fails_by_its_status(self, status, variant):
        result = verdict_for("SRA-SECURITYHUB-12", standards=standards((AI_STANDARD, status)))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == variant
        assert result.remediation_context["status"] == status

    def test_no_hub_skips_and_leaves_it_to_securityhub_01(self):
        # A missing hub is SRA-SECURITYHUB-01's finding, and restating it here would bill the
        # customer twice for one fix.
        with pytest.raises(Unassessable):
            verdict_for("SRA-SECURITYHUB-12", hub=ok(configured=False))

    def test_unreadable_standards_skip(self):
        with pytest.raises(Unassessable, match="enabled standards"):
            verdict_for("SRA-SECURITYHUB-12", standards=denied())


class TestPoliciesEnableAiStandard:
    """SRA-SECURITYHUB-13, one verdict for the organization."""

    def test_every_policy_enabling_the_standard_passes(self):
        result = verdict_for("SRA-SECURITYHUB-13")
        assert result.verdict == VERDICT_PASS
        assert result.region == REGION_GLOBAL

    def test_one_policy_without_it_fails_naming_that_policy(self):
        result = verdict_for(
            "SRA-SECURITYHUB-13",
            policy_details={POLICY_ARN: policy_detail("ai-baseline", standards=(FSBP,))},
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 6
        assert result.remediation_context["policy_name"] == "ai-baseline"
        assert result.remediation_context["home_region"] == REGION

    def test_a_policy_leaving_security_hub_off_takes_the_enable_branch(self):
        result = verdict_for(
            "SRA-SECURITYHUB-13",
            policy_details={POLICY_ARN: policy_detail("ai-baseline", enabled=False)},
        )
        assert result.variant == 5

    def test_several_policies_without_it_take_the_general_branch(self):
        other = f"arn:aws:securityhub:{REGION}:222222222222:configuration-policy/p-2"
        result = verdict_for(
            "SRA-SECURITYHUB-13",
            configuration_policies=policy_list(("a", POLICY_ARN), ("b", other)),
            policy_details={
                POLICY_ARN: policy_detail("a", standards=()),
                other: policy_detail("b", standards=(FSBP,)),
            },
        )
        assert result.variant == 7
        assert "2 of 2" in result.evidence

    def test_no_aggregator_fails_on_the_home_region_branch(self):
        result = verdict_for("SRA-SECURITYHUB-13", aggregators=ok(configured=False, home_region=""))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_no_policy_fails_on_the_create_branch(self):
        result = verdict_for("SRA-SECURITYHUB-13", configuration_policies=policy_list())
        assert result.variant == 2

    def test_no_hub_in_any_approved_region_fails_on_the_enable_hub_branch(self):
        result = verdict_for("SRA-SECURITYHUB-13", aggregators=Lookup.of(_NO_HUB))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 3
        assert "any approved Region" in result.evidence

    def test_local_configuration_fails_on_the_enable_central_configuration_branch(self):
        # Policies listed or not, none applies to member accounts under LOCAL configuration.
        result = verdict_for(
            "SRA-SECURITYHUB-13", organization=organization(configuration_type="LOCAL")
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 4
        assert "LOCAL configuration" in result.evidence
        assert result.remediation_context["home_region"] == REGION

    def test_no_hub_in_the_home_region_fails_on_the_enable_hub_branch(self):
        # ListConfigurationPolicies' not_enabled is Security Hub's "not subscribed".
        result = verdict_for("SRA-SECURITYHUB-13", configuration_policies=Lookup.of(_NO_HUB))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 3
        assert f"home Region {REGION}" in result.evidence

    def test_an_unreported_configuration_type_is_not_read_as_local(self):
        result = verdict_for("SRA-SECURITYHUB-13", organization=organization(configuration_type=""))
        assert result.verdict == VERDICT_PASS

    def test_an_unreadable_organization_configuration_falls_back_to_the_policy_list(self):
        result = verdict_for(
            "SRA-SECURITYHUB-13", organization=denied(), configuration_policies=policy_list()
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2

    def test_a_home_region_outside_the_assessed_ones_skips(self):
        unread = Lookup.not_looked_up("central configuration is managed from home Region x")
        with pytest.raises(Unassessable, match="home Region"):
            verdict_for("SRA-SECURITYHUB-13", configuration_policies=unread)

    def test_unreadable_aggregators_skip(self):
        with pytest.raises(Unassessable, match="finding aggregators"):
            verdict_for("SRA-SECURITYHUB-13", aggregators=denied())


class TestHubV2Enabled:
    """SRA-SECURITYHUB-14."""

    def test_an_enabled_hub_passes(self):
        assert verdict_for("SRA-SECURITYHUB-14").verdict == VERDICT_PASS

    def test_no_hub_v2_fails_naming_the_region(self):
        result = verdict_for("SRA-SECURITYHUB-14", hub_v2=ok(configured=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_an_unreadable_status_skips(self):
        with pytest.raises(Unassessable, match="Security Hub V2"):
            verdict_for("SRA-SECURITYHUB-14", hub_v2=denied())


class TestVerdictShapeAcrossEveryCheck:
    """Properties every predicate must hold, asserted once over the whole table."""

    def test_every_verdict_reports_the_region_it_was_handed(self):
        # Every Security Hub row is regional, which the shared property reads off the registry
        # rather than being told here.
        assert_every_verdict_reports_the_registrys_scope(
            BY_ID, evidence(region=OTHER_REGION), OTHER_REGION
        )

    def test_every_fail_selects_a_variant_the_registry_has(self):
        assert_every_fail_selects_a_variant_the_registry_has(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_carries_both_the_observation_and_why_it_is_a_gap(self):
        assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_leaves_no_placeholder_the_predicate_knew_unresolved(self):
        assert_every_fail_resolves_every_placeholder_it_knew(BY_ID, BROKEN_BUNDLES, AUDIT)

    def test_every_fail_supplies_the_region_for_the_remediation_command(self):
        # Security Hub-specific: nine of the eleven rows carry {region} in the variant they select.
        for check_id, label, result in fails(BY_ID, BROKEN_BUNDLES):
            assert result.remediation_context.get("region"), f"{check_id} {label}"

    def test_at_least_one_broken_bundle_fails_every_check(self):
        assert_every_check_fails_in_at_least_one_bundle(BY_ID, BROKEN_BUNDLES)

    def test_a_healthy_environment_passes_every_check(self):
        assert_a_healthy_environment_passes_every_check(BY_ID, evidence())

    def test_no_check_grades_an_environment_it_could_not_read(self):
        assert_no_check_reaches_a_verdict_on_an_unreadable_environment(BY_ID, unreadable())

    def test_a_region_with_no_hub_skips_every_check_but_the_one_that_reports_it(self):
        # One missing hub produces one finding, not eleven restating it and a SKIP rather than
        # a PASS, so those ten stay out of the resolution sweep.
        bundle = evidence(hub=ok(configured=False))
        for check_id, evaluate in BY_ID.items():
            result = evaluate_or_none(evaluate, bundle)
            if check_id in (
                "SRA-SECURITYHUB-01",
                "SRA-SECURITYHUB-03",
                "SRA-SECURITYHUB-06",
                "SRA-SECURITYHUB-07",
                "SRA-SECURITYHUB-13",
                "SRA-SECURITYHUB-14",
            ):
                # -01 reports the missing hub; the three delegation rows read only the two
                # administrator listings, neither of which needs a hub in this region. -13 reads
                # the organization's central configuration from its home Region, and -14 is
                # Security Hub V2, which is enabled apart from this region's CSPM hub.
                continue
            assert result is None, check_id


class TestGatherSecurityHubEvidence:
    """Which calls the gatherer makes, and which it declines to make."""

    @pytest.fixture
    def tools(self, monkeypatch):
        """Record every Security Hub tool call and return healthy responses.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list of called tool labels, appended to as the gatherer runs. Its ``args``
            attribute maps each label to the positional arguments of its last call, for the
            assertions about what was asked for rather than only which tool was asked.
        """

        # A list subclass rather than a second fixture return value, so the tests that only count
        # calls keep reading ``tools.count(label)`` unchanged while the two that care what was
        # asked for read ``tools.args[label]``. A plain list takes no attributes.
        class Calls(list):
            """The recorded labels, with each label's last positional arguments beside them."""

            def __init__(self):
                super().__init__()
                # Per instance, not a class attribute: a dict on the class would be shared by
                # every fixture that built one.
                self.args = {}

        calls = Calls()

        def responder(label, payload):
            """Build a recorded stub for one tool.

            Args:
                label: What to record the call as.
                payload: The data the stub returns.

            Returns:
                The stub.
            """

            def stub(*args, **kwargs):
                """Record the call and return the payload.

                Args:
                    *args: The positional arguments, recorded so a test can assert on them.
                    **kwargs: Ignored: ``gather`` passes region and detail for logging only.

                Returns:
                    The ToolResponse.
                """
                calls.append(label)
                calls.args[label] = args
                return {"status": "success", "data": dict(payload)}

            return stub

        stubs = {
            "check_securityhub_status": ("hub", {"configured": True}),
            "get_securityhub_standards": ("standards", {"configured": True, "standards": []}),
            "get_securityhub_org_configuration": ("organization", {"auto_enable": True}),
            "get_securityhub_administrator_account": ("admins", {"admin_accounts": []}),
            "get_securityhub_members": ("members", {"members": []}),
            "get_securityhub_product_integrations": ("products", {"products": []}),
            "list_organization_accounts": ("accounts", {"accounts": []}),
            "get_securityhub_v2_status": ("hub_v2", {"configured": True}),
            "get_securityhub_finding_aggregators": (
                "aggregators",
                {"configured": True, "home_region": REGION},
            ),
            "get_securityhub_configuration_policies": (
                "policies",
                {"policies": [{"arn": POLICY_ARN, "name": "p"}]},
            ),
            "get_securityhub_configuration_policy": ("policy", {"service_enabled": True}),
        }
        for tool, (label, payload) in stubs.items():
            monkeypatch.setattr(f"{SECURITYHUB_MODULE}.{tool}", responder(label, payload))
        monkeypatch.setattr(
            f"{DELEGATION_MODULE}.list_delegated_administrators",
            responder("delegated", {"delegated_administrators": []}),
        )
        return calls

    def test_one_bundle_per_assessed_region(self, tools):
        bundles = gather_securityhub_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert sorted(bundles) == sorted([REGION, OTHER_REGION])
        assert bundles[REGION].region == REGION

    def test_each_region_gets_its_own_per_region_lookups(self, tools):
        # Security Hub is enabled, configured and delegated per region, so none of these is
        # shareable across regions the way an Organizations lookup is.
        gather_securityhub_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        for label in ("hub", "standards", "organization", "admins", "members"):
            assert tools.count(label) == 2, label

    def test_security_hub_v2_is_read_in_every_region(self, tools):
        gather_securityhub_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert tools.count("hub_v2") == 2

    def test_central_configuration_is_read_once_in_the_home_region(self, tools):
        bundles = gather_securityhub_evidence(gathering_scope(regions=[OTHER_REGION, REGION]))
        # The aggregator is listed from the first region and names REGION as home, so the
        # policies are listed and read there, once for the run.
        assert tools.count("aggregators") == 1
        assert tools.args["aggregators"] == (OTHER_REGION,)
        assert tools.args["policies"] == (REGION,)
        assert tools.args["policy"] == (POLICY_ARN, REGION)
        assert set(bundles[OTHER_REGION].policy_details) == {POLICY_ARN}
        assert bundles[REGION].policy_details is bundles[OTHER_REGION].policy_details

    def test_a_home_region_outside_the_assessed_ones_is_not_read(self, tools):
        bundles = gather_securityhub_evidence(gathering_scope(regions=[OTHER_REGION]))
        assert "policies" not in tools
        assert "home Region" in bundles[OTHER_REGION].configuration_policies.error

    def test_the_home_regions_run_reads_central_configuration_across_the_approved_regions(
        self, tools
    ):
        # One Region per run, and central configuration's home Region can be any approved one:
        # searched only in the Region this run assesses, SRA-SECURITYHUB-13 would skip.
        bundles = gather_securityhub_evidence(
            gathering_scope(regions=[OTHER_REGION], approved_regions=[OTHER_REGION, REGION])
        )
        assert tools.args["policies"] == (REGION,)
        assert set(bundles[OTHER_REGION].policy_details) == {POLICY_ARN}

    def test_any_other_regions_run_makes_no_central_configuration_read(self, tools):
        # SRA-SECURITYHUB-13 is global and graded only in the home Region's run, so these reads
        # would be spent for nothing in every other run.
        bundles = gather_securityhub_evidence(
            gathering_scope(regions=[OTHER_REGION], approved_regions=[REGION, OTHER_REGION])
        )
        assert "aggregators" not in tools
        assert "policies" not in tools
        assert REGION in bundles[OTHER_REGION].aggregators.error
        # The regional reads are made as usual.
        assert tools.count("hub") == 1

    @staticmethod
    def aggregators_answering(tools, monkeypatch, refusal, *regions_with_hub):
        """Stub the aggregator listing to answer only from the given Regions.

        Args:
            tools: The ``tools`` fixture, which the stub records into.
            monkeypatch: The pytest fixture.
            refusal: The ToolResponse every other Region returns.
            *regions_with_hub: The Regions that answer, each naming REGION as home.
        """

        def listed(region, *args, **kwargs):
            tools.append("aggregators")
            tools.args["aggregators"] = (region,)
            if region not in regions_with_hub:
                return refusal
            return {"status": "success", "data": {"configured": True, "home_region": REGION}}

        monkeypatch.setattr(f"{SECURITYHUB_MODULE}.get_securityhub_finding_aggregators", listed)

    @pytest.mark.parametrize("regions", [[OTHER_REGION, REGION], [REGION, OTHER_REGION]])
    def test_the_verdict_does_not_depend_on_which_region_is_listed_first(
        self, tools, monkeypatch, regions
    ):
        # Security Hub off in OTHER_REGION and on in its home Region REGION, where the one policy
        # enables the standard. Reading the aggregators only in the first Region made the order of
        # approved_regions decide between PASS and FAIL.
        self.aggregators_answering(tools, monkeypatch, _NO_HUB, REGION)
        monkeypatch.setattr(
            f"{SECURITYHUB_MODULE}.get_securityhub_configuration_policy",
            lambda *args, **kwargs: {
                "status": "success",
                "data": {"service_enabled": True, "enabled_standard_identifiers": [AI_STANDARD]},
            },
        )
        bundles = gather_securityhub_evidence(gathering_scope(regions=regions))
        assert BY_ID["SRA-SECURITYHUB-13"](bundles[regions[0]]).verdict == VERDICT_PASS

    def test_with_no_hub_in_any_assessed_region_the_listing_says_so(self, tools, monkeypatch):
        self.aggregators_answering(tools, monkeypatch, _NO_HUB)
        bundles = gather_securityhub_evidence(gathering_scope(regions=[OTHER_REGION, REGION]))
        assert tools.count("aggregators") == 2
        assert bundles[REGION].aggregators.error_type == ErrorType.NOT_ENABLED.value
        assert "policies" not in tools

    def test_an_error_other_than_no_hub_stops_the_search(self, tools, monkeypatch):
        # A refusal is not evidence about another Region, and skipping on it is the honest answer.
        refusal = {"status": "error", "error_type": "access_denied", "message": "AccessDenied"}
        self.aggregators_answering(tools, monkeypatch, refusal, REGION)
        bundles = gather_securityhub_evidence(gathering_scope(regions=[OTHER_REGION, REGION]))
        assert tools.count("aggregators") == 1
        assert not bundles[REGION].aggregators.ok

    def test_the_organizations_delegation_is_looked_up_once_for_the_whole_run(self, tools):
        # Organizations is global, so it is read in the first region only and shared.
        bundles = gather_securityhub_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert tools.count("delegated") == 1
        assert bundles[REGION].delegated is bundles[OTHER_REGION].delegated

    def test_the_organization_account_list_is_read_once_for_the_whole_run(self, tools):
        # The same list in every region, and the longest call the assessment makes: ListAccounts
        # pages 20 at a time, so per-region would be that many requests times the regions the run
        # reads, for an answer that cannot differ between them.
        bundles = gather_securityhub_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert tools.count("accounts") == 1
        assert bundles[REGION].accounts is bundles[OTHER_REGION].accounts

    def test_the_whole_member_and_account_lists_are_requested_not_the_default_page(self, tools):
        # -08 and -09 quantify over every entry, so the ceiling is what makes them answerable at
        # all above 1000 accounts. Asserted on the arguments because a default-capped fetch
        # returns a prefix that looks exactly like a complete list.
        gather_securityhub_evidence(gathering_scope())
        assert tools.args["members"] == (REGION, MAX_MEMBERS_FOR_ASSESSMENT)
        assert tools.args["accounts"] == (REGION, MAX_ACCOUNTS_FOR_ASSESSMENT)

    def test_the_management_gated_calls_are_not_made_from_another_account(self, tools):
        bundles = gather_securityhub_evidence(gathering_scope(management_account_id=OTHER))
        assert "admins" not in tools
        assert "delegated" not in tools
        assert not bundles[REGION].admins.readable
        assert not bundles[REGION].delegated.readable
        assert "not looked up" in bundles[REGION].admins.error
        assert "management account" in bundles[REGION].admins.error

    def test_the_audit_gated_calls_are_not_made_from_another_account(self, tools):
        # The checks are already gated out and the calls would return AccessDenied, so making
        # them would only spend the calls.
        bundles = gather_securityhub_evidence(gathering_scope(audit_account_id=OTHER))
        for label in ("organization", "members", "products", "accounts"):
            assert label not in tools, label
        assert not bundles[REGION].organization.ok
        assert "audit" in bundles[REGION].organization.error

    def test_the_hub_and_standards_are_read_from_any_account(self, tools):
        # SRA-SECURITYHUB-01 is an application row, so it is assessed wherever the run happens.
        gather_securityhub_evidence(
            gathering_scope(management_account_id=OTHER, audit_account_id=OTHER)
        )
        assert "hub" in tools
        assert "standards" in tools

    def test_the_administrator_record_names_security_hub_in_its_skip_reason(self, tools):
        bundles = gather_securityhub_evidence(gathering_scope(management_account_id=OTHER))
        with pytest.raises(Unassessable, match="Security Hub's delegated administrators"):
            bundles[REGION].admins.require()

    def test_a_failed_lookup_leaves_the_bundle_unreadable_rather_than_empty(
        self, monkeypatch, tools
    ):
        monkeypatch.setattr(
            f"{SECURITYHUB_MODULE}.get_securityhub_members",
            lambda *args, **kwargs: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        bundles = gather_securityhub_evidence(gathering_scope())
        assert not bundles[REGION].members.ok
        assert "AccessDenied" in bundles[REGION].members.error


class TestEvidenceHelpers:
    """The readers on the evidence bundle, at their edges."""

    def test_the_context_carries_this_regions_code_not_the_home_region(self):
        assert evidence(region=OTHER_REGION).context()["region"] == OTHER_REGION

    def test_the_context_merges_a_predicates_own_facts(self):
        assert evidence().context({"sh_admin_id": OTHER})["sh_admin_id"] == OTHER

    def test_an_evidence_bundle_cannot_be_edited(self):
        assert_the_bundle_is_frozen(evidence())

    def test_a_failed_hub_lookup_is_not_reported_as_a_disabled_hub(self):
        # ``hub_enabled`` is false for both, which is why the predicates establish ``ok`` first.
        bundle = evidence(hub=denied())
        assert not bundle.hub_enabled
        with pytest.raises(Unassessable, match="AccessDenied"):
            bundle.require_hub()

    def test_a_malformed_standards_entry_is_dropped_rather_than_raising(self):
        bundle = evidence(standards=ok(standards=["not-a-dict", {"status": "READY"}]))
        assert bundle.standard_subscriptions == ()

    def test_a_standards_arn_with_no_standards_segment_is_reported_whole(self):
        bundle = evidence(standards=standards(("some-other-arn", "READY")))
        assert "some-other-arn" in bundle.standards_listed

    def test_a_subscription_with_no_status_says_so_rather_than_reading_as_ready(self):
        bundle = evidence(standards=standards((FSBP, "")))
        assert "no status reported" in bundle.standards_listed
        assert bundle.ready_standards == ()

    def test_the_configuration_type_is_uppercased_before_it_is_compared(self):
        assert evidence(organization=organization(configuration_type="central")).is_central

    def test_a_malformed_member_entry_is_dropped_rather_than_raising(self):
        bundle = evidence(members=ok(members=[None, {"member_status": "Enabled"}]))
        assert bundle.member_accounts == ()


class TestServiceAdminsRecord:
    """_delegation.ServiceAdmins, which GuardDuty and Security Hub share."""

    def test_a_lowercase_status_is_uppercased_so_enabled_matches(self):
        # helpers.delegated_admin_response passes AWS's value through, and the two services do
        # not spell it identically.
        record = service_admins((AUDIT, "enabled"))
        assert record.enabled == (AUDIT,)

    def test_the_first_registration_is_the_administrator(self):
        assert service_admins((OTHER, "ENABLED"), (AUDIT, "ENABLED")).admin == OTHER

    def test_an_empty_readable_record_reports_no_administrator(self):
        record = no_service_admin()
        assert record.readable
        assert record.admin == ""

    def test_status_of_an_account_that_is_not_registered_is_empty(self):
        assert service_admins().status_of(OTHER) == ""

    def test_an_entry_with_no_account_id_is_dropped(self):
        record = ServiceAdmins.of("Security Hub", ok(admin_accounts=[{"status": "ENABLED"}]))
        assert record.accounts == ()

    def test_a_malformed_entry_is_dropped_rather_than_raising(self):
        record = ServiceAdmins.of("Security Hub", ok(admin_accounts=["not-a-dict"]))
        assert record.accounts == ()

    def test_a_failed_lookup_makes_the_record_unreadable_carrying_the_reason(self):
        record = ServiceAdmins.of("Security Hub", denied())
        assert not record.readable
        assert "AccessDenied" in record.error

    def test_require_names_the_service_so_the_skip_says_which_one(self):
        # One record serves two services, so the reason has to say which one it is about.
        with pytest.raises(Unassessable, match="GuardDuty's delegated administrators"):
            ServiceAdmins.not_looked_up("GuardDuty", "not the management account").require()

    def test_require_passes_a_readable_record_through(self):
        assert service_admins().require() is None

    def test_listed_reports_a_missing_status_rather_than_omitting_it(self):
        assert "no status reported" in service_admins((AUDIT, "")).listed
