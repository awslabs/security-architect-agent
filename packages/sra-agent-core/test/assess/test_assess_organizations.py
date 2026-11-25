# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._organizations the Organizations verdicts.

Table-driven over synthetic OrganizationsEvidence bundles, the same style as test_assess_config.

Three things here are not in the other service files.

**Two of the nine are deliberately unevaluated.** -06 and -07 need ``organizations:ListPolicies``,
which no tool in this package retrieves, so they are declared in ``UNASSESSABLE`` rather than
registered. ``TestTable`` asserts that both the declaration and the absence hold, because an
UNASSESSABLE entry that is *also* registered would silently be evaluated and a registered check
missing from both would be reported as unassessed with no reason.

**Every row is global.** All nine report REGION_GLOBAL, which the engine requires of them, a
global check reporting a real region is rejected as a bug and records no finding at all.

**A failed lookup FAILs exactly once here.** ``AWSOrganizationsNotInUseException`` is a definite
answer wearing an error's clothes, and -01 is the one check allowed to read it as a gap.
``TestNoOrganization`` pins that: -01 fails, -05 skips, and the structural rows skip on the tree.
"""

import logging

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
    ok,
)

from sra_agent_core.assess._delegation import DelegatedAdminList
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._organizations import (
    INFRASTRUCTURE_OU,
    PREDICATES,
    SECURITY_OU,
    SERVICE,
    UNASSESSABLE,
    WORKLOADS_OU,
    OrganizationalUnit,
    OrganizationsEvidence,
    OuTree,
    absent_placement_checks,
    gather_absent_placement_evidence,
    gather_organizations_evidence,
)
from sra_agent_core.assess._organizations._evidence import _read_tree, active_account_ids
from sra_agent_core.assess._scope import AssessmentScope, unnamed_account_reason
from sra_agent_core.assess._verdict import VERDICT_FAIL, VERDICT_PASS, Unassessable
from sra_agent_core.checks import (
    VARIANT_ACCOUNT_ABSENT,
    added_variant,
    checks_for_service,
    get_check,
)
from sra_agent_core.checks._registry import _REMEDIATION_ADDITIONS
from sra_agent_core.helpers.constants import GUARDDUTY_PRINCIPAL, SECURITYHUB_PRINCIPAL
from sra_agent_core.tools._context_io import (
    AUDIT_ACCOUNT,
    DESIGNATED_ACCOUNTS,
    DESIGNATION_ABSENT,
    DESIGNATION_DECLINED,
    LOG_ARCHIVE_ACCOUNT,
)
from sra_agent_core.tools.organizations import (
    BEDROCK_POLICY,
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    RESOURCE_CONTROL_POLICY,
    SERVICE_CONTROL_POLICY,
)

# The module that imports the tool objects, which is where a monkeypatch has to land.
ORGANIZATIONS_MODULE = "sra_agent_core.assess._organizations._evidence"
# Where fetch_delegated_admins finds list_delegated_administrators.
DELEGATION_MODULE = "sra_agent_core.assess._delegation"

MGMT = "111111111111"
AUDIT = "222222222222"
LOG_ARCHIVE = "333333333333"
WORKLOAD = "444444444444"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"
ORG_ID = "o-abc1234567"
ROOT = "r-abc1"

# Both policy types the SRA prescribes, which a healthy root has enabled.
BOTH_POLICY_TYPES = (SERVICE_CONTROL_POLICY, RESOURCE_CONTROL_POLICY)
# What a healthy root has enabled: both SRA policy types, and the Bedrock policy type.
ALL_POLICY_TYPES = BOTH_POLICY_TYPES + (BEDROCK_POLICY,)
GUARDRAIL = "arn:aws:bedrock:us-east-1:111111111111:guardrail/abc123"
SECURITY_OU_ID = "ou-abc1-11111111"
INFRASTRUCTURE_OU_ID = "ou-abc1-22222222"
WORKLOADS_OU_ID = "ou-abc1-33333333"

# The three OU checks, and the OU each has to look for.
OU_CHECKS = (
    ("SRA-ORGANIZATIONS-02", SECURITY_OU),
    ("SRA-ORGANIZATIONS-03", INFRASTRUCTURE_OU),
    ("SRA-ORGANIZATIONS-04", WORKLOADS_OU),
)

# The two "this account belongs in the Security OU" checks, and the account each looks for.
PLACEMENT_CHECKS = (
    ("SRA-ORGANIZATIONS-08", AUDIT, "audit_account_id", "security_tooling_account_id"),
    ("SRA-ORGANIZATIONS-09", LOG_ARCHIVE, "log_archive_account_id", "log_archive_account_id"),
)

# The checks that read the OU tree, which is every structural row.
TREE_CHECKS = tuple(check_id for check_id, _ in OU_CHECKS) + tuple(
    check_id for check_id, _, _, _ in PLACEMENT_CHECKS
)

BY_ID = {entry.check_id: entry.evaluate for entry in PREDICATES}


denied = denied_for("organizations:DescribeOrganization")


def not_in_use():
    """Build the lookup an account outside any organization gets back.

    Returns:
        The Lookup. A failed one, because ``helpers.safe_call`` classifies
        ``AWSOrganizationsNotInUseException`` as ``not_enabled`` but it is a definite answer, and
        SRA-ORGANIZATIONS-01 is the one check that reads it as a gap.
    """
    return Lookup.of(
        {
            "status": "error",
            "error_type": "not_enabled",
            "message": (
                "organizations.describe_organization [us-east-1]: "
                "[AWSOrganizationsNotInUseException] Your account is not a member of an "
                "organization"
            ),
            "operation": "organizations.describe_organization",
            "code": "AWSOrganizationsNotInUseException",
        }
    )


def organization(**overrides):
    """Build a healthy describe_organization Lookup.

    Args:
        **overrides: Response fields to replace.

    Returns:
        The Lookup.
    """
    data = {
        "configured": True,
        "id": ORG_ID,
        "master_account_id": MGMT,
        "feature_set": "ALL",
        "enabled_policy_types": ["SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"],
    }
    data.update(overrides)
    return ok(**data)


def accounts(*entries):
    """Build a list_organization_accounts Lookup, which is read only for display names.

    Args:
        *entries: ``(account_id, name)`` pairs. Omit for the four-account default.

    Returns:
        The Lookup.
    """
    listed = entries or (
        (MGMT, "Management"),
        (AUDIT, "Audit"),
        (LOG_ARCHIVE, "Log Archive"),
        (WORKLOAD, "Workload"),
    )
    return ok(
        configured=True,
        accounts=[
            {"account_id": account, "name": name, "status": "ACTIVE"} for account, name in listed
        ],
    )


def tree(
    *ous,
    truncated=False,
    detail="",
    root_id=ROOT,
    policy_types=ALL_POLICY_TYPES,
    statuses=None,
):
    """Build an OU tree, defaulting to the three foundational OUs correctly populated.

    Args:
        *ous: ``(id, name, accounts)`` triples for the top-level OUs. Omit for the default.
        truncated: Whether a bound was hit or a sub-call failed partway.
        detail: What was truncated, for the SKIP reason.
        root_id: The organization root's id.
        policy_types: The policy types enabled on the root, defaulting to both.

    Returns:
        The tree.
    """
    listed = ous or (
        (SECURITY_OU_ID, SECURITY_OU, (AUDIT, LOG_ARCHIVE)),
        (INFRASTRUCTURE_OU_ID, INFRASTRUCTURE_OU, ()),
        (WORKLOADS_OU_ID, WORKLOADS_OU, (WORKLOAD,)),
    )
    return OuTree(
        root_id=root_id,
        top_level=tuple(
            OrganizationalUnit(id=ou_id, name=name, accounts=tuple(held))
            for ou_id, name, held in listed
        ),
        policy_types=tuple(policy_types),
        policy_type_statuses=(
            {policy_type: "ENABLED" for policy_type in policy_types}
            if statuses is None
            else dict(statuses)
        ),
        truncated=truncated,
        detail=detail,
    )


def policies(custom_count=1, count=2, policy_types=ALL_POLICY_TYPES):
    """Build the per-type ``list_policies`` lookups, defaulting to one custom policy of each type.

    Args:
        custom_count: How many of the policies the customer wrote.
        count: How many policies AWS reported in total, including its own default.
        policy_types: Which types to build a lookup for, which the gatherer only does for a type
            the root has enabled.

    Returns:
        The mapping the evidence bundle carries.
    """
    return {
        policy_type: ok(
            configured=custom_count > 0,
            policy_type=policy_type,
            count=count,
            custom_count=custom_count,
        )
        for policy_type in policy_types
    }


def unreadable_tree(error="AccessDenied"):
    """Build a tree that could not be read at all.

    Args:
        error: Why it could not be read.

    Returns:
        The tree.
    """
    return OuTree(error=error)


def scope(**overrides):
    """Build a scope for a run from the management account of a fully configured organization.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": MGMT,
        "caller_name": "Management",
        "regions": [REGION],
        "management_account_id": MGMT,
        "audit_account_id": AUDIT,
        "log_archive_account_id": LOG_ARCHIVE,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def evidence(**overrides):
    """Build a healthy evidence bundle, overriding one lookup at a time.

    Args:
        **overrides: OrganizationsEvidence fields to replace.

    Returns:
        The evidence bundle.
    """
    kwargs = {
        "region": REGION,
        "scope": scope(),
        "organization": organization(),
        "accounts": accounts(),
        "tree": tree(),
    }
    kwargs.update(overrides)
    # Derived from the tree rather than defaulted, exactly as the gatherer derives it: a lookup
    # exists only for a policy type the root has enabled, so a test that disables one does not have
    # to remember to drop its lookup too.
    kwargs.setdefault("policies", policies(policy_types=kwargs["tree"].policy_types))
    kwargs.setdefault(
        "effective_bedrock",
        (effective(*ACTIVE_ACCOUNTS) if BEDROCK_POLICY in kwargs["tree"].policy_types else {}),
    )
    return OrganizationsEvidence(**kwargs)


ACTIVE_ACCOUNTS = (MGMT, AUDIT, LOG_ARCHIVE, WORKLOAD)


def effective(*account_ids, identifiers=(GUARDRAIL,), configured=True):
    """Build the per-account effective Bedrock policy lookups.

    Args:
        *account_ids: The accounts to build a lookup for.
        identifiers: The Guardrails each effective policy names.
        configured: Whether a Bedrock policy is in effect at all.

    Returns:
        The mapping the evidence bundle carries.
    """
    return {
        account_id: ok(
            configured=configured,
            policy_type=BEDROCK_POLICY,
            account_id=account_id,
            guardrail_identifiers=list(identifiers),
        )
        for account_id in account_ids
    }


def unreadable():
    """Build a bundle in which every Organizations lookup failed.

    An AccessDenied rather than ``AWSOrganizationsNotInUseException``, deliberately: that one
    exception is the package's single sanctioned path from a failed lookup to a FAIL, because an
    account AWS says is in no organization genuinely has none. Every other failure is ignorance and
    must skip, and this bundle is the one that proves the two are still told apart.

    Returns:
        The bundle.
    """
    return evidence(
        organization=denied(),
        accounts=denied(),
        tree=OuTree(error="denied"),
    )


def verdict_for(check_id, **overrides):
    """Evaluate one check against an otherwise-healthy bundle.

    Args:
        check_id: The check to evaluate.
        **overrides: OrganizationsEvidence fields to replace.

    Returns:
        The verdict.
    """
    return BY_ID[check_id](evidence(**overrides))


def without_ou(name):
    """Build a bundle whose tree has every foundational OU but one.

    Args:
        name: The OU to leave out.

    Returns:
        The bundle.
    """
    kept = [
        (ou_id, ou_name, held)
        for ou_id, ou_name, held in (
            (SECURITY_OU_ID, SECURITY_OU, (AUDIT, LOG_ARCHIVE)),
            (INFRASTRUCTURE_OU_ID, INFRASTRUCTURE_OU, ()),
            (WORKLOADS_OU_ID, WORKLOADS_OU, (WORKLOAD,)),
        )
        if ou_name != name
    ]
    return evidence(tree=tree(*kept))


class TestTable:
    """The registration table itself, before any predicate runs."""

    def test_the_table_is_well_formed(self):
        assert_the_table_is_well_formed(PREDICATES, BY_ID, SERVICE, UNASSESSABLE)

    def test_nothing_is_declared_unassessable(self):
        # Every row this service owns is graded. -06 and -07 were the last two declared here,
        # waiting on organizations:ListPolicies; the tool exists now, so the map is empty and a
        # future entry has to be argued for rather than appearing beside two others.
        assert dict(UNASSESSABLE) == {}

    def test_every_registry_row_for_this_service_has_a_predicate(self):
        # The other direction, and the one the empty map above needs: nothing may be missing from
        # PREDICATES either, since a check absent from both is reported unassessed with no reason.
        assert {check.check_id for check in checks_for_service(SERVICE)} == set(BY_ID)

    def test_every_check_is_global_in_the_registry(self):
        # Organizations is a global service, so no row is regional and the engine evaluates each
        # once rather than per region.
        for check in checks_for_service(SERVICE):
            assert not check.is_regional, check.check_id

    def test_every_check_is_a_management_account_check(self):
        for check in checks_for_service(SERVICE):
            assert check.account_type == "management", check.check_id


class TestOrganizationExists:
    """SRA-ORGANIZATIONS-01, the one check that reads a failed lookup as a gap."""

    def test_an_organization_passes_and_names_itself_and_its_management_account(self):
        result = verdict_for("SRA-ORGANIZATIONS-01")
        assert result.verdict == VERDICT_PASS
        assert ORG_ID in result.evidence
        assert MGMT in result.evidence

    def test_no_organization_fails_on_its_only_variant(self):
        # The one place a failed Lookup is an answer: AWS looked and there is no organization.
        result = verdict_for("SRA-ORGANIZATIONS-01", organization=not_in_use())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_any_other_failure_skips_rather_than_reporting_no_organization(self):
        # An AccessDenied says nothing about whether the organization exists.
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-ORGANIZATIONS-01", organization=denied())

    def test_the_code_decides_it_not_the_message(self):
        mentioned = Lookup(
            error="organizations.describe_organization: AWSOrganizationsNotInUseException",
            error_type="access_denied",
            code="AccessDeniedException",
        )
        coded = Lookup(
            error="the call failed",
            error_type="not_enabled",
            code="AWSOrganizationsNotInUseException",
        )

        with pytest.raises(Unassessable):
            verdict_for("SRA-ORGANIZATIONS-01", organization=mentioned)
        assert verdict_for("SRA-ORGANIZATIONS-01", organization=coded).verdict == VERDICT_FAIL

    def test_an_organization_reporting_no_id_still_passes_saying_unknown(self):
        result = verdict_for(
            "SRA-ORGANIZATIONS-01", organization=organization(id="", master_account_id="")
        )
        assert result.verdict == VERDICT_PASS
        assert "unknown" in result.evidence


class TestFoundationalOus:
    """SRA-ORGANIZATIONS-02, -03 and -04, which differ only in the OU they look for."""

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_the_ou_existing_passes_and_names_it(self, check_id, ou_name):
        result = BY_ID[check_id](evidence())
        assert result.verdict == VERDICT_PASS
        assert ou_name in result.evidence

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_the_ou_missing_fails_and_lists_what_does_exist(self, check_id, ou_name):
        result = BY_ID[check_id](without_ou(ou_name))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        # The OUs that do exist, so a reader can see whether the customer named theirs differently.
        assert SECURITY_OU in result.evidence or ou_name == SECURITY_OU

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_the_ou_name_is_matched_case_insensitively(self, check_id, ou_name):
        # An OU named "security" is the Security OU by any reading a human would give it, and
        # failing a customer for the capital letter would be a finding about spelling.
        lowered = tuple(
            (ou_id, name.lower(), held)
            for ou_id, name, held in (
                (SECURITY_OU_ID, SECURITY_OU, (AUDIT, LOG_ARCHIVE)),
                (INFRASTRUCTURE_OU_ID, INFRASTRUCTURE_OU, ()),
                (WORKLOADS_OU_ID, WORKLOADS_OU, (WORKLOAD,)),
            )
        )
        assert BY_ID[check_id](evidence(tree=tree(*lowered))).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_surrounding_whitespace_in_an_ou_name_is_ignored(self, check_id, ou_name):
        padded = ((SECURITY_OU_ID, f"  {ou_name} ", ()),)
        assert BY_ID[check_id](evidence(tree=tree(*padded))).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_a_nested_ou_of_that_name_does_not_count(self, check_id, ou_name):
        # The SRA says "directly under the root", and only the top level is recorded, so an OU
        # buried under another one is genuinely not what the check asks for.
        assert BY_ID[check_id](without_ou(ou_name)).verdict == VERDICT_FAIL

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_an_unreadable_tree_skips(self, check_id, ou_name):
        with pytest.raises(Unassessable, match="OU structure could not be read"):
            BY_ID[check_id](evidence(tree=unreadable_tree()))

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_a_truncated_tree_skips_rather_than_reporting_the_ou_absent(self, check_id, ou_name):
        # The load-bearing half of the truncation flag: a bounded response is no evidence that an
        # OU does not exist, and failing here would be a finding against a correct organization.
        bundle = evidence(tree=tree(truncated=True, detail="100 child OU limit reached"))
        stripped = evidence(
            tree=tree(
                *[
                    (ou_id, name, held)
                    for ou_id, name, held in (
                        (SECURITY_OU_ID, SECURITY_OU, (AUDIT, LOG_ARCHIVE)),
                        (INFRASTRUCTURE_OU_ID, INFRASTRUCTURE_OU, ()),
                        (WORKLOADS_OU_ID, WORKLOADS_OU, (WORKLOAD,)),
                    )
                    if name != ou_name
                ],
                truncated=True,
                detail="100 child OU limit reached",
            )
        )
        # Present in the part that came back: truncation is irrelevant, because the tree proves
        # what it does contain.
        assert BY_ID[check_id](bundle).verdict == VERDICT_PASS
        with pytest.raises(Unassessable, match="incomplete"):
            BY_ID[check_id](stripped)

    @pytest.mark.parametrize("check_id,ou_name", OU_CHECKS)
    def test_the_root_id_is_supplied_for_the_create_ou_remediation(self, check_id, ou_name):
        result = BY_ID[check_id](without_ou(ou_name))
        assert result.remediation_context["root_id"] == ROOT


class TestAllFeaturesEnabled:
    """SRA-ORGANIZATIONS-05."""

    def test_all_features_passes(self):
        assert verdict_for("SRA-ORGANIZATIONS-05").verdict == VERDICT_PASS

    def test_consolidated_billing_only_fails_and_lists_the_enabled_policy_types(self):
        # The policy types come from the root, not from the organization's own
        # AvailablePolicyTypes, which AWS documents as deprecated and incomplete. A
        # consolidated-billing organization has none enabled, which is what makes it read "none".
        result = verdict_for(
            "SRA-ORGANIZATIONS-05",
            organization=organization(feature_set="CONSOLIDATED_BILLING"),
            tree=tree(policy_types=()),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "CONSOLIDATED_BILLING" in result.evidence
        assert "none" in result.evidence

    def test_the_enabled_policy_types_are_read_from_the_root(self):
        # Not from describe_organization: this bundle has both types listed on the deprecated field
        # and only one enabled on the root, which is the disagreement AWS warns about.
        result = verdict_for(
            "SRA-ORGANIZATIONS-05",
            organization=organization(feature_set="CONSOLIDATED_BILLING"),
            tree=tree(policy_types=(SERVICE_CONTROL_POLICY,)),
        )
        assert SERVICE_CONTROL_POLICY in result.evidence
        assert RESOURCE_CONTROL_POLICY not in result.evidence

    def test_an_unreported_feature_set_fails_saying_unknown(self):
        result = verdict_for("SRA-ORGANIZATIONS-05", organization=organization(feature_set=""))
        assert result.verdict == VERDICT_FAIL
        assert "unknown" in result.evidence

    def test_no_organization_skips_and_names_the_check_that_reports_it(self):
        # One missing organization produces one finding, not two restating it.
        with pytest.raises(Unassessable, match="SRA-ORGANIZATIONS-01"):
            verdict_for("SRA-ORGANIZATIONS-05", organization=not_in_use())

    def test_an_unreadable_organization_skips(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-ORGANIZATIONS-05", organization=denied())


class TestAccountPlacement:
    """SRA-ORGANIZATIONS-08 and -09, which ask whether one account is in the Security OU."""

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_the_account_being_in_the_security_ou_passes(
        self, check_id, account, _field, _context_field
    ):
        result = BY_ID[check_id](evidence())
        assert result.verdict == VERDICT_PASS
        assert SECURITY_OU_ID in result.evidence

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_the_verdict_labels_the_account_with_its_display_name(
        self, check_id, account, _field, _context_field
    ):
        assert account in BY_ID[check_id](evidence()).evidence

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_the_account_sitting_elsewhere_fails_on_the_move_branch(
        self, check_id, account, _field, _context_field
    ):
        # Variant 2 assumes the Security OU exists and only moves the account; variant 1 creates
        # the OU too. Variant 0 is the upstream CLI artifact and is never used.
        moved = (
            (SECURITY_OU_ID, SECURITY_OU, ()),
            (WORKLOADS_OU_ID, WORKLOADS_OU, (account,)),
        )
        result = BY_ID[check_id](evidence(tree=tree(*moved)))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_no_security_ou_at_all_fails_on_the_create_and_move_branch(
        self, check_id, account, _field, _context_field
    ):
        result = BY_ID[check_id](without_ou(SECURITY_OU))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    @pytest.mark.parametrize("check_id,account,field,context_field", PLACEMENT_CHECKS)
    def test_no_recorded_account_skips_saying_which_field_to_record(
        self, check_id, account, field, context_field
    ):
        with pytest.raises(Unassessable, match=context_field):
            BY_ID[check_id](evidence(scope=scope(**{field: ""})))

    @pytest.mark.parametrize("check_id,account,field,_context_field", PLACEMENT_CHECKS)
    def test_the_missing_context_is_reported_before_the_tree_is_required(
        self, check_id, account, field, _context_field
    ):
        # Otherwise an unreadable tree would mask the actionable reason.
        with pytest.raises(Unassessable, match="context.json"):
            BY_ID[check_id](evidence(scope=scope(**{field: ""}), tree=unreadable_tree()))

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_an_unreadable_tree_skips(self, check_id, account, _field, _context_field):
        with pytest.raises(Unassessable, match="OU structure could not be read"):
            BY_ID[check_id](evidence(tree=unreadable_tree()))

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_a_truncated_tree_skips_rather_than_reporting_the_account_misplaced(
        self, check_id, account, _field, _context_field
    ):
        # A bounded response records 100 accounts, so an account it does not mention may simply be
        # past the bound rather than outside the OU.
        empty_security = ((SECURITY_OU_ID, SECURITY_OU, ()),)
        with pytest.raises(Unassessable, match="incomplete"):
            BY_ID[check_id](
                evidence(tree=tree(*empty_security, truncated=True, detail="100 account limit"))
            )

    @pytest.mark.parametrize("check_id,account,_field,_context_field", PLACEMENT_CHECKS)
    def test_a_truncated_tree_that_already_holds_the_account_still_passes(
        self, check_id, account, _field, _context_field
    ):
        bundle = evidence(tree=tree(truncated=True, detail="100 account limit"))
        assert BY_ID[check_id](bundle).verdict == VERDICT_PASS

    def test_the_two_checks_read_different_accounts(self):
        # The property a copy-paste mistake in the table would break.
        audit_only = ((SECURITY_OU_ID, SECURITY_OU, (AUDIT,)),)
        bundle = evidence(tree=tree(*audit_only))
        assert BY_ID["SRA-ORGANIZATIONS-08"](bundle).verdict == VERDICT_PASS
        assert BY_ID["SRA-ORGANIZATIONS-09"](bundle).verdict == VERDICT_FAIL

    def test_an_account_in_a_child_of_the_security_ou_is_not_in_it(self):
        # Only the accounts directly in the OU are recorded, which is what the SRA asks about: a
        # child OU can carry its own policies.
        empty_security = ((SECURITY_OU_ID, SECURITY_OU, ()),)
        result = BY_ID["SRA-ORGANIZATIONS-08"](evidence(tree=tree(*empty_security)))
        assert result.verdict == VERDICT_FAIL


# Bundles broken one way each, used to sweep every predicate's FAIL branches at once.
class TestPolicyChecks:
    """SRA-ORGANIZATIONS-06 and -07: are there policies, and did anybody write one.

    Both rows read the same two facts through the same helper, so they are asserted together and
    parametrized on the pair: which check, and which policy type it is about.
    """

    CHECKS = (
        ("SRA-ORGANIZATIONS-06", SERVICE_CONTROL_POLICY),
        ("SRA-ORGANIZATIONS-07", RESOURCE_CONTROL_POLICY),
    )

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_a_custom_policy_passes(self, check_id, policy_type):
        result = verdict_for(check_id)
        assert result.verdict == VERDICT_PASS
        assert policy_type in result.evidence

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_only_the_aws_managed_default_fails_on_the_write_one_branch(
        self, check_id, policy_type
    ):
        # The case a bare count cannot see: enabling a policy type makes AWS attach a policy of its
        # own that cannot be detached, so every enabled organization has one and only a custom
        # policy is evidence somebody chose a guardrail.
        result = verdict_for(check_id, policies=policies(custom_count=0, count=1))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2
        assert "none of them custom" in result.evidence
        assert "cannot be detached" in result.evidence

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_a_disabled_policy_type_fails_on_the_enable_it_branch(self, check_id, policy_type):
        # A different gap with a different first step, so a different variant: nothing can be
        # attached until the type is enabled on the root.
        result = verdict_for(check_id, tree=tree(policy_types=()))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert f"{policy_type} disabled" in result.evidence

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_one_type_enabled_does_not_answer_for_the_other(self, check_id, policy_type):
        # The types are enabled independently, so a run must not read one and report both.
        result = verdict_for(check_id, tree=tree(policy_types=(policy_type,)))
        assert result.verdict == VERDICT_PASS

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_an_unreadable_root_skips_rather_than_reporting_the_type_disabled(
        self, check_id, policy_type
    ):
        # The root is where enablement is read, so without it "disabled" is a guess -- and it is the
        # guess that produces a false FAIL naming a setting the customer may already have on.
        with pytest.raises(Unassessable, match="OU structure could not be read"):
            BY_ID[check_id](evidence(tree=unreadable_tree()))

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_an_unreadable_policy_list_skips(self, check_id, policy_type):
        with pytest.raises(Unassessable, match="AccessDenied"):
            BY_ID[check_id](
                evidence(policies={policy_type: Lookup.failed("AccessDenied")}),
            )

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_a_consolidated_billing_organization_defers_to_the_feature_set_check(
        self, check_id, policy_type
    ):
        # One cause, one finding. A consolidated-billing organization cannot attach a policy of any
        # type, so failing here as well would bill the customer three findings for one fix.
        with pytest.raises(Unassessable, match="SRA-ORGANIZATIONS-05"):
            BY_ID[check_id](
                evidence(
                    organization=organization(feature_set="CONSOLIDATED_BILLING"),
                    tree=tree(policy_types=()),
                )
            )

    @pytest.mark.parametrize(("check_id", "policy_type"), CHECKS)
    def test_no_organization_defers_to_the_organization_check(self, check_id, policy_type):
        with pytest.raises(Unassessable, match="SRA-ORGANIZATIONS-01"):
            BY_ID[check_id](evidence(organization=not_in_use(), tree=unreadable_tree()))


BROKEN_BUNDLES = {
    "no organization": evidence(organization=not_in_use(), tree=unreadable_tree()),
    "a flat organization": evidence(
        organization=organization(feature_set="CONSOLIDATED_BILLING", enabled_policy_types=[]),
        # A root with no OUs under it at all, which is what an organization nobody structured
        # looks like.
        tree=OuTree(root_id=ROOT),
    ),
    "accounts in the wrong OUs": evidence(
        tree=tree(
            (SECURITY_OU_ID, SECURITY_OU, ()),
            (INFRASTRUCTURE_OU_ID, INFRASTRUCTURE_OU, ()),
            (WORKLOADS_OU_ID, WORKLOADS_OU, (AUDIT, LOG_ARCHIVE)),
        )
    ),
    # Both policy types enabled and nothing written with either: the organization that looks
    # governed and constrains nothing.
    "no policies written": evidence(policies=policies(custom_count=0, count=1)),
    # And the other half of the same pair, where the types were never switched on. Kept separate
    # because the two take different branches and carry different remediations.
    "no policy types enabled": evidence(tree=tree(policy_types=())),
    # The Bedrock policy type enabled and a policy in effect everywhere that names no Guardrail.
    "no guardrails": evidence(effective_bedrock=effective(*ACTIVE_ACCOUNTS, identifiers=())),
}


class TestBedrockPolicyTypeEnabled:
    """SRA-ORGANIZATIONS-10."""

    def test_an_enabled_type_passes(self):
        result = verdict_for("SRA-ORGANIZATIONS-10")
        assert result.verdict == VERDICT_PASS
        assert ROOT in result.evidence

    @pytest.mark.parametrize("status", ["PENDING_ENABLE", "PENDING_DISABLE"])
    def test_a_type_in_transition_fails_on_the_wait_branch(self, status):
        result = verdict_for(
            "SRA-ORGANIZATIONS-10",
            tree=tree(policy_types=BOTH_POLICY_TYPES, statuses={BEDROCK_POLICY: status}),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert status in result.evidence
        assert result.remediation_context["BEDROCK_POLICY_TYPE"] == BEDROCK_POLICY
        assert result.remediation_context["root_id"] == ROOT

    def test_an_absent_type_fails_on_the_enable_branch_and_lists_what_the_root_has(self):
        result = verdict_for("SRA-ORGANIZATIONS-10", tree=tree(policy_types=BOTH_POLICY_TYPES))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2
        assert SERVICE_CONTROL_POLICY in result.evidence

    def test_an_unreadable_root_skips(self):
        with pytest.raises(Unassessable, match="OU structure could not be read"):
            BY_ID["SRA-ORGANIZATIONS-10"](evidence(tree=unreadable_tree()))

    def test_no_organization_defers_to_the_organization_check(self):
        with pytest.raises(Unassessable, match="SRA-ORGANIZATIONS-01"):
            BY_ID["SRA-ORGANIZATIONS-10"](
                evidence(organization=not_in_use(), tree=unreadable_tree())
            )


class TestBedrockPoliciesConfigured:
    """SRA-ORGANIZATIONS-11, the Bedrock counterpart of -06 and -07."""

    def test_a_customer_policy_passes(self):
        assert verdict_for("SRA-ORGANIZATIONS-11").verdict == VERDICT_PASS

    def test_no_bedrock_policy_at_all_fails_on_the_create_branch(self):
        # Unlike SCPs and RCPs, enabling the type attaches no AWS-managed default, so an empty list
        # is the common case and says so rather than blaming a default that is not there.
        result = verdict_for("SRA-ORGANIZATIONS-11", policies=policies(custom_count=0, count=0))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "no policy of that type" in result.evidence

    def test_a_disabled_type_fails_on_the_enable_first_branch(self):
        result = verdict_for("SRA-ORGANIZATIONS-11", tree=tree(policy_types=BOTH_POLICY_TYPES))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert result.remediation_context["BEDROCK_POLICY_TYPE"] == BEDROCK_POLICY


class TestEffectiveBedrockGuardrails:
    """SRA-ORGANIZATIONS-12, one verdict per ACTIVE account."""

    @staticmethod
    def by_account(bundle):
        """Evaluate the check, keyed by the account each verdict is about.

        Args:
            bundle: The evidence bundle.

        Returns:
            The verdicts by subject account.
        """
        return {v.subject_account: v for v in BY_ID["SRA-ORGANIZATIONS-12"](bundle)}

    def test_every_active_account_naming_a_guardrail_passes(self):
        verdicts = self.by_account(evidence())
        assert set(verdicts) == set(ACTIVE_ACCOUNTS)
        assert all(v.verdict == VERDICT_PASS for v in verdicts.values())
        assert GUARDRAIL in verdicts[WORKLOAD].evidence

    def test_an_account_whose_policy_names_no_guardrail_fails(self):
        bundle = evidence(
            effective_bedrock={
                **effective(MGMT, AUDIT, LOG_ARCHIVE),
                **effective(WORKLOAD, identifiers=()),
            }
        )
        verdicts = self.by_account(bundle)
        assert verdicts[WORKLOAD].verdict == VERDICT_FAIL
        assert "names no Guardrail" in verdicts[WORKLOAD].evidence
        assert verdicts[AUDIT].verdict == VERDICT_PASS

    def test_an_account_no_policy_reaches_fails_saying_so(self):
        bundle = evidence(
            effective_bedrock={
                **effective(MGMT, AUDIT, LOG_ARCHIVE),
                **effective(WORKLOAD, identifiers=(), configured=False),
            }
        )
        assert "No BEDROCK_POLICY is in effect" in self.by_account(bundle)[WORKLOAD].evidence

    def test_a_disabled_type_fails_every_account_without_a_read(self):
        verdicts = self.by_account(
            evidence(tree=tree(policy_types=BOTH_POLICY_TYPES), effective_bedrock={})
        )
        assert set(verdicts) == set(ACTIVE_ACCOUNTS)
        assert all(v.verdict == VERDICT_FAIL for v in verdicts.values())
        assert "SRA-ORGANIZATIONS-10" in verdicts[MGMT].evidence

    def test_an_unreadable_account_skips_only_that_account(self):
        bundle = evidence(
            effective_bedrock={
                **effective(MGMT, AUDIT, LOG_ARCHIVE),
                WORKLOAD: Lookup.failed("AccessDenied"),
            }
        )
        verdicts = self.by_account(bundle)
        assert verdicts[WORKLOAD].is_skip
        assert verdicts[MGMT].verdict == VERDICT_PASS

    def test_a_suspended_account_is_not_graded(self):
        listed = ok(
            configured=True,
            accounts=[
                {"account_id": MGMT, "name": "m", "status": "ACTIVE"},
                {"account_id": WORKLOAD, "name": "w", "status": "SUSPENDED"},
            ],
        )
        verdicts = self.by_account(evidence(accounts=listed))
        assert set(verdicts) == {MGMT}

    def test_a_truncated_account_list_skips(self):
        truncated = ok(
            configured=True,
            truncated=True,
            accounts=[{"account_id": MGMT, "name": "m", "status": "ACTIVE"}],
        )
        with pytest.raises(Unassessable):
            BY_ID["SRA-ORGANIZATIONS-12"](evidence(accounts=truncated))

    def test_reads_that_were_not_made_skip_with_the_reason(self):
        with pytest.raises(Unassessable, match="incomplete"):
            BY_ID["SRA-ORGANIZATIONS-12"](
                evidence(
                    effective_bedrock={},
                    bedrock_accounts_error="the account list was returned incomplete",
                )
            )


class TestVerdictShapeAcrossEveryCheck:
    """Properties every predicate must hold, asserted once over the whole table."""

    def test_every_verdict_reports_the_global_scope(self):
        # Every Organizations row is global, which the shared property reads off the registry
        # rather than being told here.
        assert_every_verdict_reports_the_registrys_scope(
            BY_ID, evidence(region=OTHER_REGION), OTHER_REGION
        )

    def test_every_fail_selects_a_variant_the_registry_has(self):
        assert_every_fail_selects_a_variant_the_registry_has(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_carries_both_the_observation_and_why_it_is_a_gap(self):
        assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_leaves_no_placeholder_the_predicate_knew_unresolved(self):
        assert_every_fail_resolves_every_placeholder_it_knew(BY_ID, BROKEN_BUNDLES, MGMT)

    def test_every_structural_fail_supplies_the_root_id(self):
        # {root_id} is what every create-organizational-unit and move-account remediation names,
        # and it is an observation rather than a run-wide value.
        for check_id in TREE_CHECKS:
            result = evaluate_or_none(BY_ID[check_id], BROKEN_BUNDLES["accounts in the wrong OUs"])
            if result is None or result.verdict != VERDICT_FAIL:
                continue
            assert result.remediation_context.get("root_id") == ROOT, check_id

    def test_at_least_one_broken_bundle_fails_every_check(self):
        assert_every_check_fails_in_at_least_one_bundle(BY_ID, BROKEN_BUNDLES)

    def test_a_healthy_environment_passes_every_check(self):
        assert_a_healthy_environment_passes_every_check(BY_ID, evidence())

    def test_no_check_grades_an_environment_it_could_not_read(self):
        assert_no_check_reaches_a_verdict_on_an_unreadable_environment(BY_ID, unreadable())


class TestNoOrganization:
    """What an account outside any organization produces, across the whole table."""

    def test_only_the_first_check_fails(self):
        # One missing organization produces one finding. The other rows skip, so they also stay out
        # of the resolution sweep rather than being read as fixed next run.
        bundle = evidence(organization=not_in_use(), tree=unreadable_tree("no organization"))
        for check_id, evaluate in BY_ID.items():
            result = evaluate_or_none(evaluate, bundle)
            if check_id == "SRA-ORGANIZATIONS-01":
                assert result is not None and result.verdict == VERDICT_FAIL
            else:
                assert result is None, check_id


class TestOuTree:
    """The tree record, at its edges."""

    def test_a_lookup_that_failed_yields_an_unreadable_tree(self):
        result = _read_tree(denied())
        assert not result.readable
        assert "AccessDenied" in result.error

    def test_a_response_with_no_root_is_unreadable_rather_than_empty(self):
        # An organization always has a root, so no root means the response says nothing about the
        # layout -- which must not read as "no OUs exist".
        result = _read_tree(ok(roots=[]))
        assert not result.readable
        assert "no organization root" in result.error

    def test_a_second_root_is_logged_and_the_first_read(self, caplog):
        with caplog.at_level(logging.WARNING):
            result = _read_tree(
                ok(roots=[{"id": ROOT, "organizational_units": []}, {"id": "r-xyz9"}])
            )
        assert result.root_id == ROOT
        assert any("2 roots" in r.getMessage() for r in caplog.records)

    def test_the_truncation_flag_is_carried_off_the_response(self):
        result = _read_tree(
            ok(roots=[{"id": ROOT}], truncated=True, error_detail="depth limit reached")
        )
        assert result.truncated
        assert result.detail == "depth limit reached"

    def test_a_malformed_ou_entry_is_dropped_rather_than_raising(self):
        # A response shape that changed should read as nothing found rather than raise inside a
        # gatherer, where it would lose every Organizations check.
        result = _read_tree(ok(roots=[{"id": ROOT, "organizational_units": ["not-a-dict"]}]))
        assert result.top_level == ()

    def test_only_the_accounts_directly_in_an_ou_are_recorded(self):
        result = _read_tree(
            ok(
                roots=[
                    {
                        "id": ROOT,
                        "organizational_units": [
                            {
                                "id": SECURITY_OU_ID,
                                "name": SECURITY_OU,
                                "accounts": [{"account_id": AUDIT}],
                                "children": [
                                    {"id": "ou-child", "accounts": [{"account_id": WORKLOAD}]}
                                ],
                            }
                        ],
                    }
                ]
            )
        )
        assert result.top_level[0].accounts == (AUDIT,)

    def test_a_duplicate_account_in_one_ou_is_recorded_once(self):
        result = _read_tree(
            ok(
                roots=[
                    {
                        "id": ROOT,
                        "organizational_units": [
                            {
                                "id": SECURITY_OU_ID,
                                "accounts": [{"account_id": AUDIT}, {"account_id": AUDIT}],
                            }
                        ],
                    }
                ]
            )
        )
        assert result.top_level[0].accounts == (AUDIT,)

    def test_an_empty_tree_says_so_rather_than_rendering_nothing(self):
        assert "no organizational units exist" in OuTree(root_id=ROOT).names

    def test_an_ou_with_no_name_is_rendered_by_its_id(self):
        result = tree((SECURITY_OU_ID, "", ()))
        assert result.names == SECURITY_OU_ID

    def test_finding_an_ou_that_does_not_exist_returns_none(self):
        assert tree().find("Sandbox") is None

    def test_a_complete_tree_requires_nothing(self):
        tree().require_complete("the Security OU")

    def test_the_truncation_skip_reason_names_what_could_not_be_established(self):
        with pytest.raises(Unassessable, match="the Security OU"):
            tree(truncated=True).require_complete("the Security OU")

    def test_the_truncation_detail_is_carried_into_the_skip_reason(self):
        with pytest.raises(Unassessable, match="depth limit"):
            tree(truncated=True, detail="depth limit reached").require_complete("the Security OU")


class TestEvidenceHelpers:
    """The readers on the evidence bundle, at their edges."""

    def test_the_context_carries_the_root_id(self):
        assert evidence().context()["root_id"] == ROOT

    def test_the_context_omits_the_root_id_when_the_tree_was_unreadable(self):
        # Dropped rather than passed as "", so an unsubstituted {root_id} stays literal and visible
        # instead of rendering as an empty argument in a copy-pasted command.
        assert "root_id" not in evidence(tree=unreadable_tree()).context()

    def test_a_predicates_own_fact_wins_over_the_bundles(self):
        assert evidence().context({"root_id": "r-other"})["root_id"] == "r-other"

    def test_an_account_is_labelled_with_its_display_name(self):
        assert evidence().account_label(AUDIT) == f"{AUDIT} (Audit)"

    def test_an_account_the_list_does_not_mention_falls_back_to_its_id(self):
        assert evidence().account_label("999999999999") == "999999999999"

    def test_an_unreadable_account_list_falls_back_to_the_bare_id(self):
        assert evidence(accounts=denied()).account_label(AUDIT) == AUDIT

    def test_an_account_with_no_name_falls_back_to_its_id(self):
        assert evidence(accounts=accounts((AUDIT, ""))).account_label(AUDIT) == AUDIT

    def test_an_evidence_bundle_cannot_be_edited(self):
        assert_the_bundle_is_frozen(evidence())

    def test_only_active_accounts_with_an_id_are_named_once_and_sorted(self):
        listed = ok(
            configured=True,
            accounts=[
                {"account_id": WORKLOAD, "status": "ACTIVE"},
                {"account_id": LOG_ARCHIVE, "status": "active"},
                {"account_id": AUDIT, "status": "SUSPENDED"},
                {"account_id": "", "status": "ACTIVE"},
                {"account_id": MGMT, "status": "ACTIVE"},
                {"account_id": MGMT, "status": "ACTIVE"},
                "not-an-account",
            ],
        )
        assert active_account_ids(listed) == sorted([LOG_ARCHIVE, MGMT, WORKLOAD])


class TestGatherOrganizationsEvidence:
    """Which calls the gatherer makes, and which it declines to make."""

    @pytest.fixture
    def tools(self, monkeypatch):
        """Record every Organizations tool call and return healthy responses.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list of ``(label, args)`` pairs, appended to as the gatherer runs.
        """
        calls = []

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
                    *args: Recorded, so a test can assert which region the call was made in.
                    **kwargs: Ignored.

                Returns:
                    The ToolResponse.
                """
                calls.append((label, args))
                return {"status": "success", "data": dict(payload)}

            return stub

        stubs = {
            "describe_organization": ("organization", {"configured": True, "id": ORG_ID}),
            "list_organization_accounts": ("accounts", {"accounts": []}),
            "get_organization_structure": (
                "structure",
                {"roots": [{"id": ROOT, "organizational_units": []}]},
            ),
        }
        for tool, (label, payload) in stubs.items():
            monkeypatch.setattr(f"{ORGANIZATIONS_MODULE}.{tool}", responder(label, payload))
        return calls

    def labels(self, calls):
        """Reduce the recorded calls to their labels.

        Args:
            calls: The recorded ``(label, args)`` pairs.

        Returns:
            The labels, in call order.
        """
        return [label for label, _ in calls]

    def test_one_bundle_per_assessed_region(self, tools):
        bundles = gather_organizations_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert sorted(bundles) == sorted([REGION, OTHER_REGION])
        assert bundles[OTHER_REGION].region == OTHER_REGION

    def test_every_lookup_is_made_once_however_many_regions_are_assessed(self, tools):
        # Organizations is a global service and all nine rows are global, so only the first
        # region's bundle is ever read; making the calls per region would only spend them.
        gather_organizations_evidence(scope(regions=[REGION, OTHER_REGION]))
        for label in ("organization", "accounts", "structure"):
            assert self.labels(tools).count(label) == 1, label

    def test_every_bundle_shares_the_one_set_of_lookups(self, tools):
        bundles = gather_organizations_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert bundles[REGION].organization is bundles[OTHER_REGION].organization
        assert bundles[REGION].tree is bundles[OTHER_REGION].tree

    def test_the_lookups_are_made_in_the_first_assessed_region(self, tools):
        gather_organizations_evidence(scope(regions=[OTHER_REGION, REGION]))
        assert [args for label, args in tools if label == "organization"] == [(OTHER_REGION,)]

    def test_no_effective_policy_is_read_while_the_bedrock_type_is_off(self, tools):
        bundles = gather_organizations_evidence(scope())
        assert "effective" not in self.labels(tools)
        assert dict(bundles[REGION].effective_bedrock) == {}

    def test_every_active_account_s_effective_policy_is_read_when_the_type_is_on(
        self, tools, monkeypatch
    ):
        def structure(*args, **kwargs):
            tools.append(("structure", args))
            return {
                "status": "success",
                "data": {
                    "roots": [
                        {
                            "id": ROOT,
                            "organizational_units": [],
                            "policy_types": [BEDROCK_POLICY],
                            "policy_type_statuses": {BEDROCK_POLICY: "ENABLED"},
                        }
                    ]
                },
            }

        def listed(*args, **kwargs):
            tools.append(("accounts", args))
            return {
                "status": "success",
                "data": {
                    "accounts": [
                        {"account_id": WORKLOAD, "status": "ACTIVE"},
                        {"account_id": MGMT, "status": "ACTIVE"},
                        {"account_id": AUDIT, "status": "SUSPENDED"},
                    ]
                },
            }

        def effective_policy(policy_type, account_id, region):
            tools.append(("effective", (policy_type, account_id, region)))
            return {"status": "success", "data": {"configured": True, "guardrail_identifiers": []}}

        def no_policies(*args, **kwargs):
            return {"status": "success", "data": {"count": 0, "custom_count": 0}}

        monkeypatch.setattr(f"{ORGANIZATIONS_MODULE}.get_organization_structure", structure)
        monkeypatch.setattr(f"{ORGANIZATIONS_MODULE}.list_organization_accounts", listed)
        monkeypatch.setattr(f"{ORGANIZATIONS_MODULE}.get_effective_policy", effective_policy)
        monkeypatch.setattr(f"{ORGANIZATIONS_MODULE}.list_organization_policies", no_policies)
        bundles = gather_organizations_evidence(scope())

        reads = [args for label, args in tools if label == "effective"]
        assert reads == [
            (BEDROCK_POLICY, MGMT, REGION),
            (BEDROCK_POLICY, WORKLOAD, REGION),
        ]
        assert set(bundles[REGION].effective_bedrock) == {MGMT, WORKLOAD}
        # The whole account list, since a prefix would leave accounts with no row.
        assert [args for label, args in tools if label == "accounts"] == [
            (REGION, MAX_ACCOUNTS_FOR_ASSESSMENT)
        ]

    def test_the_tree_is_read_into_the_record(self, tools):
        bundles = gather_organizations_evidence(scope())
        assert bundles[REGION].tree.root_id == ROOT

    def test_the_lookups_are_attempted_from_a_delegated_administrator(self, tools):
        # This gatherer used to refuse to call anything unless the caller was the management
        # account, which cost every customer who had registered a delegated administrator for
        # Organizations -- exactly the setup the SRA recommends -- all seven gradeable checks, with
        # a reason naming an account they had deliberately chosen not to run from. Every read here
        # is one a registered delegated administrator may make.
        bundles = gather_organizations_evidence(scope(caller_id=AUDIT))
        assert sorted(self.labels(tools)) == ["accounts", "organization", "structure"]
        bundle = bundles[REGION]
        assert bundle.organization.ok
        assert bundle.tree.readable
        assert bundle.tree.root_id == ROOT

    def test_a_refusal_from_a_non_management_caller_leaves_the_tree_unreadable(
        self, monkeypatch, tools
    ):
        # What replaces the gate. Attempting the call cannot produce a false FAIL, because an
        # account with neither the management account's nor a delegated administrator's permissions
        # gets AWS's own AccessDenied, and every predicate that could conclude an absence calls
        # require() or require_complete() first -- which raises Unassessable, which the engine turns
        # into a SKIP.
        monkeypatch.setattr(
            f"{ORGANIZATIONS_MODULE}.get_organization_structure",
            lambda region, max_accounts=None: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied: not authorized to perform organizations:ListRoots",
            },
        )
        tree = gather_organizations_evidence(scope(caller_id=WORKLOAD))[REGION].tree
        assert not tree.readable
        with pytest.raises(Unassessable):
            tree.require_complete("the Security OU")

    def test_the_tree_is_asked_for_whole_rather_than_at_the_agents_default(self, tools):
        # The five OU checks prove absences, which a prefix of the tree cannot do, and the
        # tool's 100-account default for an agent made all five skip in any larger organization.
        gather_organizations_evidence(scope())
        structure_args = [args for label, args in tools if label == "structure"]
        assert structure_args and structure_args[0][-1] == MAX_ACCOUNTS_FOR_ASSESSMENT

    def test_a_failed_structure_lookup_leaves_an_unreadable_tree(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{ORGANIZATIONS_MODULE}.get_organization_structure",
            lambda region, max_accounts=None: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        bundles = gather_organizations_evidence(scope())
        assert not bundles[REGION].tree.readable
        assert "AccessDenied" in bundles[REGION].tree.error

    @pytest.fixture
    def registrations(self, monkeypatch, tools):
        """Record every ListDelegatedAdministrators call and answer it with AUDIT.

        Args:
            monkeypatch: The pytest fixture.
            tools: The Organizations stubs, so a gather with this fixture makes no real call.

        Returns:
            The list of ``(principal, region)`` pairs, appended to as the gatherer runs.
        """
        calls = []

        def stub(principal, region):
            """Record the call and register AUDIT for the principal."""
            calls.append((principal, region))
            admin = {"account_id": AUDIT, "name": "Audit"}
            return {"status": "success", "data": {"delegated_administrators": [admin]}}

        monkeypatch.setattr(DELEGATION_MODULE + ".list_delegated_administrators", stub)
        return calls

    @pytest.mark.parametrize(
        "recorded",
        [
            lambda: scope(),
            lambda: unnamed(AUDIT_ACCOUNT, DESIGNATION_DECLINED),
            lambda: recorded_with_outcome(AUDIT_ACCOUNT, DESIGNATION_ABSENT),
        ],
        ids=["recorded", "declined", "id-beside-absent"],
    )
    def test_no_registration_is_read_unless_the_audit_account_is_recorded_absent(
        self, registrations, recorded
    ):
        bundle = gather_organizations_evidence(recorded())[REGION]
        assert registrations == []
        assert bundle.security_tooling_admins == ()

    def test_an_absent_audit_account_reads_both_registrations_once(self, registrations):
        bundles = gather_organizations_evidence(
            unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT, regions=[REGION, OTHER_REGION])
        )
        assert registrations == [(GUARDDUTY_PRINCIPAL, REGION), (SECURITYHUB_PRINCIPAL, REGION)]
        admins = bundles[REGION].security_tooling_admins
        assert [(a.principal, a.accounts) for a in admins] == [
            (GUARDDUTY_PRINCIPAL, (AUDIT,)),
            (SECURITYHUB_PRINCIPAL, (AUDIT,)),
        ]
        assert bundles[OTHER_REGION].security_tooling_admins is admins

    def test_an_absent_log_archive_account_reads_no_registration(self, registrations):
        gather_organizations_evidence(unnamed(LOG_ARCHIVE_ACCOUNT, DESIGNATION_ABSENT))
        assert registrations == []

    def test_a_failed_registration_read_is_kept_unreadable(self, monkeypatch, tools):
        monkeypatch.setattr(
            DELEGATION_MODULE + ".list_delegated_administrators",
            lambda principal, region: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied: organizations:ListDelegatedAdministrators",
            },
        )
        bundle = gather_organizations_evidence(unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT))[REGION]
        assert [a.readable for a in bundle.security_tooling_admins] == [False, False]
        assert "AccessDenied" in bundle.security_tooling_admins[0].error

    def test_the_absent_placement_gather_reads_only_the_registrations(self, tools, registrations):
        bundles = gather_absent_placement_evidence(
            unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT, regions=[REGION, OTHER_REGION])
        )
        assert tools == []
        assert registrations == [(GUARDDUTY_PRINCIPAL, REGION), (SECURITYHUB_PRINCIPAL, REGION)]
        bundle = bundles[REGION]
        assert bundles[OTHER_REGION].security_tooling_admins is bundle.security_tooling_admins
        assert not bundle.organization.ok and not bundle.accounts.ok and not bundle.tree.readable
        assert "not looked up" in bundle.tree.error

    def test_the_absent_placement_gather_serves_the_placement_checks(self, tools, registrations):
        bundle = gather_absent_placement_evidence(unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT))[
            REGION
        ]
        result = BY_ID[AUDIT_ACCOUNT.placement_check_id](bundle)
        assert result.verdict == VERDICT_FAIL
        assert f"registrations name {AUDIT} (Audit) for GuardDuty and Security Hub" in (
            result.evidence
        )

    def test_the_absent_placement_gather_for_log_archive_reads_nothing(self, tools, registrations):
        bundle = gather_absent_placement_evidence(unnamed(LOG_ARCHIVE_ACCOUNT, DESIGNATION_ABSENT))[
            REGION
        ]
        assert tools == [] and registrations == []
        assert BY_ID[LOG_ARCHIVE_ACCOUNT.placement_check_id](bundle).verdict == VERDICT_FAIL


@pytest.mark.parametrize(
    "build, owed",
    [
        (lambda: scope(), set()),
        (lambda: unnamed(AUDIT_ACCOUNT, DESIGNATION_DECLINED), set()),
        (lambda: recorded_with_outcome(AUDIT_ACCOUNT, DESIGNATION_ABSENT), set()),
        (lambda: unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT), {AUDIT_ACCOUNT.placement_check_id}),
        (
            lambda: unnamed(LOG_ARCHIVE_ACCOUNT, DESIGNATION_ABSENT),
            {LOG_ARCHIVE_ACCOUNT.placement_check_id},
        ),
        (
            lambda: scope(
                audit_account_id="",
                audit_account_outcome=DESIGNATION_ABSENT,
                log_archive_account_id="",
                log_archive_account_outcome=DESIGNATION_ABSENT,
            ),
            {AUDIT_ACCOUNT.placement_check_id, LOG_ARCHIVE_ACCOUNT.placement_check_id},
        ),
    ],
    ids=["recorded", "declined", "id-beside-absent", "audit-absent", "log-archive-absent", "both"],
)
def test_a_placement_check_is_owed_only_for_an_account_recorded_absent(build, owed):
    assert absent_placement_checks(build()) == owed


def unnamed(account, outcome, **overrides):
    """A scope with no id for ``account`` and the given outcome for it."""
    if account is AUDIT_ACCOUNT:
        fields = {"audit_account_id": "", "audit_account_outcome": outcome}
    else:
        fields = {"log_archive_account_id": "", "log_archive_account_outcome": outcome}
    return scope(**fields, **overrides)


def recorded_with_outcome(account, outcome):
    """A scope that records ``account``'s id and also carries an outcome for it."""
    field = "audit_account_outcome" if account is AUDIT_ACCOUNT else "log_archive_account_outcome"
    return scope(**{field: outcome})


ACCOUNTS = pytest.mark.parametrize(
    "account", DESIGNATED_ACCOUNTS, ids=lambda account: account.placement_check_id
)

# SRA-ORGANIZATIONS-08's evidence for an absent security tooling account with no registration.
ABSENT_AUDIT_EVIDENCE = (
    "The organization has no security tooling (audit) account: the customer recorded that none "
    "exists"
)


def registered(principal, *account_ids):
    """A readable delegated administrator list naming ``account_ids``, AUDIT named "Audit"."""
    return DelegatedAdminList(principal=principal, accounts=account_ids, names={AUDIT: "Audit"})


class TestAnAccountTheOrganizationDoesNotHave:
    """SRA-ORGANIZATIONS-08 and -09 when the customer has no such account, or won't name it."""

    @ACCOUNTS
    def test_an_absent_account_fails_with_the_create_the_account_remediation(self, account):
        check_id = account.placement_check_id
        result = BY_ID[check_id](evidence(scope=unnamed(account, DESIGNATION_ABSENT)))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == added_variant(check_id, VARIANT_ACCOUNT_ABSENT)
        assert (
            get_check(check_id).remediation_variants[result.variant]
            == _REMEDIATION_ADDITIONS[check_id][VARIANT_ACCOUNT_ABSENT]
        )
        assert result.evidence == (
            f"The organization has no {account.role} account: the customer recorded that none "
            f"exists"
        )

    @ACCOUNTS
    def test_an_absent_account_fails_without_reading_the_tree(self, account):
        # There is no account to look for, so an unreadable tree must not turn the FAIL into a SKIP.
        bundle = evidence(scope=unnamed(account, DESIGNATION_ABSENT), tree=unreadable_tree())
        assert BY_ID[account.placement_check_id](bundle).verdict == VERDICT_FAIL

    @ACCOUNTS
    def test_a_declined_account_skips_with_the_declined_reason(self, account):
        bundle = evidence(scope=unnamed(account, DESIGNATION_DECLINED))
        with pytest.raises(Unassessable) as raised:
            BY_ID[account.placement_check_id](bundle)
        assert str(raised.value) == unnamed_account_reason(account, DESIGNATION_DECLINED)

    @ACCOUNTS
    def test_an_id_beside_an_absent_outcome_is_graded_as_recorded(self, account):
        # The scope reads "absent" only with no id; an id on record is assessed as one.
        bundle = evidence(scope=recorded_with_outcome(account, DESIGNATION_ABSENT))
        assert BY_ID[account.placement_check_id](bundle).verdict == VERDICT_PASS

    def test_an_absent_audit_account_names_the_registered_delegated_administrator(self):
        bundle = evidence(
            scope=unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT),
            security_tooling_admins=(
                registered(GUARDDUTY_PRINCIPAL, AUDIT),
                registered(SECURITYHUB_PRINCIPAL, AUDIT),
            ),
        )
        result = BY_ID[AUDIT_ACCOUNT.placement_check_id](bundle)
        assert result.verdict == VERDICT_FAIL
        assert result.evidence == (
            f"{ABSENT_AUDIT_EVIDENCE}. The organization's delegated-administrator registrations "
            f"name {AUDIT} (Audit) for GuardDuty and Security Hub. If that is its security tooling "
            f"(audit) account, save its id with save_sra_context, which replaces the recorded "
            f"absence"
        )

    def test_each_registered_account_is_named_with_the_services_registering_it(self):
        bundle = evidence(
            scope=unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT),
            security_tooling_admins=(
                registered(GUARDDUTY_PRINCIPAL, AUDIT),
                registered(SECURITYHUB_PRINCIPAL, WORKLOAD),
            ),
        )
        assert BY_ID[AUDIT_ACCOUNT.placement_check_id](bundle).evidence == (
            f"{ABSENT_AUDIT_EVIDENCE}. The organization's delegated-administrator registrations "
            f"name {AUDIT} (Audit) for GuardDuty; {WORKLOAD} for Security Hub. If one of them is "
            f"its security tooling (audit) account, save its id with save_sra_context, which "
            f"replaces the recorded absence"
        )

    def test_an_unreadable_or_empty_registration_list_adds_nothing(self):
        # A failed read is not evidence of a registration, and an empty list names nobody.
        bundle = evidence(
            scope=unnamed(AUDIT_ACCOUNT, DESIGNATION_ABSENT),
            security_tooling_admins=(
                DelegatedAdminList(principal=GUARDDUTY_PRINCIPAL, error="AccessDenied"),
                DelegatedAdminList(principal=SECURITYHUB_PRINCIPAL),
            ),
        )
        result = BY_ID[AUDIT_ACCOUNT.placement_check_id](bundle)
        assert result.verdict == VERDICT_FAIL
        assert result.evidence == ABSENT_AUDIT_EVIDENCE

    @ACCOUNTS
    def test_the_evidence_does_not_depend_on_the_account_the_run_comes_from(self, account):
        from_management = evidence(scope=unnamed(account, DESIGNATION_ABSENT))
        from_a_member = evidence(scope=unnamed(account, DESIGNATION_ABSENT, caller_id=WORKLOAD))
        check = BY_ID[account.placement_check_id]
        assert check(from_a_member).evidence == check(from_management).evidence

    def test_a_missing_log_archive_account_never_names_a_registration(self):
        # GuardDuty and Security Hub are administered from the security tooling account, so their
        # registrations say nothing about a log archive account.
        bundle = evidence(
            scope=unnamed(LOG_ARCHIVE_ACCOUNT, DESIGNATION_ABSENT),
            security_tooling_admins=(registered(GUARDDUTY_PRINCIPAL, AUDIT),),
        )
        assert BY_ID[LOG_ARCHIVE_ACCOUNT.placement_check_id](bundle).evidence == (
            "The organization has no log archive account: the customer recorded that none exists"
        )
