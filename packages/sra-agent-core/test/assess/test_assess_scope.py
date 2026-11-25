# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._scope account-role gating and region resolution.

The failure this module prevents is a false FAIL: a management-account check evaluated from a
member account returns AccessDenied, which check logic reads as an absent resource. So the tests
that matter most are the gate's every account_type, from the right account and the wrong one,
and the two cases where the designating fact is missing rather than mismatched.

The scope also degrades rather than fails: an unreadable context.json costs the checks that needed
it and nothing else, because the application-account checks do not need those ids.
"""

import json
import logging
from typing import NamedTuple

import pytest
from conftest import LEAKED_ARN, safe_call_error, sanitized

from sra_agent_core.assess._organizations._checks import SERVICE as ORGANIZATIONS_SERVICE
from sra_agent_core.assess._plan import (
    EVIDENCE_GATED_CHECKS,
    EVIDENCE_GATED_SERVICES,
    MAX_ACCOUNTS_PER_RUN,
    MAX_ACCOUNTS_PER_RUN_ENV,
    resolve_max_accounts_per_run,
)
from sra_agent_core.assess._scope import (
    ACCOUNT_TYPE_APPLICATION,
    ACCOUNT_TYPE_AUDIT,
    ACCOUNT_TYPE_LOG_ARCHIVE,
    ACCOUNT_TYPE_MANAGEMENT,
    DESIGNATION_ABSENT,
    DESIGNATION_DECLINED,
    DESIGNATION_NOT_RECORDED,
    DESIGNATION_RECORDED,
    MAX_APPROVED_REGIONS,
    AssessmentScope,
    _designated_accounts,
    _resolve_management_account,
    _resolve_member_accounts,
    merged_context,
    resolve_scope,
    unnamed_account_reason,
)
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.checks import VALID_ACCOUNT_TYPES, all_checks, get_check
from sra_agent_core.helpers.role_deployment import MANAGEMENT_ROLE_ENV
from sra_agent_core.tools._context_io import (
    AUDIT_ACCOUNT,
    DESIGNATED_ACCOUNTS,
    LOG_ARCHIVE_ACCOUNT,
    DesignatedAccount,
    read_context_json,
)

CALLER = "111111111111"
MGMT = "222222222222"
AUDIT = "333333333333"
LOG_ARCHIVE = "444444444444"
MEMBER = "555555555555"
OTHER_MEMBER = "666666666666"
REGION = "us-east-1"

SCOPE_MODULE = "sra_agent_core.assess._scope"


def scope(**overrides):
    """Build a scope with the caller in no special role unless overridden.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": CALLER,
        "caller_name": "App",
        "regions": [REGION],
        "management_account_id": MGMT,
        "audit_account_id": AUDIT,
        "log_archive_account_id": LOG_ARCHIVE,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def write_context(sra_dir, **sections):
    """Write a context.json holding the given top-level sections.

    Args:
        sra_dir: The .sra directory fixture.
        **sections: Top-level keys to write.

    Returns:
        The working directory containing .sra.
    """
    document = {"schema_version": "1.0"}
    document.update(sections)
    (sra_dir / "context.json").write_text(json.dumps(document))
    return str(sra_dir.parent)


class TestRoleProperties:
    """Whether the caller holds each SRA role."""

    def test_the_caller_is_the_management_account_when_the_ids_match(self):
        assert scope(caller_id=MGMT).is_management_account is True

    def test_an_unresolved_management_account_is_never_the_caller(self):
        # Not merely false: a check that must run from the management account is skipped rather
        # than attempted on an assumption that could not be verified.
        assert scope(management_account_id="").is_management_account is False

    def test_the_caller_is_the_audit_account_when_context_says_so(self):
        assert scope(caller_id=AUDIT).is_audit_account is True

    def test_an_unrecorded_audit_account_is_never_the_caller(self):
        assert scope(caller_id=AUDIT, audit_account_id="").is_audit_account is False

    def test_the_caller_is_the_log_archive_account_when_context_says_so(self):
        assert scope(caller_id=LOG_ARCHIVE).is_log_archive_account is True

    def test_an_unrecorded_log_archive_account_is_never_the_caller(self):
        assert scope(caller_id=LOG_ARCHIVE, log_archive_account_id="").is_log_archive_account is (
            False
        )


class TestGate:
    """Which checks may be evaluated from here, and what the refusal says."""

    def test_an_application_check_runs_from_any_account(self):
        assert scope().gate(ACCOUNT_TYPE_APPLICATION) == ""

    def test_every_registry_account_type_is_gated_by_name(self):
        # A registry that grows a fifth account_type must not fall through to the unknown-type
        # branch silently: this test fails when one is added without a gate.
        known = {
            ACCOUNT_TYPE_APPLICATION,
            ACCOUNT_TYPE_AUDIT,
            ACCOUNT_TYPE_MANAGEMENT,
            ACCOUNT_TYPE_LOG_ARCHIVE,
        }
        assert set(VALID_ACCOUNT_TYPES) == known

    @pytest.mark.parametrize(
        "account_type,role_account",
        [
            (ACCOUNT_TYPE_MANAGEMENT, MGMT),
            (ACCOUNT_TYPE_AUDIT, AUDIT),
            (ACCOUNT_TYPE_LOG_ARCHIVE, LOG_ARCHIVE),
        ],
    )
    def test_a_role_check_runs_from_its_own_account(self, account_type, role_account):
        assert scope(caller_id=role_account).gate(account_type) == ""

    @pytest.mark.parametrize(
        "account_type,role_account",
        [
            (ACCOUNT_TYPE_MANAGEMENT, MGMT),
            (ACCOUNT_TYPE_AUDIT, AUDIT),
            (ACCOUNT_TYPE_LOG_ARCHIVE, LOG_ARCHIVE),
        ],
    )
    def test_a_role_check_is_refused_elsewhere_naming_both_accounts(
        self, account_type, role_account
    ):
        # Both ids, because "skipped: wrong account" tells a customer nothing they can act on.
        reason = scope().gate(account_type)
        assert role_account in reason
        assert CALLER in reason

    @pytest.mark.parametrize(
        "resolved",
        [
            scope(),
            scope(management_account_id="", management_unresolved="not part of an org"),
            scope(audit_account_id=""),
            scope(log_archive_account_id=""),
        ],
    )
    @pytest.mark.parametrize(
        "account_type", [ACCOUNT_TYPE_MANAGEMENT, ACCOUNT_TYPE_AUDIT, ACCOUNT_TYPE_LOG_ARCHIVE]
    )
    def test_a_reason_names_the_account_a_check_is_about_not_where_to_run(
        self, resolved, account_type
    ):
        # A run reaches a designated account by assuming its role, and the management account's
        # organization reads answer a delegated administrator, so "must run from" was advice nobody
        # needed to take.
        reason = resolved.gate(account_type)
        assert reason.startswith("this check is about the ")
        assert "run from" not in reason

    def test_an_unresolvable_management_account_reports_the_aws_reason(self):
        reason = scope(management_account_id="", management_unresolved="not part of an org").gate(
            ACCOUNT_TYPE_MANAGEMENT
        )
        # The AWS wording, so a standalone account reads as such rather than as an unexplained
        # skip blaming the caller for not being an account nobody could name.
        assert "not part of an org" in reason
        assert CALLER not in reason

    def test_an_unrecorded_audit_account_says_which_field_to_record(self):
        reason = scope(audit_account_id="").gate(ACCOUNT_TYPE_AUDIT)
        assert "security_tooling_account_id" in reason
        assert "save_sra_context" in reason

    def test_an_unrecorded_log_archive_account_says_which_field_to_record(self):
        reason = scope(log_archive_account_id="").gate(ACCOUNT_TYPE_LOG_ARCHIVE)
        assert "log_archive_account_id" in reason
        assert "save_sra_context" in reason

    def test_an_unknown_account_type_is_skipped_not_evaluated(self, caplog):
        reason = scope().gate("data-plane")
        assert "data-plane" in reason
        assert any("Unknown account_type" in r.getMessage() for r in caplog.records)


class TestRemediationContext:
    """The placeholder values true for a whole run."""

    def test_the_caller_account_is_always_supplied(self):
        # {self.account_id} is the most common leaked fragment in the registry's remediation.
        assert scope().remediation_context()["self.account_id"] == CALLER

    def test_the_designated_accounts_are_supplied_under_their_canonical_names(self):
        # One spelling each. The registry's alternate spellings are _remediation._SYNONYMS' job,
        # so every caller of the writer gets them and not just this one.
        context = scope().remediation_context()
        assert context["audit_account_id"] == AUDIT
        assert context["log_archive_account_id"] == LOG_ARCHIVE

    @pytest.mark.parametrize(
        "name", ["admin_id", "org_admin_id", "sh_admin_id", "delegated_admin_id"]
    )
    def test_no_admin_placeholder_is_pre_seeded_from_a_designated_account(self, name):
        # These name the administrator a deregister-then-register command must *remove*, the
        # account wrongly registered right now, which only the predicate that read the delegated
        # administrator list knows. Aliased run-wide, SRA-CLOUDTRAIL-13 rendered as "deregister the
        # audit account && register the audit account", and SRA-SECURITYHUB-06 told the customer to
        # deregister the management account.
        assert name not in scope().remediation_context()

    def test_the_home_region_is_the_first_assessed_region(self):
        assert scope(regions=["eu-west-1", REGION]).remediation_context()["home_region"] == (
            "eu-west-1"
        )

    def test_the_home_region_is_the_first_approved_region_in_every_regions_run(self):
        # A remediation naming the home Region names the same one whichever Region's run wrote it.
        later = scope(regions=["eu-west-1"], approved_regions=[REGION, "eu-west-1"])
        assert later.remediation_context()["home_region"] == REGION

    def test_an_unresolved_account_is_omitted_rather_than_supplied_empty(self):
        # Omitted so the placeholder is left literal: an empty string inside an `aws` command
        # produces a command that looks complete and is not.
        context = scope(audit_account_id="", log_archive_account_id="").remediation_context()
        assert "audit_account_id" not in context
        assert "log_archive_account_id" not in context


class TestMergedContext:
    """Combining the run-wide facts with one predicate's observations."""

    def test_the_region_is_the_verdicts_region_not_the_home_region(self):
        context = merged_context(scope(regions=[REGION, "us-west-2"]), "us-west-2")
        assert context["region"] == "us-west-2"
        assert context["home_region"] == REGION

    def test_only_the_canonical_region_name_is_supplied(self):
        # One SecurityHub row spells it {REGION}; the writer's synonym table fills that in, so
        # this map carries one entry rather than every spelling.
        context = merged_context(scope(), "us-west-2")
        assert context["region"] == "us-west-2"
        assert "REGION" not in context

    def test_a_predicates_own_facts_are_added(self):
        context = merged_context(scope(), REGION, {"recorder_name": "default"})
        assert context["recorder_name"] == "default"

    def test_a_predicates_facts_win_over_the_run_wide_ones(self):
        context = merged_context(scope(), REGION, {"region": "eu-west-1"})
        assert context["region"] == "eu-west-1"

    def test_a_none_or_empty_value_is_dropped_so_the_placeholder_stays_literal(self):
        context = merged_context(scope(), REGION, {"trail_name": None, "channel_name": ""})
        assert "trail_name" not in context
        assert "channel_name" not in context

    def test_a_non_string_value_is_stringified(self):
        assert merged_context(scope(), REGION, {"retention": 90})["retention"] == "90"


class TestAccountPlan:
    """Which accounts a run assesses, and whose credentials each pass uses.

    The plan is where the coverage cap was: evaluating a check only from the account whose role it
    names caps a run at the checks one credential set reaches. What replaces it is one pass per
    account, so the tests here are about the two ids a pass carries, the account its
    verdicts are attributed to, and the account whose role its calls are signed with and about
    never assuming a role into the account the run is already in.
    """

    def accounts_of(self, targets):
        """Reduce a plan to the accounts it assesses.

        Args:
            targets: The plan.

        Returns:
            The account ids, in plan order, without the duplicate the management split produces.
        """
        seen = []
        for target in targets:
            if target.account_id not in seen:
                seen.append(target.account_id)
        return seen

    def target_for(self, targets, account_id):
        """Find the single pass for one account.

        Args:
            targets: The plan.
            account_id: The account wanted.

        Returns:
            Its pass.
        """
        matching = [target for target in targets if target.account_id == account_id]
        assert len(matching) == 1, f"expected one pass for {account_id}, got {len(matching)}"
        return matching[0]

    def test_the_caller_is_the_first_pass(self):
        # First because the cap drops from the end, and the caller is the one account whose evidence
        # needs no role deployed anywhere: a run that can do nothing else can still do that.
        first = scope().targets[0]
        assert first.account_id == CALLER
        assert first.is_caller is True

    def test_the_callers_pass_routes_nowhere(self):
        # No run ever assumes a role to read the account it is already in. This is also what makes a
        # single-account run byte-identical to what it was before any routing existed.
        assert scope().targets[0].route == ""

    def test_a_designated_account_is_reached_by_assuming_its_role(self):
        assert self.target_for(scope().targets, AUDIT).route == AUDIT

    def test_a_designated_account_is_an_application_account_too(self):
        # Missing this would grade the audit account's SRA role and leave its own Config recorder
        # and GuardDuty detector unassessed, which no other account can answer for.
        assert self.target_for(scope().targets, AUDIT).roles == frozenset(
            {ACCOUNT_TYPE_APPLICATION, ACCOUNT_TYPE_AUDIT}
        )

    def test_an_account_designated_twice_gets_one_pass_playing_both_roles(self):
        # Two passes for one account would each declare it assessed, and the second's write would
        # resolve the findings the first had just recorded.
        targets = scope(audit_account_id=AUDIT, log_archive_account_id=AUDIT).targets
        assert self.target_for(targets, AUDIT).roles == frozenset(
            {ACCOUNT_TYPE_APPLICATION, ACCOUNT_TYPE_AUDIT, ACCOUNT_TYPE_LOG_ARCHIVE}
        )

    def test_a_management_account_the_run_is_not_in_gets_two_passes(self):
        passes = [target for target in scope().targets if target.account_id == MGMT]
        assert len(passes) == 2
        ambient, routed = passes
        # The organization's own structure is readable from wherever the run is: resolving this
        # account id took a DescribeOrganization with these very credentials. So the evidence-gated
        # half keeps them, and only the rest needs a role deployed in the management account.
        assert ambient.route == ""
        assert ambient.services == EVIDENCE_GATED_SERVICES
        assert ambient.checks == EVIDENCE_GATED_CHECKS
        assert routed.route == MGMT
        assert routed.excluded_services == EVIDENCE_GATED_SERVICES
        assert routed.excluded_checks == EVIDENCE_GATED_CHECKS
        assert not ambient.unreachable and not routed.unreachable

    def test_the_two_management_passes_between_them_grade_every_check_exactly_once(self):
        # The invariant the split has to hold: a check neither pass grades is dropped from the run
        # for the management account, and one both grade is assessed twice.
        resolved = scope()
        views = [resolved.for_target(t) for t in resolved.targets if t.account_id == MGMT]
        for check in all_checks():
            if not views[0].covers(check.account_type):
                continue
            grading = [view for view in views if view.covers_check(check)]
            assert len(grading) == 1, check.check_id

    def test_configs_delegation_checks_ride_with_the_organizations_reads(self):
        resolved = scope()
        ambient, routed = [resolved.for_target(t) for t in resolved.targets if t.account_id == MGMT]
        for check_id in ("SRA-CONFIG-07", "SRA-CONFIG-08"):
            assert ambient.covers_check(get_check(check_id)), check_id
            assert not routed.covers_check(get_check(check_id)), check_id
        # The rest of Config is the management account's own configuration.
        assert routed.covers_check(get_check("SRA-CONFIG-01"))
        assert not ambient.covers_check(get_check("SRA-CONFIG-01"))

    def test_the_evidence_gated_checks_are_management_checks_of_a_service_not_gated_whole(self):
        # A check id that is not in the registry, or one already covered by its service, would be a
        # declaration that routes nothing.
        for check_id in EVIDENCE_GATED_CHECKS:
            check = get_check(check_id)
            assert check is not None, check_id
            assert check.account_type == ACCOUNT_TYPE_MANAGEMENT
            assert check.service not in EVIDENCE_GATED_SERVICES

    def test_a_management_account_that_is_the_caller_gets_one_pass(self):
        # Nothing to split: the caller's pass already reads everything with the ambient credentials.
        targets = scope(caller_id=MGMT).targets
        assert [target.account_id for target in targets].count(MGMT) == 1
        assert targets[0].route == ""
        assert targets[0].services == frozenset()

    def test_the_evidence_gated_services_are_the_organizations_checks(self):
        # Spelled rather than imported in _scope, because that module is imported by the service
        # module this compares against. This assertion is what keeps the string honest.
        assert EVIDENCE_GATED_SERVICES == frozenset({ORGANIZATIONS_SERVICE})

    def test_every_member_account_is_assessed_as_an_application_account(self):
        # An application check reads a local fact, this account's recorder, this account's
        # detector and no API answers it about another account, so a member's application checks
        # are gradeable only from inside that member.
        targets = scope(member_account_ids=[MEMBER, OTHER_MEMBER]).targets
        assert self.target_for(targets, MEMBER).roles == frozenset({ACCOUNT_TYPE_APPLICATION})
        assert self.target_for(targets, OTHER_MEMBER).route == OTHER_MEMBER

    def test_a_member_that_is_also_designated_is_planned_once(self):
        # ListAccounts returns the audit account too, and the caller.
        targets = scope(member_account_ids=[CALLER, AUDIT, MEMBER]).targets
        assert self.accounts_of(targets) == [CALLER, MGMT, AUDIT, LOG_ARCHIVE, MEMBER]
        assert self.target_for(targets, AUDIT).roles == frozenset(
            {ACCOUNT_TYPE_APPLICATION, ACCOUNT_TYPE_AUDIT}
        )

    def test_a_standalone_account_plans_only_itself(self):
        resolved = scope(management_account_id="", audit_account_id="", log_archive_account_id="")
        assert self.accounts_of(resolved.targets) == [CALLER]
        assert resolved.dropped_accounts == []

    def test_accounts_past_the_cap_are_dropped_from_the_end_and_reported(self):
        many = [f"{n:012d}" for n in range(1, MAX_ACCOUNTS_PER_RUN + 5)]
        resolved = scope(member_account_ids=many)
        assessed = self.accounts_of(resolved.targets)
        assert len(assessed) == MAX_ACCOUNTS_PER_RUN
        # Reported rather than silent: the runner names these, so a smaller run says it was smaller.
        assert resolved.dropped_accounts == many[MAX_ACCOUNTS_PER_RUN - 4 :]
        assert not set(resolved.dropped_accounts) & set(assessed)

    def test_the_cap_is_configurable(self, monkeypatch):
        many = [f"{n:012d}" for n in range(1, MAX_ACCOUNTS_PER_RUN + 5)]
        monkeypatch.setenv(MAX_ACCOUNTS_PER_RUN_ENV, str(MAX_ACCOUNTS_PER_RUN + 10))
        resolved = scope(member_account_ids=many)
        assert resolved.dropped_accounts == []
        monkeypatch.setenv(MAX_ACCOUNTS_PER_RUN_ENV, "10")
        resolved = scope(member_account_ids=many)
        assert len(self.accounts_of(resolved.targets)) == 10

    @pytest.mark.parametrize("value", ["", "  ", "abc", "0", "-3", "2.5"])
    def test_an_unreadable_cap_falls_back_to_the_default(self, monkeypatch, value):
        # Not to zero or one, either of which would quietly assess a fraction of the organization.
        monkeypatch.setenv(MAX_ACCOUNTS_PER_RUN_ENV, value)
        assert resolve_max_accounts_per_run() == MAX_ACCOUNTS_PER_RUN

    def test_the_default_is_100_when_unset(self, monkeypatch):
        monkeypatch.delenv(MAX_ACCOUNTS_PER_RUN_ENV, raising=False)
        assert resolve_max_accounts_per_run() == MAX_ACCOUNTS_PER_RUN == 100

    def test_the_caller_and_the_designated_accounts_survive_the_cap(self):
        # Insertion order is the cap's rule, and it is chosen for this: losing a member account
        # costs its own local checks, while losing the audit account would cost every audit-typed
        # check in the organization.
        many = [f"{n:012d}" for n in range(1, MAX_ACCOUNTS_PER_RUN + 5)]
        assessed = self.accounts_of(scope(member_account_ids=many).targets)
        assert {CALLER, MGMT, AUDIT, LOG_ARCHIVE} <= set(assessed)


class TestNoRoleInTheManagementAccount:
    """``SRA_AGENT_MANAGEMENT_ROLE=none``: the setup where the run is from the audit account and the
    management account deliberately has no role."""

    def management_passes(self, resolved):
        """Give the management account's passes, in plan order.

        Args:
            resolved: The scope.

        Returns:
            The targets whose account is MGMT.
        """
        return [target for target in resolved.targets if target.account_id == MGMT]

    def test_the_organization_reads_still_run(self):
        # Nothing about this half needs a principal in the management account, which is why the
        # setup can recommend leaving one out.
        ambient, _ = self.management_passes(scope(management_role_absent=True))
        assert ambient.route == ""
        assert ambient.unreachable == ""

    def test_the_rest_is_planned_unreachable_and_routes_nowhere(self):
        # No AssumeRole is attempted into an account the customer said has no role: routing there
        # would spend a refused STS call per read to arrive at the SKIP the plan can give directly.
        _, routed = self.management_passes(scope(management_role_absent=True))
        assert routed.route == ""
        assert routed.unreachable

    def test_the_reason_names_the_setting_and_both_ways_back(self):
        _, routed = self.management_passes(scope(management_role_absent=True))
        assert MANAGEMENT_ROLE_ENV in routed.unreachable
        assert MGMT in routed.unreachable
        assert "deploy SraAgentCustomerRole there" in routed.unreachable
        assert "run the assessment from the management account" in routed.unreachable

    def test_the_split_is_unchanged_so_every_check_is_still_accounted_for(self):
        # The unreachable pass still covers its half: its SKIPs are what keep the management
        # account's recorded findings from being resolved by their absence.
        resolved = scope(management_role_absent=True)
        views = [resolved.for_target(t) for t in self.management_passes(resolved)]
        for check in all_checks():
            if views[0].covers(check.account_type):
                assert sum(view.covers_check(check) for view in views) == 1, check.check_id

    def test_a_run_from_the_management_account_ignores_it(self):
        # Its own pass reads everything with its own credentials, so there is no role to need.
        resolved = scope(caller_id=MGMT, management_role_absent=True)
        assert [t.unreachable for t in resolved.targets if t.account_id == MGMT] == [""]

    def test_without_an_organization_there_is_nothing_to_leave_out(self):
        resolved = scope(management_account_id="", management_role_absent=True)
        assert all(not target.unreachable for target in resolved.targets)

    def test_without_the_setting_nothing_is_unreachable(self):
        assert all(not target.unreachable for target in scope().targets)


class TestReadsAssessedAccount:
    """Whether a pass's calls are signed as the account its verdicts are filed under."""

    def test_only_the_management_accounts_evidence_gated_pass_reads_on_its_behalf(self):
        resolved = scope(member_account_ids=[MEMBER])
        answers = {
            (target.account_id, target.route): resolved.for_target(target).reads_assessed_account
            for target in resolved.targets
        }
        assert answers.pop((MGMT, "")) is False
        assert all(answers.values()), answers


class TestForTarget:
    """One view of the scope per pass."""

    def audit_view(self, resolved=None):
        """Give the scope as the audit account's pass sees it.

        Args:
            resolved: The scope to view, defaulting to a fresh one.

        Returns:
            The view.
        """
        resolved = resolved or scope()
        target = next(t for t in resolved.targets if t.account_id == AUDIT)
        return resolved.for_target(target)

    def test_a_view_answers_for_its_own_account(self):
        assert self.audit_view().assessed_account == AUDIT

    def test_the_credentials_account_is_still_the_caller(self):
        # Both facts are needed at once: caller_id is who we are, assessed_account is who the
        # verdict is about, and collapsing them is how one account's gap got filed under another's.
        view = self.audit_view()
        assert view.caller_id == CALLER
        assert view.assessed_account == AUDIT

    def test_the_original_scope_is_untouched(self):
        resolved = scope()
        self.audit_view(resolved)
        assert resolved.assessed_account == CALLER

    def test_two_views_do_not_affect_each_other(self):
        resolved = scope()
        first = self.audit_view(resolved)
        second = resolved.for_target(resolved.targets[0])
        assert (first.assessed_account, second.assessed_account) == (AUDIT, CALLER)

    def test_the_remediation_context_names_the_account_being_assessed(self):
        # A remediation telling a customer to enable something names the account they have to
        # enable it in, which for a member account's Config recorder is that member account.
        assert self.audit_view().remediation_context()["self.account_id"] == AUDIT

    def test_a_routed_pass_may_run_the_check_its_role_names(self):
        # The gate's answer changes with the pass, not with the credentials: these are the checks
        # no single credential set can assess. Without the pass, the same scope would answer
        # "these credentials are for 111111111111" and skip every one of them.
        resolved = scope()
        assert resolved.gate(ACCOUNT_TYPE_AUDIT) != ""
        assert self.audit_view(resolved).gate(ACCOUNT_TYPE_AUDIT) == ""

    def test_the_role_predicates_answer_for_the_account_being_assessed(self):
        # Read by the predicates themselves, not only by the gate, so a view that gated correctly
        # and answered is_audit_account False would still take the wrong branch inside a check.
        resolved = scope()
        assert resolved.is_audit_account is False
        assert self.audit_view(resolved).is_audit_account is True


class TestCovers:
    """Whose business a check is, which is the question the gate cannot answer."""

    def pass_for(self, resolved, account_id):
        """Give the scope as one account's pass sees it.

        Args:
            resolved: The scope.
            account_id: The account whose pass is wanted.

        Returns:
            The view.
        """
        target = next(t for t in resolved.targets if t.account_id == account_id)
        return resolved.for_target(target)

    def test_a_pass_covers_the_roles_it_plays(self):
        assert self.pass_for(scope(), AUDIT).covers(ACCOUNT_TYPE_AUDIT) is True

    def test_every_pass_covers_the_application_checks(self):
        member = self.pass_for(scope(member_account_ids=[MEMBER]), MEMBER)
        assert member.covers(ACCOUNT_TYPE_APPLICATION) is True

    def test_a_check_another_pass_owns_is_left_to_it(self):
        # Left out entirely rather than skipped. A SKIP is an exemption, and an exemption is about a
        # finding identity that could exist: a management-typed check has no meaning for a member
        # account, so reporting one per account would multiply a run's SKIPs by the size of the
        # organization while saying nothing true.
        member = self.pass_for(scope(member_account_ids=[MEMBER]), MEMBER)
        assert member.covers(ACCOUNT_TYPE_MANAGEMENT) is False

    def test_the_caller_reports_on_a_role_no_pass_in_this_run_plays(self):
        # And this is why the two absences have to be told apart: an audit-typed check that nobody
        # can reach is a gap in the run, and saying so is the whole point of the gate's message.
        resolved = scope(audit_account_id="")
        assert self.pass_for(resolved, CALLER).covers(ACCOUNT_TYPE_AUDIT) is True
        assert "security_tooling_account_id" in resolved.gate(ACCOUNT_TYPE_AUDIT)

    def test_an_account_type_the_registry_grows_is_reported_by_the_caller(self):
        # A fifth account_type nobody plays must not vanish from the run: the caller's pass claims
        # it, and the gate reports it as ungateable rather than evaluating it from anywhere.
        assert self.pass_for(scope(), CALLER).covers("data-plane") is True


class TestOneRegionPerRun:
    """Which run grades the checks recorded against global."""

    # Both read by the caller's own pass when it is the management account.
    GLOBAL = get_check("SRA-ORGANIZATIONS-01")
    REGIONAL = get_check("SRA-CONFIG-01")

    def test_the_home_regions_run_grades_the_global_checks(self):
        home = scope(caller_id=MGMT, regions=[REGION], approved_regions=[REGION, "eu-west-1"])
        assert home.assesses_global is True
        assert home.home_region_gate() == ""
        assert home.covers_check(self.GLOBAL)

    def test_every_other_regions_run_leaves_them_out_and_keeps_its_regional_checks(self):
        # Neither graded nor skipped there: a SKIP would be an exemption for a finding the home
        # Region's run owns, and a verdict would be a second reading of it.
        later = scope(caller_id=MGMT, regions=["eu-west-1"], approved_regions=[REGION, "eu-west-1"])
        assert later.assesses_global is False
        assert not later.covers_check(self.GLOBAL)
        assert later.covers_check(self.REGIONAL)
        assert REGION in later.home_region_gate()
        # The last approved Region: nothing after it, and the home Region is not named again.
        assert later.remaining_regions == []

    def test_each_run_names_only_the_approved_regions_after_its_own(self):
        approved = [REGION, "eu-west-1", "ap-southeast-2"]
        remaining = {
            region: scope(
                caller_id=MGMT, regions=[region], approved_regions=approved
            ).remaining_regions
            for region in approved
        }
        assert remaining == {
            REGION: ["eu-west-1", "ap-southeast-2"],
            "eu-west-1": ["ap-southeast-2"],
            "ap-southeast-2": [],
        }

    def test_following_each_runs_list_from_the_home_region_runs_each_region_once(self):
        # The loop the next action describes: run the first Region the last run named, until a
        # run names none. A list of every other Region would send it back to a Region already run.
        approved = [REGION, "eu-west-1", "ap-southeast-2", "sa-east-1"]
        runs = [REGION]
        while True:
            later = scope(caller_id=MGMT, regions=[runs[-1]], approved_regions=approved)
            if not later.remaining_regions:
                break
            assert later.remaining_regions[0] not in runs
            runs.append(later.remaining_regions[0])
        assert runs == approved

    def test_a_scope_with_no_approved_regions_is_its_own_home(self):
        alone = scope(regions=["eu-west-1"])
        assert alone.approved_regions == ["eu-west-1"]
        assert alone.home_region == "eu-west-1"
        assert alone.assesses_global is True
        assert alone.remaining_regions == []


class TestCoversCheck:
    """Whose business a check is once what its evidence costs is taken into account.

    ``covers`` asks by role. This adds the cost question: a check readable from an
    organization-level source is graded once, from the account holding that source, and grading it
    again in every member account spends one credential set and one evidence pass per account to
    re-derive an answer already in hand. That is the difference between a run reaching 20 accounts
    and 100.

    The exclusion is safe only because ``select_source`` will not return an organization-level
    source until one is routed end to end, and routed includes the pass that attributes the
    administrator's answer to each member account. So it cannot precede the thing that replaces it
    which is what the first test here asserts, since a wrong answer means 18 checks silently
    ungraded.
    """

    def pass_for(self, resolved, account_id):
        """Give the scope as one account's pass sees it.

        Args:
            resolved: The scope.
            account_id: The account whose pass is wanted.

        Returns:
            The view.
        """
        target = next(t for t in resolved.targets if t.account_id == account_id)
        return resolved.for_target(target)

    def member_pass(self):
        """Give the pass over a member account the organization designates for nothing.

        Returns:
            The view.
        """
        return self.pass_for(scope(member_account_ids=[MEMBER]), MEMBER)

    @pytest.mark.parametrize("check", [pytest.param(c, id=c.check_id) for c in all_checks()])
    def test_only_a_member_only_pass_ever_answers_differently_from_covers(self, check):
        # The narrower half of the rule, and the half that has to keep holding now that the first
        # organization-level sources are routed: a designated account's pass is where an
        # organization-level read happens and the caller's pass reports on roles nobody plays, so
        # neither may drop a check. Only a member-account pass declines one, and only because
        # something else now grades it centrally.
        #
        # Asked per account rather than per pass: the management account's two passes split its
        # checks between them, so neither alone grades all of them, and together they must.
        resolved = scope(member_account_ids=[MEMBER])
        for target in resolved.targets:
            view = resolved.for_target(target)
            if target.account_id == MEMBER and not target.is_caller:
                continue
            assert resolved.account_grades(target.account_id, check) == view.covers(
                check.account_type
            ), target.account_id

    def test_a_member_pass_grades_exactly_the_checks_nothing_else_can(self):
        # What routing by source buys. Pinned by name rather than recomputed from covers() and
        # select_source(), which is what covers_check is implemented as: both sides would move
        # together, so no routing change could fail it. The six account-local checks, all of them
        # application-typed and what the per-account fan-out is still capped for, plus
        # SRA-GUARDDUTY-01, which is routed to the delegated administrator and graded in each
        # account as well, because the administrator cannot see a detector in an account it does not
        # manage.
        member = self.member_pass()
        graded = {check.check_id for check in all_checks() if member.covers_check(check)}
        assert graded == {
            "SRA-CONFIG-01",
            "SRA-CONFIG-02",
            "SRA-CONFIG-03",
            "SRA-CONFIG-06",
            "SRA-GUARDDUTY-01",
            "SRA-GUARDDUTY-02",
            "SRA-SECURITYHUB-01",
            "SRA-CONFIG-10",
            "SRA-SECURITYHUB-12",
            "SRA-SECURITYHUB-14",
        }

    def test_a_member_pass_still_grades_its_own_local_checks(self):
        # The 20 application-typed checks are why the per-account pass exists. CONFIG-06 is the one
        # no organization-level API answers at all, so it stays here whatever else lands.
        member = self.member_pass()
        assert member.covers_check(get_check("SRA-CONFIG-06")) is True
        assert member.covers_check(get_check("SRA-GUARDDUTY-02")) is True

    def test_a_member_pass_does_not_grade_a_check_readable_organization_wide(self, monkeypatch):
        # What routing SRA-CONFIG-01's Config aggregator source would change, simulated by
        # emptying UNROUTED_EVIDENCE_SOURCES (the source is listed there today; see _sources.py).
        # Nothing else changes: the check is still application-typed and the member pass still
        # plays that role, so ``covers`` says yes and this says no.
        member = self.member_pass()
        check = get_check("SRA-CONFIG-01")
        assert member.covers(check.account_type) is True
        assert member.covers_check(check) is True
        monkeypatch.setattr("sra_agent_core.assess._sources.UNROUTED_EVIDENCE_SOURCES", {})
        assert member.covers_check(check) is False

    def test_a_designated_account_keeps_grading_its_own_application_checks(self, monkeypatch):
        # The audit account is where the organization-level read happens, so excluding the check
        # there would leave it graded from nowhere. Its pass is not one of the passes whose number
        # grows with the organization, so its cost is not what an evidence source decides.
        monkeypatch.setattr("sra_agent_core.assess._sources.UNROUTED_EVIDENCE_SOURCES", {})
        audit = self.pass_for(scope(member_account_ids=[MEMBER]), AUDIT)
        assert audit.covers_check(get_check("SRA-CONFIG-01")) is True

    def test_the_caller_keeps_grading_its_own_application_checks(self, monkeypatch):
        # A single-account run is the case that must stay byte-identical: the caller reaches its own
        # evidence with no role deployed anywhere, so there is no cheaper source than the one it is
        # already using.
        monkeypatch.setattr("sra_agent_core.assess._sources.UNROUTED_EVIDENCE_SOURCES", {})
        caller = self.pass_for(scope(member_account_ids=[MEMBER]), CALLER)
        assert caller.covers_check(get_check("SRA-CONFIG-01")) is True

    def test_a_check_no_pass_claims_by_role_is_still_the_callers(self, monkeypatch):
        # covers_check must not lose the clause that keeps an unreachable role visible: an
        # audit-typed check in a run with no audit account is a gap in the run, and the caller's
        # pass is what reports it.
        monkeypatch.setattr("sra_agent_core.assess._sources.UNROUTED_EVIDENCE_SOURCES", {})
        resolved = scope(audit_account_id="")
        caller = self.pass_for(resolved, CALLER)
        assert caller.covers_check(get_check("SRA-SECURITYHUB-02")) is True


class TestOrganizationLookupFailuresAreSanitized:
    """The unresolved reason is the sanitized message; the AWS message is logged."""

    def test_the_management_account(self, monkeypatch, caplog):
        caplog.set_level(logging.INFO, logger=SCOPE_MODULE)
        operation = "organizations.describe_organization"
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization", lambda region: safe_call_error(operation)
        )

        assert _resolve_management_account(REGION) == ("", sanitized(operation))
        assert LEAKED_ARN in caplog.text

    def test_the_member_accounts(self, monkeypatch, caplog):
        operation = "organizations.list_accounts"
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.list_organization_accounts",
            lambda region, max_accounts=None: safe_call_error(operation),
        )

        assert _resolve_member_accounts(REGION) == ([], sanitized(operation))
        assert LEAKED_ARN in caplog.text


class TestMemberAccounts:
    """Listing the accounts the local checks fan out over."""

    @pytest.fixture
    def listed(self, monkeypatch):
        """Stub organizations:ListAccounts with a settable response.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            A one-argument function setting the response the stub returns.
        """

        def respond(response):
            """Install one response.

            Args:
                response: The ToolResponse to return.
            """
            monkeypatch.setattr(
                f"{SCOPE_MODULE}.list_organization_accounts",
                lambda region, max_accounts=None: response,
            )

        return respond

    def test_the_active_accounts_are_returned_in_the_order_aws_listed_them(self, listed):
        listed(
            {
                "status": "success",
                "data": {
                    "accounts": [
                        {"account_id": MEMBER, "status": "ACTIVE"},
                        {"account_id": OTHER_MEMBER, "status": "ACTIVE"},
                    ]
                },
            }
        )
        assert _resolve_member_accounts(REGION) == ([MEMBER, OTHER_MEMBER], "")

    @pytest.mark.parametrize("status", ["SUSPENDED", "PENDING_CLOSURE"])
    def test_an_account_on_its_way_out_of_the_organization_is_left_out(self, listed, status):
        # A pass spent on a closing account records gaps in something that is leaving, and its
        # credentials may already refuse the role.
        listed(
            {
                "status": "success",
                "data": {"accounts": [{"account_id": MEMBER, "status": status}]},
            }
        )
        # No reason alongside it: the listing succeeded, so this is a smaller organization and not
        # a degraded run.
        assert _resolve_member_accounts(REGION) == ([], "")

    def test_a_duplicate_or_malformed_id_is_dropped(self, listed):
        listed(
            {
                "status": "success",
                "data": {
                    "accounts": [
                        {"account_id": MEMBER, "status": "ACTIVE"},
                        {"account_id": MEMBER, "status": "ACTIVE"},
                        {"account_id": "the audit account", "status": "ACTIVE"},
                        "not an account at all",
                    ]
                },
            }
        )
        assert _resolve_member_accounts(REGION) == ([MEMBER], "")

    def test_a_failed_listing_costs_the_fan_out_and_not_the_run(self, listed, caplog):
        # A member account that cannot call organizations:ListAccounts still assesses itself and
        # whichever designated accounts context.json named. Warning rather than info: this is only
        # reached once an organization is known to exist, so a failure here means the run is about
        # to assess fewer accounts than the customer has.
        caplog.set_level(logging.WARNING, logger=SCOPE_MODULE)
        listed({"status": "error", "error_type": "access_denied", "message": "AccessDenied"})
        assert _resolve_member_accounts(REGION) == ([], "AccessDenied")
        assert any("Cannot list the organization" in r.getMessage() for r in caplog.records)

    def test_a_failed_listing_without_a_message_still_carries_a_reason(self, listed):
        # The reason is what the report shows, so an error response that names nothing must not
        # degrade into the standalone account's empty reason.
        listed({"status": "error", "error_type": "throttling"})
        assert _resolve_member_accounts(REGION) == ([], "organizations:ListAccounts failed")


class TestResolveScope:
    """Building the scope from AWS and context.json."""

    @pytest.fixture(autouse=True)
    def identity(self, monkeypatch):
        """Resolve the caller as CALLER named "App", and the org's management account as MGMT.

        The account listing is stubbed along with the rest: it is attempted for any caller whose
        organization resolved, so leaving it out would put a live organizations:ListAccounts call
        in the middle of every scope test.
        """
        monkeypatch.setattr(f"{SCOPE_MODULE}.caller_account_id", lambda region: (CALLER, None))
        monkeypatch.setattr(f"{SCOPE_MODULE}.account_names", lambda region: {CALLER: "App"})
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization",
            lambda region: {"status": "success", "data": {"master_account_id": MGMT}},
        )
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.list_organization_accounts",
            lambda region, max_accounts=None: {
                "status": "success",
                "data": {
                    "accounts": [
                        {"account_id": CALLER, "status": "ACTIVE"},
                        {"account_id": MEMBER, "status": "ACTIVE"},
                    ]
                },
            },
        )

    def test_the_management_role_setting_is_read_from_the_environment(self, monkeypatch, tmp_path):
        monkeypatch.setenv(MANAGEMENT_ROLE_ENV, "None")
        resolved, _ = resolve_scope(REGION, str(tmp_path))
        assert resolved.management_role_absent is True
        assert [t.unreachable != "" for t in resolved.targets if t.account_id == MGMT] == [
            False,
            True,
        ]

    def test_without_the_setting_the_management_account_is_routed_to(self, monkeypatch, tmp_path):
        monkeypatch.delenv(MANAGEMENT_ROLE_ENV, raising=False)
        resolved, _ = resolve_scope(REGION, str(tmp_path))
        assert resolved.management_role_absent is False
        assert [t.route for t in resolved.targets if t.account_id == MGMT] == ["", MGMT]

    def test_an_unrecognised_setting_is_ignored_rather_than_guessed_at(
        self, monkeypatch, tmp_path, caplog
    ):
        # A typo must not quietly drop the management account from the run. Ignored, the run tries
        # the role, and a refusal names the setting.
        monkeypatch.setenv(MANAGEMENT_ROLE_ENV, "off")
        with caplog.at_level(logging.WARNING):
            resolved, _ = resolve_scope(REGION, str(tmp_path))
        assert resolved.management_role_absent is False
        assert MANAGEMENT_ROLE_ENV in caplog.text

    def test_an_unresolvable_caller_is_the_only_fatal_lookup(self, monkeypatch, tmp_path):
        error = {"status": "error", "error_type": "access_denied", "message": "no sts"}
        monkeypatch.setattr(f"{SCOPE_MODULE}.caller_account_id", lambda region: ("", error))
        resolved, returned = resolve_scope(REGION, str(tmp_path))
        assert resolved is None
        assert returned == error

    def test_the_caller_name_comes_from_the_organization(self, tmp_path):
        resolved, error = resolve_scope(REGION, str(tmp_path))
        assert error is None
        assert resolved.caller_id == CALLER
        assert resolved.caller_name == "App"

    def test_a_failed_organization_lookup_carries_its_reason_rather_than_failing(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization",
            lambda region: {"status": "error", "message": "AWSOrganizationsNotInUseException"},
        )
        resolved, error = resolve_scope(REGION, str(tmp_path))
        assert error is None
        assert resolved.management_account_id == ""
        assert "NotInUse" in resolved.management_unresolved

    def test_an_organization_with_no_master_account_id_is_unresolved(self, monkeypatch, tmp_path):
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization",
            lambda region: {"status": "success", "data": {}},
        )
        resolved, _ = resolve_scope(REGION, str(tmp_path))
        assert resolved.management_account_id == ""
        assert "MasterAccountId" in resolved.management_unresolved

    def test_a_failed_listing_carries_its_reason_onto_the_scope(self, monkeypatch, tmp_path):
        # The plan is the same one a standalone account gets, so the reason is the only thing that
        # tells the report it assessed fewer accounts than the organization has.
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.list_organization_accounts",
            lambda region, max_accounts=None: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        resolved, error = resolve_scope(REGION, str(tmp_path))
        assert error is None
        assert resolved.member_account_ids == []
        assert resolved.members_unresolved == "AccessDenied"

    def test_a_standalone_account_has_no_unresolved_reason_to_report(self, monkeypatch, tmp_path):
        # Nothing to enumerate is not a degraded run, so the empty member list must not report
        # itself as a lost fan-out -- and no ListAccounts call is spent finding that out.
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization",
            lambda region: {"status": "error", "message": "AWSOrganizationsNotInUseException"},
        )

        def unexpected(region, max_accounts=None):
            raise AssertionError("organizations:ListAccounts called without an organization")

        monkeypatch.setattr(f"{SCOPE_MODULE}.list_organization_accounts", unexpected)
        resolved, _ = resolve_scope(REGION, str(tmp_path))
        assert resolved.member_account_ids == []
        assert resolved.members_unresolved == ""

    def test_the_designated_accounts_are_read_from_context_json(self, sra_dir):
        working = write_context(
            sra_dir,
            organization={
                "security_tooling_account_id": AUDIT,
                "log_archive_account_id": LOG_ARCHIVE,
            },
        )
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_id == AUDIT
        assert resolved.log_archive_account_id == LOG_ARCHIVE

    def test_an_audit_account_recorded_as_proposed_is_still_routed_to(self, sra_dir):
        # The id stays in play deliberately. What an unconfirmed designation makes unusable is the
        # *comparison* the four delegation checks make, not the account: blanking it would drop the
        # audit account from the plan and skip every audit-typed check in the organization, which is
        # eighteen rows lost to a provenance question about four.
        working = write_context(
            sra_dir,
            organization={
                "security_tooling_account_id": AUDIT,
                "security_tooling_account_source": "proposed",
            },
        )
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_id == AUDIT
        # Planned, and planned *as the audit account*, so the eighteen audit-typed checks still run
        # there. Only the four that compare a delegated administrator against it are affected.
        audit_target = next(t for t in resolved.targets if t.account_id == AUDIT)
        assert ACCOUNT_TYPE_AUDIT in audit_target.roles
        # And the reason those four will report is on the scope, phrased for the customer.
        assert "security_tooling_account_source" in resolved.audit_account_unconfirmed

    def test_the_unconfirmed_reason_names_every_registration_a_proposal_reads(self, sra_dir):
        # The file records that the value was proposed, not which registrations it came from, so
        # the reason names every one the derivation reads. Naming only GuardDuty and Security Hub
        # would tell a customer whose proposal came from Config something untrue about it.
        working = write_context(
            sra_dir,
            organization={
                "security_tooling_account_id": AUDIT,
                "security_tooling_account_source": "proposed",
            },
        )
        resolved, _ = resolve_scope(REGION, working)
        assert (
            "derived from the organization's delegated-administrator registrations "
            "(GuardDuty, Security Hub, Config, CloudTrail)"
        ) in resolved.audit_account_unconfirmed
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            resolved.require_audit_account("nothing to compare Config's administrator against")

    def test_an_audit_account_the_customer_confirmed_is_compared_against(self, sra_dir):
        working = write_context(
            sra_dir,
            organization={
                "security_tooling_account_id": AUDIT,
                "security_tooling_account_source": "customer",
            },
        )
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_unconfirmed == ""
        # The one method all four comparison checks ask for the account through, so once confirmed
        # each of them is graded, whichever registration the proposal was first derived from.
        assert resolved.require_audit_account("nothing to compare against") == AUDIT

    def test_an_audit_account_with_no_recorded_source_is_read_as_the_customers(self, sra_dir):
        # Every value written before provenance was recorded was an answer. Reading a project's
        # history as unattested would skip four checks for customers who did nothing wrong.
        working = write_context(sra_dir, organization={"security_tooling_account_id": AUDIT})
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_unconfirmed == ""

    def test_context_json_is_read_once_for_every_fact_taken_from_it(self, sra_dir, monkeypatch):
        # Two reads of one file in a run can disagree if the interview writes between them, and a
        # scope with the accounts from one read and the regions from the other describes no
        # environment that ever existed.
        reads = []
        real = read_context_json

        def counted(sra_path):
            reads.append(sra_path)
            return real(sra_path)

        monkeypatch.setattr(f"{SCOPE_MODULE}.read_context_json", counted)
        working = write_context(
            sra_dir,
            organization={"security_tooling_account_id": AUDIT},
            interview_answers={"approved_regions": ["us-west-2"]},
        )
        resolved, _ = resolve_scope("", working)
        assert resolved.audit_account_id == AUDIT
        assert resolved.regions == ["us-west-2"]
        assert len(reads) == 1

    def test_a_missing_context_file_costs_only_the_checks_that_needed_it(self, tmp_path):
        # Not fatal: the application-account checks do not need these ids and would be lost
        # with them.
        resolved, error = resolve_scope(REGION, str(tmp_path))
        assert error is None
        assert resolved.audit_account_id == ""
        assert resolved.regions == [REGION]

    def test_a_malformed_context_file_is_survived(self, sra_dir):
        (sra_dir / "context.json").write_text("{not json")
        resolved, error = resolve_scope(REGION, str(sra_dir.parent))
        assert error is None
        assert resolved.audit_account_id == ""

    def test_a_non_object_organization_section_is_survived(self, sra_dir):
        working = write_context(sra_dir, organization="the management account")
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_id == ""

    def test_an_account_id_that_is_not_one_is_ignored_rather_than_gated_on(self, sra_dir, caplog):
        # Gating on a malformed id would never match a real caller and would skip every audit
        # check with a reason blaming an account that does not exist.
        working = write_context(sra_dir, organization={"security_tooling_account_id": "audit"})
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.audit_account_id == ""
        assert any("not a 12-digit account id" in r.getMessage() for r in caplog.records)

    def test_no_region_assesses_the_first_approved_region_alone(self, sra_dir):
        # One Region per run: the first approved one is the home Region, where the
        # organization-wide checks are assessed, and the rest are named for a run each.
        working = write_context(
            sra_dir, interview_answers={"approved_regions": ["us-west-2", "eu-west-1"]}
        )
        resolved, error = resolve_scope("", working)
        assert error is None
        assert resolved.regions == ["us-west-2"]
        assert resolved.approved_regions == ["us-west-2", "eu-west-1"]
        assert resolved.remaining_regions == ["eu-west-1"]
        assert resolved.home_region == "us-west-2"
        assert resolved.assesses_global is True

    def test_an_approved_region_asked_for_is_assessed_alone(self, sra_dir):
        working = write_context(
            sra_dir, interview_answers={"approved_regions": ["us-west-2", "eu-west-1"]}
        )
        resolved, error = resolve_scope("eu-west-1", working)
        assert error is None
        assert resolved.regions == ["eu-west-1"]
        # The last approved Region, so no Region after it; the home Region's run covered the first.
        assert resolved.remaining_regions == []
        # Not the home Region's run, so it grades no organization-wide check.
        assert resolved.home_region == "us-west-2"
        assert resolved.assesses_global is False

    def test_the_region_asked_for_is_matched_whatever_its_case(self, sra_dir):
        working = write_context(
            sra_dir, interview_answers={"approved_regions": ["us-west-2", "eu-west-1"]}
        )
        resolved, error = resolve_scope(" EU-West-1 ", working)
        assert error is None
        assert resolved.regions == ["eu-west-1"]

    def test_a_region_context_json_does_not_approve_is_refused_before_any_call(
        self, sra_dir, monkeypatch
    ):
        # Not assessed instead of the approved ones, and not assessed alongside them: the
        # customer agreed to have these Regions read and no other.
        def no_aws(region):
            raise AssertionError("no AWS call may be made for a refused Region")

        monkeypatch.setattr(f"{SCOPE_MODULE}.caller_account_id", no_aws)
        working = write_context(
            sra_dir, interview_answers={"approved_regions": ["us-west-2", "eu-west-1"]}
        )
        resolved, error = resolve_scope(REGION, working)
        assert resolved is None
        assert error["error_type"] == "validation"
        assert "\x02us-west-2\x03, \x02eu-west-1\x03" in error["message"]
        assert "leave region empty to assess the first, \x02us-west-2\x03" in error["message"]

    def test_approved_regions_are_lowercased_and_deduplicated_in_order(self, sra_dir):
        working = write_context(
            sra_dir,
            interview_answers={"approved_regions": ["US-WEST-2", "us-west-2", "eu-west-1"]},
        )
        resolved, _ = resolve_scope("", working)
        assert resolved.approved_regions == ["us-west-2", "eu-west-1"]

    def test_a_malformed_approved_region_is_dropped_with_a_warning(self, sra_dir, caplog):
        working = write_context(
            sra_dir, interview_answers={"approved_regions": ["us-west-2", "not-a-region"]}
        )
        resolved, _ = resolve_scope("", working)
        assert resolved.approved_regions == ["us-west-2"]
        assert any("not an AWS region code" in r.getMessage() for r in caplog.records)

    def test_with_no_approved_regions_the_argument_is_assessed(self, tmp_path):
        resolved, error = resolve_scope(REGION, str(tmp_path))
        assert error is None
        assert resolved.regions == [REGION]
        assert resolved.approved_regions == [REGION]
        assert resolved.remaining_regions == []
        assert resolved.assesses_global is True

    def test_with_no_approved_regions_and_no_argument_aws_region_is_assessed(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
        resolved, error = resolve_scope("", str(tmp_path))
        assert error is None
        assert resolved.regions == ["ap-southeast-2"]

    def test_with_no_region_from_anywhere_the_run_is_refused(self, tmp_path, monkeypatch):
        monkeypatch.delenv("AWS_REGION", raising=False)
        resolved, error = resolve_scope("", str(tmp_path))
        assert resolved is None
        assert error["error_type"] == "validation"
        assert "region is required" in error["message"]

    def test_an_empty_approved_regions_list_falls_back_to_the_argument(self, sra_dir):
        working = write_context(sra_dir, interview_answers={"approved_regions": []})
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.regions == [REGION]

    def test_a_non_list_approved_regions_value_falls_back_to_the_argument(self, sra_dir):
        working = write_context(sra_dir, interview_answers={"approved_regions": "us-west-2"})
        resolved, _ = resolve_scope(REGION, working)
        assert resolved.regions == [REGION]

    def test_regions_past_the_cap_are_dropped_and_reported(self, sra_dir, caplog):
        many = [f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 4)]
        working = write_context(sra_dir, interview_answers={"approved_regions": many})
        resolved, _ = resolve_scope("", working)
        assert resolved.approved_regions == many[:MAX_APPROVED_REGIONS]
        assert resolved.regions == [many[0]]
        # Reported, not silent: the run says which regions it did not assess.
        assert resolved.dropped_regions == many[MAX_APPROVED_REGIONS:]
        assert any("approved regions" in r.getMessage() for r in caplog.records)

    def test_a_region_past_the_cap_is_refused_with_the_cap_named(self, sra_dir):
        many = [f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 4)]
        working = write_context(sra_dir, interview_answers={"approved_regions": many})
        resolved, error = resolve_scope(many[-1], working)
        assert resolved is None
        assert f"past the first {MAX_APPROVED_REGIONS} approved Regions" in error["message"]


# Each designated account and the scope-side names this module reads it through: the _Designated
# fields, the scope argument, the gate's account_type and the requiring method. The keys and the
# reasons come from the descriptor.
class Account(NamedTuple):
    account: DesignatedAccount
    id_field: str
    outcome_field: str
    scope_field: str
    account_type: str
    require: str

    @property
    def key(self) -> str:
        return self.account.id_key

    @property
    def absent_key(self) -> str:
        return self.account.absent_key

    @property
    def absent(self) -> str:
        return unnamed_account_reason(self.account, DESIGNATION_ABSENT)

    @property
    def declined(self) -> str:
        return unnamed_account_reason(self.account, DESIGNATION_DECLINED)


DESIGNATED = (
    pytest.param(
        Account(
            AUDIT_ACCOUNT,
            "audit_account_id",
            "audit_outcome",
            "audit_account_outcome",
            ACCOUNT_TYPE_AUDIT,
            "require_audit_account",
        ),
        id="audit",
    ),
    pytest.param(
        Account(
            LOG_ARCHIVE_ACCOUNT,
            "log_archive_account_id",
            "log_archive_outcome",
            "log_archive_account_outcome",
            ACCOUNT_TYPE_LOG_ARCHIVE,
            "require_log_archive_account",
        ),
        id="log_archive",
    ),
)


class TestDesignationOutcomes:
    """What context.json says about each designated account: an id, none, won't say, or nothing."""

    @staticmethod
    def read(organization):
        return _designated_accounts({"organization": organization})

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_an_id_is_recorded(self, acct):
        designated = self.read({acct.key: AUDIT})
        assert getattr(designated, acct.id_field) == AUDIT
        assert getattr(designated, acct.outcome_field) == DESIGNATION_RECORDED

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_a_null_id_with_the_absent_key_is_absent(self, acct):
        designated = self.read({acct.key: None, acct.absent_key: True})
        assert getattr(designated, acct.id_field) == ""
        assert getattr(designated, acct.outcome_field) == DESIGNATION_ABSENT

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_a_legacy_bare_null_is_declined(self, acct):
        # Every null written before the absent key existed: never read as absent, so no finding is
        # invented from an answer that could have meant either.
        assert getattr(self.read({acct.key: None}), acct.outcome_field) == DESIGNATION_DECLINED

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_a_missing_key_is_not_recorded(self, acct):
        assert getattr(self.read({}), acct.outcome_field) == DESIGNATION_NOT_RECORDED

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_a_malformed_id_is_not_recorded(self, acct):
        outcome = getattr(self.read({acct.key: "not-an-id"}), acct.outcome_field)
        assert outcome == DESIGNATION_NOT_RECORDED

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_only_a_boolean_true_absent_key_is_absent(self, acct):
        outcome = getattr(self.read({acct.key: None, acct.absent_key: "true"}), acct.outcome_field)
        assert outcome == DESIGNATION_DECLINED

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_an_id_beside_the_absent_key_is_recorded(self, acct, caplog):
        designated = self.read({acct.key: AUDIT, acct.absent_key: True})
        assert getattr(designated, acct.outcome_field) == DESIGNATION_RECORDED
        assert any(acct.absent_key in record.getMessage() for record in caplog.records)

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_resolve_scope_carries_the_outcome(self, acct, sra_dir, monkeypatch):
        monkeypatch.setattr(f"{SCOPE_MODULE}.caller_account_id", lambda region: (CALLER, None))
        monkeypatch.setattr(f"{SCOPE_MODULE}.account_names", lambda region: {CALLER: "App"})
        monkeypatch.setattr(
            f"{SCOPE_MODULE}.describe_organization",
            lambda region: {"status": "error", "message": "AWSOrganizationsNotInUseException"},
        )
        working = write_context(sra_dir, organization={acct.key: None, acct.absent_key: True})
        resolved, _ = resolve_scope(REGION, working)
        assert getattr(resolved, acct.scope_field) == DESIGNATION_ABSENT


class TestDesignationFields:
    """Which of the scope's fields hold each designated account's id and outcome."""

    def test_each_account_reads_its_own_id_and_outcome(self):
        both = scope(
            audit_account_outcome=DESIGNATION_ABSENT,
            log_archive_account_outcome=DESIGNATION_DECLINED,
        )
        assert both._designation(AUDIT_ACCOUNT) == (AUDIT, DESIGNATION_ABSENT)
        assert both._designation(LOG_ARCHIVE_ACCOUNT) == (LOG_ARCHIVE, DESIGNATION_DECLINED)

    @pytest.mark.parametrize("account", DESIGNATED_ACCOUNTS, ids=lambda a: a.id_key)
    def test_every_designated_account_has_scope_fields(self, account):
        # Fails for an account added to DESIGNATED_ACCOUNTS without fields in AssessmentScope.
        assert scope().account_absent(account) is False

    def test_an_account_without_scope_fields_raises(self):
        other = DesignatedAccount(
            id_key="network_account_id",
            absent_key="network_account_absent",
            role="network",
            placement_check_id="SRA-ORGANIZATIONS-99",
        )
        with pytest.raises(ValueError, match="no id or outcome for the network account"):
            scope().account_absent(other)


class TestUnnamedAccountReasons:
    """The SKIP a check needing a designated account gives for each of the four outcomes."""

    PURPOSE = "nothing to compare against"

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_absent_raises_the_shared_absent_reason(self, acct):
        unnamed = scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_ABSENT})
        with pytest.raises(Unassessable) as raised:
            getattr(unnamed, acct.require)(self.PURPOSE)
        assert str(raised.value) == acct.absent

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_the_absent_reason_points_at_the_placement_finding(self, acct):
        assert acct.absent.endswith(
            f"{acct.account.placement_check_id} reports the missing account as a finding"
        )
        assert "save_sra_context" not in acct.absent

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_declined_raises_the_shared_declined_reason(self, acct):
        unnamed = scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_DECLINED})
        with pytest.raises(Unassessable) as raised:
            getattr(unnamed, acct.require)(self.PURPOSE)
        assert str(raised.value) == acct.declined
        assert "chose not to identify" in acct.declined

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_not_recorded_keeps_the_record_it_first_reason(self, acct):
        unnamed = scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_NOT_RECORDED})
        with pytest.raises(Unassessable) as raised:
            getattr(unnamed, acct.require)(self.PURPOSE)
        assert "save_sra_context" in str(raised.value)
        assert acct.key in str(raised.value)
        assert self.PURPOSE in str(raised.value)

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_a_recorded_id_wins_over_an_outcome(self, acct):
        recorded = scope(**{acct.scope_field: DESIGNATION_ABSENT})
        assert getattr(recorded, acct.require)(self.PURPOSE) == getattr(recorded, acct.id_field)

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_the_gate_gives_the_absent_reason(self, acct):
        unnamed = scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_ABSENT})
        assert unnamed.gate(acct.account_type) == acct.absent

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_the_gate_gives_the_declined_reason(self, acct):
        unnamed = scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_DECLINED})
        assert unnamed.gate(acct.account_type) == acct.declined

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_the_gate_keeps_the_record_it_first_reason_when_nothing_was_said(self, acct):
        reason = scope(**{acct.id_field: ""}).gate(acct.account_type)
        assert acct.key in reason
        assert "save_sra_context" in reason

    @pytest.mark.parametrize("acct", DESIGNATED)
    def test_absent_needs_both_no_id_and_the_absent_outcome(self, acct):
        prop = acct.id_field.replace("_id", "_absent")
        assert getattr(scope(**{acct.id_field: "", acct.scope_field: DESIGNATION_ABSENT}), prop)
        assert not getattr(scope(**{acct.scope_field: DESIGNATION_ABSENT}), prop)
        assert not getattr(scope(**{acct.id_field: ""}), prop)
