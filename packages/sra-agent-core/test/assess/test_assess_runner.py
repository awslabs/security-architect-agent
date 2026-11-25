# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._runner the join between evaluating and writing.

Almost everything here is about one hazard. ``record_findings`` resolves every open finding inside
the scope it is told was assessed and which the batch does not re-report, so a check missing from
the batch is read as fixed. The runner's job is to make sure nothing is missing for the wrong
reason: a SKIP travels as ``unassessed``, a filtered-out service is declared unassessed, a service
that broke is declared unassessed, and a run that selected nothing writes nothing at all.

The write is stubbed rather than exercised, test_findings.py owns the writer, so these tests
assert on the *calls*: how many, what scope each declares, and which verdicts each carries.
"""

import importlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from conftest import LEAKED_ARN, safe_call_error, sanitized

import sra_agent_core.assess._runner as runner_module
from sra_agent_core.assess._engine import run_service
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._plan import MAX_ACCOUNTS_PER_RUN
from sra_agent_core.assess._role_rollout import RoleDeploymentRead
from sra_agent_core.assess._runner import (
    SERVICE_MODULES,
    AssessmentReport,
    ServiceModule,
    _evaluate,
    _normalize,
    _one_row_per_account,
    _select_services,
    run_assessment,
)
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import (
    VERDICT_FAIL,
    PredicateEntry,
    Unassessable,
    failed,
    passed,
    skipped,
)
from sra_agent_core.assess._writing import (
    _group_for_writing,
    _unclaimed_by_own_pass,
    _write_batches,
    record,
)
from sra_agent_core.checks import all_checks, checks_for_service, get_check
from sra_agent_core.helpers import ErrorType, safe_call, validation_error
from sra_agent_core.helpers.call_deadline import deadline_passed
from sra_agent_core.helpers.credentials import (
    AssumeRoleFailed,
    AssumeRoleRefused,
    current_target_account,
    target_account,
)
from sra_agent_core.helpers.role_deployment import MANAGEMENT_ROLE_ENV
from sra_agent_core.tools._context_io import AUDIT_ACCOUNT, DESIGNATION_ABSENT, LOG_ARCHIVE_ACCOUNT
from sra_agent_core.tools.findings import REGION_GLOBAL

RUNNER_MODULE = "sra_agent_core.assess._runner"
# Where the Organizations gatherers and fetch_delegated_admins find their tools.
ORGANIZATIONS_EVIDENCE_MODULE = "sra_agent_core.assess._organizations._evidence"
DELEGATION_MODULE = "sra_agent_core.assess._delegation"
# The write path is its own module, so its collaborators are patched there.
WRITING_MODULE = "sra_agent_core.assess._writing"
CLIENT_MODULE = "sra_agent_core.helpers.client"
SAFE_CALL_MODULE = "sra_agent_core.helpers.safe_call"

CALLER = "111111111111"
MGMT = "222222222222"
MEMBER = "555555555555"
# An account the run only ever reads *about*, never assumes a role in, for the attribution and
# write-path tests. Distinct from MEMBER, which is a member account the plan gives its own pass.
MEMBER_ACCOUNT = "444444444444"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"

APP_REGIONAL = "SRA-CONFIG-01"
MGMT_GLOBAL = "SRA-CONFIG-07"
ORG_GLOBAL = "SRA-ORGANIZATIONS-01"
# A management check that reads the management account's own configuration, so it is in the routed
# half. SRA-CONFIG-07 is not: it reads Organizations and so sits in the evidence-gated half.
MGMT_ROUTED = "SRA-CLOUDTRAIL-01"

CONFIG_CHECKS = len(checks_for_service("Config"))


def scope(**overrides):
    """Build a scope whose caller holds every SRA role unless overridden.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": CALLER,
        "caller_name": "Mgmt",
        "regions": [REGION],
        "management_account_id": CALLER,
        "audit_account_id": CALLER,
        "log_archive_account_id": CALLER,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def written(recorded=0, updated=0, resolved=0, unassessed=0, **extra):
    """Build a successful record_findings response.

    Args:
        recorded: New findings written.
        updated: Existing findings refreshed.
        resolved: Findings marked resolved.
        unassessed: Identities exempted from resolution.
        **extra: Further data fields, e.g. rejected.

    Returns:
        The ToolResponse.
    """
    data = {
        "recorded": recorded,
        "updated": updated,
        "resolved": resolved,
        "unassessed": unassessed,
        "path": "/tmp/.sra/findings.json",
        "total": recorded + updated,
    }
    data.update(extra)
    return {"status": "success", "data": data}


def _passes(check_id):
    """Build a predicate that passes one check, reporting the region its registry entry expects.

    Args:
        check_id: The check to pass.

    Returns:
        The predicate. It reports the region it was handed for a regional check and REGION_GLOBAL
        for a global one, because the engine turns the other spelling into a SKIP -- which would
        make a test asserting that a check was graded pass for the wrong reason.
    """
    regional = get_check(check_id).is_regional
    return lambda evidence: passed(check_id, evidence if regional else REGION_GLOBAL, "fine")


class TestNormalize:
    """Matching a caller's spelling against the registry's."""

    @pytest.mark.parametrize(
        "spelling", ["SecurityHub", "security hub", "security_hub", "SECURITY-HUB", "securityhub"]
    )
    def test_every_reasonable_spelling_names_the_same_service(self, spelling):
        assert _normalize(spelling) == _normalize("SecurityHub")

    def test_two_different_services_do_not_collide(self):
        assert _normalize("Config") != _normalize("CloudTrail")


class TestSelectServices:
    """Which services a run assesses."""

    def test_no_filter_selects_every_service(self):
        modules, errors = _select_services(None)
        assert modules == SERVICE_MODULES
        assert errors == []

    def test_an_empty_list_selects_every_service(self):
        # An empty list is "no restriction", the same as None: a caller passing [] wants the
        # default run, not a run that writes nothing.
        assert _select_services([])[0] == SERVICE_MODULES

    def test_a_named_service_is_selected_by_a_loose_spelling(self):
        modules, errors = _select_services(["security hub"])
        assert [m.service for m in modules] == ["SecurityHub"]
        assert errors == []

    def test_an_unknown_service_is_reported_and_the_known_ones_still_run(self):
        # Dropping four good names over one typo would be worse than reporting the typo.
        modules, errors = _select_services(["config", "inspector"])
        assert [m.service for m in modules] == ["Config"]
        assert len(errors) == 1
        assert "inspector" in errors[0]

    def test_the_error_lists_the_services_that_do_exist(self):
        _, errors = _select_services(["inspector"])
        assert "Config" in errors[0]

    def test_a_duplicate_request_selects_the_service_once(self):
        modules, _ = _select_services(["config", "Config"])
        assert [m.service for m in modules] == ["Config"]

    def test_the_order_is_the_registrations_not_the_callers(self):
        # So two runs asking for the same services in different orders produce the same report.
        first, _ = _select_services(["securityhub", "config"])
        second, _ = _select_services(["config", "securityhub"])
        assert [m.service for m in first] == [m.service for m in second]

    def test_every_registered_service_is_one_the_registry_carries_checks_for(self):
        # A ServiceModule for a service the registry does not know would produce verdicts no
        # check_id can be graded from, which record_findings rejects.
        for module in SERVICE_MODULES:
            assert checks_for_service(module.service), module.service

    def test_every_service_the_registry_carries_checks_for_is_registered(self):
        # The direction the assertion above does not cover, and the one that fails silently: a
        # registry service with no ServiceModule goes unmentioned by every run, so record_findings
        # resolves its open findings by their absence from the batch, reported as fixed when
        # nothing ever looked. Adding a service to checks.json has to come with a module.
        registered = {module.service for module in SERVICE_MODULES}
        missing = sorted({check.service for check in all_checks()} - registered)
        assert missing == [], f"registry services with no ServiceModule: {missing}"


class TestGroupForWriting:
    """The batches, keyed by the scope each will be written under."""

    def test_a_group_is_keyed_by_account_and_region(self):
        verdict = passed(APP_REGIONAL, REGION, "e")
        groups = _group_for_writing({CALLER: [verdict]}, [REGION])
        assert groups == [((CALLER, REGION), [verdict])]

    def test_a_region_with_no_verdicts_gets_no_group(self):
        # The empty-group invariant, now a property of the grouping. A group nobody produced a
        # verdict in must never be declared assessed, because declaring it resolves every open
        # finding in it on the strength of a run that evaluated nothing there. Behaviour is
        # unchanged: the old grouping emitted the empty pair and _record refused to declare it.
        groups = _group_for_writing(
            {CALLER: [passed(APP_REGIONAL, REGION, "e")]}, [REGION, OTHER_REGION]
        )
        assert [key for key, _ in groups] == [(CALLER, REGION)]

    def test_a_region_assessed_and_found_clean_still_gets_one(self):
        # The other half, and the reason the invariant is about verdicts and not about findings: a
        # region with nothing wrong in it carries PASSes, so it is declared and the customer's last
        # remaining gap there is resolved.
        groups = _group_for_writing(
            {CALLER: [passed(APP_REGIONAL, OTHER_REGION, "clean")]}, [REGION, OTHER_REGION]
        )
        assert [key for key, _ in groups] == [(CALLER, OTHER_REGION)]

    def test_a_verdict_about_another_account_lands_in_that_accounts_group(self):
        # The organization-level path: one pass in the audit account, an answer about a member, and
        # the member is who the finding belongs to.
        own = passed(APP_REGIONAL, REGION, "e")
        members = passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT)
        groups = dict(_group_for_writing({CALLER: [own, members]}, [REGION]))
        assert groups[(CALLER, REGION)] == [own]
        assert groups[(MEMBER_ACCOUNT, REGION)] == [members]

    def test_a_global_verdict_lands_in_the_global_group(self):
        verdict = passed(MGMT_GLOBAL, REGION_GLOBAL, "e")
        groups = dict(_group_for_writing({CALLER: [verdict]}, [REGION]))
        assert groups[(CALLER, REGION_GLOBAL)] == [verdict]

    def test_a_region_the_scope_does_not_list_gets_its_own_group(self):
        # Can only come from a predicate reporting a region it was not given, which the engine now
        # rejects before it reaches here. Kept rather than dropped, so a verdict that arrives
        # anyway is still recorded, and separate rather than folded into a region it is not about.
        # _write_batches declares no scope for it.
        stray = passed(APP_REGIONAL, "eu-west-1", "e")
        groups = dict(_group_for_writing({CALLER: [stray]}, [REGION]))
        assert groups[(CALLER, "eu-west-1")] == [stray]

    def test_the_global_group_is_written_last(self):
        verdicts = [passed(MGMT_GLOBAL, REGION_GLOBAL, "e"), passed(APP_REGIONAL, REGION, "e")]
        groups = _group_for_writing({CALLER: verdicts}, [REGION])
        assert groups[-1][0] == (CALLER, REGION_GLOBAL)

    def test_the_order_is_accounts_in_plan_order_then_regions_in_scope_order(self):
        # Deterministic, so two runs of the same environment write the same batches in the same
        # order and a diff of two reports is about the environment.
        verdicts = {
            CALLER: [passed(APP_REGIONAL, OTHER_REGION, "e"), passed(APP_REGIONAL, REGION, "e")],
            MEMBER_ACCOUNT: [passed(APP_REGIONAL, REGION, "e")],
        }
        groups = _group_for_writing(verdicts, [REGION, OTHER_REGION])
        assert [key for key, _ in groups] == [
            (CALLER, REGION),
            (CALLER, OTHER_REGION),
            (MEMBER_ACCOUNT, REGION),
        ]

    def test_no_verdict_is_lost_or_duplicated(self):
        verdicts = [
            passed(APP_REGIONAL, REGION, "e"),
            failed(APP_REGIONAL, OTHER_REGION, "e", "g"),
            skipped(MGMT_GLOBAL, REGION_GLOBAL, "r"),
            passed(APP_REGIONAL, "eu-west-1", "e"),
            passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT),
        ]
        grouped = [
            v
            for _, batch in _group_for_writing({CALLER: verdicts}, [REGION, OTHER_REGION])
            for v in batch
        ]
        assert len(grouped) == len(verdicts)
        assert set(map(id, grouped)) == set(map(id, verdicts))


class TestOneRowPerAccount:
    """A check graded in each account and by the administrator keeps one row per account."""

    GD_01 = "SRA-GUARDDUTY-01"

    def test_the_administrators_answer_beats_the_accounts_own_skip(self):
        # The account's pass could not assume its role; the administrator's member list had it.
        answer = passed(self.GD_01, REGION, "detector listed").about(MEMBER_ACCOUNT)
        own = skipped(self.GD_01, REGION, "role not deployed", "role_not_deployed")
        kept = _one_row_per_account({CALLER: [answer], MEMBER_ACCOUNT: [own]})
        assert kept == {CALLER: [answer], MEMBER_ACCOUNT: []}

    def test_the_accounts_own_verdict_beats_the_administrators(self):
        theirs = failed(self.GD_01, REGION, "not listed", "g").about(MEMBER_ACCOUNT)
        own = passed(self.GD_01, REGION, "own detector")
        kept = _one_row_per_account({CALLER: [theirs], MEMBER_ACCOUNT: [own]})
        assert kept == {CALLER: [], MEMBER_ACCOUNT: [own]}

    def test_between_two_skips_the_accounts_own_reason_is_kept(self):
        theirs = skipped(self.GD_01, REGION, "not visible from there").about(MEMBER_ACCOUNT)
        own = skipped(self.GD_01, REGION, "ListDetectors throttled", "throttled")
        kept = _one_row_per_account({CALLER: [theirs], MEMBER_ACCOUNT: [own]})
        assert kept == {CALLER: [], MEMBER_ACCOUNT: [own]}

    def test_the_runner_resolves_the_rows_where_the_passes_are_merged(self, monkeypatch):
        # Wired where the passes are merged, so both the report and the writer see one row.
        answer = passed(self.GD_01, REGION, "detector listed").about(MEMBER_ACCOUNT)
        own = skipped(self.GD_01, REGION, "role not deployed", "role_not_deployed")
        by_target = {CALLER: [answer], MEMBER_ACCOUNT: [own]}
        monkeypatch.setattr(
            f"{RUNNER_MODULE}._evaluate_target",
            lambda modules, routed, target: (list(by_target[target.account_id]), []),
        )
        evaluated = _evaluate([], scope(member_account_ids=[MEMBER_ACCOUNT]))
        assert evaluated.verdicts_by_account[CALLER] == [answer]
        assert evaluated.verdicts_by_account[MEMBER_ACCOUNT] == []

    def test_other_checks_and_other_regions_are_left_alone(self):
        other_check = passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT)
        duplicate = passed(APP_REGIONAL, REGION, "e")
        other_region = passed(self.GD_01, OTHER_REGION, "e").about(MEMBER_ACCOUNT)
        own = passed(self.GD_01, REGION, "e")
        batches = {CALLER: [other_check, other_region], MEMBER_ACCOUNT: [duplicate, own]}
        assert _one_row_per_account(batches) == batches


class TestWriteBatches:
    """What a batch is allowed to claim it assessed.

    Declaring ``(account, region)`` asks the writer to resolve every open finding there that the
    call does not re-report, so a batch that declares more than it answered for reports a
    customer's real gaps as fixed. These are the two ways that can happen -- a scope nothing
    accounted for, and a group split across two calls -- and the rules that close them.
    """

    def batches_for(
        self, groups, answered_for=(CALLER,), declarable=(REGION, REGION_GLOBAL), run_scope=None
    ):
        """Pack hand-built groups.

        Args:
            groups: ``((account, region), verdicts)`` pairs.
            answered_for: The accounts a pass ran in.
            declarable: The regions the run may declare.
            run_scope: The run's scope, read for what each pass was not asked to grade. Defaults to
                a single-account run, whose one pass is asked to grade everything it covers, so the
                routed exemption contributes nothing and these cases read as they did before it
                existed.

        Returns:
            The ``(batches, errors)`` pair.
        """
        return _write_batches(
            list(groups), set(declarable), set(answered_for), run_scope or scope()
        )

    def test_an_account_only_read_about_has_its_unanswered_checks_exempted(self):
        # The defect this class exists for. The delegated administrator answers a handful of checks
        # for a member; nothing answers the rest, and no pass ran there to say so. Without the
        # exemptions, declaring the member's scope resolves every other finding it has on record --
        # including the account-local ones no organization-level read can ever answer.
        answered = passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT)
        batches, _ = self.batches_for([((MEMBER_ACCOUNT, REGION), [answered])])
        exempted = {item["check_id"] for item in batches[0].unassessed}
        assert APP_REGIONAL not in exempted
        assert "SRA-CONFIG-06" in exempted
        assert all(item["account_id"] == MEMBER_ACCOUNT for item in batches[0].unassessed)

    def test_only_the_regions_own_checks_are_exempted(self):
        # A regional check has no identity in "global" and a global one has none in a region, so
        # exempting it there would protect a row that cannot exist.
        answered = passed(MGMT_GLOBAL, REGION_GLOBAL, "e").about(MEMBER_ACCOUNT)
        batches, _ = self.batches_for([((MEMBER_ACCOUNT, REGION_GLOBAL), [answered])])
        exempted = {item["check_id"] for item in batches[0].unassessed}
        assert all(not get_check(check_id).is_regional for check_id in exempted)
        assert APP_REGIONAL not in exempted

    def test_an_account_a_pass_ran_in_accounts_for_what_it_was_asked_to_grade(self):
        # A pass emits a SKIP for every check it was *asked* to grade and could not, so its own
        # group is complete for those, and exempting them here would second-guess it and would
        # exempt checks another pass over the same account answered. Only what it was never asked
        # for is added, which for a single-account run is nothing: its one pass claims every check
        # it covers, so this case reads the same as it did before that exemption existed.
        answered = passed(APP_REGIONAL, REGION, "e")
        batches, _ = self.batches_for([((CALLER, REGION), [answered])])
        assert batches[0].unassessed == []

    def test_a_member_pass_does_not_resolve_the_checks_it_left_to_the_administrator(self):
        # A member account's own pass grades SRA-GUARDDUTY-01 and -02 itself and drops the
        # GuardDuty checks routed to the delegated administrator. When the administrator does not
        # describe this member, nothing answers those, and trusting the pass resolved them. -01 and
        # -02 stay the pass's own to answer, so they are not exempted.
        member_scope = scope(audit_account_id=CALLER, member_account_ids=[MEMBER_ACCOUNT])
        answered = passed("SRA-GUARDDUTY-02", REGION, "e").about(MEMBER_ACCOUNT)
        batches, _ = self.batches_for(
            [((MEMBER_ACCOUNT, REGION), [answered])],
            answered_for=(MEMBER_ACCOUNT,),
            run_scope=member_scope,
        )

        exempted = {item["check_id"] for item in batches[0].unassessed}
        assert "SRA-GUARDDUTY-04" in exempted
        assert "SRA-GUARDDUTY-01" not in exempted
        assert "SRA-GUARDDUTY-02" not in exempted

    def test_a_row_the_pass_was_never_asked_to_grade_is_exempted_rather_than_resolved(self):
        # The hole the trust above leaves. run_service drops a check whose evidence is readable
        # organization-wide from the member's own pass rather than skipping it, on the understanding
        # that the account holding that source answers for it -- so when the administrator's read
        # fails, or does not reach this account, the row is answered nowhere. The pass ran, so its
        # scope is declared, and an unexempted row in a declared scope is resolved as fixed: a
        # GuardDuty finding recorded for this member last run disappears because a different
        # account's read throttled.
        member_scope = scope(audit_account_id=CALLER, member_account_ids=[MEMBER_ACCOUNT])
        batches, _ = self.batches_for(
            [
                (
                    (MEMBER_ACCOUNT, REGION),
                    [passed(APP_REGIONAL, REGION, "fine").about(MEMBER_ACCOUNT)],
                )
            ],
            answered_for=(MEMBER_ACCOUNT,),
            run_scope=member_scope,
        )
        exempted = {item["check_id"] for item in batches[0].unassessed}
        # Answered by its own pass, so not exempted -- the rule that keeps a real answer from
        # holding a row open forever.
        assert APP_REGIONAL not in exempted
        # Routed to the administrator and unanswered, so protected.
        assert "SRA-GUARDDUTY-04" in exempted
        assert exempted == _unclaimed_by_own_pass(member_scope, MEMBER_ACCOUNT) - {APP_REGIONAL}

    def test_the_management_accounts_two_passes_leave_nothing_unclaimed_between_them(self):
        # Each pass grades half the account's checks, so asking only the first would read the other
        # half as nobody's and exempt checks the same write answers.
        split = scope(management_account_id=MGMT)
        assert _unclaimed_by_own_pass(split, MGMT) == frozenset()

    def test_a_verdict_beats_a_skip_for_the_same_check(self):
        # One account can be reached by two passes and by an organization-level read. When one of
        # them answers and another skips, an exemption would keep the row open forever: the
        # customer fixes the gap, this run observes the fix, and the finding never resolves.
        answered = passed(APP_REGIONAL, REGION, "the member is clean").about(MEMBER_ACCOUNT)
        unanswered = skipped(APP_REGIONAL, REGION, "no credentials here").about(MEMBER_ACCOUNT)
        batches, _ = self.batches_for(
            [((MEMBER_ACCOUNT, REGION), [answered, unanswered])], answered_for=(MEMBER_ACCOUNT,)
        )

        assert APP_REGIONAL not in {item["check_id"] for item in batches[0].unassessed}

    def test_a_check_only_skipped_is_still_exempted(self):
        # The other half of the same rule: nothing looked, so the row is protected.
        unanswered = skipped(APP_REGIONAL, REGION, "no credentials here")
        batches, _ = self.batches_for([((CALLER, REGION), [unanswered])])
        assert APP_REGIONAL in [item["check_id"] for item in batches[0].unassessed]

    def test_two_passes_skipping_one_check_is_one_exemption(self):
        first = skipped(APP_REGIONAL, REGION, "a reason")
        second = skipped(APP_REGIONAL, REGION, "another reason")
        batches, _ = self.batches_for([((CALLER, REGION), [first, second])])

        assert [item["check_id"] for item in batches[0].unassessed].count(APP_REGIONAL) == 1

    def test_the_cap_starts_a_new_call_rather_than_overfilling_one(self):
        groups = [
            ((CALLER, REGION), [failed(APP_REGIONAL, REGION, "e", "g")]),
            ((MEMBER_ACCOUNT, REGION), [failed(APP_REGIONAL, REGION, "e", "g")]),
        ]
        with patch(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 1):
            batches, errors = self.batches_for(groups, answered_for=(CALLER, MEMBER_ACCOUNT))
        assert len(batches) == 2
        assert errors == []

    def test_no_batch_declares_a_scope_whose_findings_are_in_another_call(self):
        # The invariant, asserted where it can actually fail: across a cap-crossing run. A group is
        # never split, so every scope a batch declares has all of its findings in that same batch.
        groups = [
            ((CALLER, REGION), [failed(APP_REGIONAL, REGION, "e", "g")]),
            ((MEMBER_ACCOUNT, REGION), [failed(APP_REGIONAL, REGION, "e", "g")]),
            ((MEMBER_ACCOUNT, REGION_GLOBAL), [failed(MGMT_GLOBAL, REGION_GLOBAL, "e", "g")]),
        ]
        with patch(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 1):
            batches, _ = self.batches_for(groups, answered_for=(CALLER, MEMBER_ACCOUNT))
        for batch in batches:
            carried = {(item["account_id"], item["region"]) for item in batch.findings}
            declared = {(item["account_id"], item["region"]) for item in batch.assessed}
            assert declared <= carried

    def test_record_learns_which_accounts_a_pass_ran_in_from_the_scope(self):
        # The wiring, end to end: _record has to work out which accounts were only read about, and
        # the scope's targets are what tells it. A verdict about an account no target names gets the
        # exemptions; the caller's own does not.
        calls = []

        def writer(**kwargs):
            """Record one write and report it as successful.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written()

        verdicts = [
            passed(APP_REGIONAL, REGION, "e"),
            passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT),
        ]
        with patch(f"{WRITING_MODULE}.record_assessment_findings", writer):
            record({CALLER: verdicts}, scope(), "/tmp", REGION)

        exempted = {
            (item["account_id"], item["check_id"])
            for call in calls
            for item in call["unassessed"] or ()
        }
        assert (MEMBER_ACCOUNT, "SRA-CONFIG-06") in exempted
        # The caller's pass grades its account-local checks itself, so none of those is exempted.
        assert (CALLER, "SRA-CONFIG-06") not in exempted

    def test_a_group_too_large_for_one_call_forfeits_its_scope_and_keeps_its_findings(self):
        # Unreachable while a group is bounded by the registry, and handled anyway in the direction
        # that cannot lose data. Splitting is normally forbidden because a later call resolves what
        # an earlier one carried, but that hazard belongs to the declaration: once the scope is
        # forfeited the findings can be chunked, and every one of them still lands. Keeping them
        # whole instead would send an over-cap payload the writer rejects before writing anything,
        # which loses the findings rather than the declaration.
        oversized = [
            failed(APP_REGIONAL, REGION, "e", "g"),
            failed(MGMT_GLOBAL, REGION, "e", "g"),
        ]
        with patch(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 1):
            batches, errors = self.batches_for([((CALLER, REGION), oversized)])
        assert len(batches) == 2
        assert all(len(batch.findings) == 1 for batch in batches)
        # Every finding still written, exactly once.
        written = [item["check_id"] for batch in batches for item in batch.findings]
        assert sorted(written) == sorted([APP_REGIONAL, MGMT_GLOBAL])
        # And nothing declared by any of them, so nothing resolves against a partial call.
        assert all(batch.assessed == [] and batch.unassessed == [] for batch in batches)
        assert "more than one call records" in errors[0]
        assert CALLER in errors[0]

    def test_no_batch_ever_exceeds_the_writers_per_call_cap(self):
        # The property the writer enforces by rejecting the whole call, asserted here so a batch
        # that would be rejected never leaves this function.
        groups = [
            ((CALLER, REGION), [failed(APP_REGIONAL, REGION, "e", "g")]),
            ((MEMBER_ACCOUNT, REGION), [failed(APP_REGIONAL, REGION, "e", "g")] * 3),
            ((CALLER, REGION_GLOBAL), [failed(MGMT_GLOBAL, REGION_GLOBAL, "e", "g")]),
        ]
        with patch(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 2):
            batches, _ = self.batches_for(groups, answered_for=(CALLER, MEMBER_ACCOUNT))
        assert batches
        assert all(len(batch.findings) <= 2 for batch in batches)


class TestStrayRegionIsNeverDeclaredAssessed:
    """A verdict outside the assessed regions is written, but declares no scope.

    Belt and braces behind the engine's region check. Declaring the stray region would resolve
    every open finding in it, in an account and region this run made no API call in, so the
    findings it does carry are still recorded and the region is simply not claimed as assessed.
    """

    STRAY = "eu-west-1"

    def calls_for(self, verdicts, account_id=CALLER):
        """Run _record over hand-built verdicts and return the writes it attempted.

        Args:
            verdicts: The verdicts to record.
            account_id: The account they are about, which is what _record now writes them under.

        Returns:
            The keyword arguments of every record_findings call.
        """
        calls = []

        def writer(**kwargs):
            """Record one write and report it as successful.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written()

        with patch(f"{WRITING_MODULE}.record_assessment_findings", writer):
            record({account_id: verdicts}, scope(), "/tmp", REGION)
        return calls

    def test_the_stray_regions_write_declares_no_scope(self):
        stray = failed(APP_REGIONAL, self.STRAY, "no recorder", "a gap")
        calls = self.calls_for([stray])
        declared = [item["region"] for call in calls for item in call["assessed"] or ()]
        assert self.STRAY not in declared

    def test_the_stray_regions_findings_are_still_written(self):
        stray = failed(APP_REGIONAL, self.STRAY, "no recorder", "a gap")
        written_ids = [
            item["region"] for call in self.calls_for([stray]) for item in call["findings"]
        ]
        assert written_ids == [self.STRAY]

    def test_a_stray_skip_is_not_sent_as_unassessed(self):
        # An exemption only has meaning alongside a declared scope, the writer rejects the pair
        # as a caller error, and there is nothing in an undeclared region for it to protect.
        stray = skipped(APP_REGIONAL, self.STRAY, "a reason")
        assert all(call["unassessed"] == [] for call in self.calls_for([stray]))

    def test_a_stray_group_carrying_nothing_writable_is_not_written_at_all(self):
        # An empty batch with no scope says nothing, and the writer rejects it. Skipped here so a
        # rejection does not surface as a spurious error in the report.
        stray = skipped(APP_REGIONAL, self.STRAY, "a reason")
        assert self.calls_for([stray]) == []

    def test_the_assessed_regions_are_still_declared(self):
        # The stray verdict is paired with real ones here, because a group holding nothing at all
        # is no longer declared: see test_a_group_this_pass_answered_for_nothing_in_is_not_declared.
        stray = failed(APP_REGIONAL, self.STRAY, "no recorder", "a gap")
        here = passed(APP_REGIONAL, REGION, "evidence")
        globally = passed(MGMT_GLOBAL, REGION_GLOBAL, "evidence")
        declared = [
            item["region"]
            for call in self.calls_for([stray, here, globally])
            for item in call["assessed"] or ()
        ]
        assert declared == [REGION, REGION_GLOBAL]

    def test_a_group_this_pass_answered_for_nothing_in_is_not_declared(self):
        # The rule the fan-out needs. A pass that plays only the application role answers for no
        # global check, so its "global" group is empty -- and declaring an empty scope resolves
        # every open finding in it, which here would resolve an account's global findings on the
        # strength of a pass that never evaluated one.
        here = passed(APP_REGIONAL, REGION, "evidence")
        declared = [
            item["region"] for call in self.calls_for([here]) for item in call["assessed"] or ()
        ]
        assert declared == [REGION]


class TestReport:
    """The report's verdict partitions."""

    def test_the_three_partitions_cover_every_verdict_exactly_once(self):
        verdicts = (
            passed(APP_REGIONAL, REGION, "e"),
            failed(APP_REGIONAL, REGION, "e", "g"),
            skipped(APP_REGIONAL, REGION, "r"),
        )
        report = AssessmentReport(
            scope=scope(), services=("Config",), by_account={CALLER: verdicts}
        )
        assert len(report.fails) + len(report.passes) + len(report.skips) == len(verdicts)

    def test_a_skip_is_not_counted_as_a_pass(self):
        # The distinction the whole assessment turns on: both write no finding, and only one of
        # them means the environment is fine.
        report = AssessmentReport(
            scope=scope(),
            services=("Config",),
            by_account={CALLER: (skipped(APP_REGIONAL, REGION, "AccessDenied"),)},
        )
        assert report.passes == ()
        assert len(report.skips) == 1

    def test_the_slowest_passes_come_first_and_ties_do_not_reorder(self):
        # What the ordering is for: a reader deciding whether a slow run is a narrow pool or one bad
        # account looks at the head of this list. Sorted on the account id after the time so that
        # two accounts that took the same rounded time appear in the same order on every run,
        # otherwise a report diffed against another run reads as changed when nothing changed.
        report = AssessmentReport(
            scope=scope(),
            services=("Config",),
            pass_seconds={MGMT: 1.5, MEMBER: 9.0, CALLER: 1.5},
        )
        assert report.slowest_passes == ((MEMBER, 9.0), (CALLER, 1.5), (MGMT, 1.5))

    def test_a_report_that_evaluated_nothing_has_no_pass_times(self):
        assert AssessmentReport(scope=scope(), services=()).slowest_passes == ()

    def test_the_flat_verdicts_are_every_accounts_batch_in_plan_order(self):
        # One store, not two: the flattening is derived, so it cannot disagree with the
        # attribution the way a separately-passed tuple could.
        mine = passed(APP_REGIONAL, REGION, "e")
        theirs = failed(APP_REGIONAL, REGION, "e", "g")
        report = AssessmentReport(
            scope=scope(),
            services=("Config",),
            by_account={CALLER: (mine,), MEMBER: (theirs,)},
        )
        assert report.verdicts == (mine, theirs)
        assert report.attributed_fails == ((MEMBER, theirs),)

    def test_a_verdict_about_another_account_is_attributed_to_that_account(self):
        # The headline of the organization-level path, at the level a reader consumes: one pass in
        # one account, and the report speaks for accounts the run never held credentials in. Every
        # partition has to agree about who each answer is about, because gap_analysis renders the
        # accounts straight out of these.
        own = passed(APP_REGIONAL, REGION, "clean here")
        members = failed(APP_REGIONAL, REGION, "not clean there", "a gap").about(MEMBER_ACCOUNT)
        exempt = skipped(APP_REGIONAL, REGION, "no credentials").about(MEMBER)
        report = AssessmentReport(
            scope=scope(),
            services=("Config",),
            by_account={CALLER: (own, members, exempt)},
        )
        assert report.attributed_passes == ((CALLER, own),)
        assert report.attributed_fails == ((MEMBER_ACCOUNT, members),)
        assert report.attributed_skips == ((MEMBER, exempt),)

    def test_the_accounts_assessed_include_the_ones_only_read_about(self):
        # A run that assumed a role in one account and reported on three. Sorted and deduplicated,
        # because this is what the summary's accounts_assessed shows a customer.
        verdicts = (
            passed(APP_REGIONAL, REGION, "e"),
            passed(APP_REGIONAL, REGION, "e").about(MEMBER_ACCOUNT),
            passed(APP_REGIONAL, OTHER_REGION, "e").about(MEMBER_ACCOUNT),
            passed(APP_REGIONAL, REGION, "e").about(MEMBER),
        )
        report = AssessmentReport(
            scope=scope(), services=("Config",), by_account={CALLER: verdicts}
        )
        assert report.accounts == tuple(sorted({CALLER, MEMBER, MEMBER_ACCOUNT}))


class TestRunAssessment:
    """The whole run, with the writer stubbed."""

    @pytest.fixture
    def env(self, monkeypatch, tmp_path):
        """Resolve a scope without AWS and record every record_findings call.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            A dict holding the recorded ``calls`` list and the working ``directory``.
        """
        calls = []

        def writer(**kwargs):
            """Record one write and report it as fully successful.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written(recorded=len(kwargs["findings"]), unassessed=len(kwargs["unassessed"]))

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope", lambda region, working: (scope(), None)
        )
        return {"calls": calls, "directory": str(tmp_path)}

    def run(self, env, **kwargs):
        """Run an assessment in the fixture's environment.

        Args:
            env: The env fixture.
            **kwargs: run_assessment arguments to override.

        Returns:
            The (report, error) pair.
        """
        arguments = {"region": REGION, "working_directory": env["directory"]}
        arguments.update(kwargs)
        return run_assessment(**arguments)

    def test_a_region_the_scope_refuses_is_returned_and_nothing_is_written(self, env, monkeypatch):
        # Which Regions may be assessed is the scope's to decide, before any AWS call: see
        # test_assess_scope's TestResolveScope.
        refused = validation_error("eu-central-1 is not one of the Regions context.json approves")
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope", lambda region, working: (None, refused)
        )
        report, error = self.run(env, region="eu-central-1")
        assert report is None
        assert error is refused
        assert env["calls"] == []

    def test_an_unusable_working_directory_is_a_validation_error(self, env):
        report, error = self.run(env, working_directory="/proc/definitely-not-writable")
        assert report is None
        assert error is not None

    def test_an_unresolvable_caller_identity_is_fatal(self, env, monkeypatch):
        # The one lookup an assessment cannot proceed without: every finding is keyed by the
        # account it is about.
        failure = {"status": "error", "error_type": "access_denied", "message": "no sts"}
        monkeypatch.setattr(f"{RUNNER_MODULE}.resolve_scope", lambda r, w: (None, failure))
        report, error = self.run(env)
        assert report is None
        assert error == failure

    def test_a_run_selecting_no_known_service_writes_nothing(self, env):
        # A scope declared with an empty batch resolves every open finding in it, which would
        # report the customer's whole backlog as fixed on the strength of a misspelled service.
        report, error = self.run(env, services=["inspector"])
        assert error is None
        assert env["calls"] == []
        assert report.verdicts == ()
        assert any("nothing was assessed or recorded" in e for e in report.errors)

    def test_the_unknown_service_is_named_in_the_report(self, env):
        report, _ = self.run(env, services=["inspector"])
        assert any("inspector" in e for e in report.errors)

    def test_a_run_selecting_no_known_service_still_accounts_for_what_scoping_cost(
        self, env, monkeypatch, tmp_path
    ):
        """The early return is not a free run: the organization was listed before it was reached.

        Left at the defaults, the report and the run summary said the run cost nothing, which is a
        run that finished quickly by measuring less -- the blind spot this accounting exists to
        close. The scope phase here makes two counted calls and takes 4.5s, and both numbers have
        to reach the report and the record on disk.
        """
        from sra_agent_core.helpers.call_counters import record_call

        def scoping(region, working):
            record_call("organizations")
            record_call("sts")
            return scope(), None

        monkeypatch.setattr(f"{RUNNER_MODULE}.resolve_scope", scoping)
        readings = iter([100.0, 104.5])
        monkeypatch.setattr(f"{RUNNER_MODULE}.time.perf_counter", lambda: next(readings))

        report, error = self.run(env, services=["inspector"])

        assert error is None
        assert env["calls"] == []  # Still no finding written.
        assert report.scope_seconds == 4.5
        assert report.api_calls == 2
        assert dict(report.calls_by_service) == {"organizations": 1, "sts": 1}
        records = [
            json.loads(line)
            for line in (tmp_path / ".sra" / "metrics.jsonl").read_text().splitlines()
        ]
        summary = [r for r in records if r["record_type"] == "run_summary"]
        assert len(summary) == 1
        assert summary[0]["api_calls"] == 2
        assert summary[0]["scope_seconds"] == 4.5
        assert summary[0]["services"] == []
        assert summary[0]["checks_evaluated"] == 0

    def test_every_registry_check_is_accounted_for_in_a_full_run(self, env):
        report, _ = self.run(env)
        registered = {
            check.check_id
            for module in SERVICE_MODULES
            for check in checks_for_service(module.service)
        }
        assert {v.check_id for v in report.verdicts} == registered

    def test_a_filtered_out_service_is_reported_as_unassessed_not_omitted(self, env):
        # Without this a Config-only run would report every CloudTrail gap as fixed.
        report, _ = self.run(env, services=["config"])
        assert report.services == ("Config",)
        cloudtrail = [v for v in report.verdicts if v.check_id.startswith("SRA-CLOUDTRAIL")]
        assert cloudtrail
        assert all(v.is_skip for v in cloudtrail)
        assert "scoped to" in cloudtrail[0].reason

    def test_the_filter_reason_names_the_services_that_did_run(self, env):
        report, _ = self.run(env, services=["config"])
        cloudtrail = next(v for v in report.verdicts if v.check_id.startswith("SRA-CLOUDTRAIL"))
        assert "Config" in cloudtrail.reason

    def test_a_filtered_out_regional_check_is_unassessed_in_every_region(self, env, monkeypatch):
        # The regression, and the reason it was live: an exemption is keyed by (check_id,
        # account_id, region) and every assessed region is declared as scope, so one SKIP against
        # the first region left the other regions' recorded gaps resolved by a run that never
        # looked at them. Any --services filter on more than one approved region triggered it.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, _ = self.run(env, services=["config"])
        regional = [
            v
            for v in report.skips
            if v.check_id.startswith("SRA-CLOUDTRAIL") and v.region != REGION_GLOBAL
        ]
        assert regional
        by_check = {}
        for verdict in regional:
            by_check.setdefault(verdict.check_id, set()).add(verdict.region)
        assert all(regions == {REGION, OTHER_REGION} for regions in by_check.values())

    def test_a_filtered_out_global_check_is_unassessed_once_against_global(self, env, monkeypatch):
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, _ = self.run(env, services=["config"])
        globals_ = [v for v in report.skips if v.region == REGION_GLOBAL]
        assert globals_
        assert len(globals_) == len({v.check_id for v in globals_})

    @pytest.fixture
    def organizations_reads(self, monkeypatch):
        """Record every Organizations read the run makes, registering MGMT for both services.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list of tool names called, appended to as the run goes.
        """
        calls = []

        def registrations(principal, region):
            """Record the call and register MGMT as the principal's delegated administrator."""
            calls.append("list_delegated_administrators")
            admin = {"account_id": MGMT, "name": "Security"}
            return {"status": "success", "data": {"delegated_administrators": [admin]}}

        def refused(name):
            """Build a stub that records ``name`` and answers AccessDenied."""

            def stub(*args, **kwargs):
                calls.append(name)
                return {"status": "error", "error_type": "access_denied", "message": "denied"}

            return stub

        monkeypatch.setattr(f"{DELEGATION_MODULE}.list_delegated_administrators", registrations)
        for name in (
            "describe_organization",
            "list_organization_accounts",
            "get_organization_structure",
        ):
            monkeypatch.setattr(f"{ORGANIZATIONS_EVIDENCE_MODULE}.{name}", refused(name))
        return calls

    def absent(self, monkeypatch, *accounts):
        """Resolve a scope recording each of ``accounts`` absent."""
        prefix = {AUDIT_ACCOUNT: "audit_account", LOG_ARCHIVE_ACCOUNT: "log_archive_account"}
        overrides = {}
        for account in accounts:
            overrides[f"{prefix[account]}_id"] = ""
            overrides[f"{prefix[account]}_outcome"] = DESIGNATION_ABSENT
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope", lambda r, w: (scope(**overrides), None)
        )

    def test_a_run_leaving_organizations_out_still_fails_an_absent_account(
        self, env, monkeypatch, organizations_reads
    ):
        # The shared SKIP reason of every check needing the account names this finding, and the
        # plan's prerequisite reads it, so a run scoped to other services must still record it.
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        placement = [v for v in report.verdicts if v.check_id == AUDIT_ACCOUNT.placement_check_id]
        assert [v.verdict for v in placement] == [VERDICT_FAIL]
        assert f"registrations name {MGMT} (Security)" in placement[0].evidence
        assert organizations_reads == ["list_delegated_administrators"] * 2

    def test_the_other_organizations_checks_stay_scoped_out(
        self, env, monkeypatch, organizations_reads
    ):
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        others = [
            v
            for v in report.verdicts
            if v.check_id.startswith("SRA-ORGANIZATIONS")
            and v.check_id != AUDIT_ACCOUNT.placement_check_id
        ]
        assert others
        assert all(v.is_skip and "scoped to" in v.reason for v in others)

    def test_the_scoped_out_reason_names_the_owed_check(
        self, env, monkeypatch, organizations_reads
    ):
        # The placement FAIL is in the same report, so the reason names it.
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        others = [
            v
            for v in report.skips
            if v.check_id.startswith("SRA-ORGANIZATIONS")
            and v.check_id != AUDIT_ACCOUNT.placement_check_id
        ]
        assert others
        assert all(
            f"the only Organizations check evaluated was {AUDIT_ACCOUNT.placement_check_id}"
            in v.reason
            and "no Organizations check" not in v.reason
            for v in others
        )

    def test_both_owed_checks_are_named_in_the_scoped_out_reason(
        self, env, monkeypatch, organizations_reads
    ):
        self.absent(monkeypatch, AUDIT_ACCOUNT, LOG_ARCHIVE_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        owed = sorted([AUDIT_ACCOUNT.placement_check_id, LOG_ARCHIVE_ACCOUNT.placement_check_id])
        other = next(
            v
            for v in report.skips
            if v.check_id.startswith("SRA-ORGANIZATIONS") and v.check_id not in owed
        )
        assert f"the only Organizations checks evaluated were {', '.join(owed)}" in other.reason
        assert "designated accounts absent" in other.reason

    def test_the_report_names_a_check_owed_outside_the_selected_services(
        self, env, monkeypatch, organizations_reads
    ):
        # services stays what was selected; the owed check is listed beside it, so a summary built
        # from the report accounts for the Organizations FAIL in a Config-only run.
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        assert report.services == ("Config",)
        assert report.owed_checks == (AUDIT_ACCOUNT.placement_check_id,)

    def test_both_owed_checks_are_listed_sorted(self, env, monkeypatch, organizations_reads):
        self.absent(monkeypatch, LOG_ARCHIVE_ACCOUNT, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        assert report.owed_checks == tuple(
            sorted([AUDIT_ACCOUNT.placement_check_id, LOG_ARCHIVE_ACCOUNT.placement_check_id])
        )

    def test_nothing_is_owed_without_an_absent_account(self, env, organizations_reads):
        report, _ = self.run(env, services=["config"])
        assert report.owed_checks == ()

    def test_nothing_is_owed_when_organizations_is_selected(
        self, env, monkeypatch, organizations_reads
    ):
        # The placement check is then one of the selected service's own, not an extra.
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["organizations"])
        assert report.services == ("Organizations",)
        assert report.owed_checks == ()

    def test_an_absent_log_archive_account_is_failed_without_any_organizations_read(
        self, env, monkeypatch, organizations_reads
    ):
        self.absent(monkeypatch, LOG_ARCHIVE_ACCOUNT)
        report, _ = self.run(env, services=["config"])
        by_check = {v.check_id: v for v in report.verdicts}
        assert by_check[LOG_ARCHIVE_ACCOUNT.placement_check_id].verdict == VERDICT_FAIL
        assert "scoped to" in by_check[AUDIT_ACCOUNT.placement_check_id].reason
        assert organizations_reads == []

    def test_no_organizations_check_runs_out_of_scope_without_an_absent_account(
        self, env, organizations_reads
    ):
        report, _ = self.run(env, services=["config"])
        organizations = [v for v in report.verdicts if v.check_id.startswith("SRA-ORGANIZATIONS")]
        assert organizations
        assert all(v.is_skip and "scoped to" in v.reason for v in organizations)
        assert organizations_reads == []

    def test_an_owed_check_that_breaks_is_unassessed_once(
        self, env, monkeypatch, organizations_reads
    ):
        real = run_service

        def explode(service, table, gather, resolved, unassessable, only=None):
            """Break the Organizations run and behave for everything else."""
            if service == "Organizations":
                raise RuntimeError("broke")
            return real(service, table, gather, resolved, unassessable, only=only)

        self.absent(monkeypatch, AUDIT_ACCOUNT)
        monkeypatch.setattr(f"{RUNNER_MODULE}.run_service", explode)
        report, _ = self.run(env, services=["config"])
        placement = [v for v in report.verdicts if v.check_id == AUDIT_ACCOUNT.placement_check_id]
        assert len(placement) == 1 and placement[0].is_skip
        assert "raised RuntimeError" in placement[0].reason
        assert "broke" not in placement[0].reason
        organizations = [v for v in report.verdicts if v.check_id.startswith("SRA-ORGANIZATIONS")]
        assert len(organizations) == len({v.check_id for v in organizations})

    def test_a_run_selecting_organizations_grades_the_absent_account_once(
        self, env, monkeypatch, organizations_reads
    ):
        self.absent(monkeypatch, AUDIT_ACCOUNT)
        report, _ = self.run(env, services=["organizations"])
        placement = [v for v in report.verdicts if v.check_id == AUDIT_ACCOUNT.placement_check_id]
        assert [v.verdict for v in placement] == [VERDICT_FAIL]
        # The full gather ran, rather than the absent-only one.
        assert "get_organization_structure" in organizations_reads

    def test_a_broken_services_checks_are_unassessed_in_every_region(self, env, monkeypatch):
        # Same hazard by the other route into _unevaluated: a service whose run_service raises.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.run_service",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("broke")),
        )
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, _ = self.run(env)
        exempted = {(v.check_id, v.region) for v in report.skips}
        regional = [c for c in checks_for_service("Config") if c.is_regional]
        assert regional
        for check in regional:
            assert (check.check_id, REGION) in exempted
            assert (check.check_id, OTHER_REGION) in exempted

    def test_a_broken_service_exempts_each_check_under_the_account_that_owns_it(
        self, env, monkeypatch
    ):
        # An exemption is keyed by (check_id, account_id, region), so exempting every check under
        # every pass would have each account shield the others' findings from resolution: a
        # management-account gap would stay open because a member's pass named it unassessed.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.run_service",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("broke")),
        )
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(management_account_id=MGMT), None),
        )
        report, _ = self.run(env)
        owners = {
            account_id
            for account_id, verdict in report.attributed_skips
            if verdict.check_id == MGMT_GLOBAL
        }
        assert owners == {MGMT}
        assert APP_REGIONAL in {v.check_id for v in report.by_account[CALLER]}

    def test_a_service_that_breaks_costs_only_itself(self, env, monkeypatch, caplog):
        def explode(service, table, gather, resolved, unassessable, only=None):
            """Fail for Config and behave for everything else.

            Args:
                service: The registry service string.
                table: The predicate table.
                gather: The evidence gatherer.
                resolved: The assessment scope.
                unassessable: The deliberate exemptions.
                only: The checks to evaluate, None for all.

            Returns:
                No verdicts for a service other than Config.

            Raises:
                RuntimeError: Always, for Config.
            """
            if service == "Config":
                raise RuntimeError("the engine itself broke")
            return []

        monkeypatch.setattr(f"{RUNNER_MODULE}.run_service", explode)
        report, error = self.run(env)
        assert error is None
        assert report.errors == (
            "assessing Config raised RuntimeError, so none of its checks were evaluated "
            "(assessing the caller, 111111111111)",
        )
        assert not any("the engine itself broke" in e for e in report.errors)
        assert "the engine itself broke" in caplog.text
        config = [v for v in report.verdicts if v.check_id.startswith("SRA-CONFIG")]
        assert len(config) == CONFIG_CHECKS
        assert all(v.is_skip for v in config)

    def test_a_broken_service_is_reported_per_check_as_well_as_once(self, env, monkeypatch):
        # The error string tells a human what broke; the SKIPs are what stop the broken service's
        # existing findings being resolved by their absence from the batch.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.run_service",
            lambda *a, **k: (_ for _ in ()).throw(RuntimeError("broke")),
        )
        report, _ = self.run(env)
        assert all(v.is_skip for v in report.verdicts)
        assert len(report.errors) == len(SERVICE_MODULES)

    def test_one_write_carries_every_region_and_global(self, env, monkeypatch):
        # One call, not one per region. Every call reads, merges, serializes and fsyncs the whole of
        # findings.json, so a write per (account, region) is quadratic in the account count -- which
        # is what made a hundred-account run unaffordable rather than merely slow.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        self.run(env)
        assert len(env["calls"]) == 1
        declared = [(item["account_id"], item["region"]) for item in env["calls"][0]["assessed"]]
        assert declared == [
            (CALLER, REGION),
            (CALLER, OTHER_REGION),
            (CALLER, REGION_GLOBAL),
        ]

    def test_the_run_reports_the_wall_clock_it_took(self, env, monkeypatch):
        # The clock is patched because the assertion has to be able to fail: a monotonic counter
        # cannot produce a negative, so `elapsed_seconds >= 0` holds whether or not anything is
        # measured at all. Pinning it also pins the rounding and the fact that each clock starts
        # before the phase it measures rather than after it. Measured because the case for reading
        # the organization is a claim about cost, and nothing else in the report can settle it.
        #
        # The run is timed in two phases, so the fake pins the first three readings and lets every
        # later one -- including the per-pass timings, which reach the same patched clock -- read
        # the end time. Pinning by position rather than by value keeps this robust to a phase
        # gaining an internal reading later.
        readings = []

        def clock():
            """Report a 1.0s scope phase and a 2.34s evaluation phase.

            Returns:
                The fake monotonic time: the scope start, the scope end, the evaluation start, then
                the end for every later reading.
            """
            readings.append(None)
            position = len(readings)
            if position == 1:
                return 100.0
            if position == 2:
                return 101.0
            if position == 3:
                return 101.0
            return 103.34

        monkeypatch.setattr(f"{RUNNER_MODULE}.time.perf_counter", clock)
        report, _ = self.run(env)
        assert report.scope_seconds == 1.0
        assert report.elapsed_seconds == 2.3

    def test_the_two_timed_phases_are_reported_apart(self, env, monkeypatch):
        """Enumerating the organization and evaluating it are separate numbers, and must stay so.

        They grow with different things -- ListAccounts pages twenty at a time so the scope phase
        grows with the organization, while the evaluation grows with the plan -- and they have
        different fixes. A single total cannot tell a reader which they are looking at, which is why
        folding one into the other would be a regression rather than a simplification.
        """
        readings = []

        def clock():
            """Report a slow scope phase and a fast evaluation.

            Returns:
                The fake monotonic time.
            """
            readings.append(None)
            position = len(readings)
            if position == 1:
                return 0.0
            if position == 2:
                return 30.0
            if position == 3:
                return 30.0
            return 31.0

        monkeypatch.setattr(f"{RUNNER_MODULE}.time.perf_counter", clock)
        report, _ = self.run(env)
        # A run whose cost was almost entirely enumeration reads as exactly that, rather than as a
        # 31-second evaluation.
        assert report.scope_seconds == 30.0
        assert report.elapsed_seconds == 1.0

    def test_a_write_declares_only_scopes_whose_findings_it_carries(self):
        # The invariant batching had to preserve, and the one that costs a customer their findings
        # if it slips: merge_findings resolves every open row in a declared scope that the call does
        # not re-report, with no cross-check against the accounts the findings name. So a scope may
        # only be declared by the call carrying that scope's complete findings.
        for call in self.written_calls():
            declared = {(item["account_id"], item["region"]) for item in call["assessed"]}
            carried = {(item["account_id"], item["region"]) for item in call["findings"]}
            assert carried <= declared

    def test_every_declared_scope_names_the_callers_account(self):
        for call in self.written_calls():
            assert {item["account_id"] for item in call["assessed"]} == {CALLER}

    def test_every_skip_travels_as_unassessed(self, env):
        report, _ = self.run(env)
        sent = {
            (item["check_id"], item["region"])
            for call in env["calls"]
            for item in call["unassessed"]
        }
        assert {(v.check_id, v.region) for v in report.skips} == sent

    def test_every_fail_travels_as_a_finding(self, env, monkeypatch):
        self.with_one_gap(monkeypatch)
        report, _ = self.run(env)
        sent = [item for call in env["calls"] for item in call["findings"]]
        assert len(sent) == len(report.fails) == 1
        assert sent[0]["check_id"] == APP_REGIONAL

    def test_a_pass_writes_nothing(self, env, monkeypatch):
        # A clean check is absent from the batch on purpose: it is how a previously recorded gap
        # gets resolved.
        self.with_one_pass(monkeypatch)
        report, _ = self.run(env)
        assert report.fails == ()
        assert all(call["findings"] == [] for call in env["calls"])

    def test_the_identity_region_is_the_runs_not_the_groups(self, env):
        # "global" is not a region an API call can be made in.
        self.run(env)
        assert {call["region"] for call in env["calls"]} == {REGION}

    def test_a_failed_write_is_reported_rather_than_raised(self, env, monkeypatch):
        # A run whose verdicts fit one call, so a failed write loses that call and the run still
        # returns a report. The error names every scope the batch covered, as one call spans many.
        monkeypatch.setattr(
            f"{WRITING_MODULE}.record_assessment_findings",
            lambda **kwargs: {"status": "error", "error_type": "io_error", "message": "disk full"},
        )
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, error = self.run(env)
        assert error is None
        assert any("disk full" in e for e in report.errors)
        assert any(REGION in e and CALLER in e for e in report.errors)

    def test_a_failed_write_reports_a_safe_call_error_sanitized(self, env, monkeypatch):
        monkeypatch.setattr(
            f"{WRITING_MODULE}.record_assessment_findings",
            lambda **kwargs: safe_call_error("sts.get_caller_identity"),
        )
        report, error = self.run(env)
        assert error is None
        assert any(sanitized("sts.get_caller_identity") in e for e in report.errors)
        assert not any(LEAKED_ARN in e for e in report.errors)

    def test_a_failed_write_does_not_abandon_the_batches_after_it(self, env, monkeypatch):
        # The isolation rule, asserted where there really is a next call: a batch that fails says
        # nothing about the next one, and the verdicts already computed are still worth recording
        # wherever they can be. The cap is lowered so the run produces more than one call.
        calls = []

        def writer(**kwargs):
            """Fail the first write and succeed afterwards.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            if len(calls) == 1:
                return {"status": "error", "error_type": "io_error", "message": "disk full"}
            return written(recorded=1)

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        monkeypatch.setattr(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 1)
        self.with_a_gap_in_every_region(monkeypatch)
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, error = self.run(env)
        assert error is None
        assert len(calls) > 1
        assert any("disk full" in e for e in report.errors)
        # The later call still landed, so its counts are in the report rather than lost with the
        # first one's.
        assert report.counts["recorded"] == 1

    def test_the_counts_are_summed_over_every_write(self, env, monkeypatch):
        writes = []

        def writer(**kwargs):
            """Report every write as having recorded two findings and resolved one.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            writes.append(kwargs)
            return written(recorded=2, resolved=1)

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        monkeypatch.setattr(f"{WRITING_MODULE}.MAX_FINDINGS_PER_CALL", 1)
        self.with_a_gap_in_every_region(monkeypatch)
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(regions=[REGION, OTHER_REGION]), None),
        )
        report, _ = self.run(env)
        # Summed rather than taken from the last call, and asserted where there is more than one
        # term: the counts come from the writer's own vocabulary, so an outcome the merge adds is
        # summed here rather than silently reading zero.
        assert len(writes) > 1
        assert report.counts["recorded"] == 2 * len(writes)
        assert report.counts["resolved"] == len(writes)

    def test_a_rejected_finding_is_carried_into_the_report(self, env, monkeypatch):
        # Non-empty means a predicate produced something unrecordable, which is a bug in that
        # predicate rather than a fact about the customer's environment.
        rejected = [{"index": 0, "check_id": APP_REGIONAL, "reason": "unknown check"}]
        monkeypatch.setattr(
            f"{WRITING_MODULE}.record_assessment_findings", lambda **k: written(rejected=rejected)
        )
        report, _ = self.run(env)
        assert report.rejected[0]["check_id"] == APP_REGIONAL

    def test_dropped_regions_are_reported_rather_than_silently_unassessed(self, env, monkeypatch):
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(dropped_regions=["eu-west-1"]), None),
        )
        report, _ = self.run(env)
        assert any("eu-west-1" in e for e in report.errors)
        assert any("left untouched" in e for e in report.errors)

    def test_a_dropped_region_is_never_declared_assessed(self, env, monkeypatch):
        # It was dropped because no evidence could be gathered there, so declaring it would
        # resolve its open findings against a run that made no call in it.
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda r, w: (scope(dropped_regions=["eu-west-1"]), None),
        )
        self.run(env)
        declared = {call["assessed"][0]["region"] for call in env["calls"] if call["assessed"]}
        assert "eu-west-1" not in declared

    # Helpers used by the tests above.

    def written_calls(self):
        """Run one assessment against stubs and return the record_findings calls.

        Returns:
            The keyword arguments of every write the run made.
        """
        calls = []

        def writer(**kwargs):
            """Record one write.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written()

        with (
            patch(f"{WRITING_MODULE}.record_assessment_findings", writer),
            patch(f"{RUNNER_MODULE}.resolve_scope", lambda r, w: (scope(), None)),
        ):
            run_assessment(region=REGION, working_directory="/tmp")
        return calls

    def with_one_gap(self, monkeypatch):
        """Replace every service module with one that fails a single check.

        Args:
            monkeypatch: The pytest fixture.
        """
        module = ServiceModule(
            service="Config",
            predicates=(
                PredicateEntry(
                    APP_REGIONAL, lambda ev: failed(APP_REGIONAL, REGION, "no recorder", "a gap")
                ),
            ),
            gather=lambda resolved: {region: region for region in resolved.regions},
        )
        monkeypatch.setattr(f"{RUNNER_MODULE}.SERVICE_MODULES", (module,))

    def with_a_gap_in_every_region(self, monkeypatch):
        """Replace every service module with one that fails its check in each region.

        The gather hands each region its own name as the evidence, so the predicate can report the
        region it was given -- which is what produces one group per region, and so more than one
        batch once the per-call cap is lowered.

        Args:
            monkeypatch: The pytest fixture.
        """
        module = ServiceModule(
            service="Config",
            predicates=(
                PredicateEntry(
                    APP_REGIONAL, lambda ev: failed(APP_REGIONAL, ev, "no recorder", "a gap")
                ),
            ),
            gather=lambda resolved: {region: region for region in resolved.regions},
        )
        monkeypatch.setattr(f"{RUNNER_MODULE}.SERVICE_MODULES", (module,))

    def with_one_pass(self, monkeypatch):
        """Replace every service module with one whose single check passes.

        Args:
            monkeypatch: The pytest fixture.
        """
        module = ServiceModule(
            service="Config",
            predicates=(
                PredicateEntry(APP_REGIONAL, lambda ev: passed(APP_REGIONAL, REGION, "fine")),
            ),
            gather=lambda resolved: {region: region for region in resolved.regions},
        )
        monkeypatch.setattr(f"{RUNNER_MODULE}.SERVICE_MODULES", (module,))


class TestTheWholeOrganizationFromOneCredentialSet:
    """Assessing every account in the plan, and surviving the ones that cannot be reached.

    The failure this guards against: checks evaluated only where the credentials happen to be
    would leave some of them unassessed from one credential set, though nothing is misconfigured;
    how many depends on the account the credentials are in and on the registry. So the tests here
    are about the three things the fan-out has to get right at once, and each of them is a way the
    old code was wrong: every account in the plan is read *through its own role*, every verdict is
    filed under *the account it is about* rather than the caller, and an account whose role is not
    deployed costs its own checks and nothing else.
    """

    @pytest.fixture
    def writes(self, monkeypatch, tmp_path):
        """Record every record_findings call and resolve a scope without AWS.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            The list the writes are appended to. Tests choose the plan with ``planned``.
        """
        calls = []

        def writer(**kwargs):
            """Record one write and report it as fully successful.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written(recorded=len(kwargs["findings"]), unassessed=len(kwargs["unassessed"]))

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        self.directory = str(tmp_path)
        self.monkeypatch = monkeypatch
        return calls

    def planned(self, **overrides):
        """Resolve to a scope with the given plan.

        Args:
            **overrides: AssessmentScope constructor arguments to replace.

        Returns:
            The scope the run will use.
        """
        resolved = scope(**overrides)
        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope", lambda region, working: (resolved, None)
        )
        return resolved

    def observing(self, *services):
        """Register services that pass one check each and record the pass they ran in.

        Args:
            *services: ``(service, check_id)`` pairs to register, replacing the real five.

        Returns:
            The list each gather appends its pass to: the account being assessed, the account the
            calls are being routed to, and the thread it ran on.
        """
        seen = []

        def module_for(service, check_id):
            """Build one recording service module.

            Args:
                service: The registry service string.
                check_id: A check of that service to pass.

            Returns:
                The ServiceModule.
            """

            def gather(resolved):
                """Record the pass and return one bundle per region.

                Args:
                    resolved: The scope, narrowed to this pass.

                Returns:
                    The region as its own evidence bundle, which is all the predicate needs.
                """
                seen.append(
                    {
                        "service": service,
                        "account": resolved.assessed_account,
                        "route": current_target_account(),
                        "thread": threading.current_thread().name,
                    }
                )
                return {region: region for region in resolved.regions}

            return ServiceModule(
                service=service,
                predicates=(PredicateEntry(check_id, lambda ev: passed(check_id, ev, "fine")),),
                gather=gather,
            )

        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            tuple(module_for(service, check_id) for service, check_id in services),
        )
        return seen

    def run(self):
        """Run an assessment in the fixture's working directory.

        Returns:
            The (report, error) pair.
        """
        return run_assessment(region=REGION, working_directory=self.directory)

    def declared(self, calls):
        """Reduce the writes to the (account, region) pairs they declared assessed.

        A write covers many pairs now, so this flattens across the batch rather than reading the
        first entry of each call.

        Args:
            calls: The recorded record_findings calls.

        Returns:
            Every declared pair, in write order.
        """
        return [
            (item["account_id"], item["region"])
            for call in calls
            for item in call["assessed"] or ()
        ]

    def test_every_account_in_the_plan_is_assessed(self, writes):
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert set(report.accounts) == {CALLER, MEMBER}

    def test_the_accounts_still_queued_are_dropped_rather_than_assessed_on_the_way_out(
        self, writes, monkeypatch
    ):
        """The interrupt path, which the pool's own ``with`` block would otherwise walk through.

        ``ThreadPoolExecutor.__exit__`` shuts down with ``wait=True`` and its sentinel goes on the
        *end* of the work queue, so leaving the resolve loop without cancelling first assesses every
        account still queued on the way out of a run the customer has already stopped. The guard
        exists; nothing asserted it, which is how a four-line block gets tidied away.

        Provoked with ``KeyboardInterrupt`` rather than an ordinary exception because an ordinary
        one cannot reach here: each pass wraps itself in ``except Exception`` so a broken account
        costs only itself, and the engine and ``gather`` do the same below it. What that leaves for
        ``future.result()`` to raise is precisely a ``BaseException`` -- the real Ctrl+C, which is
        delivered to the main thread while it is parked on exactly that call -- which is why the
        guard catches ``BaseException`` rather than ``Exception``.

        Asserted on the ``shutdown`` call, not on which accounts ran: the cancellation bounds what
        runs rather than guaranteeing anything about a particular account, so an assertion about the
        recorded passes would turn on scheduling. This one fails if the guard is removed.
        """
        shutdowns = []
        original = ThreadPoolExecutor.shutdown

        def recording(self, *args, **kwargs):
            """Record how each shutdown was asked for, then perform it.

            Args:
                self: The executor shutting down.
                *args: Positional arguments to the real shutdown.
                **kwargs: Keyword arguments to the real shutdown.

            Returns:
                Whatever the real shutdown returns.
            """
            shutdowns.append(kwargs)
            return original(self, *args, **kwargs)

        def interrupting(resolved):
            """Stand in for a pass the customer interrupted.

            Args:
                resolved: The scope, narrowed to this pass.

            Returns:
                Never; this always raises.

            Raises:
                KeyboardInterrupt: Always.
            """
            raise KeyboardInterrupt

        self.planned(member_account_ids=[MEMBER])
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(
                        PredicateEntry(APP_REGIONAL, lambda ev: passed(APP_REGIONAL, ev, "fine")),
                    ),
                    gather=interrupting,
                ),
            ),
        )

        with patch.object(ThreadPoolExecutor, "shutdown", recording):
            with pytest.raises(KeyboardInterrupt):
                self.run()

        # The first shutdown is the one that has to drop the queue. Asserting merely that some
        # shutdown cancelled would also pass on a pool that cancelled only after having already
        # waited for the queue to drain.
        assert shutdowns, "no shutdown was performed at all"
        assert shutdowns[0] == {"wait": False, "cancel_futures": True}, shutdowns

    def test_every_pass_is_timed_under_the_account_it_ran_in(self, writes):
        # Per pass rather than per run, because the two totals lead to opposite fixes: a run that is
        # slow across every account wants a wider pool, and a run that is slow in one account wants
        # that account looked at. A single elapsed_seconds cannot distinguish them.
        #
        # The times themselves are not asserted, a real clock over stubbed gathers rounds to 0.0
        # and pinning it would only pin the stub, so what is asserted is that every pass is
        # accounted for and none is attributed to an account that did not run one.
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert set(report.pass_seconds) == {CALLER, MEMBER}

    def test_an_account_assessed_by_two_passes_is_timed_once(self, writes):
        # The management account is two passes, one for the organization-wide reads and one for its
        # own configuration. Two keys for one account would read as two accounts in a report whose
        # whole purpose is to say which account was slow, so the passes are summed under it.
        resolved = self.planned(management_account_id=MGMT)
        self.observing(("Config", APP_REGIONAL), ("Organizations", ORG_GLOBAL))
        report, _ = self.run()
        assert len([target for target in resolved.targets if target.account_id == MGMT]) == 2
        assert sorted(report.pass_seconds) == sorted({CALLER, MGMT})

    def test_each_account_is_read_through_its_own_role(self, writes):
        # The step the old rule was missing entirely: it gated a check on the caller's identity and
        # skipped it everywhere else, so no call was ever made with another account's credentials.
        self.planned(member_account_ids=[MEMBER])
        seen = self.observing(("Config", APP_REGIONAL))
        self.run()
        assert {(pass_["account"], pass_["route"]) for pass_ in seen} == {
            (CALLER, ""),
            (MEMBER, MEMBER),
        }

    def test_a_worker_thread_reads_the_account_it_was_handed(self, writes):
        # The reason each pass is submitted through copy_context().run. The account being read is a
        # ContextVar, so a worker that inherited the pool thread's context instead would read
        # whichever account the previous task left behind and have its verdicts filed under this
        # one -- the same silent misattribution, moved from the client cache into the fan-out.
        self.planned(member_account_ids=[MEMBER])
        seen = self.observing(("Config", APP_REGIONAL))
        self.run()
        member = next(pass_ for pass_ in seen if pass_["account"] == MEMBER)
        assert member["route"] == MEMBER
        assert member["thread"].startswith("sra-assess")

    def test_a_member_accounts_verdicts_are_filed_under_it_and_not_under_the_caller(self, writes):
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert APP_REGIONAL in {v.check_id for v in report.by_account[MEMBER]}

    def test_a_member_accounts_gap_is_recorded_against_that_account(self, writes):
        # What a customer acts on: a finding carrying the caller's account id sends them to the
        # wrong console, and the finding identity it is stored under -- (check, account, region) --
        # is the wrong one, so the gap is never resolved when they fix it.
        self.planned(member_account_ids=[MEMBER])
        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(
                        PredicateEntry(
                            APP_REGIONAL,
                            lambda ev: failed(APP_REGIONAL, ev, "no recorder", "a gap"),
                        ),
                    ),
                    gather=lambda resolved: {r: r for r in resolved.regions},
                ),
            ),
        )
        self.run()
        recorded = [item for call in writes for item in call["findings"]]
        assert {item["account_id"] for item in recorded} == {CALLER, MEMBER}

    def test_one_write_declares_each_account_and_region_at_most_once(self, writes):
        # The shape where the batch and the declared scope cannot disagree. Two writes declaring the
        # same pair would have the second resolve what the first had just recorded.
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        self.run()
        pairs = self.declared(writes)
        assert len(pairs) == len(set(pairs))
        assert {account_id for account_id, _ in pairs} == {CALLER, MEMBER}

    def test_no_account_outside_the_plan_is_ever_declared_assessed(self, writes):
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        planned = {target.account_id for target in report.scope.targets}
        assert {account_id for account_id, _ in self.declared(writes)} <= planned

    def test_the_management_accounts_own_configuration_is_read_through_its_role(self, writes):
        self.planned(management_account_id=MGMT)
        seen = self.observing(("CloudTrail", MGMT_ROUTED))
        self.run()
        assert {"account": MGMT, "route": MGMT} in [
            {"account": p["account"], "route": p["route"]} for p in seen
        ]

    def test_the_organizations_evidence_is_read_with_the_ambient_credentials(self, writes):
        # The half of the management account's pass that must not be routed: resolving that this
        # account *is* the management account took a DescribeOrganization with these very
        # credentials, so reading the organization's structure through an assumed role would trade a
        # pass that works for one that needs a deployment. Attribution is unaffected -- the verdicts
        # are still the management account's.
        self.planned(management_account_id=MGMT)
        seen = self.observing(("Organizations", ORG_GLOBAL), ("CloudTrail", MGMT_ROUTED))
        report, _ = self.run()
        organizations = [pass_ for pass_ in seen if pass_["service"] == "Organizations"]
        assert [(pass_["account"], pass_["route"]) for pass_ in organizations] == [(MGMT, "")]
        assert ORG_GLOBAL in {v.check_id for v in report.by_account[MGMT]}

    def test_configs_delegation_checks_are_read_with_the_ambient_credentials_too(self, writes):
        # SRA-CONFIG-07 and -08 read only organizations:ListDelegatedAdministrators, which answers a
        # delegated administrator as well as the management account, so they ride with the
        # Organizations checks rather than needing a role in the management account.
        self.planned(management_account_id=MGMT)
        seen = self.observing(("Config", MGMT_GLOBAL), ("CloudTrail", MGMT_ROUTED))
        self.run()
        config = [pass_ for pass_ in seen if pass_["service"] == "Config"]
        assert [(pass_["account"], pass_["route"]) for pass_ in config] == [(MGMT, "")]

    def test_a_single_account_run_routes_nowhere(self, writes):
        # The reason the plan puts the caller first with an empty route: a customer with
        # no customer role deployed anywhere gets the run they got before any of this existed. Not
        # on the calling thread any more: under the deadline only a pass on another thread is one
        # the runner can stop waiting for.
        self.planned()
        seen = self.observing(("Config", APP_REGIONAL))
        self.run()
        assert len(seen) == 1
        assert (seen[0]["service"], seen[0]["account"], seen[0]["route"]) == ("Config", CALLER, "")
        assert seen[0]["thread"].startswith("sra-assess")

    def test_accounts_past_the_cap_are_named_in_the_report(self, writes):
        many = [f"{n:012d}" for n in range(1, MAX_ACCOUNTS_PER_RUN + 5)]
        resolved = self.planned(member_account_ids=many)
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert resolved.dropped_accounts
        assert any(str(resolved.dropped_accounts) in error for error in report.errors)
        assert any("left untouched" in error for error in report.errors)
        # And says how to assess them: a report naming a cap should name the setting that moves it.
        assert any("SRA_MAX_ACCOUNTS_PER_RUN" in error for error in report.errors)

    def test_a_lost_fan_out_is_named_in_the_report(self, writes):
        # An organization that could not be listed assesses the caller and the designated accounts
        # and looks exactly like a standalone run. Reported for the same reason the caps are: a run
        # that quietly covers fewer accounts than the customer has reads as a clean sweep of all of
        # them.
        self.planned(members_unresolved="AccessDenied")
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert any("could not be listed" in error for error in report.errors)
        assert any("AccessDenied" in error for error in report.errors)
        assert any("left untouched" in error for error in report.errors)

    def test_a_listed_organization_reports_no_lost_fan_out(self, writes):
        self.planned(member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert not any("could not be listed" in error for error in report.errors)

    def test_a_lost_fan_out_is_the_first_error(self, writes):
        # Usually the cause of much of what follows it, so it is what a reader should see first.
        self.planned(members_unresolved="AccessDenied")
        self.observing(("Config", APP_REGIONAL))
        report, _ = run_assessment(
            region=REGION, services=["Config", "inspector"], working_directory=self.directory
        )
        assert len(report.errors) > 1
        assert "could not be listed" in report.errors[0]

    def test_from_the_management_account_a_lost_fan_out_names_no_registration(self, writes):
        self.planned(members_unresolved="AccessDenied")
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert "delegated administrator" not in report.errors[0]

    def test_from_elsewhere_a_lost_fan_out_names_the_registration_that_fixes_it(self, writes):
        # From the audit account a refused ListAccounts almost always means the account is not a
        # delegated administrator, and that is a different fix from a missing grant.
        self.planned(management_account_id=MGMT, members_unresolved="AccessDenied")
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert f"{CALLER} is not the management account ({MGMT})" in report.errors[0]
        assert "registered delegated administrator" in report.errors[0]

    def test_with_no_role_in_the_management_account_its_own_checks_are_not_attempted(self, writes):
        # SRA_AGENT_MANAGEMENT_ROLE=none. The organization reads still run with the caller's own
        # credentials; the rest of the management account is reported, never routed to.
        self.planned(management_account_id=MGMT, management_role_absent=True)
        seen = self.observing(("Organizations", ORG_GLOBAL), ("CloudTrail", MGMT_ROUTED))
        report, _ = self.run()
        assert [(p["service"], p["account"], p["route"]) for p in seen if p["account"] == MGMT] == [
            ("Organizations", MGMT, "")
        ]
        organizations = [v for v in report.by_account[MGMT] if v.check_id == ORG_GLOBAL]
        assert organizations
        assert not any(MANAGEMENT_ROLE_ENV in v.reason for v in organizations)

    def test_with_no_role_in_the_management_account_its_checks_skip_naming_the_setting(
        self, writes
    ):
        self.planned(management_account_id=MGMT, management_role_absent=True)
        self.observing(("Organizations", ORG_GLOBAL), ("CloudTrail", MGMT_ROUTED))
        report, _ = self.run()
        skipped_here = [v for v in report.by_account[MGMT] if v.check_id == MGMT_ROUTED]
        assert skipped_here and all(v.is_skip for v in skipped_here)
        assert all(v.skip_type == ErrorType.ROLE_NOT_DEPLOYED.value for v in skipped_here)
        assert all(MANAGEMENT_ROLE_ENV in v.reason for v in skipped_here)
        # Asked for, so not an error.
        assert not any(MANAGEMENT_ROLE_ENV in error for error in report.errors)

    def test_a_refused_delegated_read_is_reported_once(self, writes):
        # It explains why every refusal in the run reads as access_denied, so it belongs in the
        # report and not only in a log line the customer will not see.
        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_role_deployments",
            lambda *args, **kwargs: RoleDeploymentRead(note="the StackSet read was refused"),
        )
        self.planned(management_account_id=MGMT, member_account_ids=[MEMBER])
        self.observing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert report.errors.count("the StackSet read was refused") == 1

    def test_the_setting_reaches_the_coverage_read(self, writes):
        seen = []

        def resolve(region, management_account_id="", caller_id="", management_role_absent=False):
            """Record the setting the runner passed.

            Args:
                region: Unused.
                management_account_id: Unused.
                caller_id: Unused.
                management_role_absent: Recorded.

            Returns:
                No authority.
            """
            seen.append(management_role_absent)
            return RoleDeploymentRead()

        self.monkeypatch.setattr(f"{RUNNER_MODULE}.resolve_role_deployments", resolve)
        self.planned(
            management_account_id=MGMT, management_role_absent=True, member_account_ids=[MEMBER]
        )
        self.observing(("Config", APP_REGIONAL))
        self.run()
        assert seen == [True]

    def test_the_management_account_is_published_for_the_run(self, writes):
        # What lets a refusal there name both remedies; see helpers/role_deployment.
        published = []

        @contextmanager
        def recording(deployments, management_account_id=""):
            """Record what the runner published.

            Args:
                deployments: The map, unused.
                management_account_id: The management account published.

            Yields:
                None.
            """
            published.append(management_account_id)
            yield

        self.monkeypatch.setattr(f"{RUNNER_MODULE}.role_deployments", recording)
        self.planned(management_account_id=MGMT)
        self.observing(("CloudTrail", MGMT_ROUTED))
        self.run()
        assert published == [MGMT]

    def test_with_no_role_in_the_management_account_its_findings_are_exempted(self, writes):
        # The SKIPs travel with the write, so the management account's recorded CloudTrail gaps are
        # left open rather than resolved by a run that did not look.
        self.planned(management_account_id=MGMT, management_role_absent=True)
        self.observing(("Organizations", ORG_GLOBAL), ("CloudTrail", MGMT_ROUTED))
        self.run()
        exempted = {
            item["check_id"]
            for call in writes
            for item in call["unassessed"]
            if item["account_id"] == MGMT
        }
        assert MGMT_ROUTED in exempted

    def test_a_dropped_account_is_never_declared_assessed(self, writes):
        # Nothing was read there, so declaring it would resolve every finding previously recorded
        # against that account on the strength of a run that skipped it entirely.
        many = [f"{n:012d}" for n in range(1, MAX_ACCOUNTS_PER_RUN + 5)]
        resolved = self.planned(member_account_ids=many)
        self.observing(("Config", APP_REGIONAL))
        self.run()
        assessed = {account_id for account_id, _ in self.declared(writes)}
        assert not assessed & set(resolved.dropped_accounts)


class TestAnAccountTheRoleIsNotDeployedIn:
    """One unreachable account costs its own checks and nothing else.

    Driven through the real ``safe_call``/``get_client`` path rather than by stubbing the verdicts,
    because the property under test is a property of that path: an AssumeRole that cannot be made
    has to arrive at the evidence layer as an access-denied error, become a SKIP naming the role,
    and never be read by a predicate as an absent resource. A false FAIL here would report a
    correctly configured account as a gap; a PASS would report an unread one as clean.
    """

    @pytest.fixture
    def run(self, monkeypatch, tmp_path):
        """Assess the caller plus one member account whose role cannot be assumed.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            A no-argument function returning the ``(report, calls)`` pair.
        """
        calls = []

        def writer(**kwargs):
            """Record one write.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written(unassessed=len(kwargs["unassessed"]))

        def refuse(account_id, region):
            """Stand in for an account with no customer role deployed.

            Args:
                account_id: The account being assumed into.
                region: The region, ignored.

            Raises:
                AssumeRoleFailed: Always.
            """
            raise AssumeRoleFailed(account_id, "the role does not exist")

        def gather(resolved):
            """Read one thing per region, through whichever account this pass is about.

            Args:
                resolved: The scope, narrowed to this pass.

            Returns:
                The safe_call response per region, success for the caller and access_denied for
                the account whose role cannot be assumed.
            """
            return {
                region: safe_call(
                    "config",
                    region,
                    "describe_configuration_recorders",
                    lambda client: {"ok": True},
                )
                for region in resolved.regions
            }

        def predicate(bundle):
            """Pass when the evidence was readable, and refuse to judge when it was not.

            Args:
                bundle: The safe_call response for the region.

            Returns:
                The verdict.

            Raises:
                Unassessable: When the evidence could not be read, which is what every real
                    predicate does with an error response.
            """
            if bundle["status"] != "success":
                raise Unassessable(bundle["message"])
            return passed(APP_REGIONAL, REGION, "a recorder is on")

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        monkeypatch.setattr(f"{CLIENT_MODULE}.session_for", refuse)
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda region, working: (scope(member_account_ids=[MEMBER]), None),
        )
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(PredicateEntry(APP_REGIONAL, predicate),),
                    gather=gather,
                ),
            ),
        )

        def assess():
            """Run the assessment.

            Returns:
                The ``(report, calls)`` pair.
            """
            report, error = run_assessment(region=REGION, working_directory=str(tmp_path))
            assert error is None
            return report, calls

        return assess

    def test_the_run_does_not_abort(self, run):
        report, _ = run()
        assert set(report.accounts) == {CALLER, MEMBER}

    def test_the_reachable_account_is_still_graded(self, run):
        # What makes the rest of this class mean something: the same run that could not read the
        # member account read the caller's evidence and passed the check.
        report, _ = run()
        assert [v.check_id for v in report.by_account[CALLER] if not v.is_skip] == [APP_REGIONAL]

    def test_the_unreachable_accounts_check_is_unassessed(self, run):
        report, _ = run()
        member = [v for v in report.by_account[MEMBER] if v.check_id == APP_REGIONAL]
        assert member
        assert all(v.is_skip for v in member)

    def test_no_unreachable_check_is_a_fail_or_a_pass(self, run):
        # The invariant, stated as bluntly as it can be: AccessDenied is not evidence of anything.
        report, _ = run()
        assert not [v for v in report.by_account[MEMBER] if v.is_fail]
        assert not [v for v in report.by_account[MEMBER] if not v.is_skip]

    def test_the_reason_names_the_account_and_the_role_to_deploy(self, run):
        # Actionable or it is noise: a customer reading "skipped" learns nothing, and one reading
        # that SraAgentCustomerRole is missing from this account knows what to deploy.
        report, _ = run()
        reason = next(v.reason for v in report.by_account[MEMBER] if v.check_id == APP_REGIONAL)
        assert MEMBER in reason
        assert "SraAgentCustomerRole" in reason

    def test_the_unassessed_check_travels_as_an_exemption(self, run):
        # Recorded rather than merely reported: the account is declared assessed for the regions it
        # was read in, so a check absent from that batch without an exemption would have its
        # previously recorded gap resolved by a run that could not look at it.
        _, calls = run()
        # Read per item rather than per call: one batch covers every account, so the account is on
        # the exemption and the finding, not on the call.
        exempted = {
            item["check_id"]
            for call in calls
            for item in call["unassessed"]
            if item["account_id"] == MEMBER
        }
        assert APP_REGIONAL in exempted
        assert not [
            item for call in calls for item in call["findings"] if item["account_id"] == MEMBER
        ]


class TestTheRunSaysWhichKindOfUnreachableItWas:
    """The same unreachable account, with the role deployment's own record behind the answer.

    The class above is this run without that record, and its skips say ``access_denied`` -- which is
    all that can honestly be said when nothing distinguishes a role that is absent from a role that
    refused. Here the StackSet has been read, it does not list the member account, and the skip says
    so. Both classes matter: the second is the improvement and the first is what every customer who
    deployed the role per-account still gets.

    Driven through the real ``safe_call`` path for the same reason: what is under test is that the
    classification survives ``safe_call`` -> ``Lookup.of`` -> ``Unassessable`` -> ``Verdict``, four
    layers that each had to carry a value none of them knew about before.
    """

    @pytest.fixture
    def run(self, monkeypatch, tmp_path):
        """Assess the caller plus one member account the StackSet never reached.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            A no-argument function returning the ``(report, resolver_calls)`` pair.
        """
        resolver_calls = []

        def resolve(region, management_account_id="", caller_id="", management_role_absent=False):
            """Stand in for the CloudFormation read, recording how it was called.

            Args:
                region: The region the runner asked about.
                management_account_id: The management account the runner passed.
                caller_id: The caller the runner passed.
                management_role_absent: Whether the runner said management has no role.

            Returns:
                A read naming the caller as deployed and the member account as not.
            """
            resolver_calls.append(
                (
                    region,
                    management_account_id,
                    current_target_account(),
                    caller_id,
                    management_role_absent,
                )
            )
            return RoleDeploymentRead(deployments={CALLER: True, MEMBER: False})

        def refuse(account_id, region):
            """Stand in for an account whose role was never deployed.

            Args:
                account_id: The account being assumed into.
                region: The region, ignored.

            Raises:
                AssumeRoleFailed: Always, flagged as the target's own refusal -- which is what
                    ``session_for`` does for a refusal it remembers, and the only shape of this
                    exception the deployment record is allowed to answer for.
            """
            raise AssumeRoleRefused(account_id, "no role here")

        def gather(resolved):
            """Read one thing per region through whichever account this pass is about.

            Args:
                resolved: The scope, narrowed to this pass.

            Returns:
                The safe_call response per region.
            """
            return {
                region: safe_call(
                    "config",
                    region,
                    "describe_config_rules",
                    lambda client: {"ok": True},
                )
                for region in resolved.regions
            }

        def predicate(bundle):
            """Pass on readable evidence, and refuse to judge otherwise.

            Args:
                bundle: The safe_call response for the region.

            Returns:
                The verdict.

            Raises:
                Unassessable: When the evidence could not be read, carrying the classification the
                    way every real predicate does -- through ``Lookup``.
            """
            lookup = Lookup.of(bundle)
            lookup.require("the Config rules")
            return passed(APP_REGIONAL, REGION, "rules are there")

        monkeypatch.setattr(
            f"{WRITING_MODULE}.record_assessment_findings", lambda **kwargs: written(unassessed=1)
        )
        monkeypatch.setattr(f"{CLIENT_MODULE}.session_for", refuse)
        # Overrides conftest's autouse stub, which returns None so that no unit test reaches
        # CloudFormation. This is the one class that wants an answer from it.
        monkeypatch.setattr(f"{RUNNER_MODULE}.resolve_role_deployments", resolve)
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope",
            lambda region, working: (scope(member_account_ids=[MEMBER]), None),
        )
        monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(PredicateEntry(APP_REGIONAL, predicate),),
                    gather=gather,
                ),
            ),
        )

        def assess():
            """Run the assessment.

            Returns:
                The ``(report, resolver_calls)`` pair.
            """
            report, error = run_assessment(region=REGION, working_directory=str(tmp_path))
            assert error is None
            return report, resolver_calls

        return assess

    def test_the_skip_says_the_role_was_never_deployed(self, run):
        # The whole point, and the value the report groups by: an account a rollout has not reached
        # is counted separately from an account whose role is present and missing a grant.
        report, _ = run()
        member = [v for v in report.by_account[MEMBER] if v.check_id == APP_REGIONAL]
        assert member
        assert {v.skip_type for v in member} == {ErrorType.ROLE_NOT_DEPLOYED.value}

    def test_the_reason_says_to_deploy_rather_than_to_grant(self, run):
        report, _ = run()
        reason = next(v.reason for v in report.by_account[MEMBER] if v.check_id == APP_REGIONAL)
        assert "deploy it there rather than adjusting permissions" in reason
        assert "must allow" not in reason

    def test_it_is_still_a_skip_and_never_a_pass_or_a_fail(self, run):
        # Unchanged and non-negotiable: a better description of why a check could not be read is not
        # a licence to conclude anything from it.
        report, _ = run()
        assert all(v.is_skip for v in report.by_account[MEMBER])

    def test_the_reachable_account_is_still_graded(self, run):
        report, _ = run()
        assert [v.check_id for v in report.by_account[CALLER] if not v.is_skip] == [APP_REGIONAL]

    def test_the_stackset_is_read_once_for_the_whole_run(self, run):
        # Once, not once per account: every pass would otherwise make the same call and get the same
        # answer, and the run fans out over as many accounts as the organization has.
        _, resolver_calls = run()
        assert len(resolver_calls) == 1

    def test_the_stackset_is_read_with_the_agents_own_credentials(self, run):
        # The routing contextvar must be empty at the call, because inside a pass safe_call would
        # sign the CloudFormation read by assuming the customer role in the account being read --
        # asking a member account about the StackSet that was supposed to deploy to it.
        _, resolver_calls = run()
        assert resolver_calls[0][2] == ""

    def test_the_management_account_is_passed_so_it_is_not_reported_as_missing(self, run):
        # A service-managed StackSet targeting the organization root deploys to member accounts
        # only, so without this the management account would be the one account the run confidently
        # reported as lacking the role it certainly has.
        _, resolver_calls = run()
        assert resolver_calls[0][:2] == (REGION, CALLER)

    def test_the_caller_is_passed_so_the_read_is_addressed_from_where_it_is_made(self, run):
        # Outside the management account the StackSet has to be read as a delegated administrator,
        # and only the resolver knows how; it needs to be told who is asking.
        _, resolver_calls = run()
        assert resolver_calls[0][3] == CALLER

    def test_the_management_role_setting_is_passed_through(self, run):
        # So the management account is not marked as holding a role the customer said it lacks.
        _, resolver_calls = run()
        assert resolver_calls[0][4] is False


class TestOnePassBreakingOutsideAnyService:
    """A pass that fails before any service could account for itself still exempts its checks.

    ``_evaluate_target`` isolates each service, so what is left over is everything around them --
    the routing block, the not-selected sweep -- and a failure there used to come back out of
    ``future.result()`` and abort a run holding nineteen other accounts' verdicts. Returning an
    empty batch instead would be worse than aborting: an empty batch is not declared assessed for
    a single-pass account, but the management account gets two passes, so the surviving pass would
    declare the account assessed and resolve the broken pass's findings by their absence. Hence the
    SKIPs, and hence their being filtered to the services the broken pass actually covered.

    Driven by making the routing block itself raise, which is one of the two seams the handler
    exists for, rather than by stubbing out what it wraps.
    """

    @pytest.fixture
    def broken(self, monkeypatch, tmp_path):
        """Fail whichever pass routes to a named account, and record the writes.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            A function taking the route to break and the scope overrides, returning the
            ``(report, calls)`` triple-free pair once the assessment has run.
        """
        calls = []
        real = target_account

        def writer(**kwargs):
            """Record one write.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(kwargs)
            return written(recorded=len(kwargs["findings"]), unassessed=len(kwargs["unassessed"]))

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)

        def assess(route, services, **overrides):
            """Run an assessment in which one pass breaks.

            Args:
                route: The route whose pass raises on entry.
                services: ``(service, check_id)`` pairs to register, replacing the real five.
                **overrides: AssessmentScope constructor arguments to replace.

            Returns:
                The ``(report, calls)`` pair.
            """

            def routing(account_id):
                """Enter the routing block, or break instead.

                Args:
                    account_id: The account the pass reads through.

                Returns:
                    The real context manager, for every pass but the broken one.

                Raises:
                    RuntimeError: For the pass under test.
                """
                if account_id == route:
                    raise RuntimeError("the context could not be entered")
                return real(account_id)

            monkeypatch.setattr(f"{RUNNER_MODULE}.target_account", routing)
            monkeypatch.setattr(
                f"{RUNNER_MODULE}.resolve_scope",
                lambda region, working: (scope(**overrides), None),
            )
            monkeypatch.setattr(
                f"{RUNNER_MODULE}.SERVICE_MODULES",
                tuple(
                    ServiceModule(
                        service=service,
                        predicates=(PredicateEntry(check_id, _passes(check_id)),),
                        gather=lambda resolved: {r: r for r in resolved.regions},
                    )
                    for service, check_id in services
                ),
            )
            report, error = run_assessment(region=REGION, working_directory=str(tmp_path))
            assert error is None
            return report, calls

        return assess

    def test_the_run_does_not_abort(self, broken):
        report, _ = broken(MEMBER, [("Config", APP_REGIONAL)], member_account_ids=[MEMBER])
        assert set(report.accounts) == {CALLER, MEMBER}

    def test_the_other_accounts_are_still_graded(self, broken):
        report, _ = broken(MEMBER, [("Config", APP_REGIONAL)], member_account_ids=[MEMBER])
        assert [v.check_id for v in report.by_account[CALLER] if not v.is_skip] == [APP_REGIONAL]

    def test_the_broken_passes_checks_are_unassessed_rather_than_missing(self, broken):
        report, _ = broken(MEMBER, [("Config", APP_REGIONAL)], member_account_ids=[MEMBER])
        member = report.by_account[MEMBER]
        assert member
        assert all(v.is_skip for v in member)
        assert APP_REGIONAL in {v.check_id for v in member}

    def test_the_reason_names_what_broke(self, broken, caplog):
        # The reason names the exception type; its message is in the server log only.
        report, _ = broken(MEMBER, [("Config", APP_REGIONAL)], member_account_ids=[MEMBER])
        reason = next(v.reason for v in report.by_account[MEMBER] if v.check_id == APP_REGIONAL)
        assert "RuntimeError" in reason
        assert "the context could not be entered" not in reason
        assert "the context could not be entered" in caplog.text
        assert any("RuntimeError" in error for error in report.errors)

    def test_the_exemptions_travel_with_the_write(self, broken):
        # The point of emitting the SKIPs at all: the account is declared assessed for the regions
        # the batch names, so a check absent from it without an exemption is read as fixed.
        report, calls = broken(MEMBER, [("Config", APP_REGIONAL)], member_account_ids=[MEMBER])
        declared = {
            (item["account_id"], item["region"])
            for call in calls
            for item in call["assessed"] or ()
        }
        assert any(account == MEMBER for account, _ in declared)
        exempted = {
            item["check_id"]
            for call in calls
            for item in call["unassessed"]
            if item["account_id"] == MEMBER
        }
        assert APP_REGIONAL in exempted
        assert not [
            item for call in calls for item in call["findings"] if item["account_id"] == MEMBER
        ]

    def test_a_sibling_pass_over_the_same_account_is_untouched(self, broken):
        # The management account is read by two passes, and only one of them is routed. The broken
        # one must exempt the checks it covered and no others: claiming the sibling's checks too
        # would report a check that was graded in the same write as unassessed.
        report, _ = broken(
            MGMT,
            [("Organizations", ORG_GLOBAL), ("CloudTrail", MGMT_ROUTED)],
            management_account_id=MGMT,
        )
        graded = {v.check_id for v in report.by_account[MGMT] if not v.is_skip}
        assert ORG_GLOBAL in graded
        assert MGMT_ROUTED not in graded
        assert MGMT_ROUTED in {v.check_id for v in report.by_account[MGMT] if v.is_skip}


class TestOneRegionUnderADeadline:
    """What a run in one approved Region covers, and what the deadline does to a pass it ends."""

    @pytest.fixture
    def writes(self, monkeypatch, tmp_path):
        """Record every record_findings call, and whether the deadline had passed when it was made.

        Args:
            monkeypatch: The pytest fixture.
            tmp_path: The working directory.

        Returns:
            The list the writes are appended to.
        """
        calls = []

        def writer(**kwargs):
            """Record one write and report it as fully successful.

            Args:
                **kwargs: The record_findings arguments.

            Returns:
                The ToolResponse.
            """
            calls.append(dict(kwargs, deadline_passed=deadline_passed()))
            return written(recorded=len(kwargs["findings"]), unassessed=len(kwargs["unassessed"]))

        monkeypatch.setattr(f"{WRITING_MODULE}.record_assessment_findings", writer)
        self.directory = str(tmp_path)
        self.monkeypatch = monkeypatch
        return calls

    def planned(self, **overrides):
        """Resolve to a scope with the given plan.

        Args:
            **overrides: AssessmentScope constructor arguments to replace.

        Returns:
            The scope the run will use.
        """
        resolved = scope(**overrides)
        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.resolve_scope", lambda region, working: (resolved, None)
        )
        return resolved

    def passing(self, *services, hold=None):
        """Register services that pass one check each, optionally holding one account's pass.

        Args:
            *services: ``(service, check_id)`` pairs to register, replacing the real five.
            hold: ``(account_id, event)``: that account's gather waits on the event, standing in for
                an AWS call that does not come back.

        Returns:
            The list of ``(service, account)`` each gather that ran appends to.
        """
        seen = []

        def module_for(service, check_id):
            """Build one passing service module.

            Args:
                service: The registry service string.
                check_id: A check of that service to pass.

            Returns:
                The ServiceModule.
            """

            def gather(resolved):
                """Record the pass, wait if it is the held one, and return a bundle per region.

                Args:
                    resolved: The scope, narrowed to this pass.

                Returns:
                    The region as its own evidence bundle.
                """
                seen.append((service, resolved.assessed_account))
                if hold is not None and resolved.assessed_account == hold[0]:
                    hold[1].wait(10)
                return {region: region for region in resolved.regions}

            return ServiceModule(
                service=service,
                predicates=(PredicateEntry(check_id, lambda ev: passed(check_id, ev, "fine")),),
                gather=gather,
            )

        self.monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            tuple(module_for(service, check_id) for service, check_id in services),
        )
        return seen

    def run(self, region=REGION):
        """Run an assessment in the fixture's working directory.

        Args:
            region: The Region asked for.

        Returns:
            The (report, error) pair.
        """
        return run_assessment(region=region, working_directory=self.directory)

    @staticmethod
    def declared(calls):
        """Every (account, region) pair the writes declared assessed.

        Args:
            calls: The recorded record_findings calls.

        Returns:
            The pairs, in write order.
        """
        return [
            (item["account_id"], item["region"])
            for call in calls
            for item in call["assessed"] or ()
        ]

    def test_a_run_in_another_approved_region_neither_grades_nor_declares_global(self, writes):
        # The organization-wide findings belong to the home Region's run. Declaring "global" here
        # with nothing to say about it would resolve every one of them.
        self.planned(regions=[OTHER_REGION], approved_regions=[REGION, OTHER_REGION])
        seen = self.passing(("Config", APP_REGIONAL), ("Organizations", ORG_GLOBAL))
        report, error = self.run(OTHER_REGION)
        assert error is None
        assert ("Organizations", CALLER) not in seen
        assert all(verdict.region != REGION_GLOBAL for verdict in report.verdicts)
        assert (CALLER, REGION_GLOBAL) not in self.declared(writes)
        assert (CALLER, OTHER_REGION) in self.declared(writes)
        # The last approved Region: no Region after it, and the home Region is not named again.
        assert report.scope.remaining_regions == []

    def test_the_home_regions_run_grades_and_declares_global(self, writes):
        self.planned(regions=[REGION], approved_regions=[REGION, OTHER_REGION])
        seen = self.passing(("Config", APP_REGIONAL), ("Organizations", ORG_GLOBAL))
        report, _ = self.run()
        assert ("Organizations", CALLER) in seen
        assert (CALLER, REGION_GLOBAL) in self.declared(writes)
        assert report.scope.remaining_regions == [OTHER_REGION]

    def test_an_owed_global_check_is_owed_only_by_the_home_regions_run(self, writes):
        # SRA-ORGANIZATIONS-08 is owed while the audit account is recorded absent, Organizations
        # selected or not. It is global, so only the home Region's run evaluates it:
        # the same scope from another approved Region owes nothing and grades nothing against
        # global. The home Region's half is what shows the module does owe the check, so the other
        # half has something to drop.
        from sra_agent_core.assess._organizations import absent_placement_checks

        placement = "SRA-ORGANIZATIONS-08"
        self.passing(("Config", APP_REGIONAL))
        organizations = ServiceModule(
            service="Organizations",
            predicates=(
                PredicateEntry(placement, lambda ev: passed(placement, REGION_GLOBAL, "fine")),
            ),
            gather=lambda resolved: {region: region for region in resolved.regions},
            owed_when_unselected=absent_placement_checks,
        )
        config = next(m for m in runner_module.SERVICE_MODULES if m.service == "Config")
        self.monkeypatch.setattr(f"{RUNNER_MODULE}.SERVICE_MODULES", (config, organizations))

        def run_in(region):
            """Assess Config alone in one approved Region of the same organization.

            Args:
                region: The Region this run assesses.

            Returns:
                The report.
            """
            self.planned(
                regions=[region],
                approved_regions=[REGION, OTHER_REGION],
                audit_account_id="",
                audit_account_outcome=DESIGNATION_ABSENT,
            )
            report, error = run_assessment(
                region=region, services=["Config"], working_directory=self.directory
            )
            assert error is None
            return report

        home = run_in(REGION)
        assert home.owed_checks == (placement,)
        assert [(v.check_id, v.region) for v in home.verdicts if v.check_id == placement] == [
            (placement, REGION_GLOBAL)
        ]

        elsewhere = run_in(OTHER_REGION)
        assert elsewhere.owed_checks == ()
        assert not [v for v in elsewhere.verdicts if v.check_id == placement]

    def test_a_pass_still_running_at_the_deadline_is_skipped_rather_than_waited_for(
        self, writes, monkeypatch
    ):
        monkeypatch.setenv("SRA_ASSESSMENT_DEADLINE_SECONDS", "0.5")
        self.planned(member_account_ids=[MEMBER])
        stuck = threading.Event()
        self.passing(("Config", APP_REGIONAL), hold=(MEMBER, stuck))
        try:
            started = time.monotonic()
            report, error = self.run()
            took = time.monotonic() - started
        finally:
            stuck.set()
        assert error is None
        # Returned at the deadline, not when the held pass gave up ten seconds later.
        assert took < 5
        member = report.by_account[MEMBER]
        assert member and all(
            verdict.is_skip and verdict.skip_type == ErrorType.DEADLINE_EXCEEDED.value
            for verdict in member
        )
        assert report.deadline_skips == len(member)
        assert report.deadline_seconds == 0.5
        # The account that finished is graded as usual.
        graded = [v for v in report.by_account[CALLER] if v.check_id == APP_REGIONAL]
        assert [verdict.is_skip for verdict in graded] == [False]
        assert "0.5-second deadline" in report.errors[0]
        # Its findings are exempted, not resolved: the scope is declared with the SKIPs beside it.
        assert (MEMBER, REGION) in self.declared(writes)
        exempted = [item for call in writes for item in call["unassessed"]]
        assert {"check_id": APP_REGIONAL, "account_id": MEMBER, "region": REGION} in exempted

    def test_a_timed_out_pass_types_only_the_selected_services_as_out_of_time(
        self, writes, monkeypatch
    ):
        # A services=["Config"] run whose pass is still running at the deadline. GuardDuty was
        # never selected, so its checks get the same "scoped to" SKIP a finished pass gives them,
        # not deadline_exceeded, and the next action names Config alone rather than asking for a
        # re-run of every service.
        from sra_agent_core.agents.gap_analysis import _coverage_actions_of

        monkeypatch.setenv("SRA_ASSESSMENT_DEADLINE_SECONDS", "0.3")
        self.planned()
        stuck = threading.Event()
        self.passing(
            ("Config", APP_REGIONAL), ("GuardDuty", "SRA-GUARDDUTY-01"), hold=(CALLER, stuck)
        )
        try:
            report, error = run_assessment(
                region=REGION, services=["Config"], working_directory=self.directory
            )
        finally:
            stuck.set()
        assert error is None
        verdicts = report.by_account[CALLER]
        config = [v for v in verdicts if get_check(v.check_id).service == "Config"]
        guardduty = [v for v in verdicts if get_check(v.check_id).service == "GuardDuty"]
        assert config and guardduty
        assert all(v.skip_type == ErrorType.DEADLINE_EXCEEDED.value for v in config)
        assert all(v.is_skip and v.skip_type == "" for v in guardduty)
        assert all("this run was scoped to ['Config']" in v.reason for v in guardduty)
        assert report.deadline_skips == len(config)
        (action,) = _coverage_actions_of(report)
        assert "services narrowed to Config to finish them" in action
        assert "GuardDuty" not in action

    def test_the_write_is_made_after_the_deadline_has_passed(self, writes, monkeypatch):
        # A write refused for lack of time would throw away every verdict the run reached.
        monkeypatch.setenv("SRA_ASSESSMENT_DEADLINE_SECONDS", "0.2")
        self.planned()
        stuck = threading.Event()
        self.passing(("Config", APP_REGIONAL), hold=(CALLER, stuck))
        try:
            report, _ = self.run()
        finally:
            stuck.set()
        assert writes and not any(call["deadline_passed"] for call in writes)
        assert report.deadline_skips == len(report.by_account[CALLER])

    def test_a_run_inside_its_deadline_reports_none_reached(self, writes):
        self.planned()
        self.passing(("Config", APP_REGIONAL))
        report, _ = self.run()
        assert report.deadline_skips == 0
        assert report.deadline_seconds == 100.0
        assert not any("deadline" in error for error in report.errors)

    def test_an_abandoned_pass_makes_no_aws_call_after_the_deadline(self, writes, monkeypatch):
        # The runner stops waiting for a pass at the deadline; the pass itself runs on. What keeps
        # it from reading on is safe_call refusing every call after the deadline, so the pass winds
        # down at its next call. Patched where safe_call looks it up: safe_call imports get_client
        # into its own module, so patching helpers.client would not reach it.
        monkeypatch.setenv("SRA_ASSESSMENT_DEADLINE_SECONDS", "0.05")
        self.planned()
        clients = []
        reads = []
        finished = threading.Event()

        def late(resolved):
            """Read after the deadline has passed, as an abandoned pass would.

            Args:
                resolved: The scope, narrowed to this pass.

            Returns:
                One bundle per region holding the read.
            """
            time.sleep(0.15)
            try:
                for region in resolved.regions:
                    reads.append(safe_call("config", region, "op", lambda c: {}))
            finally:
                finished.set()
            return {region: Lookup.of(read) for region, read in zip(resolved.regions, reads)}

        monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(
                        PredicateEntry(APP_REGIONAL, lambda ev: passed(APP_REGIONAL, ev, "fine")),
                    ),
                    gather=late,
                ),
            ),
        )
        # The module object, not the dotted path: sra_agent_core.helpers exports the safe_call
        # function, which shadows the submodule for attribute lookup.
        monkeypatch.setattr(
            importlib.import_module(SAFE_CALL_MODULE),
            "get_client",
            lambda *args, **kwargs: clients.append(args),
        )
        report, _ = self.run()
        # The run answered at the deadline with the pass unfinished.
        assert report.by_account[CALLER][0].skip_type == ErrorType.DEADLINE_EXCEEDED.value
        assert finished.wait(5), "the abandoned pass never reached its read"
        assert clients == []
        assert [read["error_type"] for read in reads] == [ErrorType.DEADLINE_EXCEEDED]

    def test_a_read_refused_inside_a_pass_the_runner_waits_for_becomes_a_skip(
        self, writes, monkeypatch
    ):
        # The other path to a deadline SKIP: a pass the runner still waits for, here because the
        # runner's wait is patched to be unbounded, reads after the deadline. safe_call refuses the
        # read, and the check is a SKIP carrying that refusal, through the evidence and the
        # predicate's require, rather than the runner's report of an unfinished pass.
        monkeypatch.setenv("SRA_ASSESSMENT_DEADLINE_SECONDS", "0.05")
        monkeypatch.setattr(runner_module, "seconds_left", lambda: None)
        self.planned()
        clients = []

        def late(resolved):
            """Read after the deadline has passed, in a pass the runner waits for.

            Args:
                resolved: The scope, narrowed to this pass.

            Returns:
                One bundle per region holding the refused read.
            """
            time.sleep(0.15)
            return {
                region: Lookup.of(safe_call("config", region, "op", lambda c: {}))
                for region in resolved.regions
            }

        def predicate(ev):
            """Require the read.

            Args:
                ev: The bundle.

            Returns:
                Never, since the read was refused.
            """
            ev.require("the recorder")
            return passed(APP_REGIONAL, REGION, "fine")

        monkeypatch.setattr(
            f"{RUNNER_MODULE}.SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(PredicateEntry(APP_REGIONAL, predicate),),
                    gather=late,
                ),
            ),
        )
        monkeypatch.setattr(
            importlib.import_module(SAFE_CALL_MODULE),
            "get_client",
            lambda *args, **kwargs: clients.append(args),
        )
        report, _ = self.run()
        (verdict,) = [v for v in report.by_account[CALLER] if v.check_id == APP_REGIONAL]
        assert verdict.is_skip
        assert verdict.skip_type == ErrorType.DEADLINE_EXCEEDED.value
        assert "reached its deadline first" in verdict.reason
        assert runner_module._PASS_OUT_OF_TIME not in verdict.reason
        assert report.deadline_skips == 1
        assert clients == []
