# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._engine running one service's table, accounting for the rest.

The invariant under test throughout: every check the registry lists for a service is accounted
for, by a verdict or by a SKIP naming a reason. A check is never silently absent and never
defaulted to a pass, because a check absent from the batch has its previously recorded findings
resolved, reported as fixed on the strength of a run that never looked.
"""

import dataclasses

import pytest

from sra_agent_core.assess._engine import duplicate_check_ids, run_service, unassessed_for
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._sources import select_source
from sra_agent_core.assess._verdict import (
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SKIP,
    MemberPredicateEntry,
    PredicateEntry,
    Unassessable,
    Verdict,
    failed,
    passed,
    skipped,
)
from sra_agent_core.checks import checks_for_service, get_check
from sra_agent_core.helpers import ErrorType
from sra_agent_core.tools.findings import REGION_GLOBAL

CALLER = "111111111111"
REGIONS = ["us-east-1", "us-west-2"]
# Two accounts a delegated administrator answers for, for the member fan-out tests.
MEMBER_A = "444444444444"
MEMBER_B = "555555555555"

# Config's rows, used because the engine reads the registry to know what to account for.
SERVICE = "Config"
# Two application-account regional rows, so a test can evaluate them from any account.
APP_REGIONAL = "SRA-CONFIG-01"
APP_REGIONAL_2 = "SRA-CONFIG-02"
# A management-account global row, for the gate and the global-region tests.
MGMT_GLOBAL = "SRA-CONFIG-07"
# A regional row that the gate can rule out, which Config has none of: its three regional rows are
# all application-account, so they are evaluated from anywhere. CloudTrail's are management.
GATED_SERVICE = "CloudTrail"
GATED_REGIONAL = "SRA-CLOUDTRAIL-01"


def scope(caller_id=CALLER, regions=None, **overrides):
    """Build a scope whose caller is the management and audit account unless overridden.

    Args:
        caller_id: The account the credentials belong to.
        regions: The regions to assess; defaults to both.
        **overrides: Further AssessmentScope constructor arguments.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": caller_id,
        "caller_name": "Mgmt",
        "regions": list(regions or REGIONS),
        "management_account_id": caller_id,
        "audit_account_id": caller_id,
        "log_archive_account_id": caller_id,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def unreachable_management(**overrides):
    """Build a scope no pass of which plays the management role.

    The gate only reports a role this run could not reach: a management account named in context
    is planned and routed to, so naming a foreign account id would leave the check to that
    account's pass rather than skipping it. The role goes unplayed when the management account
    could not be determined at all, which is what this builds.

    Args:
        **overrides: Further AssessmentScope constructor arguments.

    Returns:
        The scope.
    """
    kwargs = {
        "management_account_id": "",
        "management_unresolved": "AccessDenied calling organizations:DescribeOrganization",
    }
    kwargs.update(overrides)
    return scope(**kwargs)


def bundles_for(scope_obj):
    """Gather a trivial bundle per region: the region code itself.

    Args:
        scope_obj: The assessment scope.

    Returns:
        One bundle per assessed region.
    """
    return {region: region for region in scope_obj.regions}


def by_id(verdicts):
    """Group verdicts by check id.

    Args:
        verdicts: The verdicts to group.

    Returns:
        check_id to the list of its verdicts, in order.
    """
    grouped = {}
    for verdict in verdicts:
        grouped.setdefault(verdict.check_id, []).append(verdict)
    return grouped


def always(check_id, build=passed):
    """Register a predicate that returns the same verdict for whatever region it is given.

    Args:
        check_id: The check to register.
        build: A verdict builder taking (check_id, region, evidence).

    Returns:
        The PredicateEntry.
    """

    def evaluate(region):
        """Return the verdict for one region.

        Args:
            region: The bundle, which in these tests is the region code.

        Returns:
            The verdict.
        """
        if build is failed:
            return failed(check_id, region, "observed", "a gap")
        if build is skipped:
            return skipped(check_id, region, "a reason")
        return passed(check_id, region, "observed")

    return PredicateEntry(check_id, evaluate)


class TestEveryCheckIsAccountedFor:
    """The core invariant: no check vanishes from the report."""

    def test_a_service_with_no_predicates_reports_every_check_as_unassessed(self):
        verdicts = run_service(SERVICE, (), bundles_for, scope())
        assert {v.check_id for v in verdicts} == {c.check_id for c in checks_for_service(SERVICE)}
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)

    def test_an_unported_check_says_so_and_says_it_is_not_a_pass(self):
        verdicts = by_id(run_service(SERVICE, (), bundles_for, scope()))
        reason = verdicts[APP_REGIONAL][0].reason
        assert "no pass/fail logic has been ported" in reason
        assert "not a pass" in reason

    def test_a_registered_check_is_evaluated_and_the_rest_are_still_reported(self):
        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope()))
        assert all(v.verdict == VERDICT_PASS for v in verdicts[APP_REGIONAL])
        assert verdicts[APP_REGIONAL_2][0].verdict == VERDICT_SKIP
        assert len(verdicts) == len(checks_for_service(SERVICE))

    def test_only_limits_the_run_to_the_checks_it_names(self):
        table = (always(APP_REGIONAL), always(APP_REGIONAL_2))
        verdicts = by_id(run_service(SERVICE, table, bundles_for, scope(), only={APP_REGIONAL}))
        assert set(verdicts) == {APP_REGIONAL}
        assert all(v.verdict == VERDICT_PASS for v in verdicts[APP_REGIONAL])

    def test_only_naming_no_check_of_the_service_gathers_nothing(self):
        def gather(scope_obj):
            raise AssertionError("gathered evidence for no check")

        assert run_service(SERVICE, (always(APP_REGIONAL),), gather, scope(), only=set()) == []

    def test_an_unknown_service_yields_nothing_with_a_warning(self, caplog):
        assert run_service("Inspector", (), bundles_for, scope()) == []
        assert any("No registry checks" in r.getMessage() for r in caplog.records)

    def test_a_declared_unassessable_check_reports_its_own_reason(self):
        verdicts = by_id(
            run_service(
                SERVICE,
                (),
                bundles_for,
                scope(),
                unassessable={APP_REGIONAL: "no tool retrieves this evidence"},
            )
        )
        # Its own reason, not the generic not-ported one: "we have not ported this" and "no tool
        # retrieves this evidence" are different facts about the product.
        assert verdicts[APP_REGIONAL][0].reason == "no tool retrieves this evidence"
        assert "no pass/fail logic has been ported" in verdicts[APP_REGIONAL_2][0].reason


class TestUnevaluatedChecksSkipInEveryRegion:
    """The per-region exemption rule, which is what keeps a real gap from being resolved."""

    def test_an_unported_regional_check_skips_once_per_assessed_region(self):
        # One SKIP for the check would leave region two's recorded gap resolved by a run that
        # never evaluated it there: the exemption is keyed by (check_id, account_id, region).
        verdicts = by_id(run_service(SERVICE, (), bundles_for, scope()))
        assert [v.region for v in verdicts[APP_REGIONAL]] == REGIONS

    def test_an_unported_global_check_skips_once_reporting_global(self):
        verdicts = by_id(run_service(SERVICE, (), bundles_for, scope()))
        assert [v.region for v in verdicts[MGMT_GLOBAL]] == [REGION_GLOBAL]

    def test_a_gated_out_regional_check_skips_once_per_assessed_region(self):
        # CloudTrail rather than Config, because every non-application Config row is global and
        # this is about the regional shape of the gate's SKIP.
        verdicts = by_id(
            run_service(
                GATED_SERVICE,
                (always(GATED_REGIONAL),),
                bundles_for,
                unreachable_management(),
            )
        )
        assert [v.region for v in verdicts[GATED_REGIONAL]] == REGIONS

    def test_a_check_whose_service_evidence_failed_skips_once_per_assessed_region(self):
        def explode(_scope):
            raise RuntimeError("the whole gather failed")

        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL),), explode, scope()))
        assert [v.region for v in verdicts[APP_REGIONAL]] == REGIONS
        assert all(v.verdict == VERDICT_SKIP for v in verdicts[APP_REGIONAL])

    def test_an_unassessable_regional_check_skips_once_per_assessed_region(self):
        verdicts = by_id(
            run_service(SERVICE, (), bundles_for, scope(), unassessable={APP_REGIONAL: "no tool"})
        )
        assert [v.region for v in verdicts[APP_REGIONAL]] == REGIONS


class TestGating:
    """A check is evaluated only from an account whose SRA role it names."""

    def test_a_management_check_is_evaluated_from_the_management_account(self):
        entry = PredicateEntry(MGMT_GLOBAL, lambda ev: passed(MGMT_GLOBAL, REGION_GLOBAL, "fine"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert verdicts[MGMT_GLOBAL][0].verdict == VERDICT_PASS

    def test_a_management_check_skips_elsewhere_rather_than_failing(self):
        # The false FAIL this module exists to prevent: from a member account the underlying API
        # returns AccessDenied, which check logic reads as an absent resource.
        entry = PredicateEntry(MGMT_GLOBAL, lambda ev: passed(MGMT_GLOBAL, REGION_GLOBAL, "fine"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, unreachable_management()))
        assert verdicts[MGMT_GLOBAL][0].verdict == VERDICT_SKIP
        assert "DescribeOrganization" in verdicts[MGMT_GLOBAL][0].reason

    def test_a_check_another_account_is_assessed_for_is_left_to_its_pass(self):
        # Not a SKIP: the management account is in this run, reached by assuming its role, so a
        # SKIP here would be one account's answer recorded against another's absence -- and the
        # verdict this pass would have to invent is the false PASS or FAIL the gate exists to stop.
        entry = PredicateEntry(MGMT_GLOBAL, lambda ev: passed(MGMT_GLOBAL, REGION_GLOBAL, "fine"))
        verdicts = by_id(
            run_service(SERVICE, (entry,), bundles_for, scope(management_account_id="999999999999"))
        )
        assert MGMT_GLOBAL not in verdicts

    def test_the_gate_is_checked_before_the_predicate_runs(self):
        def must_not_run(ev):
            raise AssertionError("a gated-out predicate was evaluated")

        run_service(
            SERVICE,
            (PredicateEntry(MGMT_GLOBAL, must_not_run),),
            bundles_for,
            unreachable_management(),
        )


class TestOncePerAccount:
    """How often a check runs follows from its registry scope and from nothing else."""

    def test_a_global_check_is_evaluated_once(self):
        calls = []

        def evaluate(region):
            calls.append(region)
            return passed(MGMT_GLOBAL, REGION_GLOBAL, "fine")

        run_service(SERVICE, (PredicateEntry(MGMT_GLOBAL, evaluate),), bundles_for, scope())
        assert calls == [REGIONS[0]]

    def test_an_ordinary_regional_check_is_evaluated_in_every_region(self):
        calls = []

        def evaluate(region):
            calls.append(region)
            return passed(APP_REGIONAL, region, "fine")

        run_service(SERVICE, (PredicateEntry(APP_REGIONAL, evaluate),), bundles_for, scope())
        assert calls == REGIONS


class TestPredicateMisbehavior:
    """Every way a predicate can be wrong costs its own check and nothing else."""

    def test_a_raising_predicate_costs_one_check(self):
        def boom(ev):
            raise KeyError("recording_status")

        verdicts = by_id(
            run_service(
                SERVICE,
                (PredicateEntry(APP_REGIONAL, boom), always(APP_REGIONAL_2)),
                bundles_for,
                scope(),
            )
        )
        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert verdicts[APP_REGIONAL][0].reason == "evaluating this check raised KeyError"
        assert verdicts[APP_REGIONAL_2][0].verdict == VERDICT_PASS

    def test_an_unassessable_raise_becomes_the_skip_reason_verbatim(self):
        # Expected rather than a bug: the predicate found its evidence missing and said which
        # thing was missing, so no exception type is prefixed to its message.
        def unassessable(ev):
            raise Unassessable("no audit account is recorded in .sra/context.json")

        verdicts = by_id(
            run_service(
                SERVICE, (PredicateEntry(APP_REGIONAL, unassessable),), bundles_for, scope()
            )
        )
        assert verdicts[APP_REGIONAL][0].reason == (
            "no audit account is recorded in .sra/context.json"
        )
        assert "Unassessable" not in verdicts[APP_REGIONAL][0].reason

    def test_an_unassessable_raise_carries_its_classification_onto_the_skip(self):
        """The seam, which is the only part of the classification nobody was testing.

        Three things were covered and the wiring between them was not: ``Unassessable`` holding a
        ``skip_type`` (test_assess_verdict.py), ``Lookup.require`` setting one from the AWS error
        (test_assess_evidence.py), and ``skipped()`` storing it. This is the hand-off, and it is the
        last point the classification is knowable -- nothing further along can tell which of the
        bundle's lookups the predicate required, so a class dropped here is gone.

        Dropping the argument passed every other test in the package, which is what makes this
        worth its own test rather than an assertion folded into the one above. What it silently
        restores is reason-keyed grouping: with no class to group on, ``_skip_group_key`` falls
        back to the reason, and the reasons on this path carry AWS's sentence naming one account, so
        an organization with the role missing everywhere goes back to one row per account per check.
        ``reason_account`` goes empty on every row at the same time, so the row would lose the
        grouping and the label that explains it together.
        """

        def unassessable(ev):
            raise Unassessable(
                "the recorder could not be read: AccessDenied",
                skip_type=ErrorType.ACCESS_DENIED.value,
            )

        verdicts = by_id(
            run_service(
                SERVICE, (PredicateEntry(APP_REGIONAL, unassessable),), bundles_for, scope()
            )
        )

        assert verdicts[APP_REGIONAL][0].skip_type == ErrorType.ACCESS_DENIED.value

    def test_a_lookup_with_an_unrecognized_kind_costs_its_check_and_not_the_service(self):
        """The containment the vocabulary check at ``Lookup.of`` buys, asserted through the engine.

        A classification the vocabulary does not know used to reach ``Verdict.skip_type``, which
        rejects it -- and the rejection happened inside this ``except Unassessable`` handler, where
        a raise is not caught by the sibling ``except Exception`` of the same try. So it escaped
        ``run_service`` rather than becoming a SKIP, and the service's whole pass for the account
        went with it: the healthy check below returned a PASS that was thrown away with it.

        Built from a tool response rather than by raising ``Unassessable`` directly, because the
        coercion being tested lives at the point the string enters and a hand-raised exception would
        skip it. The sibling PASS is the assertion that matters; the SKIP's blank classification is
        what makes the row unclassified rather than unreportable.
        """

        def refused(ev):
            Lookup.of(
                {
                    "status": "error",
                    "error_type": "NotAnErrorType",
                    "message": "the recorder could not be read",
                }
            ).require("the recorder")
            raise AssertionError("require must not return for a failed lookup")

        verdicts = by_id(
            run_service(
                SERVICE,
                (PredicateEntry(APP_REGIONAL, refused), always(APP_REGIONAL_2)),
                bundles_for,
                scope(),
            )
        )

        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert verdicts[APP_REGIONAL][0].skip_type == ""
        assert "the recorder" in verdicts[APP_REGIONAL][0].reason
        assert verdicts[APP_REGIONAL_2][0].verdict == VERDICT_PASS

    def test_a_predicate_bug_is_left_unclassified_rather_than_guessed_at(self):
        """The other half of the same contract, and why the field cannot just be defaulted.

        An unclassified skip is a defect in this package rather than a fact about the environment,
        and the report treats the two oppositely: it groups a classified skip on its class and an
        unclassified one on its reason, because an unclassified reason is the distinguishing fact.
        Handing a predicate bug any classification would file it as an environment state and merge
        it with real ones, so the blank here is load-bearing and not an omission.
        """

        def boom(ev):
            raise KeyError("recording_status")

        verdicts = by_id(
            run_service(SERVICE, (PredicateEntry(APP_REGIONAL, boom),), bundles_for, scope())
        )

        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert verdicts[APP_REGIONAL][0].skip_type == ""

    def test_a_predicate_returning_something_other_than_a_verdict_skips(self):
        verdicts = by_id(
            run_service(
                SERVICE, (PredicateEntry(APP_REGIONAL, lambda ev: "PASS"),), bundles_for, scope()
            )
        )
        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert "not a verdict" in verdicts[APP_REGIONAL][0].reason

    def test_a_predicate_reporting_the_wrong_check_id_skips_under_the_registered_one(self):
        # A copy-paste between two predicates. Writing a finding under the other check's id would
        # attribute a real observation to the wrong check.
        entry = PredicateEntry(APP_REGIONAL, lambda region: passed(APP_REGIONAL_2, region, "e"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert APP_REGIONAL_2 in verdicts[APP_REGIONAL][0].reason

    def test_a_regional_check_reporting_global_is_a_predicate_bug(self):
        entry = PredicateEntry(
            APP_REGIONAL, lambda region: passed(APP_REGIONAL, REGION_GLOBAL, "e")
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert "marks the check regional" in verdicts[APP_REGIONAL][0].reason

    def test_a_global_check_reporting_a_region_is_a_predicate_bug(self):
        # Caught here rather than by record_findings, which would reject it per item after the
        # whole assessment with no way back to the predicate that produced it.
        entry = PredicateEntry(MGMT_GLOBAL, lambda region: passed(MGMT_GLOBAL, region, "e"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert verdicts[MGMT_GLOBAL][0].verdict == VERDICT_SKIP
        assert "marks the check global" in verdicts[MGMT_GLOBAL][0].reason

    def test_a_regional_check_reporting_a_region_it_was_not_given_is_a_predicate_bug(self):
        # The one rule record_findings cannot enforce: a real region for a regional check is valid
        # to the writer whichever region it is. Left through, the runner declares that region
        # assessed and resolves every open finding in it on the strength of a run that made no API
        # call there.
        stray = "eu-west-1"
        assert stray not in REGIONS
        entry = PredicateEntry(APP_REGIONAL, lambda region: passed(APP_REGIONAL, stray, "e"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert all(v.verdict == VERDICT_SKIP for v in verdicts[APP_REGIONAL])
        assert "must report the region it assessed" in verdicts[APP_REGIONAL][0].reason

    def test_a_skip_for_a_stray_region_is_reported_against_the_region_assessed(self):
        # Otherwise the exemption lands in the stray region, and the regions actually assessed go
        # unexempted, turning a predicate bug into resolved findings.
        entry = PredicateEntry(APP_REGIONAL, lambda region: passed(APP_REGIONAL, "eu-west-1", "e"))
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))
        assert [v.region for v in verdicts[APP_REGIONAL]] == list(REGIONS)

    def test_a_region_mismatch_is_logged_at_error_since_it_is_a_bug_not_a_finding(self, caplog):
        entry = PredicateEntry(MGMT_GLOBAL, lambda region: passed(MGMT_GLOBAL, region, "e"))
        run_service(SERVICE, (entry,), bundles_for, scope())
        assert any(
            r.levelname == "ERROR" and "marks the check global" in r.getMessage()
            for r in caplog.records
        )


class TestEvidenceGathering:
    """When evidence is gathered, and what happens when it is not."""

    def test_nothing_is_gathered_when_no_predicate_would_read_it(self):
        def must_not_run(_scope):
            raise AssertionError("evidence was gathered for a service with no predicates")

        run_service(SERVICE, (), must_not_run, scope())

    def test_a_region_missing_from_the_bundles_skips_rather_than_failing(self):
        verdicts = by_id(
            run_service(
                SERVICE, (always(APP_REGIONAL),), lambda s: {REGIONS[0]: REGIONS[0]}, scope()
            )
        )
        outcomes = {v.region: v.verdict for v in verdicts[APP_REGIONAL]}
        assert outcomes[REGIONS[0]] == VERDICT_PASS
        assert outcomes[REGIONS[1]] == VERDICT_SKIP

    def test_a_gather_failure_names_the_service_and_the_exception(self):
        def explode(_scope):
            raise RuntimeError("connection reset")

        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL),), explode, scope()))
        reason = verdicts[APP_REGIONAL][0].reason
        assert "Config" in reason
        assert "RuntimeError" in reason
        assert "connection reset" not in reason


class TestVerdictsPassThrough:
    """A well-behaved predicate's verdict is not rewritten."""

    @pytest.mark.parametrize("build,expected", [(passed, VERDICT_PASS), (failed, VERDICT_FAIL)])
    def test_a_valid_verdict_survives_unchanged(self, build, expected):
        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL, build),), bundles_for, scope()))
        assert all(v.verdict == expected for v in verdicts[APP_REGIONAL])

    def test_a_predicates_own_skip_is_kept_with_its_own_reason(self):
        verdicts = by_id(
            run_service(SERVICE, (always(APP_REGIONAL, skipped),), bundles_for, scope())
        )
        assert verdicts[APP_REGIONAL][0].reason == "a reason"

    def test_the_evidence_bundle_reaches_the_predicate(self):
        seen = []
        run_service(
            SERVICE,
            (
                PredicateEntry(
                    APP_REGIONAL, lambda b: seen.append(b) or passed(APP_REGIONAL, b, "e")
                ),
            ),
            lambda s: {r: f"bundle-{r}" for r in s.regions},
            scope(regions=[REGIONS[0]]),
        )
        assert seen == [f"bundle-{REGIONS[0]}"]


class TestDuplicateCheckIds:
    """The guard on the tables themselves."""

    def test_a_clean_table_reports_no_duplicates(self):
        assert duplicate_check_ids((always(APP_REGIONAL), always(APP_REGIONAL_2))) == []

    def test_a_duplicated_id_is_reported(self):
        # Indexing by id in run_service keeps only the last entry, so the second predicate would
        # never run while its check still looked ported.
        assert duplicate_check_ids(
            (always(APP_REGIONAL), always(APP_REGIONAL_2), always(APP_REGIONAL))
        ) == [APP_REGIONAL]

    def test_an_empty_table_reports_no_duplicates(self):
        assert duplicate_check_ids(()) == []


class TestIncompleteRegistryRows:
    """A row that cannot back a finding is not assessed even if a predicate existed."""

    def test_an_incomplete_row_is_reported_as_unassessable(self, monkeypatch):
        rows = list(checks_for_service(SERVICE))
        assert any(row.check_id == APP_REGIONAL for row in rows), "the fixture check must exist"
        patched = [
            (
                dataclasses.replace(row, severity="", remediation_variants=())
                if row.check_id == APP_REGIONAL
                else row
            )
            for row in rows
        ]
        monkeypatch.setattr(
            "sra_agent_core.assess._engine.checks_for_service", lambda service: patched
        )
        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope()))
        assert verdicts[APP_REGIONAL][0].verdict == VERDICT_SKIP
        assert "no upstream implementation" in verdicts[APP_REGIONAL][0].reason


class TestVerdictShape:
    """What run_service returns is exactly what the runner can hand the writer."""

    def test_every_returned_item_is_a_verdict(self):
        verdicts = run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope())
        assert all(isinstance(v, Verdict) for v in verdicts)

    def test_no_check_appears_with_a_duplicated_region(self):
        # A duplicated (check_id, region) would be two rows of one identity in the batch.
        verdicts = run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope())
        identities = [(v.check_id, v.region) for v in verdicts]
        assert len(identities) == len(set(identities))


class TestEvidenceSourceStamping:
    """Every verdict leaving the engine says which source the run read the check through."""

    def test_every_verdict_a_service_produces_carries_a_source(self):
        # Including the SKIPs, and every unported row in the service is one: a reader deciding what
        # to do about an unassessed check needs to know whether it wanted credentials in every
        # account or one delegated read that was refused.
        verdicts = run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope())
        assert verdicts
        unstamped = sorted({v.check_id for v in verdicts if not v.evidence_source})
        assert not unstamped, f"unstamped: {unstamped}"

    def test_the_source_is_the_one_the_scope_routed_on(self):
        # Read from select_source rather than restated here, because being *equal* to the routing
        # decision is the property: a verdict saying "org_admin" while the plan fanned the run out
        # per account to get it would be a provenance claim contradicting the plan.
        verdicts = by_id(run_service(SERVICE, (always(APP_REGIONAL),), bundles_for, scope()))
        expected = select_source(get_check(APP_REGIONAL))
        assert {v.evidence_source for v in verdicts[APP_REGIONAL]} == {expected}

    def test_a_skip_from_the_runners_own_fanout_is_stamped_too(self):
        # _runner produces verdicts for two cases the engine never sees, a filtered-out service and
        # one that broke wholesale, and both go through unassessed_for. An unstamped SKIP there
        # would read as a check with no routing rather than one that was not reached.
        verdicts = unassessed_for(get_check(APP_REGIONAL), scope(), "the service was filtered out")
        assert verdicts
        assert all(v.evidence_source == select_source(get_check(APP_REGIONAL)) for v in verdicts)

    def test_a_row_that_declares_no_source_is_left_unstamped_rather_than_raising(self):
        # Only reachable with a CheckDefinition built by hand: the registry's load gate refuses a
        # row with no declaration. A missing declaration is that gate's failure to report, and
        # raising here would turn one hand-built fixture into a lost service.
        row = dataclasses.replace(get_check(APP_REGIONAL), evidence_sources=())
        assert [v.evidence_source for v in unassessed_for(row, scope(), "why")] == ["", ""]


def for_members(check_id, build):
    """Register a predicate that answers for other accounts.

    Args:
        check_id: The check to register.
        build: Called with the region, returning the verdicts.

    Returns:
        The MemberPredicateEntry.
    """

    def evaluate(region):
        """Answer for every member from this region's bundle.

        Args:
            region: The bundle, which in these tests is the region code.

        Returns:
            The verdicts.
        """
        return build(region)

    return MemberPredicateEntry(check_id, evaluate)


class TestAPredicateAnsweringForOtherAccounts:
    """One read from a delegated administrator, one verdict per member account.

    The account fanout the engine did not have: ``regions_for`` enumerates regions, and a check
    graded from an organization-level source has to produce a verdict for each member the
    administrator described. What the engine owes in exchange is that a verdict can only claim to be
    about another account if its registration says so.
    """

    def evaluate(self, entry, regions=None):
        """Run one registered check over a scope.

        Args:
            entry: The table entry to register.
            regions: The regions to assess; defaults to one.

        Returns:
            The verdicts for that check, in order.
        """
        assessed = regions or [REGIONS[0]]
        verdicts = run_service(SERVICE, (entry,), bundles_for, scope(regions=assessed))
        return by_id(verdicts)[entry.check_id]

    def test_every_member_gets_its_own_verdict(self):
        entry = for_members(
            APP_REGIONAL,
            lambda region: [
                passed(APP_REGIONAL, region, "enabled").about(MEMBER_A),
                failed(APP_REGIONAL, region, "disabled", "a gap").about(MEMBER_B),
            ],
        )
        verdicts = self.evaluate(entry)
        assert [(v.subject_account, v.verdict) for v in verdicts] == [
            (MEMBER_A, VERDICT_PASS),
            (MEMBER_B, VERDICT_FAIL),
        ]

    def test_the_region_fanout_still_applies_on_top(self):
        # Regions times members: the account fanout is the predicate's and the region fanout stays
        # the engine's, so a regional check answering for two members across two regions is four.
        entry = for_members(
            APP_REGIONAL,
            lambda region: [
                passed(APP_REGIONAL, region, "e").about(MEMBER_A),
                passed(APP_REGIONAL, region, "e").about(MEMBER_B),
            ],
        )
        verdicts = self.evaluate(entry, regions=REGIONS)
        assert {(v.subject_account, v.region) for v in verdicts} == {
            (MEMBER_A, REGIONS[0]),
            (MEMBER_A, REGIONS[1]),
            (MEMBER_B, REGIONS[0]),
            (MEMBER_B, REGIONS[1]),
        }

    def test_the_evidence_source_is_stamped_on_every_one(self):
        # The fan-out multiplies verdicts after the point the source is stamped, so the guard is
        # that none of the copies escapes it. The non-empty assertion is the load-bearing half:
        # `all()` over nothing is true, which is how this would pass on an empty fan-out.
        entry = for_members(
            APP_REGIONAL, lambda region: [passed(APP_REGIONAL, region, "e").about(MEMBER_A)]
        )
        verdicts = self.evaluate(entry, regions=list(REGIONS))
        assert len(verdicts) == len(REGIONS)
        assert all(v.evidence_source for v in verdicts)

    def test_an_unassessable_read_skips_once_naming_no_member(self):
        # Nothing was read about any member, so there is no member to file it against. Filing it
        # against the administrator declares no scope for the members, which leaves their recorded
        # findings open -- the honest outcome for a read that did not happen.
        def raise_it(region):
            raise Unassessable("the member list could not be read: AccessDenied")

        verdicts = self.evaluate(MemberPredicateEntry(APP_REGIONAL, raise_it))
        assert [v.verdict for v in verdicts] == [VERDICT_SKIP]
        assert verdicts[0].subject_account == ""
        assert "member list" in verdicts[0].reason

    def test_an_unassessable_read_carries_its_classification_too(self):
        """The same hand-off as the account path, tested separately because it is a second copy.

        ``exc.skip_type`` is passed through at two places in the engine, once here and once for an
        ordinary predicate, and dropping it at either leaves the whole package green. A test of one
        locks half the contract, and this is the half a delegated administrator's reads take -- the
        organization-level refusal that stands for every member account, which is precisely the
        skip whose classification the report most needs.
        """

        def raise_it(region):
            raise Unassessable(
                "the member list could not be read: AccessDenied",
                skip_type=ErrorType.ACCESS_DENIED.value,
            )

        verdicts = self.evaluate(MemberPredicateEntry(APP_REGIONAL, raise_it))

        assert [v.skip_type for v in verdicts] == [ErrorType.ACCESS_DENIED.value]

    def test_a_member_predicate_bug_names_the_exception_type_only(self):
        def raise_it(region):
            raise ValueError("arn:aws:iam::111122223333:role/Secret")

        verdicts = self.evaluate(MemberPredicateEntry(APP_REGIONAL, raise_it))

        assert [v.reason for v in verdicts] == ["evaluating this check raised ValueError"]

    def test_no_member_described_is_a_skip_and_not_silence(self):
        # An administrator with no members is a real state, and it must not read as a clean bill for
        # accounts nobody described. Nor may it produce nothing at all: this module's contract is
        # that every check is accounted for by a verdict or a SKIP naming a reason, and zero
        # verdicts would leave the row missing from the report with nothing saying why.
        verdicts = self.evaluate(for_members(APP_REGIONAL, lambda region: []))
        assert [v.verdict for v in verdicts] == [VERDICT_SKIP]
        assert "named no member account" in verdicts[0].reason


class TestOnlyAMemberPredicateMayNameAnAccount:
    """The guard that replaced refusing subject accounts outright.

    A verdict naming a member account is filed against that account. A predicate that named one by
    mistake would record its own account's gap against somebody else's, where a customer would act
    on it -- so the claim is checkable against the table, exactly as a verdict's region is checked
    against the registry's scope.
    """

    def test_an_ordinary_predicate_naming_an_account_is_a_predicate_bug(self):
        entry = PredicateEntry(
            APP_REGIONAL, lambda region: passed(APP_REGIONAL, region, "e").about(MEMBER_A)
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        assert "not registered as answering for other accounts" in verdicts[0].reason

    def test_a_member_predicate_naming_no_account_is_one_too(self):
        # The reverse, and the more dangerous direction: it would be filed against the account the
        # read was made from, reporting a member's gap as the audit account's.
        entry = MemberPredicateEntry(
            APP_REGIONAL, lambda region: [passed(APP_REGIONAL, region, "e")]
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        assert "naming none" in verdicts[0].reason

    def test_two_verdicts_for_one_account_is_rejected(self):
        # The writer collapses them by identity and keeps the last, so the report would depend on
        # the order AWS paged the members in.
        entry = for_members(
            APP_REGIONAL,
            lambda region: [
                passed(APP_REGIONAL, region, "e").about(MEMBER_A),
                failed(APP_REGIONAL, region, "o", "g").about(MEMBER_A),
            ],
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        assert "two verdicts for account" in verdicts[0].reason

    def test_returning_one_verdict_instead_of_a_sequence_is_rejected(self):
        # The mistake the shape invites. A Verdict is not a sequence, so iterating it would raise;
        # a bare string would iterate into characters.
        entry = MemberPredicateEntry(
            APP_REGIONAL, lambda region: passed(APP_REGIONAL, region, "e").about(MEMBER_A)
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        assert "not a sequence of verdicts" in verdicts[0].reason

    def test_a_non_verdict_among_the_verdicts_is_rejected(self):
        entry = MemberPredicateEntry(APP_REGIONAL, lambda region: ["not a verdict"])
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        assert "among its verdicts" in verdicts[0].reason

    def test_the_wrong_region_is_still_rejected_for_a_member_verdict(self):
        # Both guards apply, and the region one is not weakened by the account one: a verdict naming
        # a region the pass never assessed would declare that region assessed for that member.
        entry = for_members(
            APP_REGIONAL, lambda region: [passed(APP_REGIONAL, "eu-west-1", "e").about(MEMBER_A)]
        )
        verdicts = by_id(run_service(SERVICE, (entry,), bundles_for, scope()))[APP_REGIONAL]
        assert all(v.verdict == VERDICT_SKIP for v in verdicts)
        # The reason, as every sibling in this class asserts: a bare SKIP cannot tell a region
        # rejection from the subject or duplicate-account ones, so it would pass on the wrong guard.
        assert "eu-west-1" in verdicts[0].reason
