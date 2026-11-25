# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.call_counters - run-scoped AWS call tallies.

The behaviour worth protecting here is not arithmetic; it is scope. A counter that leaked across
runs would attribute one assessment's calls to the next, and a counter that did not survive the
fan-out would report the main thread's calls only -- and both would still pass a test that merely
counted increments on one thread.
"""

import concurrent.futures
import contextvars
import threading

import pytest

from sra_agent_core.helpers import (
    CallCounters,
    count_calls,
    current_counters,
    record_call,
    record_credential_refresh,
)
from sra_agent_core.helpers.contracts import ErrorType

SERVICE = "securityhub"
OTHER_SERVICE = "guardduty"


class TestCountsWithinABlock:
    """What a run tallies while it is running."""

    def test_a_served_call_counts_once_and_nowhere_else(self):
        with count_calls() as counters:
            record_call(SERVICE)
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["throttled"] == 0
        assert snapshot["faulted"] == 0
        assert snapshot["by_error_type"] == {}

    def test_a_throttle_counts_as_both_throttled_and_faulted(self):
        """A throttle is the most likely fault, so it cannot be missing from the fault tally.

        Counting it only in the narrower tally would make ``faulted`` mean 'went wrong for a reason
        other than throttling', which is not what a reader checking whether anything went wrong
        expects.
        """
        with count_calls() as counters:
            record_call(SERVICE, error_type=ErrorType.THROTTLED)
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["throttled"] == 1
        assert snapshot["faulted"] == 1
        assert snapshot["by_error_type"] == {"throttled": 1}


class TestWhatCountsAsAFault:
    """The distinction the ``faulted`` tally exists to draw, which is the point of this module.

    An assessment reads a service in order to find out that it is not enabled, so a run over a bare
    organization returns no data on a large fraction of its calls. Counting those as failures
    would report a correct run as partly broken, which is why this is asserted
    per error type rather than left to the call sites to agree on.
    """

    @pytest.mark.parametrize(
        "error_type",
        [ErrorType.NOT_ENABLED, ErrorType.NOT_FOUND],
        ids=["not_enabled", "not_found"],
    )
    def test_a_negative_answer_is_not_a_fault(self, error_type):
        """These are how checks get graded; the finding they produce is the product."""
        with count_calls() as counters:
            record_call(SERVICE, error_type=error_type)
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["faulted"] == 0
        assert snapshot["by_error_type"] == {error_type.value: 1}

    @pytest.mark.parametrize(
        "error_type",
        [ErrorType.ACCESS_DENIED, ErrorType.ROLE_NOT_DEPLOYED],
        ids=["access_denied", "role_not_deployed"],
    )
    def test_an_unreachable_account_is_coverage_and_not_a_fault(self, error_type):
        """No evidence was obtained, so the check is a SKIP -- bad news about the environment.

        A role rollout still in progress would otherwise read as a broken assessment across every
        account it has not reached yet.
        """
        with count_calls() as counters:
            record_call(SERVICE, error_type=error_type)
        snapshot = counters.snapshot()
        assert snapshot["faulted"] == 0
        assert snapshot["by_error_type"] == {error_type.value: 1}

    def test_an_unexpected_error_is_a_fault(self):
        with count_calls() as counters:
            record_call(SERVICE, error_type=ErrorType.UNEXPECTED)
        snapshot = counters.snapshot()
        assert snapshot["faulted"] == 1
        assert snapshot["throttled"] == 0
        assert snapshot["by_error_type"] == {"unexpected": 1}

    def test_a_healthy_run_over_a_bare_organization_reports_no_faults(self):
        """Five accounts with GuardDuty and Security Hub off: most reads come back not_enabled,
        every one of them graded into a finding. The run is entirely correct and must say so.
        """
        with count_calls() as counters:
            for _ in range(48):
                record_call(SERVICE)
            for _ in range(14):
                record_call(OTHER_SERVICE, error_type=ErrorType.NOT_ENABLED)
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 62
        assert snapshot["faulted"] == 0
        assert snapshot["by_error_type"] == {"not_enabled": 14}

    def test_error_types_are_keyed_by_value_so_the_tally_is_serializable(self):
        """It goes to .sra/metrics.jsonl as JSON, and an enum repr varies with the version."""
        import json

        with count_calls() as counters:
            record_call(SERVICE, error_type=ErrorType.NOT_ENABLED)
        assert json.loads(json.dumps(counters.snapshot()["by_error_type"])) == {"not_enabled": 1}

    def test_calls_are_attributed_to_their_service(self):
        with count_calls() as counters:
            record_call(SERVICE)
            record_call(SERVICE)
            record_call(OTHER_SERVICE)
        assert counters.snapshot()["by_service"] == {SERVICE: 2, OTHER_SERVICE: 1}

    def test_a_credential_refresh_is_not_counted_as_a_call(self):
        """The refreshed attempt terminates and is counted there; counting here too doubles it."""
        with count_calls() as counters:
            record_credential_refresh()
            record_call(SERVICE)
        snapshot = counters.snapshot()
        assert snapshot["credential_refreshes"] == 1
        assert snapshot["calls"] == 1

    def test_a_snapshot_does_not_change_when_the_counter_does(self):
        """A frozen report whose numbers move afterwards is not a report."""
        with count_calls() as counters:
            record_call(SERVICE)
            snapshot = counters.snapshot()
            record_call(SERVICE)
        assert snapshot["calls"] == 1
        assert snapshot["by_service"] == {SERVICE: 1}


class TestScope:
    """Where the tallies apply, which is the part that cannot be got wrong quietly."""

    def test_recording_outside_a_block_is_a_no_op(self):
        """A direct MCP tool call must not accumulate into whatever ran last."""
        assert current_counters() is None
        record_call(SERVICE)
        record_credential_refresh()
        assert current_counters() is None

    def test_two_runs_do_not_see_each_other(self):
        with count_calls() as first:
            record_call(SERVICE)
        with count_calls() as second:
            record_call(OTHER_SERVICE)
        assert first.snapshot()["by_service"] == {SERVICE: 1}
        assert second.snapshot()["by_service"] == {OTHER_SERVICE: 1}

    def test_the_counter_is_uninstalled_after_the_block(self):
        with count_calls():
            assert current_counters() is not None
        assert current_counters() is None

    def test_a_raising_body_still_uninstalls_the_counter(self):
        """A failed run must not leave its counter installed for the next thing the process does."""
        try:
            with count_calls():
                raise RuntimeError("boom")
        except RuntimeError:
            pass
        assert current_counters() is None


class TestTheFanOutAggregates:
    """The reason the counter is a mutable object in a contextvar rather than an int."""

    def test_calls_from_copied_contexts_land_in_one_total(self):
        """``copy_context()`` copies the binding, not the object, so workers share this instance.

        This is exactly how _runner._evaluate and _regions.gather_regions submit their work, so a
        counter that failed this would report the main thread's calls only and silently understate
        every organization-wide run.
        """
        workers = 8
        per_worker = 25
        with count_calls() as counters:

            def _work():
                for _ in range(per_worker):
                    record_call(SERVICE)

            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [
                    pool.submit(contextvars.copy_context().run, _work) for _ in range(workers)
                ]
                for future in futures:
                    future.result()
        assert counters.snapshot()["calls"] == workers * per_worker

    def test_concurrent_increments_do_not_lose_any(self):
        """``+= 1`` on an int attribute is not atomic; the lock is what makes the total right."""
        counters = CallCounters()
        threads_count = 16
        per_thread = 200
        barrier = threading.Barrier(threads_count)

        def _work():
            # Released together, so the increments genuinely overlap rather than being serialized
            # by thread start-up.
            barrier.wait()
            for _ in range(per_thread):
                counters.record(SERVICE)

        threads = [threading.Thread(target=_work) for _ in range(threads_count)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert counters.snapshot()["calls"] == threads_count * per_thread
        assert counters.snapshot()["by_service"] == {SERVICE: threads_count * per_thread}


class TestMergingPhases:
    """The runner counts in two phases and reports their sum; this is that arithmetic.

    Two counters rather than one spanning both exist because scope resolution can return early on
    an error, and a counter still open at that return would report nothing at all.
    """

    def test_scalars_add(self):
        from sra_agent_core.assess._runner import _merge_totals

        first = {
            "calls": 5,
            "throttled": 1,
            "faulted": 2,
            "credential_refreshes": 1,
            "by_service": {"organizations": 5},
            "by_error_type": {"throttled": 1, "unexpected": 1},
        }
        second = {
            "calls": 300,
            "throttled": 12,
            "faulted": 12,
            "credential_refreshes": 0,
            "by_service": {"securityhub": 200, "guardduty": 100},
            "by_error_type": {"throttled": 12},
        }
        merged = _merge_totals(first, second)
        assert merged["calls"] == 305
        assert merged["throttled"] == 13
        assert merged["faulted"] == 14
        assert merged["credential_refreshes"] == 1

    def test_by_service_merges_rather_than_replaces(self):
        """A service used in both phases -- organizations is -- must not lose either count."""
        from sra_agent_core.assess._runner import _merge_totals

        merged = _merge_totals(
            {
                "calls": 5,
                "throttled": 0,
                "faulted": 0,
                "credential_refreshes": 0,
                "by_service": {"organizations": 5},
                "by_error_type": {},
            },
            {
                "calls": 3,
                "throttled": 0,
                "faulted": 0,
                "credential_refreshes": 0,
                "by_service": {"organizations": 3, "config": 1},
                "by_error_type": {},
            },
        )
        assert merged["by_service"] == {"organizations": 8, "config": 1}

    def test_by_error_type_merges_rather_than_replaces(self):
        """Scope resolution and evaluation can fail the same way, and both counts must survive.

        A not_enabled in each phase reported as one would understate exactly the tally that
        ``faulted_calls`` sends a reader to for the explanation.
        """
        from sra_agent_core.assess._runner import _merge_totals

        merged = _merge_totals(
            {
                "calls": 2,
                "throttled": 0,
                "faulted": 0,
                "credential_refreshes": 0,
                "by_service": {"organizations": 2},
                "by_error_type": {"access_denied": 2},
            },
            {
                "calls": 4,
                "throttled": 1,
                "faulted": 1,
                "credential_refreshes": 0,
                "by_service": {"config": 4},
                "by_error_type": {"access_denied": 1, "throttled": 1},
            },
        )
        assert merged["by_error_type"] == {"access_denied": 3, "throttled": 1}

    def test_merging_does_not_mutate_either_input(self):
        from sra_agent_core.assess._runner import _merge_totals

        first = {
            "calls": 1,
            "throttled": 0,
            "faulted": 0,
            "credential_refreshes": 0,
            "by_service": {"sts": 1},
            "by_error_type": {"not_found": 1},
        }
        _merge_totals(
            dict(first), {**first, "by_service": {"sts": 1}, "by_error_type": {"not_found": 1}}
        )
        assert first["by_service"] == {"sts": 1}
        assert first["by_error_type"] == {"not_found": 1}
