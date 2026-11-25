# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._regions reading a pass's regions at the same time.

Concurrency is asserted rather than inferred. A helper that quietly built its bundles one after
another would pass every test that only checks the mapping it returned, and the whole reason this
module exists is the overlap so the test for it is a barrier that cannot be crossed unless the
workers are genuinely in flight together, and it fails by timing out rather than by being slow.

The other three properties are the ones a caller silently depends on: the mapping is ordered by
region however the work interleaved, the account being assessed reaches the workers, and a region
that raises reports the earliest failure in region order rather than whichever thread lost the race.
Each of those, got wrong, produces a run that is wrong in a way no gatherer test would notice.
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import pytest

from sra_agent_core.assess._regions import MAX_REGION_WORKERS, gather_regions
from sra_agent_core.helpers.credentials import current_target_account, target_account

ACCOUNT = "111111111111"
REGIONS = ["us-east-1", "us-west-2", "eu-west-1"]


class TestGatherRegions:
    """Building one bundle per region."""

    def test_every_region_gets_its_own_bundle(self):
        assert gather_regions(REGIONS, lambda region: f"bundle-{region}") == {
            "us-east-1": "bundle-us-east-1",
            "us-west-2": "bundle-us-west-2",
            "eu-west-1": "bundle-eu-west-1",
        }

    def test_no_regions_is_no_bundles(self):
        # A scope always resolves at least one region, so this is a guard rather than a case: an
        # empty pool raises ValueError, and the inline path has to be what handles it.
        assert gather_regions([], lambda region: region) == {}

    def test_one_region_is_built_on_the_calling_thread(self):
        # The single-region run keeps the stack, the log order and the failure modes it had before
        # there was a pool, which is only true if no pool is created for it.
        seen = []

        def build(region):
            """Record which thread built this region.

            Args:
                region: The region.

            Returns:
                The region.
            """
            seen.append(threading.current_thread())
            return region

        gather_regions(["us-east-1"], build)
        assert seen == [threading.current_thread()]

    def test_the_regions_are_read_at_the_same_time(self):
        # The point of the module, asserted as a property of the schedule and not of the clock: the
        # barrier releases only when MAX_REGION_WORKERS builders are inside it together, so a
        # sequential implementation fails here by timing out instead of passing slowly.
        barrier = threading.Barrier(MAX_REGION_WORKERS, timeout=10)
        regions = [f"us-west-{n}" for n in range(MAX_REGION_WORKERS)]

        def build(region):
            """Wait for every other worker to arrive.

            Args:
                region: The region.

            Returns:
                The region.
            """
            barrier.wait()
            return region

        assert gather_regions(regions, build) == {region: region for region in regions}

    def test_no_more_regions_run_at_once_than_the_pool_allows(self):
        # The bound is the point of the constant: what AWS sees is this times the account pool, so a
        # helper that ignored it would widen every account's fan-out by the region cap.
        lock = threading.Lock()
        live = 0
        peak = 0
        release = threading.Event()

        def build(region):
            """Hold a slot until every worker that can start has started.

            Args:
                region: The region.

            Returns:
                The region.
            """
            nonlocal live, peak
            with lock:
                live += 1
                peak = max(peak, live)
                started = live
            if started >= MAX_REGION_WORKERS:
                release.set()
            # Every worker waits for a full pool, so the peak is measured with as many threads
            # resident as the executor is willing to run.
            release.wait(timeout=10)
            with lock:
                live -= 1
            return region

        regions = [f"us-west-{n}" for n in range(MAX_REGION_WORKERS * 2)]
        gather_regions(regions, build)
        assert peak == MAX_REGION_WORKERS

    def test_the_mapping_is_ordered_by_region_however_the_work_interleaved(self):
        # Insertion order is what a caller iterating the bundles sees, and a report whose regions
        # come out in completion order is a report that reads differently on every run.
        finished = threading.Event()

        def build(region):
            """Finish the first region last.

            Args:
                region: The region.

            Returns:
                The region.
            """
            if region == REGIONS[0]:
                # Waits for a later region to finish, so completion order is not region order.
                finished.wait(timeout=10)
            else:
                finished.set()
            return region

        assert list(gather_regions(REGIONS, build)) == REGIONS

    def test_the_account_being_assessed_reaches_the_workers(self):
        # The reason the pool copies the context. target_account is a ContextVar, so a worker that
        # did not inherit it would read the caller's own account while its bundle is filed under
        # another account's name, an assessment reporting one account's evidence as another's.
        with target_account(ACCOUNT):
            assert gather_regions(REGIONS, lambda region: current_target_account()) == {
                region: ACCOUNT for region in REGIONS
            }

    def test_the_earliest_region_that_failed_is_the_one_raised(self):
        # Which failure a service reports must not depend on thread scheduling, so the exception is
        # resolved in region order and not in completion order.
        def build(region):
            """Fail in the last two regions.

            Args:
                region: The region.

            Returns:
                The region, for the region that does not fail.

            Raises:
                RuntimeError: In the second and third regions.
            """
            if region == REGIONS[1]:
                raise RuntimeError("second region")
            if region == REGIONS[2]:
                raise RuntimeError("third region")
            return region

        with pytest.raises(RuntimeError, match="second region"):
            gather_regions(REGIONS, build)

    def test_the_regions_still_queued_are_dropped_rather_than_read_on_the_way_out(self):
        """The queue is abandoned when the resolve loop is left, however it is left.

        ``ThreadPoolExecutor.__exit__`` shuts down with ``wait=True``, and the sentinel that stops
        the workers goes on the *end* of the work queue -- so leaving this block without cancelling
        first reads every region still queued before the exception surfaces. Twenty regions against
        four workers is sixteen of them at six to eight describes each, multiplied by the passes in
        flight, and the account pool's own guard cannot reach inside a pass already running.

        Both ways out matter. Ctrl+C is delivered to the main thread, which is parked on
        ``future.result()``, and an exception from ``build`` leaves through the same line -- on that
        path the drained bundles are discarded rather than returned, so they are paid for and thrown
        away ahead of a SKIP the engine was always going to produce.

        Asserted on the ``shutdown`` call rather than on which regions ran, because that is the
        deterministic form. Observing the queue directly means racing the pool: the cancellation is
        a bound on what runs, not a guarantee about any one region, so an assertion about which
        builds happened is one that passes or fails on scheduling. This fails if the guard is
        deleted, which is the regression worth catching.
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

        def build(region):
            """Fail in the first region, so the resolve loop is left immediately.

            Args:
                region: The region.

            Returns:
                Never; this always raises.

            Raises:
                RuntimeError: Always.
            """
            raise RuntimeError("first region")

        with patch.object(ThreadPoolExecutor, "shutdown", recording):
            with pytest.raises(RuntimeError, match="first region"):
                gather_regions(REGIONS, build)

        # The guard's own shutdown comes first, ahead of the one the ``with`` block performs, and it
        # is the one that has to drop the queue. Checking only that *some* shutdown cancelled would
        # pass on a pool that cancelled after already waiting, which is the bug being prevented.
        assert shutdowns, "no shutdown was performed at all"
        assert shutdowns[0] == {"wait": False, "cancel_futures": True}, shutdowns
