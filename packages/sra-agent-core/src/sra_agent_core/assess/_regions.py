# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Gather one pass's evidence in several regions at once.

Every per-service gatherer has the same shape: whatever answers for the organization is read once
before the loop, and then each assessed region contributes one independent evidence bundle. Those
bundles were built one region after another, which made a pass's latency the sum of its regions,
six to eight describe calls each, none of them dependent on any other region's answer. For a
customer assessed in twenty regions that is twenty times a round trip that could have overlapped,
paid again for every account in the run.

The concurrency lives here rather than in each gatherer for two reasons. It is one place to reason
about how wide the fan-out gets, which matters because this multiplies with the account pool rather
than adding to it; and it is one place that gets the two easy things wrong or right, carrying the
context into the worker, and keeping the result ordered by region, instead of five places that
each have to remember.
"""

import contextvars
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Sequence, TypeVar

logger = logging.getLogger(__name__)

# How many of a pass's regions are read at once. The number that matters is not this one but its
# product with ``_runner.MAX_ACCOUNT_WORKERS``: eight accounts of four regions is thirty-two calls
# in flight, and it is the product AWS sees. Four rather than the region cap itself so that a
# customer running in twenty regions widens the pass by four and not by twenty, because the calls
# per region are describes against per-account service APIs and the point of diminishing returns is
# a throttle, which costs the run a retry rather than a region.
#
# Split across two constants because the two dimensions are not interchangeable: accounts are
# independent of each other, while a pass's regions share one credential set, one client cache and
# one account's service quotas.
MAX_REGION_WORKERS = 4

T = TypeVar("T")


def gather_regions(regions: Sequence[str], build: Callable[[str], T]) -> Dict[str, T]:
    """Build one evidence bundle per region, several regions at a time.

    Args:
        regions: The assessed regions, in the order the scope resolved them.
        build: Called once per region with that region, returning its bundle. Must not depend on
            another region's bundle, and must not mutate state shared with other regions unless
            that state is itself guarded, the whole premise here is that regions are independent.

    Returns:
        The bundles, keyed by region and inserted in ``regions`` order however the work interleaved,
        so a caller reading the mapping sees the same thing a sequential gather produced.

    Raises:
        Exception: Whatever ``build`` raises, from the earliest region that raised, in region order
            rather than in completion order. ``_engine.run_service`` turns that into SKIPs for the
            service, and which region's failure is reported should not depend on thread scheduling.
    """
    if len(regions) <= 1:
        # Inline, so the ordinary single-region run has the stack, the log order and the failure
        # modes it had before there was a pool at all.
        return {region: build(region) for region in regions}

    with ThreadPoolExecutor(
        max_workers=min(MAX_REGION_WORKERS, len(regions)),
        thread_name_prefix="sra-region",
    ) as pool:
        # copy_context per region for the same reason the account pool does it: the account being
        # assessed is a ContextVar, and a worker that did not inherit it would read the caller's own
        # account while its bundle is filed under another account's name.
        futures = [pool.submit(contextvars.copy_context().run, build, region) for region in regions]
        try:
            # Resolved in region order, which is what makes both the insertion order and the raised
            # exception independent of who finished first.
            return {region: future.result() for region, future in zip(regions, futures)}
        except BaseException:
            # The same guard the account pool keeps, for the same reason: the ``with`` block's
            # shutdown waits, and its sentinel goes on the *end* of the work queue, so without this
            # every region still queued is read on the way out of a run that is already failing.
            # Twenty regions against four workers is sixteen of them, each six to eight describes,
            # and this multiplies by the passes in flight -- the account pool's own guard drops
            # queued accounts but cannot reach inside a pass that has already started.
            #
            # Not only the interrupt case, which is why it is worth the four lines here even though
            # a pass is smaller than a run. Whatever ``build`` raises leaves through here too, and
            # on that path the drained bundles are discarded rather than returned, so they are paid
            # for and then thrown away ahead of a SKIP the engine was always going to produce.
            pool.shutdown(wait=False, cancel_futures=True)
            raise
