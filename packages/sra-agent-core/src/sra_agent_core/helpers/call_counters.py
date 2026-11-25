# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""How many AWS calls one assessment made, and how many of them AWS refused to serve.

NOT exposed as @tool functions. Counted because the cost of assessing an organization is a
design constraint rather than an incidental: ``AssessmentReport.elapsed_seconds`` says a run took
four minutes, and that alone cannot distinguish a run that made three hundred calls from one that
made three hundred and spent half its time waiting out throttles. The first is a budget; the
second is a reason to narrow a pool.

The counters live in a mutable object held by a contextvar, and both halves of that are
load-bearing:

* **A contextvar, so counting is scoped to a run** rather than to the process. The MCP server
  outlives many assessments, and a process-wide total would attribute one run's calls to the next
  one to ask. Outside a ``count_calls`` block there is no counter and every record is a no-op, so
  a direct MCP tool call costs nothing and is not silently folded into whatever ran last.
* **A mutable object, so the fan-out aggregates.** ``_runner._evaluate`` and
  ``_regions.gather_regions`` both submit through ``contextvars.copy_context().run``, which copies
  the *bindings* and not what they point at -- so every worker's copy names this same instance and
  their increments land in one place. An immutable counter in a contextvar would give each worker
  its own total and lose all but the main thread's, which is the failure this shape exists to
  avoid.

That sharing is exactly why the object takes a lock: up to ``MAX_ACCOUNT_WORKERS`` x
``MAX_REGION_WORKERS`` threads increment it at once, and ``+= 1`` on an int attribute is not
atomic under a thread switch between the read and the write.
"""

import contextvars
import threading
from contextlib import contextmanager
from typing import Any, Dict, Iterator, Mapping, Optional

from sra_agent_core.helpers.contracts import ErrorType

# The error types that mean the run itself is in trouble, as opposed to the ones that mean AWS
# answered and the answer was negative. This is the distinction ``faulted`` exists to draw, and it
# is a metrics judgement rather than an error-handling one -- ``safe_call`` decides what an AWS
# error *is*, and this decides what that implies about the health of the run reporting it.
#
# Only two are in, and the four that are out are out for the same reason: they are evidence. A
# ``not_enabled`` from GuardDuty in an account with no detector is the assessment working -- that
# read is how SRA-GUARDDUTY-01 is graded, and the finding it produces is the product. Likewise
# ``not_found`` for a resource that does not exist. ``access_denied`` and ``role_not_deployed``
# obtain no evidence and become a SKIP rather than a finding, so they are a coverage problem and
# genuinely bad news -- but they are bad news about the customer's environment, not about the run,
# and a rollout still in progress must not read as a broken assessment. All four stay legible
# through ``by_error_type``, which is why narrowing this set loses nothing.
#
# ``THROTTLED`` is in, and is also counted separately: it is the one fault whose fix is ours (a
# pool that asked for more than the service would give it), and the load-test signal that says a
# concurrency limit has been reached. Being in both tallies is deliberate -- ``faulted`` answers
# "did anything go wrong" and must not exclude the most likely thing.
_FAULT_TYPES = frozenset({ErrorType.THROTTLED, ErrorType.UNEXPECTED})


class CallCounters:
    """The AWS calls made inside one ``count_calls`` block, tallied as they terminate.

    One AWS request is counted once. For a plain ``safe_call`` that is one record at whichever
    branch returns; for ``paginate_all`` it is one per page, because each page is a request of its
    own and appears in the customer's CloudTrail as one -- the total is meant to reconcile with
    that trail, and a paginated list counted as one call would not. What is *not* counted is
    attempts: botocore retries a throttle up to ``MAX_ATTEMPTS_PER_CALL`` times inside a single
    request and reports none of it, so a ``throttled`` tally of one stands for a request that was
    refused at least that many times. Read it as "requests that could not be served", not as a
    retry count.

    ``faulted`` counts only the calls that went wrong, which is narrower than the calls that
    returned no data and deliberately so. An assessment reads services that are not enabled in
    order to find out that they are not enabled, so "returned no data" is the ordinary shape of a
    healthy run over a bare organization -- counted as failures it put a fifth of a correct run in
    the failure column, which is a health signal nobody can use. What each error type was is kept
    in ``by_error_type`` instead, where a reader can see the negative answers without them being
    mistaken for breakage.
    """

    def __init__(self) -> None:
        """Start every tally at zero."""
        self._lock = threading.Lock()
        self.calls = 0
        self.throttled = 0
        self.faulted = 0
        self.credential_refreshes = 0
        self.by_service: Dict[str, int] = {}
        self.by_error_type: Dict[str, int] = {}

    def record(self, service: str, *, error_type: Optional[ErrorType] = None) -> None:
        """Count one completed AWS call.

        Takes the classification rather than a pair of booleans so that the caller states what
        happened and this class decides what it means. The booleans it replaced required every
        call site to agree on which errors were failures, and they agreed by passing ``failed=True``
        everywhere, which is how a healthy run came to report a 23% failure rate.

        Args:
            service: The AWS service name, so a slow run can be attributed to a service rather
                than only to a total.
            error_type: How the call ended, or None for a call that returned data. Anything in
                ``_FAULT_TYPES`` also increments ``faulted``; ``THROTTLED`` additionally
                increments ``throttled``. Every non-None value is tallied in ``by_error_type``
                whether it is a fault or not.
        """
        with self._lock:
            self.calls += 1
            self.by_service[service] = self.by_service.get(service, 0) + 1
            if error_type is None:
                return
            # Keyed by the enum's value rather than the member, so the tally is JSON-serializable
            # as it stands and a reader of .sra/metrics.jsonl sees "not_enabled" rather than a
            # repr that varies with the Python version.
            key = error_type.value
            self.by_error_type[key] = self.by_error_type.get(key, 0) + 1
            if error_type == ErrorType.THROTTLED:
                self.throttled += 1
            if error_type in _FAULT_TYPES:
                self.faulted += 1

    def record_credential_refresh(self) -> None:
        """Count one expired-credential refresh, which retries a call rather than ending it.

        Kept apart from ``calls`` on purpose: the refreshed attempt goes on to terminate and be
        counted there, so counting it here as well would report one logical call as two. A
        non-zero tally on a long run is the expected shape of an hour-long assessment outliving
        its first credential set, not a fault.
        """
        with self._lock:
            self.credential_refreshes += 1

    def snapshot(self) -> Mapping[str, Any]:
        """Read the tallies as a plain mapping, safe to keep after the block has exited.

        Returns:
            The totals, with ``by_service`` copied rather than aliased so a later increment
            cannot mutate a report that has already been built.
        """
        with self._lock:
            return {
                "calls": self.calls,
                "throttled": self.throttled,
                "faulted": self.faulted,
                "credential_refreshes": self.credential_refreshes,
                "by_service": dict(self.by_service),
                "by_error_type": dict(self.by_error_type),
            }


# The counter the surrounding run is tallying into, or None when nothing is counting. Default None
# rather than an always-present counter so that ``record_call`` off an assessment path is a branch
# and not an allocation, and so a process-wide total can never accumulate by accident.
_counters: contextvars.ContextVar[Optional[CallCounters]] = contextvars.ContextVar(
    "sra_call_counters", default=None
)


@contextmanager
def count_calls() -> Iterator[CallCounters]:
    """Count every AWS call made inside this block, and hand back the tallies.

    Reset on the way out, including when the body raises, so a failed run does not leave its
    counter installed for whatever the process does next.

    **Nests by replacement, not by accumulation.** An inner block installs its own counter, so calls
    made inside it are counted there and nowhere else -- an enclosing block sees zero for that span.
    That is deliberate for the two spans that exist: the assessment counts its own AWS reads, the
    plan's guidance retrieval counts its knowledge base calls, and neither ever runs inside the
    other (the assessment is forbidden from reading the knowledge base, which
    ``test_the_assessment_calls_nothing_that_reads_the_knowledge_base`` enforces). It is stated here
    because it is not what a reader would assume: wrapping a guidance retrieval in a block of your
    own returns nothing rather than its calls, and the record written by the retrieval itself is
    where those live.

    Yields:
        The counter being filled. Readable during the block and after it -- the object outlives
        the binding, which is what lets the runner build its report from ``snapshot()`` once the
        block has closed.
    """
    counters = CallCounters()
    token = _counters.set(counters)
    try:
        yield counters
    finally:
        _counters.reset(token)


def current_counters() -> Optional[CallCounters]:
    """The counter this context is tallying into, or None outside a ``count_calls`` block.

    Returns:
        The counter, or None. Callers that only want to increment should use ``record_call``,
        which already handles the None case.
    """
    return _counters.get()


def record_call(service: str, *, error_type: Optional[ErrorType] = None) -> None:
    """Count one completed AWS call against the surrounding run, if one is counting.

    A no-op outside a ``count_calls`` block, which is the common case for a direct MCP tool call.
    Never raises: this is instrumentation on the path every AWS call takes, and a counting bug
    must not change what a tool returns.

    Args:
        service: The AWS service name.
        error_type: How the call ended, or None for a call that returned data.
    """
    counters = _counters.get()
    if counters is None:
        return
    counters.record(service, error_type=error_type)


def record_credential_refresh() -> None:
    """Count one expired-credential refresh against the surrounding run, if one is counting.

    A no-op outside a ``count_calls`` block.
    """
    counters = _counters.get()
    if counters is None:
        return
    counters.record_credential_refresh()
