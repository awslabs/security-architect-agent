# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One deadline for a set of concurrent lookups made while the interview waits.

NOT exposed as @tool functions. Shared by every derivation that proposes an interview answer, so
they spend one budget between them rather than one each.
"""

import contextvars
import logging
import threading
import time
from typing import Callable, List, Optional, Sequence, Tuple, TypeVar

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

# How long the derivations may take before the interview stops waiting for them. Five seconds
# because this is a convenience in front of a question the customer can answer anyway, so the
# budget is "less than it would have taken to ask", not "as long as AWS might need".
PROPOSAL_DEADLINE_SECONDS = 5.0

# The deadline of the lookups this one runs inside, if any, as a monotonic time. Set in each
# worker's context, so a lookup that runs lookups of its own stops waiting for them before the
# caller above it stops waiting for it.
_ENCLOSING_DEADLINE: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar(
    "sra_enclosing_proposal_deadline", default=None
)
# How long before the enclosing deadline a nested set stops waiting, to hand back what it kept.
_HANDOFF_SECONDS = 0.2


def within_deadline(
    reads: Sequence[Tuple[str, Callable[[], _T]]],
    what: str = "proposal lookups",
    grace_seconds: float = 0.0,
) -> List[Optional[_T]]:
    """Run every lookup at once, and keep whichever answered before asking would have been quicker.

    This runs while a customer waits to be asked a question, and the lookups behind it are ordinary
    AWS calls on clients configured for an organization-wide assessment, so
    ``MAX_ATTEMPTS_PER_CALL`` attempts each with a ten-second connect timeout. On a machine with
    credentials but no route to AWS, a laptop off the VPN, a wrong region, botocore spends that
    whole budget before failing. Run one after another, even
    healthy calls could add up past the budget; so they run concurrently, against one deadline for
    all of them.

    Each lookup's result is kept on its own. A lookup still running at the deadline is reported as
    not having answered, exactly as one that failed would be, so one slow service does not throw
    away the ones that answered in time.

    Daemon threads rather than a ThreadPoolExecutor because a boto3 call cannot be cancelled: the
    lookup goes on until botocore gives up, and a daemon thread lets the interpreter exit without
    waiting for it. Whatever a late lookup eventually returns is discarded, which costs nothing,
    this module writes nothing and the proposal is advisory.

    Args:
        reads: Each lookup, with the name to log it under if it misses the deadline.
        what: What the lookups are for, for the log line naming the late ones.
        grace_seconds: Added to the deadline, for a caller whose lookups are themselves bounded by
            it and only need time to hand back what they kept. Run inside another set's lookup,
            the deadline is also never later than ``_HANDOFF_SECONDS`` before that set's.

    Returns:
        One result per lookup, in the same order: what it returned, or None when it raised or had
        not returned by the deadline.
    """
    results: List[Optional[_T]] = [None] * len(reads)
    # Which lookups have finished, answered or failed. Recorded with the result, under the same
    # lock, so "late" is decided from the same instant as the results the caller is handed rather
    # than from ``is_alive()`` a moment later, which a thread can change between the two reads.
    finished = [False] * len(reads)
    results_lock = threading.Lock()

    def _run(index: int, read: Callable[[], _T]) -> None:
        """Run one lookup, and swallow whatever goes wrong doing it.

        Args:
            index: Where its result goes.
            read: The lookup.
        """
        value: Optional[_T] = None
        try:
            value = read()
        except Exception as exc:  # a convenience must not raise into the interview
            # Silent for the same reason a failed lookup is: the interview asks its question either
            # way, and an unhandled exception on a background thread would reach the customer as a
            # traceback about a feature that was only ever saving them a lookup.
            logger.debug("A proposal lookup failed: %s", exc)
        with results_lock:
            results[index] = value
            finished[index] = True

    started = time.monotonic()
    deadline = started + PROPOSAL_DEADLINE_SECONDS + grace_seconds
    enclosing = _ENCLOSING_DEADLINE.get()
    if enclosing is not None:
        deadline = min(deadline, enclosing - _HANDOFF_SECONDS)
    budget = max(0.0, deadline - started)

    def _context() -> contextvars.Context:
        """Copy the caller's context for one worker, with this set's deadline as the enclosing one.

        Returns:
            The copy.
        """
        context = contextvars.copy_context()
        context.run(_ENCLOSING_DEADLINE.set, deadline)
        return context

    # One copy_context per thread, so each lookup runs under the caller's context, credentials
    # included, rather than a bare one. One copy each rather than one shared: a Context can be
    # entered by only one thread at a time, and the second thread to enter a shared one raises.
    workers = [
        threading.Thread(
            target=_context().run,
            args=(_run, index, read),
            name=f"sra-proposal-{index}",
            daemon=True,
        )
        for index, (_, read) in enumerate(reads)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(max(0.0, deadline - time.monotonic()))
    # Read under the lock, and copied, so a lookup finishing after the deadline cannot change what
    # the caller is already deciding on, and so the lookups logged as late are exactly the ones
    # missing from what it is handed.
    with results_lock:
        snapshot = list(results)
        late = [name for (name, _), done in zip(reads, finished) if not done]
    if late:
        logger.info(
            "%s did not answer within %.1fs; continuing with the %s that did",
            ", ".join(late),
            budget,
            what,
        )
    return snapshot
