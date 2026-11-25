# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One deadline for every AWS call an assessment makes, so the tool call returns in time.

NOT exposed as @tool functions. The assessment sets it with ``call_deadline`` and ``safe_call``
reads it: once it has passed, ``safe_call`` makes no further AWS call and returns
``deadline_exceeded`` instead, which the gatherers turn into SKIPs like any other failed read.

A deadline rather than a timeout on each call because the limit that matters is the client's, on the
whole tool call. Kiro gives one MCP tool call two minutes by default, and a single AWS call against
an unreachable endpoint can take a minute or more by itself: ``MAX_ATTEMPTS_PER_CALL`` attempts of
a ten-second connect or thirty-second read, with backoff between them. Bounding each call would
still let many of them add up past the client's limit; bounding the run is what keeps the answer
inside it.

Cooperative, so a call already in flight is not interrupted: a boto3 call cannot be cancelled. The
runner stops waiting for a pass that is still running at the deadline and reports its account as
unassessed, and whatever that pass returns later is discarded. Its next AWS call, if it gets that
far, is refused here, so the pass winds down at the next call rather than running on.

A ContextVar, so it reaches the account and region pools the same way the account being read does:
each worker runs in a copy of the context it was submitted from.
"""

import contextvars
import time
from contextlib import contextmanager
from typing import Iterator, Optional

# The monotonic time the current assessment stops making AWS calls, or None outside one.
_DEADLINE: contextvars.ContextVar[Optional[float]] = contextvars.ContextVar(
    "sra_call_deadline", default=None
)


@contextmanager
def call_deadline(seconds: float) -> Iterator[float]:
    """Stop AWS calls made inside this block, in this context and its copies, after ``seconds``.

    Args:
        seconds: How long from now calls may still be made.

    Yields:
        The deadline, as a ``time.monotonic()`` value.
    """
    deadline = time.monotonic() + seconds
    token = _DEADLINE.set(deadline)
    try:
        yield deadline
    finally:
        _DEADLINE.reset(token)


@contextmanager
def no_call_deadline() -> Iterator[None]:
    """Lift the deadline inside this block.

    For the part of an assessment that must run however late it is: recording what was assessed.
    Its one AWS call, the caller's identity, is normally answered from a cache, but a write refused
    for lack of time would throw away every verdict the run did reach.

    Yields:
        Nothing.
    """
    token = _DEADLINE.set(None)
    try:
        yield
    finally:
        _DEADLINE.reset(token)


def seconds_left() -> Optional[float]:
    """Say how long the current deadline still allows.

    Returns:
        The seconds left, never negative, or None when no deadline is set.
    """
    deadline = _DEADLINE.get()
    if deadline is None:
        return None
    return max(0.0, deadline - time.monotonic())


def deadline_passed() -> bool:
    """Whether a deadline is set and has passed.

    Returns:
        True once the current deadline has passed; False with no deadline set.
    """
    left = seconds_left()
    return left is not None and left <= 0.0
