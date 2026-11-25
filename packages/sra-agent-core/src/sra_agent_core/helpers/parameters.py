# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reading small JSON documents out of SSM Parameter Store, cached and best-effort.

NOT exposed as @tool functions. One function, and it exists because of where it used to live rather
than because reading a parameter is hard. ``_read_provenance_parameter`` sat in ``response.py``,
which is the response-assembly module: it had no business owning SSM name resolution, JSON parsing,
key coercion and a TTL cache, and the tell was that it needed a function-local ``import safe_call``
to dodge a cycle -- ``safe_call`` imports ``error_response`` from ``response``.

**Best-effort in one direction only.** No failure raises: each comes back as an outcome, and the
caller reports what that outcome means for it. That is right for the things read this way: they
describe an answer rather than being part of one, so a parameter that cannot be read must never fail
the call it was decorating. The outcomes are kept apart because they mean different things to a
reader. A parameter that does not exist has not been written yet, and one the caller may not read
says nothing about whether it has.

**Failures are cached too.** ``kb_provenance`` runs on every retrieval and every plan, so a read on
that path is a read on the hot path. A failure is reused for ``SHORT_CACHE_TTL_SECONDS`` rather
than repeated on every call, and for no longer, because a missing grant or a parameter not written
yet is what the customer is about to fix.
"""

import json
import logging
import threading
import time
from typing import Any, Callable, Dict, Literal, NamedTuple, Optional, Tuple, cast

from sra_agent_core.helpers.contracts import ErrorType, ToolResponse, error_type_of
from sra_agent_core.helpers.untrusted import for_log

logger = logging.getLogger(__name__)

# How long a settled document is reused. Callers read values that move only when a load runs, so
# minutes of staleness cannot change a judgement measured in days.
CACHE_TTL_SECONDS = 300.0

# How long every other answer is reused: a failure, or a document the caller says is still moving.
# Those are the answers a customer acts on to change, by loading a corpus or fixing a grant, and the
# next retrieval should see the change rather than repeat the old answer for five minutes.
SHORT_CACHE_TTL_SECONDS = 30.0

# What a read found.
ReadOutcome = Literal["ok", "unconfigured", "not_found", "access_denied", "unreadable"]
READ_OK: ReadOutcome = "ok"
READ_UNCONFIGURED: ReadOutcome = "unconfigured"
READ_NOT_FOUND: ReadOutcome = "not_found"
READ_ACCESS_DENIED: ReadOutcome = "access_denied"
READ_UNREADABLE: ReadOutcome = "unreadable"


class ParameterRead(NamedTuple):
    """The outcome of reading a parameter, and the fields it held when it was read."""

    outcome: ReadOutcome
    values: Optional[Dict[str, str]]


# (parameter name, region, fields) -> (monotonic time read, read). Keyed on every argument because
# the answer depends on all three: the same name in another region is another parameter, and another
# field set is another dict. How long an entry is reused is decided when it is looked up, by the
# caller's ``settled``, so two callers expecting different documents never share a window.
_cache: Dict[Tuple[str, str, Tuple[str, ...]], Tuple[float, ParameterRead]] = {}

# Guards the cache, as ``client.py`` and ``credentials.py`` guard theirs. Read on every retrieval
# from every thread of the guidance fan-out, so the read-miss-write sequence is a shared one, and a
# single dict operation being atomic is a property of one interpreter rather than a promise the
# language makes. Not held across the SSM call: two threads that miss on a cold cache both fetch and
# the last writer wins, which costs one duplicate read and nothing else, since both read the same
# parameter. Holding it through the call would serialize the fan-out on a lookup that is meant to
# be invisible.
_cache_lock = threading.Lock()


def clear_parameter_cache() -> None:
    """Forget every cached parameter read.

    Exists for tests, which would otherwise see one test's mocked answer serve another, the same
    reason ``clear_client_cache`` exists.
    """
    with _cache_lock:
        _cache.clear()


def read_json_parameter(
    parameter_name: str,
    region: str,
    fields: Tuple[str, ...],
    settled: Callable[[Dict[str, str]], bool] = lambda _values: True,
) -> ParameterRead:
    """Read a JSON object from a parameter and take the named fields off it as strings.

    Args:
        parameter_name: The parameter to read. "" means unconfigured, which is not a failure and
            does not reach AWS.
        region: The region the parameter lives in. "" with a parameter named is unreadable, and
            does not reach AWS either.
        fields: The keys to take. Only these are returned, and each is coerced to ``str`` -- a
            parameter someone hand-edited must not be able to put a list or a nested object into a
            payload a model reads. A field the document does not carry comes back as "".
        settled: Whether a document read is one to reuse for ``CACHE_TTL_SECONDS``, asked each time
            the cached read is looked up. Any other is reused for ``SHORT_CACHE_TTL_SECONDS``, as
            every failure is.

    Returns:
        The outcome, one of the ``READ_*`` values, and for ``READ_OK`` a mapping with exactly
        ``fields`` as keys. Every outcome is an ordinary one.
    """
    if not parameter_name:
        return ParameterRead(READ_UNCONFIGURED, None)

    key = (parameter_name, region, fields)
    with _cache_lock:
        cached = _cache.get(key)
    if cached is not None and (time.monotonic() - cached[0]) < _reused_for(cached[1], settled):
        return cached[1]

    if region:
        read = _read(parameter_name, region, fields)
    else:
        logger.warning(
            "Parameter %s is named but no region is configured to read it from.", parameter_name
        )
        read = ParameterRead(READ_UNREADABLE, None)
    # Cached either way, so a failure is not logged and repeated on every call.
    with _cache_lock:
        _cache[key] = (time.monotonic(), read)
    return read


def _read(parameter_name: str, region: str, fields: Tuple[str, ...]) -> ParameterRead:
    """Read the parameter from SSM.

    Args:
        parameter_name: The parameter to read.
        region: The region to read it in.
        fields: The keys to take.

    Returns:
        The outcome of the read.
    """
    # Imported here rather than at module scope because safe_call reaches response, which imports
    # this module, so a top-level import would be circular. The call still goes through
    # ``safe_call`` -- it is what the declared-action manifest discovers ssm:GetParameter from, and
    # what turns an AccessDenied into a classified result rather than a traceback.
    from sra_agent_core.helpers.safe_call import safe_call

    def _get_parameter(client: Any) -> str:
        """Fetch the parameter's value.

        Args:
            client: The SSM client safe_call built.

        Returns:
            The value, or "" when the response carries none.
        """
        response = client.get_parameter(Name=parameter_name)
        return cast(str, response.get("Parameter", {}).get("Value", ""))

    result = safe_call("ssm", region, "get_parameter", _get_parameter)
    return _parse(parameter_name, result, fields)


def _reused_for(read: ParameterRead, settled: Callable[[Dict[str, str]], bool]) -> float:
    """Say how long a cached read may be reused by this caller.

    Args:
        read: The cached read.
        settled: The caller's test of a document worth the long window.

    Returns:
        ``CACHE_TTL_SECONDS`` for a document the caller calls settled, else
        ``SHORT_CACHE_TTL_SECONDS``.
    """
    if read.values is not None and settled(read.values):
        return CACHE_TTL_SECONDS
    return SHORT_CACHE_TTL_SECONDS


def _parse(parameter_name: str, result: ToolResponse, fields: Tuple[str, ...]) -> ParameterRead:
    """Turn a ToolResponse into the requested fields, or an outcome with a reason logged.

    Args:
        parameter_name: For the log line, so an operator knows which parameter to look at.
        result: What ``safe_call`` returned. ``contracts`` is a leaf module, so naming its type
            here costs no import cycle.
        fields: The keys to take.

    Returns:
        The outcome, with the fields when it is ``READ_OK``.
    """
    if result["status"] != "success":
        # Imported here because safe_call reaches response, which imports this module.
        from sra_agent_core.helpers.safe_call import ACCESS_DENIED_CODES

        if error_type_of(result) == ErrorType.NOT_FOUND.value:
            # The expected state before the first write, so not worth a warning.
            logger.info("Parameter %s does not exist.", parameter_name)
            return ParameterRead(READ_NOT_FOUND, None)
        # Warning rather than error: a missing grant degrades reporting without breaking anything.
        logger.warning("Could not read %s: %s", parameter_name, for_log(result.get("message")))
        # By the AWS code, not the error type, which also counts expired credentials as a refusal.
        # Those are not the missing grant the access-denied remedy names.
        if result.get("code") in ACCESS_DENIED_CODES:
            return ParameterRead(READ_ACCESS_DENIED, None)
        return ParameterRead(READ_UNREADABLE, None)

    try:
        document = json.loads(result["data"])
    except (TypeError, ValueError):
        logger.warning("Parameter %s does not contain JSON.", parameter_name)
        return ParameterRead(READ_UNREADABLE, None)

    if not isinstance(document, dict):
        logger.warning("Parameter %s is not a JSON object.", parameter_name)
        return ParameterRead(READ_UNREADABLE, None)

    return ParameterRead(READ_OK, {field: str(document.get(field) or "") for field in fields})
