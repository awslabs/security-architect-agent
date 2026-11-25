# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tool observability: per-invocation metrics and session correlation IDs.

NOT exposed as @tool functions. Provides a framework-level ``observe_tool`` decorator that
wraps a tool call and emits one structured metric record per invocation (tool_name, status,
error_type, latency_ms, correlation_id), plus a contextvars-based session correlation ID so
every tool call in one agent session shares an id for tracing.

The emit path is the standard ``logging`` module today (structured ``extra`` fields, ready
for a log-based metrics sink). ``set_metric_sink`` lets the agent runtime redirect records to
a real metrics backend (EMF/CloudWatch, etc.) without changing any tool. Correlation and
timing are captured regardless of sink.
"""

import contextvars
import functools
import inspect
import logging
import time
import uuid
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, Optional, ParamSpec, TypeVar

from typing_extensions import TypedDict

from sra_agent_core.helpers.contracts import (
    STATUS_EXCEPTION,
    error_type_of,
    region_of,
    status_of,
)

logger = logging.getLogger(__name__)

# tool_name fallback when a callable exposes no __name__ (e.g. a mock). Kept distinct from the
# status values so tool_name and status stay orthogonal metric dimensions.
_UNNAMED_TOOL = "<unnamed>"


class ToolMetric(TypedDict):
    """One tool-invocation metric record emitted by observe_tool.

    tool_name: the wrapped tool's name. status: 'success'/'error' from the ToolResponse, or
    'exception' if the tool raised, or 'unknown' for a non-ToolResponse return. error_type:
    the ErrorType string on an error response, else None. region: the AWS region from a
    success response's data; None on error responses, which carry no region field (their
    message string still includes it). latency_ms: wall time of the call. correlation_id: the
    session id, or None outside a session (see set_correlation_id).
    """

    tool_name: str
    status: str
    error_type: Optional[str]
    region: Optional[str]
    latency_ms: int
    correlation_id: Optional[str]
    # The operation that invoked this tool, or None when the caller invoked it directly. See
    # ``attributed_to``: the assessment's own lookups emit metrics of their own by design, and this
    # is what separates them from the calls an agent chose to make.
    invoked_by: Optional[str]
    # The assessment run this call belongs to, or None outside one. See ``run_scope``: a long-lived
    # session runs many assessments under one correlation id, and this is what tells them apart.
    run_id: Optional[str]


class ToolActivity(TypedDict):
    """One tool-invocation activity event: the raw material for an activity-log record.

    Emitted at both tool-call seams (observe_call for MCP, assess._evidence.gather for the
    deterministic assessment) and consumed by an installed activity sink, which redacts the
    inputs, summarizes the response, and appends the record. Carries the response/exception
    verbatim; the sink owns building the record and never logs the full payload.

    tool_name: the tool's name. tool_inputs: the call's arguments bound to their parameter names
    (unredacted here; the sink redacts). response: the ToolResponse dict, or None when the tool
    raised or returned a non-dict. exception: "Type: message" when the tool raised, else None.
    correlation_id: the session id, or None outside a session. workflow: the workflow the call
    ran within -- "assessment" from the gather seam; None means a direct MCP tool call (the
    observe_call seam) or the unregistered agent hook, i.e. not the deterministic assessment.
    """

    tool_name: str
    tool_inputs: Dict[str, Any]
    response: Optional[Dict[str, Any]]
    exception: Optional[str]
    correlation_id: Optional[str]
    workflow: Optional[str]


# The current agent session's correlation id, shared by every tool call in the session.
# A contextvar (not a global) so concurrent sessions don't clobber each other's id; it
# propagates to asyncio tasks and copy_context() callables. A plain threading.Thread does
# NOT inherit it, so a tool run in a bare worker thread records correlation_id=None.
_correlation_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "sra_correlation_id", default=None
)

# Optional metrics sink; when unset, records are logged. The agent runtime can install a real
# backend via set_metric_sink without any tool change.
_metric_sink: Optional[Callable[[ToolMetric], None]] = None

# Optional activity sink; when unset, tool calls are not written to the activity log. The runtime
# installs one (e.g. at MCP startup) to append an audit record per tool call. Kept as a sink
# so this strands-free helpers layer never imports the record builder or redaction it would need.
_activity_sink: Optional[Callable[[ToolActivity], None]] = None

# Re-entrancy guard for observe_call. An @observe_tool tool invoked through the MCP wrapper is
# observe_call'd twice (the wrapper, then the tool's own observe_tool), which would emit two
# metrics and two activity records for one call. Only the outermost frame observes; a nested
# observe_call runs the tool without re-emitting. A contextvar so concurrent requests don't share
# the flag.
_observing: contextvars.ContextVar[bool] = contextvars.ContextVar("_observing", default=False)

# The operation currently invoking tools on its own behalf, or None when whatever calls a tool is
# the caller itself. Read into every metric as ``invoked_by``.
#
# This exists because one operation deliberately does not suppress its nested metrics. The
# assessment is not observed as a single tool: ``sra_run_gap_analysis`` calls ``run_gap_analysis``
# directly rather than through observe_call, precisely so each of its lookups emits a metric of its
# own and they can be traced together by correlation id. That is the right call for diagnosing a
# slow assessment, and it has one consequence -- most of an assessment's records are the
# assessment reading AWS, indistinguishable from calls an agent chose to make. Any question of the
# form "how many tools did the model decide to call" would be unanswerable.
#
# Marked rather than suppressed, so both readings survive: filter to a null ``invoked_by`` for the
# agent's own calls, or don't, for the per-lookup latency.
#
# A contextvar for the same reason the call counters are: ``copy_context().run`` carries the binding
# into the account and region fan-outs, so a lookup marks itself correctly whichever worker it lands
# on, and nothing has to be threaded through the evidence layer to say who asked.
_invoked_by: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "_invoked_by", default=None
)
# The assessment run in progress, or None. Read into every metric and summary as ``run_id``. A
# contextvar for the same reason as ``_invoked_by``: the fan-out workers inherit it.
_run_id: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("_run_id", default=None)

# observe_tool is typed with ParamSpec rather than a Callable-bound TypeVar so the wrapper it
# returns is provably the same signature as the function passed in. A TypeVar cannot express
# that: functools.wraps returns a _Wrapped object, which is not the TypeVar's own type, so
# the return had to be silenced. Spelling the parameters and return separately lets mypy verify
# the identity instead of taking it on faith, and callers keep per-argument checking on
# decorated tools rather than collapsing to Callable.
_P = ParamSpec("_P")
_R = TypeVar("_R")


@contextmanager
def attributed_to(operation: str) -> Iterator[None]:
    """Mark every tool metric emitted inside this block as invoked by ``operation``.

    For an operation that calls tools on its own behalf and wants their metrics kept rather than
    suppressed -- today that is the assessment, whose reasoning is above ``_invoked_by``. Wrap the
    span in which the operation does its own work, and the calls it makes are attributable without
    changing what any of them record.

    Nests by replacement rather than by stacking: the outermost attribution is the one a reader
    cares about ("the assessment made this call"), and a chain of inner attributions would answer a
    question nobody asks while making the common filter -- a null ``invoked_by`` -- depend on depth.

    Reset on the way out, including when the body raises, so a failed assessment does not leave its
    attribution on whatever the process does next.

    Args:
        operation: What to record as the invoker. The tool name an agent would have called, so a
            reader can tell which of its own calls produced this fan-out.

    Yields:
        None.
    """
    token = _invoked_by.set(operation)
    try:
        yield
    finally:
        _invoked_by.reset(token)


@contextmanager
def run_scope() -> Iterator[str]:
    """Give every metric and summary written inside this block one new ``run_id``.

    The correlation id stays the session's, so a run still joins the rest of its session; this is
    what separates one run from the next within it. Reset on the way out, including when the body
    raises, so a later call is not attributed to a finished run.

    Yields:
        The run id, a uuid4 hex.
    """
    run_id = uuid.uuid4().hex
    token = _run_id.set(run_id)
    try:
        yield run_id
    finally:
        _run_id.reset(token)


def current_run_id() -> Optional[str]:
    """The assessment run in progress, or None outside one.

    Returns:
        The run id ``run_scope`` set, or None.
    """
    return _run_id.get()


def current_attribution() -> Optional[str]:
    """The operation invoking tools right now, or None when the caller is calling directly.

    Returns:
        The operation name, or None. Read by ``emit_tool_metric``; exposed because a caller that
        needs to know whether it is inside an attributed span should not read the contextvar.
    """
    return _invoked_by.get()


def set_correlation_id(correlation_id: Optional[str] = None) -> str:
    """Set the correlation id for the current agent session and return it.

    Call once at session start (e.g. when the agent begins a gap analysis). Every
    ``observe_tool``-wrapped call made afterward in the same context tags its metric with
    this id, so all tool calls in a session can be traced together.

    Args:
        correlation_id: The id to use. When omitted, a new uuid4 hex is generated.

    Returns:
        The correlation id that was set.
    """
    cid = correlation_id or uuid.uuid4().hex
    _correlation_id.set(cid)
    return cid


def get_correlation_id() -> Optional[str]:
    """Return the current session correlation id, or None if none has been set.

    Returns:
        The correlation id set for this context, or None.
    """
    return _correlation_id.get()


def set_metric_sink(sink: Optional[Callable[[ToolMetric], None]]) -> None:
    """Install (or clear) the sink that receives tool metric records.

    Intended to be called once at startup (e.g. when the agent runtime wires its metrics
    backend); it is not designed to be swapped concurrently mid-run. Pass None to fall back
    to logging.

    Args:
        sink: A callable taking a ToolMetric, or None to fall back to logging.
    """
    global _metric_sink
    _metric_sink = sink


def emit_tool_metric(
    tool_name: str,
    status: str,
    latency_ms: int,
    error_type: Optional[str] = None,
    region: Optional[str] = None,
) -> None:
    """Assemble a ToolMetric (attaching the session correlation id) and emit it.

    The shared emit entry point for both call paths: observe_call (direct MCP tool calls) and
    the agent tool-metrics hook. Callers supply the measured fields; the correlation id and the
    invoking operation are read from the current context here so both paths group identically.

    Args:
        tool_name: The tool's name.
        status: 'success'/'error' from the ToolResponse, 'exception' if it raised, or
            'unknown'.
        latency_ms: Wall time of the call in milliseconds.
        error_type: The error_type wire string on an error, else None.
        region: The AWS region from a success response, else None.
    """
    _emit(
        ToolMetric(
            tool_name=tool_name,
            status=status,
            error_type=error_type,
            region=region,
            latency_ms=latency_ms,
            correlation_id=get_correlation_id(),
            invoked_by=current_attribution(),
            run_id=current_run_id(),
        )
    )


def _emit(metric: ToolMetric) -> None:
    """Send one metric record to the sink, or log it when no sink is installed.

    A sink that raises must not break the tool call, so sink errors are caught and logged.

    Args:
        metric: The metric record.
    """
    # Snapshot the sink into a local: a single read avoids a set_metric_sink(None) race
    # between the None-check and the call (a real hazard under free-threaded Python).
    sink = _metric_sink
    if sink is None:
        logger.info(
            "tool_metric %s status=%s region=%s latency_ms=%d",
            metric["tool_name"],
            metric["status"],
            metric["region"],
            metric["latency_ms"],
            extra=dict(metric),
        )
        return
    try:
        sink(metric)
    except Exception:  # a bad sink must never break the tool call
        logger.warning(
            "metric sink raised for %s; dropping metric", metric["tool_name"], exc_info=True
        )


def set_activity_sink(sink: Optional[Callable[[ToolActivity], None]]) -> None:
    """Install (or clear) the sink that receives a ToolActivity per tool call.

    Process-wide and installed once at startup (the MCP server calls install_activity_sink in
    main() before serving, or, with PLUGIN_ROOT naming a directory, installs a holding sink that
    passes records on once the session directory is set), so there is no concurrent install/clear
    racing a mid-flight call; the per-session state that must not be shared is the correlation id,
    which is already a contextvar.
    Tests install and clear the sink directly.

    Args:
        sink: A callable taking a ToolActivity, or None to disable activity logging.
    """
    global _activity_sink
    _activity_sink = sink


def _activity_tool_name(fn: Callable[..., Any]) -> str:
    """The tool's name for the activity record: the Strands tool_name, else __name__."""
    return str(getattr(fn, "tool_name", None) or getattr(fn, "__name__", _UNNAMED_TOOL))


@functools.lru_cache(maxsize=1024)
def _signature(fn: Callable[..., Any]) -> inspect.Signature:
    """inspect.signature(fn), cached by fn.

    A full-org assessment binds thousands of calls over a small, fixed set of tool objects, so the
    per-call signature walk (which follows __wrapped__ on a @tool) is computed once per tool rather
    than every call. Exceptions aren't cached, so an un-introspectable callable still falls back.

    Note: lru_cache holds a strong reference to each fn key; maxsize bounds that retention. Safe for
    the fixed SRA tool set -- revisit the bound before making it unbounded if tools ever become
    dynamically created per call, which would otherwise pin them in memory.
    """
    return inspect.signature(fn)


def _bind_inputs(fn: Callable[..., Any], args: tuple, kwargs: dict) -> Dict[str, Any]:
    """Bind a call's positional/keyword args to parameter names, for a readable tool_inputs.

    inspect.signature binds on both a plain function and a Strands @tool object: it follows
    __wrapped__ (set by the tool decorator; follow_wrapped is True by default) to the real
    parameter names, so key-name redaction still fires on the assessment path. That reliance is
    locked by test_gather_binds_real_strands_tool_parameter_names_and_redacts. If binding fails
    (an unusual callable), fall back to kwargs plus positional args under arg0/arg1 names.
    """
    try:
        bound = _signature(fn).bind_partial(*args, **kwargs)
        return dict(bound.arguments)
    except (TypeError, ValueError):
        inputs: Dict[str, Any] = dict(kwargs)
        for index, value in enumerate(args):
            inputs.setdefault(f"arg{index}", value)
        return inputs


def emit_tool_activity(
    fn: Any,
    args: tuple,
    kwargs: dict,
    *,
    result: Any = None,
    exception: Optional[BaseException] = None,
    tool_name: Optional[str] = None,
    workflow: Optional[str] = None,
) -> None:
    """Assemble a ToolActivity for one tool call and hand it to the installed sink.

    A no-op when no sink is installed, so it costs nothing off the audited path. Never raises:
    binding or the sink failing must not change what the tool call returned or raised. Called
    from both tool-call seams (observe_call and assess._evidence.gather).

    Args:
        fn: The tool function or @tool object that was called.
        args: The positional arguments it was called with.
        kwargs: The keyword arguments it was called with.
        result: The tool's return value (a ToolResponse dict on success), if any.
        exception: The exception the tool raised, if any.
        workflow: The workflow the call ran within (e.g. "assessment"), recorded on the event.
        tool_name: The name to record. observe_call passes the same name it used for the metric so
            the two records agree; when omitted (the gather seam), it is derived from fn.
    """
    # Snapshot the sink into a local: a single read means a set_activity_sink(None) racing between
    # this None-check and the call below can't turn it into a call on None -- this frame completes
    # against the sink that was live at read time. (Mirrors _emit's snapshot for the metric sink.)
    sink = _activity_sink
    if sink is None:
        return
    try:
        activity = ToolActivity(
            tool_name=tool_name if tool_name is not None else _activity_tool_name(fn),
            tool_inputs=_bind_inputs(fn, args, kwargs),
            response=result if isinstance(result, dict) else None,
            exception=(f"{type(exception).__name__}: {exception}" if exception else None),
            correlation_id=get_correlation_id(),
            workflow=workflow,
        )
        sink(activity)
    except Exception:  # a sink bug must never mask the tool's real result, the same
        # guarantee emit_tool_metric gives. BaseException is deliberately NOT caught: a
        # KeyboardInterrupt/SystemExit landing during the emit still propagates, so a long
        # assessment stays interruptible. This is the one guard all seams rely on, so it also owns
        # logging a dropped audit record -- at error, since a lost record is a compliance gap.
        logger.error(
            "failed to emit tool activity for %s",
            tool_name if tool_name is not None else _activity_tool_name(fn),
            exc_info=True,
        )


def observe_call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run one tool call, emit its metric, and return (or re-raise) unchanged.

    The metric primitive. A raised exception is recorded as status='exception' and re-raised
    unchanged, so observability never alters behavior. Use this at call sites that resolve
    the tool dynamically (e.g. the MCP wrapper looks the function up per call so patching
    works); it avoids allocating a fresh wrapper per invocation. Prefer ``observe_tool`` for
    the common decorate-once case.

    Args:
        fn: The tool function to call.
        *args: Positional arguments forwarded to fn.
        **kwargs: Keyword arguments forwarded to fn.

    Returns:
        Whatever fn returns.
    """
    if _observing.get():
        # Nested inside an outer observe_call (e.g. the MCP wrapper's observe_call around an
        # @observe_tool tool, which observe_call's again): the outer frame owns the single metric
        # and activity record, so run the tool here without re-observing.
        return fn(*args, **kwargs)
    token = _observing.set(True)
    # Resolve the Strands tool_name first, then __name__, then the unnamed sentinel -- the same
    # order gather (tool_name_of) and the hook use, so all three seams record one tool under one
    # name even for a @tool(name=...) whose registered name differs from __name__. This same name
    # is passed to emit_tool_activity below so the metric and the activity record agree on it, and
    # the _SELF_LOGGING_TOOLS skip (keyed on the recorded name) stays correct across seams.
    tool_name = _activity_tool_name(fn)
    start = time.perf_counter()
    status = STATUS_EXCEPTION
    error_type: Optional[str] = None
    region: Optional[str] = None
    result: Any = None
    captured_exc: Optional[BaseException] = None
    try:
        result = fn(*args, **kwargs)
        status = status_of(result)
        error_type = error_type_of(result)
        region = region_of(result)
        return result
    except Exception as exc:
        # Record the exception's type as the error_type (matching the agent hook), then
        # re-raise unchanged so observability never swallows or alters the failure.
        error_type = type(exc).__name__
        captured_exc = exc
        raise
    finally:
        # Reset the re-entrancy guard AFTER the emits (in a nested finally so it runs even if an
        # emit raises): keeping _observing True across them means a sink that itself calls a tool
        # through observe_call is guarded rather than observed and recursing.
        try:
            # Guard the emit: a failure here (e.g. building the metric) must not replace the
            # tool's real return value or exception. Observability never alters behavior.
            try:
                emit_tool_metric(
                    tool_name=tool_name,
                    status=status,
                    latency_ms=int((time.perf_counter() - start) * 1000),
                    error_type=error_type,
                    region=region,
                )
            except Exception:  # never let metric emission mask the tool result
                logger.warning("failed to emit tool metric for %s", tool_name, exc_info=True)
            # emit_tool_activity catches Exception, so a sink bug never replaces the tool's real
            # return value or exception; a BaseException (KeyboardInterrupt/SystemExit) from the
            # sink deliberately propagates so a long run stays interruptible.
            emit_tool_activity(
                fn, args, kwargs, result=result, exception=captured_exc, tool_name=tool_name
            )
        finally:
            _observing.reset(token)


def observe_tool(tool_fn: Callable[_P, _R]) -> Callable[_P, _R]:
    """Wrap a tool function to emit one metric record per invocation.

    Records tool_name, status, error_type, region, latency_ms, and the session
    correlation_id via ``observe_call``. ``functools.wraps`` preserves the wrapped function's
    name, docstring, and signature, so decorating a Strands ``@tool`` (whose docstring is the
    LLM schema) is safe.

    Args:
        tool_fn: The tool function to wrap.

    Returns:
        The wrapped function.
    """

    @functools.wraps(tool_fn)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        return observe_call(tool_fn, *args, **kwargs)

    return wrapper
