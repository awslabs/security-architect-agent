# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The human-gating contract, carried in a channel no MCP client can drop.

The rules in prompts/human_gating.txt reach the model through exactly one channel:
``FastMCP(instructions=...)``, set by the MCP host in sra-agent-mcp. ``instructions`` is
optional in MCP, and Kiro discards it, so an agent can write .sra/context.json with no
confirmation at all. Tool parameters and their descriptions are delivered by every client,
because a client that dropped them could not call the tool. That is where a rule the product
depends on has to live.

So every tool that writes customer-facing state takes ``customer_confirmed`` and refuses
without it. A model can still assert it untruthfully; what this guarantees is that the
obligation appears in the schema every client transmits, and that omitting it is a hard error
rather than a silent write.

Reads are not gated, and neither is recording the findings of an assessment the customer
already asked for, unless the call would mark an open finding resolved. See
prompts/human_gating.txt. A gate on those would put a confirmation prompt at the start of every
session and in the middle of every region.

A confirmed call writes only what an unconfirmed call to the same tool, with the same values and
the same state read from the project, showed as its dry run in this process within
DRY_RUN_TTL_SECONDS, and each dry run authorizes one write. That binds the write to the values the
customer was shown. On its own that would not prove the customer approved it, because
``customer_confirmed`` is an argument the model writes, so a model steered by an instruction
hidden in untrusted tool output could run the dry run and then confirm it itself.

So a matching confirmed call is also put to a person, through the HumanApprover the host installed
with ``human_approver``. The approver asks over a channel the model does not write. The MCP host
uses MCP elicitation, a prompt the client shows the user and whose answer the client, not the
model, sends back. Only APPROVED lets the write through. No approver installed, an approver
that cannot ask, or one that fails, all refuse: the gate fails closed, so a host that forgets to
install one has gated writes that never write rather than writes that need no person.
"""

import contextlib
import contextvars
import enum
import hashlib
import json
import logging
import threading
import time
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterator, Mapping, NamedTuple, Optional, Set, Tuple

from sra_agent_core.helpers.contracts import ErrorResponse, ErrorType
from sra_agent_core.helpers.response import error_response

logger = logging.getLogger(__name__)

# The canonical wording of the obligation. A docstring cannot be composed from a constant --
# ``@tool`` reads ``__doc__`` at decoration -- so each gated tool carries its own copy of this
# sentence, and test_steering_independence pins all four against this one. Four hand-maintained
# paraphrases is how the prose came to disagree with itself; four copies of one sentence with a
# test over them is not.
CUSTOMER_CONFIRMED_DOC = (
    "Set True only after presenting what will be written to the customer and receiving their "
    "explicit approval. Send it only on a call that repeats, with the same values, the dry run "
    "this tool just returned."
)

# How both refusals end. An agent that runs the dry run and the confirmed call back to back, without
# the customer answering in between, writes with no approval behind it, so the message says to wait.
_WAIT_FOR_REPLY = (
    "wait for their reply: only once they approve this dry run, call this tool again with the "
    "same values and customer_confirmed=True. An approval given before this dry run was shown, "
    "or a call made before they answer, does not count."
)

# Why a confirmed call is refused when this tool still has a usable dry run for other values.
_VALUES_DIFFER = "These values match no dry run of this tool that can still be confirmed."

# Why one is refused when its values match a usable dry run but what the tool reads has changed
# since, so sending those values again is refused the same way.
_STATE_CHANGED = (
    "What this tool read from the project has changed since its dry run was shown, so it would "
    "now write something the customer has not seen."
)

# What to do when no usable dry run would write these values as they stand.
_SHOW_A_NEW_DRY_RUN = (
    "Call this tool again without customer_confirmed, present the dry run it returns to the "
    f"customer, and {_WAIT_FOR_REPLY}"
)

# Sent when the values differ from a usable dry run whose state still holds. Resending that dry
# run's exact values writes what the customer was shown, so a long argument such as a plan that
# drifted needs no second approval; a change made on purpose needs its own dry run.
_RESEND_THE_DRY_RUN = (
    "A dry run of this tool is still on record. If the customer approved it and asked for no "
    "change, call this tool again with exactly the values you sent in the dry run they approved "
    "and customer_confirmed=True, without asking them again yourself: the server's prompt asks "
    "them. If you changed something on purpose, they have not seen it: call this tool again "
    "without customer_confirmed, present the dry run it returns to the customer, and "
    f"{_WAIT_FOR_REPLY}"
)

# Why a confirmed call is refused when it matches a dry run that a newer one of the same tool
# withdrew. A call whose values the newer dry run has, in another state, is given
# _CHANGED_SINCE_THE_NEWER instead, since what the tool reads has changed since that dry run.
_REPLACED = "A newer dry run of this tool replaced the one these values match."
# The call carries the withdrawn dry run's state, so what changed is relative to the newer dry run.
_CHANGED_SINCE_THE_NEWER = (
    "A newer dry run with these same values replaced the one this call matches, and what this "
    "tool reads has changed since the newer one was shown."
)
# Sent with _REPLACED when _RESEND_THE_NEWER_OR_MERGE is not: the newer dry run has written or
# expired, it read another state than the call's, or this tool has already given a resend step,
# either one, in this scope since its last dry run or write there.
_MERGE_INTO_ONE_CALL = (
    "This tool writes once per approval, so make one new dry run of what the customer approved: "
    "call this tool without customer_confirmed, with everything they approved in that one call, "
    f"present the dry run it returns to the customer, and {_WAIT_FOR_REPLY}"
)
# Sent with _REPLACED when the newer dry run is still usable, read the state the call reads, and
# this tool has given no resend step in this scope since its last dry run or write there. Its
# values were shown, so resending them writes what the customer approved when that was only the
# newer dry run; when they approved both, the two are merged into one new dry run.
_RESEND_THE_NEWER_OR_MERGE = (
    "If the customer approved only the newer dry run, call this tool again with exactly the values "
    "you sent in it and customer_confirmed=True, without asking them again yourself: the server's "
    "prompt asks them. If they approved both, this tool writes once per approval, so make one new "
    "dry run of what they approved: call this tool without customer_confirmed, with everything "
    f"they approved in that one call, present the dry run it returns to the customer, and "
    f"{_WAIT_FOR_REPLY}"
)

# Sent instead when this tool already gave the resend step and the call still differs: a model that
# cannot reproduce a long argument is asked once more rather than told to resend it again.
_RESEND_FAILED = (
    "This tool already said to resend a dry run's values and the call still differs, so do not "
    f"resend it again. {_SHOW_A_NEW_DRY_RUN}"
)

# Appended to every dry run, so the agent knows before it confirms that its confirmation is not the
# last step and does not tell the customer the write is done until the tool says so.
_ASKED_DIRECTLY = (
    "When you send that call, the customer is also asked to approve the write directly, in a "
    "prompt their client shows them, and nothing is written unless they approve it there."
)

# Why a matching confirmed call was refused when the client cannot show the prompt at all. Says not
# to retry: a retry in the same session meets the same client, and a loop of dry runs would only
# look like progress to the customer.
_NO_HUMAN_CHANNEL = (
    "Nothing was written. This write needs the customer to approve it in a prompt this server "
    "shows them directly, and none can be shown: the client does not support MCP elicitation, or "
    "this server has no way to ask. Tell the customer the write was not made and why, and do not "
    "call this tool again with customer_confirmed=True in this session."
)

# Why one was refused when the prompt could not be shown, was dismissed, was not answered in time,
# or gave an answer the server could not read. Asking again can work, so this says a new dry run
# puts the write to the customer again.
_ASK_FAILED = (
    "Nothing was written: the prompt asking the customer to approve this write directly could not "
    "be shown, was dismissed, was not answered in time, or its answer could not be read. Tell the "
    "customer the write was not made. If they still want it, call this tool again without "
    "customer_confirmed, "
    f"present the dry run it returns to the customer, and {_WAIT_FOR_REPLY}"
)

# Why one was refused when the person asked said no.
_DECLINED = (
    "Nothing was written: the customer declined this write when asked to approve it directly. Do "
    "not call this tool again with customer_confirmed=True unless the customer asks for the write "
    "again, and then only after a new dry run."
)


class Approval(enum.Enum):
    """What a person said when a gated write was put to them."""

    APPROVED = "approved"
    # The person said no: they declined, or accepted without ticking the approval.
    DECLINED = "declined"
    # No person can be asked: the client has no way to show the prompt.
    UNAVAILABLE = "unavailable"
    # The prompt could not be shown, was dismissed without an answer, was not answered in time, or
    # its answer could not be read. The person may still want the write after a new dry run.
    FAILED = "failed"


# The refusal for each answer that is not an approval.
_NOT_APPROVED = {
    Approval.DECLINED: _DECLINED,
    Approval.UNAVAILABLE: _NO_HUMAN_CHANNEL,
    Approval.FAILED: _ASK_FAILED,
}


# The tools that take customer_confirmed but ask only on some calls, by tool name, with those calls.
# Every other tool that takes it refuses to write without it.
CONDITIONALLY_GATED: Mapping[str, str] = MappingProxyType(
    {"record_findings": "a call that would mark an open finding resolved"}
)


class ApprovalRequest(NamedTuple):
    """A gated write to put to a person: the tool's Python name and what it would write."""

    tool: str
    summary: str


# Asks a person to approve one write and says what they answered. Called synchronously from the
# tool's thread, and may block for as long as the person takes to answer.
HumanApprover = Callable[[ApprovalRequest], Approval]

# The approver for the current call, which the host installs for one request with human_approver.
_approver: "contextvars.ContextVar[Optional[HumanApprover]]" = contextvars.ContextVar(
    "sra_human_approver", default=None
)


@contextlib.contextmanager
def human_approver(approver: HumanApprover) -> Iterator[None]:
    """Install the approver gated writes in this context put matching confirmed calls to.

    A context copied while the approver is installed keeps it after the block exits, which is how
    contextvars work. Install it inside the thread or task that runs one request, as the MCP host
    does, and never copy such a context into a long-lived pool.

    Args:
        approver: Asks a person and returns their answer. Must ask over a channel the model does
            not write, or the gate is back to trusting the model.

    Yields:
        Nothing. The previous approver is restored on exit.
    """
    token = _approver.set(approver)
    try:
        yield
    finally:
        _approver.reset(token)


def _ask_a_person(tool: str, summary: str) -> Approval:
    """Put one write to the installed approver, failing closed on anything but APPROVED."""
    approver = _approver.get()
    if approver is None:
        logger.warning("Gated write refused: %s has no human approver installed.", tool)
        return Approval.UNAVAILABLE
    try:
        answer = approver(ApprovalRequest(tool, summary))
    except Exception:  # noqa: BLE001 - any failure to ask is a refusal, never a write
        logger.exception("Gated write refused: asking a person to approve %s failed.", tool)
        return Approval.FAILED
    # An identity check, not equality or truthiness: an approver returning True or "approved" by
    # mistake must refuse rather than write.
    if answer is Approval.APPROVED:
        return Approval.APPROVED
    if answer is Approval.DECLINED or answer is Approval.FAILED or answer is Approval.UNAVAILABLE:
        return answer
    # A host bug, not a client without elicitation, so the customer may still be asked again.
    logger.error(
        "Gated write refused: the approver for %s returned %r, not an Approval.", tool, answer
    )
    return Approval.FAILED


# How long a dry run stays usable. A customer approving after this is shown the summary again.
DRY_RUN_TTL_SECONDS = 30 * 60

# Tools whose new dry run withdraws that tool's earlier ones for the same scope, the directory the
# write targets. Each writes once per approval, so its newest dry run is the one the customer is
# answering. The other gated tools keep theirs for the window, since several exports can be
# approved together.
_LATEST_DRY_RUN_ONLY = frozenset(
    {"ingest_custom_context", "reset_sra_state", "save_sra_context", "save_user_stories"}
)

# Dry runs older than this are dropped when a new one is recorded. Longer than the TTL so a late
# confirmation is still told its dry run expired rather than that there was none.
_DRY_RUN_RETAIN_SECONDS = 2 * DRY_RUN_TTL_SECONDS


class _DryRun(NamedTuple):
    """One recorded dry run: its tool, when on the monotonic clock, its two fingerprints, and the
    scope it writes to."""

    tool: str
    at: float
    payload: str
    state: str
    scope: str


class _Refusal(NamedTuple):
    """Why a confirmed call was refused: a category for the log, the reason, and the next step."""

    category: str
    reason: str
    next_step: str


# Each recorded dry run, by the fingerprint of its tool, payload, state and scope. In-process and
# never persisted; a module dict rather than a ContextVar because each MCP request runs in its own
# copy of the context.
_dry_runs: Dict[str, _DryRun] = {}
_dry_runs_lock = threading.Lock()

# The tools, by scope, given the resend step since their last dry run or confirmed write there. One
# flag per tool and scope, not per dry run: a drifted call names no dry run, so with several on
# record in one scope (the exports) a second drift after the step, even towards another dry run,
# is told to show a new one. Under _dry_runs_lock.
_resend_offered: Set[Tuple[str, str]] = set()

# The dry runs a newer one of the same _LATEST_DRY_RUN_ONLY tool withdrew, by key, with the time
# each was recorded. Kept for the retention window so a confirmed call matching one is told it was
# replaced. Under _dry_runs_lock.
_withdrawn: Dict[str, float] = {}


def _fingerprint(tool: str, payload: Any) -> str:
    """Hash a tool name and the values it would write into one comparable key."""
    canonical = json.dumps(
        {"tool": tool, "payload": payload},
        sort_keys=True,
        default=str,
        # ASCII escapes, so a lone surrogate in model output hashes instead of failing to encode.
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def forget_dry_runs() -> None:
    """Forget every dry run and resend step this process has recorded, for every tool."""
    with _dry_runs_lock:
        _dry_runs.clear()
        _resend_offered.clear()
        _withdrawn.clear()


def _record_dry_run(key: str, run: _DryRun) -> None:
    """Record a dry run, dropping the ones too old to be reported on and the ones it withdraws.

    A withdrawn dry run's key is kept in ``_withdrawn``, so a confirmed call matching it is told
    a newer dry run replaced it.
    """
    with _dry_runs_lock:
        for old_key in [k for k, at in _withdrawn.items() if run.at - at > _DRY_RUN_RETAIN_SECONDS]:
            del _withdrawn[old_key]
        for old_key, old in list(_dry_runs.items()):
            if run.at - old.at > _DRY_RUN_RETAIN_SECONDS:
                del _dry_runs[old_key]
            elif (
                run.tool in _LATEST_DRY_RUN_ONLY
                and old.tool == run.tool
                and old.scope == run.scope
                and old_key != key
            ):
                del _dry_runs[old_key]
                _withdrawn[old_key] = old.at
        # A dry run shown again is current, so an earlier withdrawal of the same values no longer
        # applies.
        _withdrawn.pop(key, None)
        _dry_runs[key] = run
        _resend_offered.discard((run.tool, run.scope))


def _unmatched(key: str, call: _DryRun) -> Optional[_Refusal]:
    """Use up the dry run a confirmed call matches, or say why there is none.

    Returns:
        None when an unexpired dry run of exactly this call was recorded, which is then removed so
        it authorizes one write; otherwise the refusal's category for the log, the sentence it
        gives as the reason, and the step it gives next.
    """
    with _dry_runs_lock:
        recorded = _dry_runs.pop(key, None)
        # Only a dry run that could still be confirmed counts: the refusal for differing values
        # says to send that dry run's values again, which an expired one would refuse as well.
        usable = [
            run
            for run in _dry_runs.values()
            if run.tool == call.tool
            and run.scope == call.scope
            and call.at - run.at <= DRY_RUN_TTL_SECONDS
        ]
        if recorded is not None and call.at - recorded.at <= DRY_RUN_TTL_SECONDS:
            _resend_offered.discard((call.tool, call.scope))
            return None
        withdrawn_at = _withdrawn.get(key) if recorded is None else None
        if withdrawn_at is not None and call.at - withdrawn_at <= DRY_RUN_TTL_SECONDS:
            offered = (call.tool, call.scope) in _resend_offered
            # Resending the newer dry run's values writes only while what it read still holds.
            if any(run.state == call.state for run in usable) and not offered:
                _resend_offered.add((call.tool, call.scope))
                return _Refusal("replaced_resend", _REPLACED, _RESEND_THE_NEWER_OR_MERGE)
            # The newer dry run has these values and another state, so what the tool reads changed
            # since that newer dry run, not since the withdrawn one the call matches.
            if any(run.payload == call.payload for run in usable):
                return _Refusal("state_changed", _CHANGED_SINCE_THE_NEWER, _SHOW_A_NEW_DRY_RUN)
            return _Refusal("replaced", _REPLACED, _MERGE_INTO_ONE_CALL)
        # A usable dry run with this payload has a different state: one with this state too would
        # have had this call's key, popped above. Reported ahead of the resend step.
        state_changed = any(run.payload == call.payload for run in usable)
        # Only a dry run whose state still holds writes when its values are sent again.
        resendable = (
            recorded is None
            and not state_changed
            and any(run.state == call.state for run in usable)
        )
        resent_before = (call.tool, call.scope) in _resend_offered
        if resendable:
            _resend_offered.add((call.tool, call.scope))
    if recorded is not None:
        return _Refusal(
            "expired",
            f"The dry run of this call was shown more than {DRY_RUN_TTL_SECONDS // 60} minutes "
            f"ago, so the customer has to see it again.",
            _SHOW_A_NEW_DRY_RUN,
        )
    if state_changed:
        return _Refusal("state_changed", _STATE_CHANGED, _SHOW_A_NEW_DRY_RUN)
    if resendable and resent_before:
        return _Refusal("values_differ_resend_used", _VALUES_DIFFER, _RESEND_FAILED)
    if resendable:
        return _Refusal("values_differ_resend", _VALUES_DIFFER, _RESEND_THE_DRY_RUN)
    if usable:
        return _Refusal("values_differ", _VALUES_DIFFER, _SHOW_A_NEW_DRY_RUN)
    return _Refusal("no_dry_run", "No dry run of this call has been shown.", _SHOW_A_NEW_DRY_RUN)


def require_confirmation(
    confirmed: Any,
    *,
    tool: str,
    summary: str,
    payload: Any,
    state: Any = None,
    scope: str,
    while_asking: Optional[Callable[[], Any]] = None,
    recheck: Optional[Callable[[], Any]] = None,
) -> Optional[ErrorResponse]:
    """Refuse a write the customer has not approved, and say what it would have written.

    Called immediately before the write, once the values and destination are known, so the
    refusal can name them. That makes an unconfirmed call a dry run rather than a bare
    rejection: the agent gets back exactly the summary it needs to put to the customer, so
    the gate costs one round trip instead of a guess at what the tool was about to do.

    Only ``True`` passes. The declared ``bool`` is not enforced at runtime and these values
    arrive from model-generated JSON, where the string ``"false"`` is a plausible mistake and
    is truthy -- a truth test here would wave through the exact call this exists to stop.

    Args:
        confirmed: The tool's ``customer_confirmed`` argument, as received and therefore of
            any type. ``None`` is treated as not sent rather than as a type error: Strands
            passes None for a parameter the model omitted, so the commonest call there is --
            the first, unconfirmed one -- must not come back as a complaint about types.
        tool: The tool's Python name, for the log line. Deliberately not in the message: the
            same function is exposed to Strands under this name and over MCP under a prefixed
            one (save_sra_context is sra_save_context there), so naming either would send half
            the callers looking for a tool they do not have. "This tool" is unambiguous to the
            one that just called it.
        summary: What would have been written and where, as a complete sentence. This is
            shown to the customer, so it names values and paths rather than parameters.
        payload: The values the write would use, as validated before the gate, JSON-serializable
            (``default=str`` covers paths). The dry run and the confirmed call must pass equal
            payloads. Leave out anything that differs per call, such as an export's timestamp.
        state: What else the write depends on that the tool read rather than was sent, such as
            the saved plan or the size and modification time of the files an upload names; None
            when there is nothing. It has to match too, and is kept apart from payload so the
            refusal can say which changed: sending a dry run's values again writes only while its
            state still holds. A confirmed call whose arguments drifted is offered the resend step
            only when its state matches a dry run's, so a state read from what the arguments name
            gives a drifted call a new dry run instead.
        scope: The directory the write targets, as the tool resolved it. Dry runs of the same tool
            for different scopes are unrelated: the scope is part of a dry run's key, so a
            confirmed call matches only a dry run of its own scope, one withdraws only earlier dry
            runs of its own scope, and a confirmed call is offered the resend step only for a dry
            run of its own scope. Required, so a gated tool cannot share one scope with every
            project by leaving it out; a caller whose calls belong to no project passes ""
            explicitly.
        while_asking: Called on a matching confirmed call, returning a context manager that is
            held while the person is asked. A tool holding the .sra state lock passes one that
            releases it, and must pass ``recheck`` too.
        recheck: Called after the person approves, returning the state read again. When its
            fingerprint differs from ``state``, the write is refused as changed.

    Returns:
        None when the write may proceed, which is only when a matching dry run is on record and the
        installed HumanApprover returned APPROVED, or a confirmation_required error to return
        unchanged.

    Raises:
        ValueError: ``while_asking`` was given without ``recheck``. A prompt can last minutes, so a
            lock released while it is open has to be followed by a read of what the write depends
            on, or the write would overwrite what changed meanwhile.
    """
    if while_asking is not None and recheck is None:
        raise ValueError("require_confirmation: while_asking needs recheck")
    call = _DryRun(
        tool, time.monotonic(), _fingerprint(tool, payload), _fingerprint(tool, state), str(scope)
    )
    key = f"{call.payload}:{call.state}:{_fingerprint(tool, call.scope)}"
    if confirmed is True:
        refused = _unmatched(key, call)
        if refused is None:
            # The dry run is used up before asking, while_asking runs around the prompt, and the
            # write is refused when recheck reads a different state afterwards.
            with while_asking() if while_asking is not None else contextlib.nullcontext():
                answer = _ask_a_person(tool, summary)
            if answer is Approval.APPROVED and recheck is not None:
                if _fingerprint(tool, recheck()) != call.state:
                    logger.info("Gated write refused: %s state changed during approval.", tool)
                    return error_response(
                        ErrorType.CONFIRMATION_REQUIRED,
                        f"Nothing was written. {_STATE_CHANGED} {_SHOW_A_NEW_DRY_RUN}",
                    )
            if answer is Approval.APPROVED:
                return None
            logger.info("Gated write refused: %s was not approved by a person (%s).", tool, answer)
            return error_response(ErrorType.CONFIRMATION_REQUIRED, _NOT_APPROVED[answer])
        logger.info(
            "Gated write refused: %s confirmed without a matching dry run (%s).",
            tool,
            refused.category,
        )
        # Not recorded as a dry run: otherwise sending the same confirmed call twice would write
        # without the summary ever having been shown.
        return error_response(
            ErrorType.CONFIRMATION_REQUIRED,
            f"Nothing was written. {refused.reason} customer_confirmed=True is accepted only for a "
            f"call this tool has just shown as a dry run, with the same values. "
            f"{refused.next_step}",
        )

    _record_dry_run(key, call)

    # The field signal for whether a given client delivered steering at all: an agent that
    # received prompts/human_gating.txt confirms before calling and never lands here, so a
    # session with refusals is a session where only the parameter carried the rule.
    logger.info("Gated write refused: %s called without customer_confirmed.", tool)

    # None means the parameter was omitted, which is the ordinary first call -- not a mistake to
    # be corrected. Anything else non-boolean is named, because "false" and 1 are how a model
    # writes a boolean when it is guessing, and a bare refusal would leave it guessing again.
    mistyped = ""
    if confirmed is not None and not isinstance(confirmed, bool):
        mistyped = (
            f" customer_confirmed arrived as {type(confirmed).__name__}, not a boolean -- send "
            f"the JSON literal true, unquoted."
        )

    # Its own error_type rather than validation, because a refusal here is not a malformed call: the
    # arguments were fine, the tool has just reported what it would write, and what is missing is
    # the customer's answer. Reported as validation, every correct flow would log one error per
    # successful write -- so a healthy session would look like a session full of mistakes, and a
    # count of rejected writes would count the confirmation pattern instead.
    return error_response(
        ErrorType.CONFIRMATION_REQUIRED,
        f"Nothing was written: this needs the customer's approval first. {summary}{mistyped} "
        f"Present that to the customer and {_WAIT_FOR_REPLY} {_ASKED_DIRECTLY}",
    )
