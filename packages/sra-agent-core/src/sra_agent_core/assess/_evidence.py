# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Turning a tool call into evidence a predicate can read.

NOT exposed as @tool functions. Every predicate needs the same two things from every AWS
lookup: the data when it succeeded, and the reason when it did not. ``Lookup`` is that pair,
and ``gather`` is the one place a tool gets called.

The distinction this module preserves is the one the whole assessment turns on. A lookup that
*failed* is not evidence of anything, the predicates depending on it must SKIP, because
AccessDenied says nothing about whether the customer configured the resource. A lookup that
*succeeded and reported nothing configured* is evidence, and a real FAIL. Collapsing the two
is how an assessment reports gaps in an environment it was never allowed to look at.
``Lookup.require`` is that rule as one line, here rather than copied into all five service
modules. ``Lookup.require_complete`` is the same rule for a bounded list: a lookup that returned
the first N of an unknown number of entries is evidence about those N and about nothing past them,
so a predicate concluding something about every entry must SKIP rather than answer from a prefix.

Tools are called through their ``@tool`` objects, so the client cache and its retries, safe_call's
error classification, and the ToolResponse contract all still apply. No predicate touches
boto3. Every call is also measured here, which is what keeps the assessment's tool calls on the
same metric path as the MCP server's: the Strands hook that measured them when a model made the
calls has no agent to attach to now, and ``gather`` is the one place they all pass through.
"""

import logging
import time
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Mapping, Optional

from sra_agent_core.assess._verdict import (
    SKIP_INCOMPLETE,
    SKIP_NOT_LOOKED_UP,
    VALID_SKIP_TYPES,
    Unassessable,
)
from sra_agent_core.helpers import emit_tool_activity, emit_tool_metric, sanitized_call_message
from sra_agent_core.helpers.contracts import (
    STATUS_EXCEPTION,
    ErrorType,
    error_type_of,
    region_of,
    status_of,
)

logger = logging.getLogger(__name__)

_EMPTY: Mapping[str, Any] = MappingProxyType({})

# How a deliberately-skipped lookup names itself, so a reader of the report can tell "we asked and
# were refused" from "we did not ask". One literal rather than one per gatherer: the reason text is
# what makes a SKIP actionable, and six copies of the prefix are six chances for the two halves of
# that distinction to start reading differently.
_NOT_LOOKED_UP = "not looked up: "

# How a verdict grounded in an organization-wide setting says that is what it read. See
# ``organization_intent``, which is the only thing that should use it.
_ORG_INTENT = "read from the organization's own configuration, not from any member account"


def _classified(error_type: str) -> str:
    """Keep only a classification the skip vocabulary recognizes, and say so when one is dropped.

    This value is promoted into ``Verdict.skip_type``, which validates against
    ``VALID_SKIP_TYPES``, and the promotion happens inside an ``except Unassessable`` handler. A
    raise there is not caught by the sibling ``except Exception`` of the same ``try``, so the
    ValueError escapes ``run_service`` rather than becoming the SKIP that handler exists to build:
    the service's whole pass for that account is lost, healthy checks included, in place of the one
    lookup that was actually refused. Validating where the string enters keeps the verdict's
    invariant strict without that amplification, and it is the only entry point -- the other
    ``skip_type`` producers pass a constant, or copy an ``error_type`` off a Lookup built here.

    Nothing emits an unrecognized value today, and the vocabulary cannot drift into rejecting a real
    one, because it is derived from ``ErrorType`` rather than listed beside it. What reaches here is
    a tool hand-writing an ``error_type`` string of its own, which is a defect in this package.

    Hence the log, which is the half that matters. Coercing silently would trade a loud failure for
    a quiet one: an unclassified skip is grouped on its reason, and a reason built from a Lookup can
    name one account (one the role could not be assumed in), so every affected check would go back
    to one row per account with ``reason_account`` blank beside it -- the fanout the classification
    exists to collapse, reappearing with nothing failing in CI or in the report to say why.

    Args:
        error_type: The wire string read off the tool response, or "" when there was none.

    Returns:
        The same string when the vocabulary knows it, else "" for unclassified.
    """
    # "" is not in the vocabulary and is not a defect either: it is what an error response with no
    # error_type yields, and the verdict accepts it as "unclassified". Checked first so the ordinary
    # unclassified case does not log a warning about itself.
    if not error_type or error_type in VALID_SKIP_TYPES:
        return error_type
    logger.warning(
        "Discarding unrecognized error_type %r: not one of the skip classifications, so the SKIPs "
        "built from this lookup will be unclassified. This is a defect in whichever tool produced "
        "it, not an AWS condition.",
        error_type,
    )
    return ""


def organization_intent(observed: str) -> str:
    """Mark evidence as the organization's intent for its members rather than their actual state.

    Two kinds of setting read this way. Auto-enable GuardDuty's
    ``AutoEnableOrganizationMembers`` and its per-feature ``autoEnable``, Security Hub's
    ``AutoEnableStandards`` governs accounts as they *join*, so an account that predates the
    setting, or that turned the feature off for itself afterwards, is neither covered by it nor
    reported by it. Central configuration's mode is the other: it says how the organization intends
    its members to be configured, which is not the same as each member's association actually
    being in force.

    Either way the verdict is a true statement about the organization and says nothing about any
    particular member, and the difference is invisible in text like "GuardDuty auto-enables Runtime
    Monitoring for ALL organization accounts" unless the text says which of the two it is. Only the
    shared half of that goes in the note; why it matters for a given check is the check's own gap
    text, which is where the reader is being told what to do about it.

    One literal, for the same reason ``not_looked_up`` is one: several call sites across two
    services phrasing this for themselves is several chances for the distinction to start reading
    differently, and it is the distinction that decides whether a reader takes the verdict as
    covering their accounts.

    Not for every organization-level read, only for one standing in for member state. GuardDuty's
    member-account limit is read from the same API call and is a direct fact about the organization,
    so it carries no note.

    The counterpart evidence is a member's observed status, which per ``checks._evidence_sources``
    is preferred wherever both can be had, exactly because intent and observation can disagree.
    Nothing reads member status today, so nothing compares the two; when something does, a
    disagreement is a finding about drift and not a correction to this text.

    Args:
        observed: What the setting says, phrased as the check would phrase it.

    Returns:
        The observation with the qualification appended.
    """
    return f"{observed} ({_ORG_INTENT})"


def not_looked_up(reason: str) -> str:
    """Phrase a reason for a lookup that was deliberately never made.

    Used when every check reading the lookup is already gated out by account role: from anywhere
    but the account those checks run from, the call returns AccessDenied, so making it would only
    spend the call.

    Args:
        reason: Why it was not looked up, without the prefix: normally the reason
            ``AssessmentScope.gate`` gave, which names both the account the checks run from and
            the one these credentials are for, and so is actionable where "wrong account" is not.

    Returns:
        The prefixed reason, ready to carry as a ``Lookup``, ``DelegatedAdminList`` or
        ``ServiceAdmins`` error.
    """
    return f"{_NOT_LOOKED_UP}{reason}"


@dataclass(frozen=True)
class Lookup:
    """One AWS lookup's outcome: its data, or why there is none.

    Exactly one of ``data`` and ``error`` is meaningful, and ``ok`` is the only thing a
    predicate should branch on to tell them apart.
    """

    data: Mapping[str, Any] = field(default_factory=lambda: _EMPTY)
    error: str = ""
    # Which kind of failure this was, as ``ErrorType``'s wire string, or "" for a lookup that
    # succeeded. Kept because "we were refused" and "the service made us wait" are the same absence
    # of data and the opposite instruction, change a policy, or run it again and the difference
    # used to survive only as an AWS error code inside the message, where nothing could count it and
    # a reader had to know the codes to spot it.
    #
    # A lookup that was never made carries ``SKIP_NOT_LOOKED_UP`` rather than "", which is why this
    # is typed as the wider skip vocabulary and not as ErrorType alone: a deliberate non-call is a
    # kind of absence too, and one whose remedy, run from an account that can see this, is
    # nothing like a failed call's.
    error_type: str = ""
    # The error code safe_call attached to a failed response (the AWS code of a ClientError), or ""
    # when it attached none.
    code: str = ""

    @classmethod
    def of(cls, response: Mapping[str, Any]) -> "Lookup":
        """Reduce a ToolResponse to a Lookup.

        Args:
            response: The ToolResponse a tool returned.

        Returns:
            A Lookup carrying the response's ``data`` on success, or its ``sanitized_call_message``
            and kind as the error, and its ``code``. An error with no message still yields a
            non-empty error, because a predicate tests ``ok`` but a human reads the reason, and an
            empty one would produce a SKIP that explains nothing.
        """
        if response.get("status") == "success":
            data = response.get("data")
            return cls(data=MappingProxyType(dict(data)) if isinstance(data, dict) else _EMPTY)
        message = sanitized_call_message(response).strip()
        # The enum member safe_call puts here, not str() of it. ErrorType is (str, Enum), whose
        # __str__ is still Enum's, so str() yields "ErrorType.THROTTLED" and every comparison
        # against a wire value silently fails -- rate_limited included, which is how the throttle
        # marker came to be dead in production while its tests passed on hand-built strings.
        # error_type_of crosses that gap, and it is what the gather() path below already uses.
        error_type = _classified(error_type_of(response) or "")
        if not message:
            message = f"the call failed ({error_type or 'no reason reported'})"
        return cls(error=message, error_type=error_type, code=str(response.get("code") or ""))

    @property
    def rate_limited(self) -> bool:
        """Whether this lookup failed because the service throttled it.

        Returns:
            True for a read AWS made us wait for and then gave up on. Distinct from every other
            failure in what it asks of the reader: nothing in the account needs changing, and the
            check it skipped would be answered by running again.
        """
        return self.error_type == ErrorType.THROTTLED.value

    @classmethod
    def failed(cls, error: str) -> "Lookup":
        """Build a failed Lookup from a reason that did not come from a ToolResponse.

        Args:
            error: Why there is no data.

        Returns:
            A Lookup with no data.
        """
        return cls(error=error or "the call failed")

    @classmethod
    def not_looked_up(cls, reason: str) -> "Lookup":
        """Build a lookup that was deliberately never made, carrying why.

        Args:
            reason: Why it was not looked up, without the prefix: see the module-level
                ``not_looked_up``, which is where the phrasing lives.

        Returns:
            A Lookup with no data, whose error reads the same way every other deliberately-skipped
            record's does, and which classifies as ``SKIP_NOT_LOOKED_UP`` rather than as a failure:
            nothing went wrong here, the call was not the run's to make.
        """
        return cls(error=not_looked_up(reason), error_type=SKIP_NOT_LOOKED_UP)

    @property
    def ok(self) -> bool:
        """Whether the lookup succeeded and its data may be read.

        Returns:
            True when there is data to reason about. False means the predicates depending on
            this lookup must SKIP, not FAIL.
        """
        return not self.error

    @property
    def configured(self) -> bool:
        """Whether a successful lookup reported the resource as configured.

        Returns:
            True only when the lookup succeeded and its ``configured`` flag is true. False for
            a failed lookup as well, so a predicate must check ``ok`` first; the two are
            separated because "not configured" is a FAIL and "could not look" is a SKIP.
        """
        return self.ok and bool(self.data.get("configured"))

    def require(self, subject: str) -> None:
        """Assert this lookup may be read, raising the SKIP the predicates owe when it may not.

        The one line every predicate needs before it reads a lookup, here rather than copied into
        each service module: a failed lookup is not evidence, so a predicate depending on it must
        report that it did not look. Raising is what stops the predicate mid-way instead of letting
        it read ``{}`` and conclude the customer configured nothing.

        Args:
            subject: What could not be read, named as the human reading the SKIP would name it,
                e.g. "the configuration recorder".

        Raises:
            Unassessable: When the lookup failed, carrying the subject and the error message. A
                throttled read says so before the message rather than only inside it: the reason is
                the one line a reader gets, and "wait and re-run" is a different instruction from
                anything else that lands here.
        """
        if not self.ok:
            kind = " (rate limited)" if self.rate_limited else ""
            # The classification travels beside the sentence rather than only inside it. This is the
            # one point where it is still known: the engine catching this exception cannot tell
            # which of the bundle's lookups the predicate required, so a kind not carried here is a
            # kind nothing downstream can group, count or act on.
            raise Unassessable(
                f"{subject} could not be read{kind}: {self.error}", skip_type=self.error_type
            )

    def require_complete(self, subject: str) -> None:
        """Assert this lookup covers the whole list it returned, not a prefix of it.

        The bounded-list counterpart to ``require``, and the same rule ``OuTree.require_complete``
        applies to the OU tree. ``paginate_all`` caps every list a tool returns and reports the cap
        it hit as ``truncated``, so a predicate concluding something about *every* entry -- that
        none of them is missing, that all of them report a status -- would be reading a prefix and
        answering about the whole. That is a wrong verdict rather than a missing one, and wrong in
        the direction that matters: the entries past the cap are exactly where the gap would be, so
        a truncated list reports the environment clean.

        Args:
            subject: The list whose every entry the predicate was about to conclude something
                about, named as the human reading the SKIP would name it, e.g. "Security Hub's
                member account list".

        Raises:
            Unassessable: When the lookup failed, or when it succeeded and reported a truncated
                result, carrying the partial-failure detail when the tool set one.
        """
        self.require(subject)
        if self.get("truncated"):
            detail = self.text("error_detail")
            # Its own classification, and not one of AWS's: the call succeeded. What is missing is
            # the tail of a list a cap cut off, so the remedy is a higher ceiling or a narrower
            # question, neither of which is what any error_type would suggest.
            raise Unassessable(
                f"{subject} was returned incomplete{f' ({detail})' if detail else ''}, so a "
                f"conclusion covering every entry could not be drawn from it",
                skip_type=SKIP_INCOMPLETE,
            )

    def get(self, key: str, default: Any = None) -> Any:
        """Read one field of the lookup's data.

        Args:
            key: The field name.
            default: Value to return when the field is absent.

        Returns:
            The field's value, or the default.
        """
        return self.data.get(key, default)

    def text(self, key: str) -> str:
        """Read one field as a string, treating null and absent alike.

        Tool data carries Optional[str] for several fields boto3 may omit, and a predicate
        comparing those to a literal wants "" rather than None.

        Args:
            key: The field name.

        Returns:
            The field's value as a string, or "" when absent or null.
        """
        value = self.data.get(key)
        return "" if value is None else str(value)

    def section(self, key: str) -> Mapping[str, Any]:
        """Read one nested sub-object of the lookup's data.

        Args:
            key: The field name, such as "recording_status" or "config_history".

        Returns:
            The sub-object, or an empty mapping when absent or not a dict. Never None, so a
            predicate can chain ``.get`` without guarding.
        """
        value = self.data.get(key)
        return value if isinstance(value, dict) else _EMPTY


def tool_name_of(tool: Any) -> str:
    """Read the name a tool is measured under.

    Both attributes are checked because both call paths reach here. A Strands ``@tool`` object
    carries ``tool_name``, and also ``__name__`` because the decorator runs
    ``functools.update_wrapper`` over the function it wrapped; a plain function substituted in a
    test carries only ``__name__``.

    Args:
        tool: The tool object or function.

    Returns:
        The tool's registered name, its function name, or its type as a last resort, never "",
        because an unnamed metric cannot be correlated with anything and an unnamed SKIP reason
        explains nothing.
    """
    name = getattr(tool, "tool_name", "") or getattr(tool, "__name__", "")
    return str(name) if name else type(tool).__name__


def gather(tool: Callable[..., Any], *args: Any, region: str = "", detail: str = "") -> Lookup:
    """Make one tool call, measure it, and reduce it to a Lookup, surviving anything it raises.

    A tool is not supposed to raise, safe_call classifies botocore errors into the
    ToolResponse contract, but a predicate must not lose an entire service because one
    unexpected exception escaped. Caught here so it becomes a SKIP reason for the checks that
    needed this lookup and nothing more.

    The tool is passed as an object rather than named in a string beside a thunk that calls it.
    The name a call is measured under then cannot drift from the tool actually called, and it is
    the tool's real name by construction, which is what the metric needs to correlate with the
    same tool invoked through the MCP server. Passing the arguments through also removes the
    ``lambda x=x:`` default-argument binding each call site would otherwise need to avoid closing
    over a loop variable.

    Args:
        tool: The ``@tool`` object to call.
        *args: The arguments to call it with.
        region: The region the call was made in, for the log line only. The metric's region comes
            from the response, as it does on every other call path.
        detail: Which of several calls to the same tool this was, e.g. the service principal, for
            the log line and the SKIP reason. Deliberately not part of the metric's tool_name: a
            name that varies per argument fragments the metric.

    Returns:
        The Lookup.
    """
    name = tool_name_of(tool)
    label = f"{name}({detail})" if detail else name
    start = time.perf_counter()
    status = STATUS_EXCEPTION
    error_type: Optional[str] = None
    metric_region: Optional[str] = None
    response: Any = None
    captured_exc: Optional[BaseException] = None
    try:
        response = tool(*args)
        status = status_of(response)
        error_type = error_type_of(response)
        metric_region = region_of(response)
    except Exception as exc:  # a tool may raise anything; none of it is fatal here
        error_type = type(exc).__name__
        captured_exc = exc
        logger.warning(
            "%s raised %s in %s: %s", label, type(exc).__name__, region or "-", exc, exc_info=True
        )
        return Lookup.failed(f"{label} raised {type(exc).__name__}")
    finally:
        # Guarded and in a finally for the same reason observe_call guards its emit: a failure
        # in the metric path must not change what the tool call returned or raised.
        try:
            emit_tool_metric(
                # The bare tool name, never the label: a tool_name carrying an argument would
                # split one tool's calls across as many metric names as it has arguments.
                tool_name=name,
                status=status,
                latency_ms=int((time.perf_counter() - start) * 1000),
                error_type=error_type,
                region=metric_region,
            )
        except Exception:  # observability never alters behavior
            logger.debug("Could not emit a metric for %s", label, exc_info=True)
        # gather's region is metric metadata, not a tool arg, so only *args are the tool's inputs.
        # Pass the same name the metric used so the two records for this call agree (the emitter's
        # own fallback would diverge for a callable lacking tool_name and __name__).
        # emit_tool_activity catches Exception, so a sink bug never alters gather's outcome; a
        # BaseException from the sink deliberately propagates (past the Lookup) so a long
        # assessment stays interruptible. gather's targets are plain @tool objects called directly,
        # so this is the sole activity emit for the call; an @observe_tool target would double-emit
        # (its own observe_call plus this).
        emit_tool_activity(
            tool,
            args,
            {},
            result=response,
            exception=captured_exc,
            tool_name=name,
            workflow="assessment",
        )

    if not isinstance(response, dict):
        # A @tool object called directly returns whatever the undecorated function returns,
        # which the contract says is a ToolResponse dict. Anything else means the decorator's
        # passthrough changed shape, and guessing at the payload would fabricate evidence.
        return Lookup.failed(
            f"{label} returned {type(response).__name__}, not a ToolResponse; "
            f"the check could not be evaluated"
        )
    return Lookup.of(response)
