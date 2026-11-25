# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Response builders and small utilities for the agent's tools.

NOT exposed as @tool functions. Helpers for assembling the standard tool response
payloads and a couple of generic utilities used by the tool modules.
"""

import logging
import math
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast

from sra_agent_core.helpers.contracts import (
    ErrorResponse,
    ErrorType,
    SuccessResponse,
    ToolResponse,
    is_safe_call_error,
)
from sra_agent_core.helpers.parameters import (
    READ_ACCESS_DENIED,
    READ_NOT_FOUND,
    READ_OK,
    READ_UNCONFIGURED,
    ParameterRead,
    clear_parameter_cache,
    read_json_parameter,
)
from sra_agent_core.helpers.untrusted import quote_untrusted

logger = logging.getLogger(__name__)

REGION_REQUIRED_MSG = "region is required — pass it explicitly or set AWS_REGION."
KB_REGION_REQUIRED_MSG = (
    "region is required — pass it explicitly or set SRA_KB_REGION / AWS_REGION."
)

# The relevance floor a retrieval applies when nothing configures one. Tuned against the SRA corpus
# as it is embedded today, which is exactly why it is overridable: see resolve_kb_min_score.
DEFAULT_KB_MIN_SCORE = 0.4
KB_MIN_SCORE_ENV = "SRA_KB_MIN_SCORE"

# When a corpus stops being presentable as current.
DEFAULT_KB_STALE_AFTER_DAYS = 7
KB_STALE_AFTER_DAYS_ENV = "SRA_KB_STALE_AFTER_DAYS"

# What provenance says when it is not known: never configured, unreadable, or a load that is not
# complete. A word rather than "" or None because it is read by a model composing an answer for a
# customer, and the two failure modes of the empty value are that it renders as "None" or that it
# is skipped and the answer implies currency it does not have.
UNKNOWN_PROVENANCE = "unknown"

# Names the SSM parameter carrying corpus provenance as one JSON document, from the knowledge base
# stack's SraProvenanceParameterName output. Whatever loads the corpus, such as
# scripts/upload_corpus.py, records the result of each load in it. It is read at retrieval time,
# so it cannot go stale on its own.
KB_PROVENANCE_PARAMETER_ENV = "SRA_KB_PROVENANCE_PARAMETER"

# The document's status, which the loader sets. Only a complete status reports a corpus version
# and time; in_progress and failed are reported as they are, with the version and time unknown. A
# status this code does not recognise, or none, is reported as unknown.
PROVENANCE_STATUS_COMPLETE = "complete"
PROVENANCE_STATUS_IN_PROGRESS = "in_progress"
PROVENANCE_STATUS_FAILED = "failed"
PROVENANCE_STATUSES = (
    PROVENANCE_STATUS_IN_PROGRESS,
    PROVENANCE_STATUS_COMPLETE,
    PROVENANCE_STATUS_FAILED,
)

# What is known about the corpus the knowledge base holds, which is what an empty retrieval means.
# The three statuses above, or why none of them is known. No corpus has been loaded when the
# parameter does not exist, since only a load writes it, or when it describes another knowledge
# base. The other three say only that the load state could not be learned.
CORPUS_NOT_LOADED = "not_loaded"
CORPUS_NOT_CONFIGURED = "not_configured"
CORPUS_ACCESS_DENIED = "access_denied"
CORPUS_UNREADABLE = "unreadable"
CORPUS_STATES = PROVENANCE_STATUSES + (
    CORPUS_NOT_LOADED,
    CORPUS_NOT_CONFIGURED,
    CORPUS_ACCESS_DENIED,
    CORPUS_UNREADABLE,
)

# The knowledge base the agent queries. A provenance document naming another one is reported as
# unknown.
KNOWLEDGE_BASE_ID_ENV = "SRA_KNOWLEDGE_BASE_ID"


def configured_resource(argument: str, env_var: str, name: str) -> Tuple[str, Optional[str]]:
    """Choose the resource a call acts on: the configured one, or the argument when none is.

    The model supplies tool arguments, and a prompt injection can steer them. Where the deployment
    configures a resource in the environment, an argument naming a different one is refused rather
    than followed, so injected text cannot point a retrieval, an upload or a listing at another
    knowledge base or bucket the customer's credentials happen to reach.

    Args:
        argument: The tool argument, possibly empty.
        env_var: The environment variable that configures the resource.
        name: The argument's name, for the message.

    Returns:
        ``(value, None)``, the configured value or else the argument, possibly empty; or
        ``("", message)`` when the argument names a resource other than the configured one.
    """
    given = (argument or "").strip()
    configured = os.environ.get(env_var, "").strip()
    if configured and given and given != configured:
        return "", (
            f"{name} {quote_untrusted(given)} is not the one this server is configured for "
            f"({env_var}). Omit {name} to use the configured one."
        )
    return configured or given, None


# The Bedrock guardrail applied to retrievals. Named as constants like every other setting in this
# module rather than spelled inline at the one call site -- which is what they were, so five tests
# repeated the literals in patch.dict blocks and nothing tied those to the code.
KB_GUARDRAIL_ID_ENV = "SRA_KB_GUARDRAIL_ID"
KB_GUARDRAIL_VERSION_ENV = "SRA_KB_GUARDRAIL_VERSION"

# How long a provenance read is reused, including a failed read, is set in helpers.parameters.

# The keys taken off the provenance document. Named here rather than spelled at the call site so
# the read and the assembly below cannot disagree about what the parameter carries.
PROVENANCE_FIELDS = ("status", "corpus_version", "synced_at", "knowledge_base_id")


def resolve_region(region: str) -> str:
    """Resolve region via explicit value or AWS_REGION env var.

    Tools call this to normalize their region parameter. If the caller passes a
    non-empty region it's used as-is; otherwise falls back to the AWS_REGION
    environment variable. Returns "" when neither source provides a value, so the
    caller can return a validation_error.

    Args:
        region: Caller-supplied region (may be empty).

    Returns:
        The effective region, or "" if neither source provides one.
    """
    return region.strip() if region else os.environ.get("AWS_REGION", "").strip()


def resolve_kb_region(region: str) -> str:
    """Resolve the Knowledge Base region: explicit value, then SRA_KB_REGION, then AWS_REGION.

    The custom-context / KB tools resolve region through this rather than resolve_region: the KB
    lives in a fixed region that is independent of the assessed account's region, so SRA_KB_REGION
    is consulted first and exists precisely to override AWS_REGION. resolve_region skips
    SRA_KB_REGION and would point KB calls at the assessed account's region. Returns "" when no
    source provides one, so the caller can return a validation_error with KB_REGION_REQUIRED_MSG.

    Args:
        region: Caller-supplied region (may be empty, or None from agent-generated JSON).

    Returns:
        The effective region, or "" if none of the three sources provides one.
    """
    # Guard the first term against None the same way resolve_region's `if region else` does:
    # region is an agent-supplied @tool parameter, so a null from model-generated JSON must fall
    # through to the env fallback (and ultimately KB_REGION_REQUIRED_MSG) rather than raise
    # AttributeError on None.strip().
    return (
        (region.strip() if region else "")
        or os.environ.get("SRA_KB_REGION", "").strip()
        or os.environ.get("AWS_REGION", "").strip()
    )


def resolve_kb_min_score(min_score: Optional[float] = None) -> float:
    """Resolve the relevance floor: explicit value, then SRA_KB_MIN_SCORE, then the default.

    Configurable because 0.4 is a property of one corpus embedded by one model, not a property of
    relevance. The scores a knowledge base returns are not calibrated across embedding models or
    across corpora, so the same threshold that keeps a passage in ours can drop every passage in a
    customer's own deployment -- and this threshold fails silently in the direction that matters: a
    retrieval whose every result was filtered looks exactly like a topic the SRA does not cover, and
    an agent told the SRA is silent stops rather than retries. Making it a deployment-time setting
    is what lets that be fixed without a code change.

    Args:
        min_score: Caller-supplied floor, or None to read the environment. A caller that passed a
            value always wins: it is asking about this query, while the environment describes the
            deployment.

    Returns:
        The floor to apply, clamped into 0.0-1.0. The default when the environment is unset, and
        also when it holds something that is not a usable number -- a malformed threshold is an
        operator's typo, and refusing every retrieval over it would take the whole knowledge base
        offline for a misspelling.
    """
    if min_score is not None:
        return _clamped_score(min_score, "the min_score argument")
    configured = os.environ.get(KB_MIN_SCORE_ENV, "").strip()
    if not configured:
        return DEFAULT_KB_MIN_SCORE
    try:
        parsed = float(configured)
    except ValueError:
        logger.warning(
            "%s is not a number (%r); using the default relevance floor of %s",
            KB_MIN_SCORE_ENV,
            configured,
            DEFAULT_KB_MIN_SCORE,
        )
        return DEFAULT_KB_MIN_SCORE
    return _clamped_score(parsed, KB_MIN_SCORE_ENV)


def _clamped_score(value: float, source: str) -> float:
    """Bring a relevance score into 0.0-1.0, refusing the one value clamping cannot handle.

    ``max(0.0, min(1.0, value))`` is the whole of this for an ordinary number, and NaN is the
    input it is silently wrong for: every comparison against NaN is false, so ``min(1.0, nan)``
    returns 1.0 and a NaN threshold becomes the *most* restrictive floor there is. That filters
    every passage, which the tools report as the SRA having nothing to say on the topic, the one
    failure mode this threshold must not have.

    So the rule is not "clamp" but "clamp a finite number, and treat anything else as unset".
    Infinities would in fact clamp to the right end of the range, and are refused anyway: ``inf``
    is a typo in a threshold rather than an intention, and one rule for every value that is not a
    usable number is easier to hold than an exception for the two that survive the arithmetic.

    One place rather than at each of the two ways a floor arrives, so there is one answer to "what
    does an unusable threshold do" instead of two that can drift apart.

    Args:
        value: The requested floor.
        source: Where the value came from, for the operator who has to find and fix it.

    Returns:
        The floor to apply, or the default when the value is not a number that can be one.
    """
    if not math.isfinite(value):
        logger.warning(
            "%s is not a usable relevance floor (%r); using the default of %s",
            source,
            value,
            DEFAULT_KB_MIN_SCORE,
        )
        return DEFAULT_KB_MIN_SCORE
    return max(0.0, min(1.0, value))


def clear_provenance_cache() -> None:
    """Drop the cached provenance document.

    Exists for tests, which would otherwise see one test's mocked parameter answer another's, the
    same reason clear_client_cache exists. Kept under this name because that is what the tests and
    the rest of the package call; the cache itself now lives in ``helpers.parameters``.
    """
    clear_parameter_cache()


def _read_provenance_parameter(expected_knowledge_base: str, region: str) -> ParameterRead:
    """Read the corpus provenance, if this deployment configured a parameter for it.

    Best-effort: a retrieval must not fail because it could not read the parameter, since
    provenance describes an answer and is not part of one.

    Args:
        expected_knowledge_base: The knowledge base the document must name to be reused for the
            long cache window, or "" when there is none to check against.
        region: The region to read it in, the knowledge base's own: the parameter belongs to that
            deployment, in that deployment's account.

    Returns:
        The read. Its values, for ``READ_OK``, carry every field in ``PROVENANCE_FIELDS`` as a
        string. Only a complete document about the expected knowledge base is reused for the long
        cache window.
    """
    return read_json_parameter(
        os.environ.get(KB_PROVENANCE_PARAMETER_ENV, "").strip(),
        resolve_kb_region(region),
        PROVENANCE_FIELDS,
        settled=lambda values: _corpus_state(
            ParameterRead(READ_OK, values),
            values.get("status", ""),
            values.get("knowledge_base_id", ""),
            expected_knowledge_base,
        )
        == PROVENANCE_STATUS_COMPLETE,
    )


def _corpus_state(read: ParameterRead, status: str, named: str, expected: str) -> str:
    """Say what is known about the corpus the knowledge base holds.

    Args:
        read: The provenance read.
        status: The document's status as written. One that is not in ``PROVENANCE_STATUSES``
            reads as unreadable.
        named: The knowledge base the document names.
        expected: The knowledge base the caller queried, or "" when there is none to check.

    Returns:
        One of ``CORPUS_STATES``.
    """
    if read.outcome == READ_UNCONFIGURED:
        return CORPUS_NOT_CONFIGURED
    if read.outcome == READ_NOT_FOUND:
        return CORPUS_NOT_LOADED
    if read.outcome == READ_ACCESS_DENIED:
        return CORPUS_ACCESS_DENIED
    if read.outcome != READ_OK:
        return CORPUS_UNREADABLE
    if expected and named != expected:
        # A document about another knowledge base says nothing about the one that answers, which
        # no load has written for. One naming none is from before the field, so nothing is known.
        return CORPUS_NOT_LOADED if named else CORPUS_UNREADABLE
    return status if status in PROVENANCE_STATUSES else CORPUS_UNREADABLE


def kb_provenance(knowledge_base_id: str = "", region: str = "") -> Dict[str, Any]:
    """Say which corpus answered and when it was last loaded, or that it is not known.

    Read from the provenance parameter, not from the content bucket: reading an object there needs
    ``s3:GetObject`` plus ``kms:Decrypt`` on the content bucket's key -- a materially wider grant to
    learn two facts. The parameter costs one ``ssm:GetParameter`` on one parameter and needs no KMS
    grant at all.

    Reported at all because grounded guidance is a claim with a date on it. A customer acting on an
    SRA recommendation is entitled to know whether the corpus behind it was loaded last week
    or last year, and an answer that cannot say should say that rather than imply currency it has
    not established. So absence is reported as ``"unknown"`` and never as a default or a guess.

    Args:
        knowledge_base_id: The knowledge base the caller queried. Defaults to SRA_KNOWLEDGE_BASE_ID.
            A document naming another knowledge base describes nothing about this one.
        region: The region the caller queried the knowledge base in, where the parameter lives
            too. Resolved as the knowledge base's region is when it is "".

    Returns:
        ``{"status": str, "state": str, "corpus_version": str, "synced_at": str,
        "age_days": Optional[int], "stale": Optional[bool]}``. ``status`` is what the document
        says, or ``"unknown"`` when there is no readable document, when its status is not one of
        ``PROVENANCE_STATUSES``, or when it names another knowledge base. ``state`` is the status
        when it is known and otherwise says why not, one of ``CORPUS_STATES``. ``state`` is the
        field to act on, and ``status`` is kept for readers that predate it. The version and
        time are reported only for a ``complete`` load and are ``"unknown"`` otherwise.
        ``age_days`` is the age of ``synced_at`` in whole days, and None whenever that cannot be
        established -- unset, or set to something that is not a timestamp -- because a stale
        corpus reported as fresh is the failure worth avoiding here. ``stale`` is None whenever
        ``age_days`` is.
    """
    expected_knowledge_base = (
        knowledge_base_id or os.environ.get(KNOWLEDGE_BASE_ID_ENV, "")
    ).strip()
    read = _read_provenance_parameter(expected_knowledge_base, region)
    # Only fields the document carries are reported. A missing one reads as unknown.
    published = read.values or {}
    state = _corpus_state(
        read,
        published.get("status", ""),
        published.get("knowledge_base_id", ""),
        expected_knowledge_base,
    )
    status = state if state in PROVENANCE_STATUSES else ""
    version = synced_at = ""
    # Only a complete document reports its version and time.
    if status == PROVENANCE_STATUS_COMPLETE:
        version = published.get("corpus_version", "")
        synced_at = published.get("synced_at", "")
    age_days = _age_in_days(synced_at)
    return {
        "status": status or UNKNOWN_PROVENANCE,
        "state": state,
        "corpus_version": version or UNKNOWN_PROVENANCE,
        "synced_at": synced_at or UNKNOWN_PROVENANCE,
        "age_days": age_days,
        "stale": _is_stale(age_days),
    }


def _is_stale(age_days: Optional[int]) -> Optional[bool]:
    """Decide whether guidance this old should be presented as current.

    Reported as a judgement and not only as a number, because the number alone leaves the judgement
    to whoever is reading and nobody thinks to make it. This is the failure that hides: a corpus
    nobody has reloaded leaves a knowledge base that still answers, confidently, and out of date.
    Saying so is the same rule as never reporting an unassessed check as a pass: an answer must
    not imply currency it has not established.

    Args:
        age_days: Whole days since the last complete load, or None when that is not known.

    Returns:
        True past the threshold, False within it, and None when the age is unknown -- which is not
        "fresh". A caller must report unknown as unknown rather than reading it as a clean bill.
    """
    if age_days is None:
        return None
    return age_days > resolve_kb_stale_after_days()


def resolve_kb_guardrail() -> Optional[Dict[str, str]]:
    """Resolve the Bedrock guardrail to apply to retrievals, if this deployment configured one.

    Both halves are required by the API and both are required here: a guardrail id without a version
    is not a usable configuration, and guessing a version -- "DRAFT", or the latest -- would apply a
    filter the deployment did not ask for. So a half-configured guardrail is treated as no guardrail
    and reported as such, rather than being silently completed. The tools that reach a knowledge
    base refuse to run without one (see require_kb_guardrail).

    Returns:
        The ``guardrailConfiguration`` mapping ready to pass to ``Retrieve``, or None when either
        variable is unset. None means no retrieval is made, since the tools that reach a knowledge
        base refuse to run without a guardrail.
    """
    guardrail_id = os.environ.get(KB_GUARDRAIL_ID_ENV, "").strip()
    guardrail_version = os.environ.get(KB_GUARDRAIL_VERSION_ENV, "").strip()

    if not guardrail_id or not guardrail_version:
        if guardrail_id or guardrail_version:
            # Worth a warning rather than silence: someone set one of the two and will reasonably
            # believe the guardrail screens retrievals when it does not.
            logger.warning(
                "Incomplete guardrail configuration: %s and %s must both be set. The knowledge "
                "base is not used without a guardrail.",
                KB_GUARDRAIL_ID_ENV,
                KB_GUARDRAIL_VERSION_ENV,
            )
        return None

    return {"guardrailId": guardrail_id, "guardrailVersion": guardrail_version}


def resolve_kb_stale_after_days() -> int:
    """Resolve how old a corpus may be before an answer should say so.

    Seven days by default. Configurable because the deployment decides how often it reloads the
    corpus: one that reloads less often would find the default calling every corpus stale, and a
    warning that is always on is one nobody reads.

    Returns:
        The threshold in whole days. The default when the environment is unset, blank, not a number,
        or negative, because a threshold that cannot be read must not become a threshold of zero:
        that would report every corpus as stale, which is the same noise as reporting none.
    """
    configured = os.environ.get(KB_STALE_AFTER_DAYS_ENV, "").strip()
    if not configured:
        return DEFAULT_KB_STALE_AFTER_DAYS
    try:
        days = int(configured)
    except ValueError:
        logger.warning(
            "%s is not a whole number of days (%r); using %s",
            KB_STALE_AFTER_DAYS_ENV,
            configured,
            DEFAULT_KB_STALE_AFTER_DAYS,
        )
        return DEFAULT_KB_STALE_AFTER_DAYS
    if days < 0:
        logger.warning(
            "%s is negative (%r); using %s",
            KB_STALE_AFTER_DAYS_ENV,
            configured,
            DEFAULT_KB_STALE_AFTER_DAYS,
        )
        return DEFAULT_KB_STALE_AFTER_DAYS
    return days


def _age_in_days(synced_at: str) -> Optional[int]:
    """Give the whole days since a ``synced_at`` timestamp, or None if it cannot be read.

    Args:
        synced_at: An ISO 8601 timestamp, as the loader emits it (UTC, with offset), or "".

    Returns:
        The age in whole days, never negative, or None when the value is absent or unparseable.
    """
    if not synced_at:
        return None
    try:
        # The loader emits isoformat() of a UTC datetime, so an offset is present; Z is
        # accepted too because it is what everything else that writes ISO 8601 tends to emit.
        parsed = datetime.fromisoformat(synced_at.replace("Z", "+00:00"))
    except ValueError:
        logger.warning("synced_at is not an ISO 8601 timestamp (%r)", synced_at)
        return None
    if parsed.tzinfo is None:
        # A naive timestamp is read as UTC rather than as local time: the loader writes UTC,
        # and reading it as the reader's zone would make the age depend on who asked.
        parsed = parsed.replace(tzinfo=timezone.utc)
    # Clamped at zero rather than reporting a negative age, which would mean a clock disagreement
    # between the writer and the reader and is not something a customer can act on.
    return max(0, (datetime.now(timezone.utc) - parsed).days)


def fmt_ts(value: Any) -> Optional[str]:
    """Format an AWS datetime as ISO 8601, or None if absent.

    None (not "") is returned when absent so the agent can distinguish missing from a
    real value; isoformat() gives the standard 'T' separator.

    Args:
        value: A datetime from an AWS response, or None.

    Returns:
        The ISO 8601 string, or None when the value is absent.
    """
    return value.isoformat() if value is not None else None


def success_response(data: Any) -> SuccessResponse:
    """Build a standard success response dict.

    Args:
        data: The payload to include in the response.

    Returns:
        A SuccessResponse wrapping the given data.
    """
    return {"status": "success", "data": data}


def error_response(error_type: str, message: str) -> ErrorResponse:
    """Build an error response of the given classification.

    The one place the error shape is spelled. The named builders below are the callers with a
    fixed classification; this is for the callers whose classification is computed -- safe_call
    deriving it from an AWS error code, and the grounding helpers carrying one through -- which
    is where the literal used to be rewritten each time.

    Args:
        error_type: The classification the agent branches on. An ErrorType member, or its wire
            string when it was read back off a response.
        message: Human-readable description of what went wrong.

    Returns:
        An ErrorResponse carrying both.
    """
    return {"status": "error", "error_type": error_type, "message": message}


def validation_error(message: str) -> ErrorResponse:
    """Build a standard validation error response dict.

    Use this when a tool receives invalid input parameters.

    Args:
        message: Human-readable description of what's wrong.

    Returns:
        An ErrorResponse with error_type 'validation' and the given message.
    """
    return error_response(ErrorType.VALIDATION, message)


def unexpected_error(message: str) -> ErrorResponse:
    """Build a standard unexpected error response dict.

    Use this for I/O failures and other environmental errors where the caller's
    input is valid but the operation cannot be completed (e.g., disk full,
    permission denied on filesystem, corrupt file from external edit).

    Args:
        message: Human-readable description of what went wrong.

    Returns:
        An ErrorResponse with error_type 'unexpected' and the given message.
    """
    return error_response(ErrorType.UNEXPECTED, message)


# Caller-safe error summaries keyed by ErrorType value. safe_call's raw message tail embeds the AWS
# error text — for access-denied the caller and resource ARNs, for connection errors the endpoint
# URL — which the agent does not need to act on. sanitized_error drops that tail; on a ClientError
# it keeps the safe, structured half ("service.operation: Code") so the agent still knows which
# operation and AWS error it hit and the summary's "for this operation" has a referent, and any
# other error keeps the operation and the summary. Where safe_call appended a remedy of its own (a
# grant to add, a delegation to register, a rate limit, a role to deploy), it carries that remedy
# as ``safe_message`` and sanitized_error uses it in place of the summary. The full raw text is
# logged, but only to the local MCP process's stderr, which the customer does not necessarily read
# — hence the response itself keeps the actionable operation, code and remedy rather than relying
# on the log. Defined once here so every tool sanitizes identically.
SAFE_ERROR_SUMMARIES: Dict[str, str] = {
    ErrorType.ACCESS_DENIED.value: (
        "access was denied; check the agent's IAM permissions for this operation"
    ),
    # Deliberately does not mention permissions. This value exists to stop a reader being sent to
    # fix a policy on a role that is not there, and a summary saying "check IAM permissions" would
    # undo that in the one line the caller actually reads.
    ErrorType.ROLE_NOT_DEPLOYED.value: (
        "the assessment role is not deployed in that account; deploy it there and re-run"
    ),
    ErrorType.DEADLINE_EXCEEDED.value: (
        "the assessment reached its deadline before this call was made; re-run it"
    ),
    ErrorType.NOT_ENABLED.value: "the required AWS service or resource is not enabled",
    ErrorType.NOT_FOUND.value: "the requested resource could not be found",
    ErrorType.THROTTLED.value: "the service is throttling requests; retry shortly",
    ErrorType.VALIDATION.value: "the request was rejected as invalid",
    ErrorType.UNEXPECTED.value: "an unexpected error occurred",
}
_DEFAULT_ERROR_SUMMARY = "the operation failed"


def error_summary(error_type: Optional[str]) -> str:
    """Return the caller-safe summary for an error_type, or a generic default.

    Args:
        error_type: An ErrorType value (or None). The ErrorType enum is accepted too, since it is a
            str-Enum whose members compare and hash equal to their string values.

    Returns:
        A caller-safe, operation-agnostic summary that never echoes the raw AWS message.
    """
    return SAFE_ERROR_SUMMARIES.get(error_type or "", _DEFAULT_ERROR_SUMMARY)


def sanitized_message(result: Mapping[str, Any]) -> str:
    """Build the caller-safe message for an error result: ``"service.operation: Code: <summary>"``.

    The message half of ``sanitized_error``, factored out for the callers that report a failure
    inside a larger payload — a per-file ``rejected[]`` row, an ingestion outcome — and so cannot
    return an ErrorResponse. Those callers used bare ``error_summary``, which drops the very
    ``operation``/``code`` that SAFE_ERROR_SUMMARIES keeps precisely because stderr is not
    necessarily read: a five-file batch failing on a PendingDeletion CMK produced five identical
    "an unexpected error occurred" rows with the code sitting unused on the same result. Routing
    them through here restores the diagnosis without widening what is echoed, since operation and
    code are structured fields that carry no ARN or endpoint.

    Replaces any message, including a tool's own validation message; ``sanitized_call_message`` is
    the variant that passes an error built outside safe_call through unchanged.

    Args:
        result: An error ToolResponse from safe_call (or paginate_all).

    Returns:
        safe_call's ``safe_message`` when it set one; else ``"operation: code: summary"`` when
        safe_call attached both fields, with the code written with quote_untrusted,
        ``"operation: summary"`` with no code, and the bare summary with neither. ``""`` for a
        non-error result: with no error_type the summary defaults to
        "the operation failed", so an accidental success would be described as a failure inside
        the payload. Every caller passes an error result, so this is a floor rather than a branch
        to build on — the same guard ``sanitized_error`` opens with.
    """
    if result.get("status") != "error":
        return ""
    safe_message = result.get("safe_message")
    if safe_message:
        return str(safe_message)
    summary = error_summary(cast(Optional[str], result.get("error_type")))
    operation = cast(Optional[str], result.get("operation"))
    code = cast(Optional[str], result.get("code"))
    if operation and code:
        # The code is AWS's, so it is quoted like any other text read from a response.
        return f"{operation}: {quote_untrusted(code)}: {summary}"
    return f"{operation}: {summary}" if operation else summary


# The keys safe_call adds to an error for sanitized_message to read, which sanitized_error drops.
_SAFE_CALL_ONLY_KEYS = ("operation", "code", "safe_message")


def sanitized_error(result: ToolResponse) -> ToolResponse:
    """Drop the ARN-bearing tail of safe_call's error message, keeping the safe, actionable half.

    Rebuilds the message with ``sanitized_message``, whose Returns section lists every shape: on a
    ClientError ``"service.operation: Code: <summary>"`` — the operation and AWS code come from the
    structured fields safe_call attaches (neither leaks ARNs/endpoints, and the code is quoted as
    text from AWS), and the summary is an
    ``error_summary`` keyed by error_type — or safe_call's own ``safe_message`` where it set one.
    ``status`` and ``error_type`` are preserved; a success result is returned unchanged. See
    ``SAFE_ERROR_SUMMARIES`` for why the raw free-text tail is dropped. Wrap tool returns as
    ``return sanitized_error(safe_call(...))`` so every KB tool sanitizes identically; use
    ``sanitized_message`` where the failure is reported inside a larger payload rather than as the
    whole response.

    Args:
        result: A ToolResponse from safe_call (or paginate_all).

    Returns:
        The result unchanged when successful, else a copy of the error with the caller-safe message,
        the same error_type, every other key it carried (``next_actions``, for one), and without
        ``operation``, ``code`` and ``safe_message``.
    """
    if result.get("status") != "error":
        return result
    sanitized = cast(Dict[str, Any], dict(result))
    for key in _SAFE_CALL_ONLY_KEYS:
        sanitized.pop(key, None)
    sanitized["error_type"] = (
        cast(Optional[str], result.get("error_type")) or ErrorType.UNEXPECTED.value
    )
    sanitized["message"] = sanitized_message(result)
    return cast(ToolResponse, sanitized)


def sanitized_call_message(result: Mapping[str, Any]) -> str:
    """Return the message of an error result, sanitized when safe_call produced it.

    Use it where the error may also be one a tool built itself (a validation error naming its bad
    parameter), whose message must survive; ``sanitized_message`` replaces any message.

    Args:
        result: An error ToolResponse.

    Returns:
        ``sanitized_message(result)`` when ``result`` carries ``operation``, else its own message.
    """
    if is_safe_call_error(result):
        return sanitized_message(result)
    return str(result.get("message", ""))


def sanitized_call_error(result: ToolResponse) -> ToolResponse:
    """Apply ``sanitized_error`` to an error safe_call produced, and pass anything else through.

    safe_call marks every error it returns with ``operation``. An error without it was built by the
    tool itself, such as a validation error naming the bad parameter, and keeps its message.

    Args:
        result: Any ToolResponse.

    Returns:
        The sanitized error when ``result`` is an error carrying ``operation``, else ``result``.
    """
    if is_safe_call_error(result):
        return sanitized_error(result)
    return result


def require_non_empty(**params: Optional[str]) -> Optional[ErrorResponse]:
    """Validate that each named parameter is a present, non-blank string.

    Tools take agent-supplied strings (region, detector_id, ...) that must not be empty;
    a blank one is returned as a structured validation error naming the offending param so
    the agent can self-correct, rather than being passed to boto3 as a malformed request. A
    non-string value is rejected too, since this is a shared helper reachable from callers
    whose types are not enforced at runtime.

    Args:
        **params: Named parameter values to validate (e.g. region="us-east-1").

    Returns:
        A validation-error ToolResponse for the first missing/blank parameter, or None if
        all parameters are non-empty strings.
    """
    # Report the first invalid param only; keeps the message unambiguous for the agent.
    for name, value in params.items():
        if not isinstance(value, str) or not value.strip():
            return validation_error(f"{name} is required and must be a non-empty string.")
    return None


def require_strings(**params: Any) -> Optional[ErrorResponse]:
    """Validate that each named parameter is a string, allowing blank.

    The optional-parameter counterpart to ``require_non_empty``: for tools whose blank value is
    meaningful (an empty filter meaning "all", a working directory meaning "use the default"),
    where the type still has to hold because the value reaches ``.strip()`` or a path join.
    A tool's declared ``str`` annotation is not enforced at runtime, and an agent supplies these
    from generated JSON, so a number arriving here would otherwise raise ``AttributeError`` out
    of the tool instead of returning the error envelope every tool promises.

    Args:
        **params: Named parameter values to validate (e.g. severity="HIGH", account="").

    Returns:
        A validation-error ToolResponse for the first non-string parameter, or None when every
        value is a string.
    """
    # Report the first invalid param only; keeps the message unambiguous for the agent.
    for name, value in params.items():
        if not isinstance(value, str):
            return validation_error(f"{name} must be a string, got {type(value).__name__}.")
    return None


class ToolResponseBuilder:
    """Fluent builder for the standard tool success payload.

    Collects the common envelope (configured, region, message), any tool-specific
    fields, and the optional truncated/error_detail flags, then builds a SuccessResponse.
    Keeps each tool from re-implementing the same response-assembly boilerplate.
    """

    def __init__(self, configured: bool, region: str, message: str) -> None:
        """Start a response with the common envelope fields.

        Args:
            configured: Whether the resource meets the expected configuration.
            region: The AWS region the tool checked.
            message: Human-readable summary for the agent.
        """
        self._data: Dict[str, Any] = {
            "configured": configured,
            "region": region,
            "message": message,
        }

    def add(self, **fields: Any) -> "ToolResponseBuilder":
        """Add tool-specific fields to the payload.

        Args:
            **fields: Arbitrary key/value pairs to include in data.

        Returns:
            This builder, for chaining.
        """
        self._data.update(fields)
        return self

    def truncated(self, flag: bool) -> "ToolResponseBuilder":
        """Set truncated=true when the result was capped.

        Args:
            flag: Whether the result set was truncated.

        Returns:
            This builder, for chaining.
        """
        if flag:
            self._data["truncated"] = True
        return self

    def errors(self, messages: List[str]) -> "ToolResponseBuilder":
        """Attach accumulated partial-failure messages as error_detail, if any.

        Args:
            messages: Collected error strings from sub-calls.

        Returns:
            This builder, for chaining.
        """
        if messages:
            self._data["error_detail"] = "; ".join(messages)
        return self

    def build(self) -> SuccessResponse:
        """Build the SuccessResponse from the collected fields.

        Returns:
            A SuccessResponse wrapping the assembled data.
        """
        return success_response(self._data)


def success_data(response: object) -> Optional[Dict[str, Any]]:
    """Unwrap a tool response's data, when the call succeeded and the data is a mapping.

    Args:
        response: A ToolResponse, or anything else, which reads as a failure.

    Returns:
        Its data, or None when the call failed or the response is not in the expected shape.
    """
    if not isinstance(response, dict) or response.get("status") != "success":
        return None
    data = response.get("data")
    return data if isinstance(data, dict) else None


def clamp(value: int, min_val: int, max_val: int) -> int:
    """Clamp an integer to a range.

    Args:
        value: The value to clamp.
        min_val: Minimum allowed value.
        max_val: Maximum allowed value.

    Returns:
        value clamped to [min_val, max_val].
    """
    return max(min_val, min(max_val, value))


# The admin_accounts status that means the account is actually administering the service. GuardDuty
# and Security Hub report DISABLE_IN_PROGRESS while a registration is being torn down, and an
# account in that state administers nothing.
ADMIN_ENABLED = "ENABLED"


def admin_enabled(status: object) -> bool:
    """Whether an ``admin_accounts`` status says the account is administering the service.

    A missing or empty status is not ENABLED: nothing confirms the registration finished.

    Args:
        status: The entry's ``status``, as AWS returned it.

    Returns:
        True only for ENABLED, ignoring case and surrounding whitespace.
    """
    return str(status or "").strip().upper() == ADMIN_ENABLED


def delegated_admin_response(
    region: str,
    service_label: str,
    admin_entries: List[Dict[str, Any]],
    id_key: str,
    status_key: str,
    truncated: bool = False,
) -> SuccessResponse:
    """Build the standard delegated-administrator response shared by service tools.

    Organizations delegated-admin listings have the same shape across services; only the
    boto3 key names and the human-facing service label differ (e.g. GuardDuty's
    AdminAccountId/AdminStatus vs Security Hub's AccountId/Status). This centralizes the
    identical response construction so each service tool only supplies its keys and label.

    Args:
        region: The resolved AWS region the tool checked.
        service_label: Human-readable service name for the message (e.g. 'Security Hub').
        admin_entries: The raw delegated-admin entries from list_organization_admin_accounts.
        id_key: The boto3 field holding the account id (e.g. 'AccountId').
        status_key: The boto3 field holding the admin status (e.g. 'Status').
        truncated: Whether the underlying listing was capped.

    Returns:
        A success ToolResponse with configured, admin_account_id (the first admin, or None),
        admin_count, and admin_accounts (each with account_id, status).
    """
    admin_accounts = [
        {"account_id": a.get(id_key, ""), "status": a.get(status_key, "")} for a in admin_entries
    ]
    configured = len(admin_accounts) > 0
    admin_account_id = admin_accounts[0]["account_id"] if configured else None
    # Some services allow more than one delegated admin; list them all in the message rather
    # than only the arbitrary-ordered first (the full set is always in admin_accounts).
    if not configured:
        message = f"No {service_label} delegated administrator is configured"
    elif len(admin_accounts) == 1:
        message = f"{service_label} delegated admin is {admin_account_id}"
    else:
        ids = ", ".join(a["account_id"] for a in admin_accounts)
        message = f"{service_label} has {len(admin_accounts)} delegated admins: {ids}"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            admin_account_id=admin_account_id,
            admin_count=len(admin_accounts),
            admin_accounts=admin_accounts,
        )
        .truncated(truncated)
        .build()
    )
