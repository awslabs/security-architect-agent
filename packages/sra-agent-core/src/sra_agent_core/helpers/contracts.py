# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared response types and error classification for the agent's tools.

NOT exposed as @tool functions. Defines the standard response contract every tool
returns (see ToolResponse) and the error categories the agent reasons about.

Standard Response Format
========================

Success::

    {"status": "success", "data": { ... service-specific fields ... }}

Error::

    {
        "status": "error",
        "error_type": "access_denied" | "confirmation_required" | "deadline_exceeded"
                      | "not_enabled" | "not_found" | "role_not_deployed" | "throttled"
                      | "ungrounded" | "unexpected" | "validation",
        "message": "human-readable error description",
        # Present only on an error safe_call returns; code on a ClientError or an exception (its
        # class name). See ErrorResponse.
        "operation": "service.operation",
        "code": "AwsErrorCode"
    }

Return-shape convention: the response envelope is a TypedDict (ToolResponse /
PaginatedResponse); the normalized service data under ``data`` uses frozen dataclasses with a
``from_boto3`` classmethod. New service modules follow this split (not pydantic).
"""

from enum import Enum
from typing import Any, List, Literal, Optional, Union

from typing_extensions import NotRequired, Required, TypedDict


class ErrorType(str, Enum):
    """Classification of tool failures for agent reasoning.

    Mostly AWS API errors, classified by what the agent should do next rather than by which
    exception was raised. Two are not about an API call at all. ``UNGROUNDED`` says the SRA
    knowledge base could not be consulted, and therefore that the model's own recollection is not a
    permitted substitute (see helpers/grounding.py). ``ROLE_NOT_DEPLOYED`` says the assessment role
    was never created in the account being read -- a fact AWS does not report and
    ``helpers/role_deployment.py`` establishes, and whose reasoning lives there.
    """

    ACCESS_DENIED = "access_denied"
    # A write the customer has not approved yet. Its own member rather than a validation error,
    # because the two are opposite kinds of event. A validation error says the call was malformed
    # and the caller must change it; this says the call was well formed, the tool has reported what
    # it would write, and the only thing missing is the customer's answer. Every correct
    # confirm-gated flow produces exactly one of these, so counted as validation failures a healthy
    # session would report one error per successful write, and a count of rejected writes would
    # count the confirmation pattern instead of mistakes.
    CONFIRMATION_REQUIRED = "confirmation_required"
    # Not an AWS answer either: the call was never made, because the assessment's own deadline had
    # passed (``helpers/call_deadline.py``). Its own member because the remedy is neither of the
    # ones the AWS errors call for. Nothing is wrong with the account or the permissions; the
    # assessment ran out of the time one MCP tool call is given, so it is re-run, narrowed, or given
    # a longer deadline.
    DEADLINE_EXCEEDED = "deadline_exceeded"
    NOT_ENABLED = "not_enabled"
    NOT_FOUND = "not_found"
    # Narrower than ACCESS_DENIED and only ever reached with authority behind it: see
    # ``helpers/role_deployment.py``, which will not let this be guessed. The distinction is worth a
    # member of its own because the two remedies share nothing. "Deploy the role to this account" is
    # something the customer does once, in a template they already have; "the role is there and this
    # action is missing from it" is a policy edit. Reported as the same access_denied, a rollout
    # still in progress reads as a hundred accounts with broken permissions.
    ROLE_NOT_DEPLOYED = "role_not_deployed"
    THROTTLED = "throttled"
    UNGROUNDED = "ungrounded"
    UNEXPECTED = "unexpected"
    VALIDATION = "validation"


class SuccessResponse(TypedDict):
    """Shape of a successful tool response."""

    status: Literal["success"]
    data: Any


class ErrorResponse(TypedDict, total=False):
    """Shape of a failed tool response.

    The three required keys (status, error_type, message) are always present; next_actions is
    optional and carries guidance on what the caller should do next, when the error is recoverable
    or has a specific remedy.
    """

    status: Required[Literal["error"]]
    error_type: Required[str]
    message: Required[str]
    next_actions: List[str]
    # Optional, caller-safe structured context populated by safe_call: "service.operation" on
    # every error it returns, the AWS error code on a ClientError, and the exception's class name
    # on an unexpected exception. Unlike the free-text message
    # tail (which can embed caller/resource ARNs or an endpoint URL), neither leaks such detail, so
    # sanitized_error can rebuild a message from them. Both are absent on an error built outside
    # safe_call (a tool's own validation, for one). ``operation`` is also what is_safe_call_error,
    # and through it sanitized_call_error and the MCP wrapper, test for, so an error re-wrapped
    # from a safe_call result must keep it or its raw message reaches the client.
    operation: NotRequired[str]
    code: NotRequired[str]
    # A caller-safe message safe_call composed from this package's own text (account id, role name,
    # remediation advice), set on a ClientError it appended a remedy to and on every account it
    # could not assume the customer role in.
    safe_message: NotRequired[str]


# The standard return contract every @tool function produces. Tools annotate their
# return type as ToolResponse so consumers (and mypy) get an explicit, checkable shape.
ToolResponse = Union[SuccessResponse, ErrorResponse]


class PaginatedSuccess(TypedDict):
    """A successful paginate_all response: a list payload plus a truncation flag."""

    status: Literal["success"]
    data: List[Any]
    truncated: bool


# paginate_all returns a paginated success (list data + truncated) or a standard error.
PaginatedResponse = Union[PaginatedSuccess, ErrorResponse]

# Status values. success/error are the ToolResponse states; unknown is for a value that is
# not a recognized ToolResponse and exception is the observability-only outcome when a tool
# raised. Kept beside the contract so every observer reads one authoritative definition.
STATUS_SUCCESS = "success"
STATUS_ERROR = "error"
STATUS_UNKNOWN = "unknown"
STATUS_EXCEPTION = "exception"


def status_of(result: Any) -> str:
    """Return a ToolResponse's status ('success'/'error'), or 'unknown' for a non-response.

    Args:
        result: A value returned by a tool (normally a ToolResponse dict).

    Returns:
        The ``status`` string when result is a dict carrying one, else 'unknown'.
    """
    if isinstance(result, dict):
        return str(result.get("status", STATUS_UNKNOWN))
    return STATUS_UNKNOWN


def is_safe_call_error(result: Any) -> bool:
    """Return whether ``result`` is an error safe_call produced, which ``operation`` marks.

    The sanitizers replace the message of such an error and pass any other error's message through,
    so an error re-wrapped from a safe_call result must keep ``operation``.

    Args:
        result: Any ToolResponse, or any other value.

    Returns:
        True for a dict with ``status`` "error" and a non-empty ``operation``.
    """
    return (
        isinstance(result, dict)
        and result.get("status") == "error"
        and bool(result.get("operation"))
    )


def error_type_of(result: Any) -> Optional[str]:
    """Return an error response's error_type as its string value, else None.

    error_type may be stored as an ErrorType enum member (safe_call) or already a string;
    ``getattr(v, "value", v)`` yields the wire value ('access_denied') for both, avoiding
    ``str(enum)`` returning 'ErrorType.ACCESS_DENIED'.

    Args:
        result: A value returned by a tool.

    Returns:
        The error_type wire string on an error response, else None.
    """
    if isinstance(result, dict) and result.get("status") == STATUS_ERROR:
        raw = result.get("error_type", "")
        value = getattr(raw, "value", raw)
        return str(value) or None
    return None


def region_of(result: Any) -> Optional[str]:
    """Return the AWS region under a success response's data, if present, else None.

    Region lives only under a success response's ``data``. An error response carries no region
    field; safe_call's raw message names it, and the sanitized message that reaches an MCP
    client does not.

    Args:
        result: A value returned by a tool.

    Returns:
        The ``region`` under success data, else None.
    """
    if isinstance(result, dict) and isinstance(result.get("data"), dict):
        region = result["data"].get("region")
        return str(region) if region else None
    return None
