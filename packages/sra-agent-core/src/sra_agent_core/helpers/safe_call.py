# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Error-handling wrappers for the agent's boto3 calls.

NOT exposed as @tool functions. safe_call classifies AWS errors into actionable
categories and owns the one retry botocore cannot make, the expired-credential refresh;
throttle and transient-5xx backoff is botocore's, in adaptive mode. paginate_all builds
on it for paginated APIs.
"""

import logging
import re
from types import MappingProxyType
from typing import AbstractSet, Any, Callable, Dict, List, Optional, Tuple

from botocore.exceptions import ClientError

from sra_agent_core.helpers._client_config import MAX_ATTEMPTS_PER_CALL
from sra_agent_core.helpers.actions import action_names_method, required_action_for_method
from sra_agent_core.helpers.aws_ids import is_account_id
from sra_agent_core.helpers.call_counters import record_call, record_credential_refresh
from sra_agent_core.helpers.call_deadline import deadline_passed
from sra_agent_core.helpers.client import clear_client_cache, get_client
from sra_agent_core.helpers.constants import SERVICE_GUARDDUTY
from sra_agent_core.helpers.contracts import (
    ErrorResponse,
    ErrorType,
    PaginatedResponse,
    ToolResponse,
)
from sra_agent_core.helpers.credentials import (
    SRA_CUSTOMER_ROLE_NAME,
    AssumeRoleFailed,
    AssumeRoleNotAttempted,
    AssumeRoleRefused,
    current_target_account,
)
from sra_agent_core.helpers.response import error_response
from sra_agent_core.helpers.role_deployment import (
    MANAGEMENT_ROLE_ENV,
    MANAGEMENT_ROLE_NONE,
    is_management_account,
    role_is_deployed,
    role_is_undeployed,
)
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted

logger = logging.getLogger(__name__)

# Who a missing grant belongs to when the call was not routed into another account. Such a call ran
# on the server's own credentials -- in the documented setups, SraAgentOperatorRole in the account
# the agent runs from, the audit account or the management account -- and naming
# SraAgentCustomerRole there sent the reader to edit a role that was never involved in the call.
# The role name is template-operator.yaml's RoleName; this package and the template share no
# build, so this comment is the link.
_AMBIENT_IDENTITY = (
    "the identity this server runs as (SraAgentOperatorRole, in the documented setup)"
)


def _identity_for(routed_to: str) -> str:
    """Name the identity whose policy a refused call was evaluated against.

    Args:
        routed_to: The account the enclosing routing block assumed into, or "" for none.

    Returns:
        ``SraAgentCustomerRole`` for a routed call, which assumed it; the server's own identity for
        an unrouted one, which assumed nothing.
    """
    return SRA_CUSTOMER_ROLE_NAME if routed_to else _AMBIENT_IDENTITY


# Error code classification for safe_call.
# OrganizationAccessDeniedException is what Config/GuardDuty/Security Hub org-scoped describe
# APIs return when called from a non-delegated-admin account — the expected "not admin" gap,
# so it classifies as access_denied rather than falling through to unexpected.
ACCESS_DENIED_CODES = frozenset(
    {
        "AccessDeniedException",
        "AccessDenied",
        "UnauthorizedAccess",
        "OrganizationAccessDeniedException",
    }
)
# The one member of the set above whose remediation is not a permission, singled out because the
# role's policy may already be complete: what failed is which account made the call. Naming an
# action here would send a reader to add a grant they already have.
_NOT_DELEGATED_ADMIN = "OrganizationAccessDeniedException"

# What to add to a refusal from a non-administrator account. Deliberately does not name the account
# to register: this layer does not know which one the customer intends, and the delegation checks
# (SRA-CONFIG-07/08, SRA-GUARDDUTY-13/14, SRA-SECURITYHUB-03/06/07) are the rows that answer that,
# carrying the audit account and the remediation command in their own gap text.
_REGISTER_DELEGATION = (
    "; this account is not the delegated administrator for that organization-level read, so "
    "register a delegated administrator for the service and run the assessment from it"
)

# What to add when the role deployment's own record says there is no role in this account. Says
# nothing about permissions, because there is no policy yet to add an action to -- the sentence a
# plain refusal gets ("SraAgentCustomerRole must allow ...") would send a reader to edit a role that
# does not exist. Only ever appended with ``role_is_undeployed`` behind it; see
# ``helpers/role_deployment``, which refuses to guess.
_ROLE_NOT_DEPLOYED = (
    "; the role deployment reports no assessment role in this account, so deploy it there rather "
    "than adjusting permissions"
)

# What to add when the refused account is the organization management account. The management
# account may have no role by design when the agent runs from the audit account, so the message
# gives both remedies. Unreachable once ``SRA_AGENT_MANAGEMENT_ROLE=none`` is set: the plan then
# never routes into the management account.
_MANAGEMENT_ROLE_REFUSED = (
    "; this is the organization management account, so either deploy SraAgentCustomerRole there "
    "trusting this account's agent role, or set "
    f"{MANAGEMENT_ROLE_ENV}={MANAGEMENT_ROLE_NONE} to leave that account's own configuration "
    "unassessed"
)

# What an assumed-role refusal with nothing more specific to say adds, never a grant on the
# operation. AWS answers an assume of a role that is not deployed with the same AccessDenied as one
# the role refuses (see "Telling a missing role from a refusing one" in the README), so a missing
# role is named only when the deployment record does not confirm the role: _ROLE_REFUSED where it
# does, _ROLE_REFUSED_OR_MISSING where there is no record or the account is not in it.
_ROLE_REFUSED = (
    f"; {SRA_CUSTOMER_ROLE_NAME} there refused this agent's identity, so check that its trust "
    "names the operator role and that no policy denies sts:AssumeRole"
)
_ROLE_REFUSED_OR_MISSING = (
    f"; {SRA_CUSTOMER_ROLE_NAME} is not deployed there, or its trust does not name the operator "
    "role, or a policy denies sts:AssumeRole"
)

# The shape of an AWS error code: a ClientError's Code is otherwise passed on as read.
_AWS_ERROR_CODE = re.compile(r"[A-Za-z0-9._-]{1,128}")

# What to add to a throttle that survived botocore's retries. Named as a limit rather than as a
# failure of the environment, because the check it skipped is not a gap and nothing about the
# customer's configuration needs changing: the run asked for more than the service would give it in
# the time allowed. Said explicitly because a SKIP reads as "we could not see this" either way, and
# a reader who cannot tell this from a refusal will go looking for a permission to add.
_RATE_LIMITED = (
    f"; the service throttled this read and it was attempted up to {MAX_ATTEMPTS_PER_CALL} times "
    "before giving up, so this is a rate limit rather than anything missing in the account -- "
    "assess fewer regions or accounts in one run, or re-run to pick the check up"
)

# The action an AccessDenied says was refused, when it says. IAM's message names it -- "is not
# authorized to perform: guardduty:ListDetectors" -- and that is the only thing that can confirm the
# refusal was of the call we think it was. The case this exists for: assuming the customer role in a
# member account is itself an authorized call, so a run that cannot assume it fails every operation
# in that account with an AccessDenied naming sts:AssumeRole, and a grant suggestion for the
# operation would name a permission on a role that was never reached. Bounded, because the action
# it matches is passed on to the caller: a longer name does not match at all, so it is never cut.
_DENIED_ACTION = re.compile(
    r"not authorized to perform:?\s+([a-z0-9-]{1,64}:[A-Za-z0-9_]{1,128})(?![A-Za-z0-9_])"
)

# The policy types an IAM refusal names as the one that refused: "with an explicit deny in a
# service control policy", or "because no permissions boundary allows the ... action". Only these
# fixed names reach the caller, never the text around them.
_POLICY_TYPES = (
    "service control policy",
    "resource control policy",
    "permissions boundary",
    "session policy",
    "resource-based policy",
    "VPC endpoint policy",
    "identity-based policy",
)
_REFUSING_POLICY = re.compile(
    r"(with an explicit deny in an?|because no)\s+("
    + "|".join(re.escape(policy) for policy in _POLICY_TYPES)
    + r")\b",
    re.IGNORECASE,
)
_POLICY_TYPE_BY_NAME = MappingProxyType({policy.lower(): policy for policy in _POLICY_TYPES})


def _refusing_policy(error_message: str) -> Tuple[str, bool]:
    """Name the policy type an IAM refusal says refused, and whether it was an explicit deny.

    Args:
        error_message: The AccessDenied message AWS returned.

    Returns:
        The policy type from ``_POLICY_TYPES`` and True for an explicit deny, False for a policy
        that allows nothing; ``("", False)`` when the message names none of them.
    """
    match = _REFUSING_POLICY.search(error_message)
    if match is None:
        return "", False
    policy = _POLICY_TYPE_BY_NAME[match.group(2).lower()]
    return policy, match.group(1).lower().startswith("with")


def _policy_clause(policy: str, explicit_deny: bool, subject: str = "it") -> str:
    """Return the advice clause naming the refusing policy type, or "" for none.

    Args:
        policy: A policy type from ``_POLICY_TYPES``, or "".
        explicit_deny: Whether the policy denied the action explicitly.
        subject: What the clause says was refused: "it", the action named just before the clause
            or the operation, or an action named explicitly.

    Returns:
        ``"; an explicit deny in a <policy> refused <subject>"``, ``"; no <policy> allows
        <subject>"``, or "".
    """
    if not policy:
        return ""
    if explicit_deny:
        article = "an" if policy[0] in "aeiouAEIOU" else "a"
        return f"; an explicit deny in {article} {policy} refused {subject}"
    return f"; no {policy} allows {subject}"


# The policy type the caller's own role policies are. Every other type in _POLICY_TYPES is set
# outside the role's policies: by the organization, on the resource, on the endpoint, for the
# session, or as a permissions boundary on the role, which caps its permissions rather than
# granting any.
_ROLE_POLICY_TYPE = "identity-based policy"


def _role_grant_fixes(policy: str, explicit_deny: bool) -> bool:
    """Whether adding the operation's grant to the caller's role would fix this refusal.

    Only when the role's own policy is what lacks the action: IAM named no policy type, or named
    the identity-based policy as allowing nothing. An explicit deny is not undone by an allow, and
    "no service control policy allows it" (or a boundary, session, resource or endpoint policy) is
    fixed in that policy, not in the role.

    Args:
        policy: A policy type from ``_POLICY_TYPES``, or "".
        explicit_deny: Whether the policy denied the action explicitly.

    Returns:
        True when a grant to the role is the fix.
    """
    return not explicit_deny and policy in ("", _ROLE_POLICY_TYPE)


def grant_fixes_refusal(error_message: str, grants: AbstractSet[str]) -> bool:
    """Whether granting ``grants`` to the caller's role fixes an IAM refusal named in AWS's message.

    safe_call adds its grant clause when this holds for the call's grant. Pass AWS's message, which
    a failed safe_call keeps in ``message``, not the caller-safe ``safe_message``.

    Args:
        error_message: The AWS error message, or a message containing it.
        grants: The actions the grant would add.

    Returns:
        True when the role's own policy is what lacks the action -- IAM named no policy type, or
        said no identity-based policy allows it -- and IAM named no refused action or one of
        ``grants``. False for any explicit deny, an implicit deny by another policy type, or a
        refusal of another action, such as sts:AssumeRole or kms:Decrypt.
    """
    refused = _DENIED_ACTION.search(error_message)
    return _role_grant_fixes(*_refusing_policy(error_message)) and (
        refused is None or refused.group(1) in grants
    )


# The text that marks the grant clause safe_call adds to an AccessDenied's safe_message,
# "; <identity> must allow <grant>".
GRANT_CLAUSE_MARKER = " must allow "


# The action a refusal names when the missing thing is the customer role itself rather than one of
# its grants. Assuming the role is authorized like anything else, so an account the role is not
# deployed in refuses every operation with this, whatever the operation was.
_ASSUME_ROLE_ACTION = "sts:AssumeRole"

# What to add to an sts:AssumeRole refusal that reaches a ClientError. The customer role's own
# AssumeRole cannot arrive this way: ``credentials`` makes it, types its refusal as
# ``AssumeRoleRefused`` and resolves the ambient credentials before asking. What is left is the
# ambient chain assuming its own configured role for an unrouted call, which is a problem with the
# credentials the agent runs as, not with any account being assessed.
_AMBIENT_ASSUME_ROLE = (
    "; the refused sts:AssumeRole is the one the agent's own credentials are configured to make, "
    f"not {SRA_CUSTOMER_ROLE_NAME} in an assessed account, so fix the credentials the agent runs as"
)

# DataUnavailableException is Cost Explorer before it has data: for about a day after it is enabled,
# or for an account that has never enabled it. Cost Explorer is the only service this package calls
# that returns it; the classification applies to any service that does.
_NOT_ENABLED_CODES = frozenset(
    {
        "InvalidAccessException",
        "AWSOrganizationsNotInUseException",
        "InsightNotEnabledException",
        "DataUnavailableException",
    }
)
# NoSuch*Exception: the Config resource simply does not exist (no org conformance pack, no org
# config rule, no aggregator by that name), which is a gap or a stale identifier rather than an
# unexpected error. Classifying them as unexpected logs at warning and reads to the agent as a bug
# in this package. StackSetNotFoundException: the named StackSet does not exist. ParameterNotFound:
# the SSM parameter does not exist, which for the provenance parameter means no load has written it.
_NOT_FOUND_CODES = frozenset(
    {
        "ResourceNotFoundException",
        "ParameterNotFound",
        "TrailNotFoundException",
        "CloudTrailARNInvalidException",
        "NoSuchOrganizationConformancePackException",
        "NoSuchOrganizationConfigRuleException",
        "NoSuchConfigurationAggregatorException",
        "StackSetNotFoundException",
    }
)
# How CloudFormation refuses a CallAs=DELEGATED_ADMIN call from an account that is not a StackSets
# delegated administrator: a ValidationError reading "Account used is not a delegated
# administrator". Matched on the code and the phrase; ValidationError alone is any malformed
# request. Classified as access_denied, like OrganizationAccessDeniedException for other services.
_STACKSETS_NOT_REGISTERED_CODE = "ValidationError"
_STACKSETS_NOT_REGISTERED_PHRASE = "not a delegated administrator"
# The codes botocore's adaptive retry backs off on as throttles (ThrottledRetryableChecker in
# botocore.retries.standard), so a read it gave up on is reported as rate limited here too.
# Security Hub's LimitExceededException is its HTTP 429. test_safe_call pins this to botocore.
_THROTTLED_CODES = frozenset(
    {
        "BandwidthLimitExceeded",
        "EC2ThrottledException",
        "LimitExceededException",
        "PriorRequestNotComplete",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "RequestThrottled",
        "RequestThrottledException",
        "SlowDown",
        "ThrottledException",
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
        "TransactionInProgressException",
    }
)
# Too Many Requests, whatever code a service spells it with.
_THROTTLED_STATUS = 429
# Transient server-side (5xx) errors were named here and retried on the throttle backoff path,
# because botocore's retry layer was disabled in get_client() and a code absent from the set was
# retried nowhere. Adaptive mode retries them now, and it does not need the names: the 5xx codes
# reach it as HTTP 500/502/503/504, which its transient checker keys on, and the two that do not --
# RequestTimeout and RequestTimeoutException -- are in its own transient list. A set kept here as
# well would say those codes are handled in this file, where in fact nothing reads it: a persistent
# 5xx arrives with botocore's attempts already spent and classifies UNEXPECTED, which is what it
# did before once the budget ran out.
_EXPIRED_CREDS_CODES = frozenset(
    {
        "ExpiredTokenException",
        "ExpiredToken",
        "RequestExpired",
        "InvalidToken",
        "InvalidIdentityToken",
    }
)
_NOT_ENABLED_MESSAGES = (
    "not subscribed",
    "not enabled",
    "no such resource",
    "not owned by the current account",
)
# Operations that only an organization's delegated administrator can answer, with the error codes
# they return to any other account, which mean "this account is not the administrator" whatever the
# message says. Classified from the operation and code rather than the prose, because the prose is
# exactly what broke: GuardDuty says a delegated administrator "has not been enabled", which the
# "not enabled" phrase above does not contain, so eight organization-configuration checks were
# skipped as ``unexpected``, reading as a defect in this package when they were the ordinary
# consequence of a gap the same run reported as SRA-GUARDDUTY-13. The heuristic above
# stays for the operations not listed here.
#
# One consequence, accepted: GuardDuty answers a malformed detector id with the same code, so a bad
# id passed to this operation reads as not_enabled too. The assessment only ever passes the id
# ListDetectors just returned, and the heuristic above already classifies GuardDuty's other
# detector-id refusals this way.
_ADMINISTRATOR_ONLY_OPERATIONS = MappingProxyType(
    {
        (SERVICE_GUARDDUTY, "describe_organization_configuration"): frozenset(
            {"BadRequestException"}
        ),
    }
)

# Attempts this function makes itself: the call, and one more after clearing an expired credential.
# Throttles are botocore's now, see ``_client_config.build_client_config``, because a custom loop
# wrapping an adaptive one multiplies both budgets and both sleeps, and the adaptive limiter is the
# half a custom loop cannot reproduce: it slows the caller before AWS refuses, which is what an
# organization-wide run needs. What stays here is classification, and the one retry botocore cannot
# make, since a credential it has already resolved will not become valid by being retried.
_MAX_ATTEMPTS = 2


def _is_not_enabled_bad_request(error_code: str, error_message: str) -> bool:
    """Whether a BadRequestException message indicates a service is not enabled.

    GuardDuty (and similar services) return BadRequestException when a resource like a
    detector does not exist for the account. The message wording is the only signal, so
    this stays a heuristic isolated behind a named predicate.

    Args:
        error_code: The AWS error code.
        error_message: The AWS error message.

    Returns:
        True if this looks like a not-enabled BadRequestException.
    """
    return error_code == "BadRequestException" and any(
        phrase in error_message.lower() for phrase in _NOT_ENABLED_MESSAGES
    )


def is_stacksets_not_registered(error_code: str, error_message: str) -> bool:
    """Whether a CloudFormation error says the caller is not a StackSets delegated administrator.

    Args:
        error_code: The AWS error code.
        error_message: The AWS error message, or a message containing it.

    Returns:
        True for the not-registered ValidationError only.
    """
    return (
        error_code == _STACKSETS_NOT_REGISTERED_CODE
        and _STACKSETS_NOT_REGISTERED_PHRASE in error_message.lower()
    )


def _is_administrator_only_refusal(service: str, operation: str, error_code: str) -> bool:
    """Whether an error is an administrator-only operation refusing a non-administrator.

    Args:
        service: The boto3 service name.
        operation: The boto3 method name.
        error_code: The AWS error code.

    Returns:
        True when ``operation`` is one only the delegated administrator can answer and
        ``error_code`` is how it refuses everyone else. Decided without the message.
    """
    return error_code in _ADMINISTRATOR_ONLY_OPERATIONS.get((service, operation), frozenset())


def _classify_error(
    error_code: str,
    error_message: str,
    service: str = "",
    operation: str = "",
    http_status: int = 0,
) -> ErrorType:
    """Classify an AWS error code/message into an actionable ErrorType.

    Args:
        error_code: The AWS error code (e.g. 'AccessDeniedException').
        error_message: The AWS error message, used for the BadRequest not-enabled heuristic and
            the StackSets not-registered match.
        service: The boto3 service name, so a refusal can be classified by what was called.
        operation: The boto3 method name, likewise.
        http_status: The response's HTTP status, 0 when unknown.

    Returns:
        The ErrorType the agent reasons about.
    """
    if error_code in ACCESS_DENIED_CODES or error_code in _EXPIRED_CREDS_CODES:
        return ErrorType.ACCESS_DENIED
    if is_stacksets_not_registered(error_code, error_message):
        return ErrorType.ACCESS_DENIED
    if error_code in _NOT_FOUND_CODES:
        return ErrorType.NOT_FOUND
    if _is_administrator_only_refusal(service, operation, error_code):
        return ErrorType.NOT_ENABLED
    if error_code in _NOT_ENABLED_CODES or _is_not_enabled_bad_request(error_code, error_message):
        return ErrorType.NOT_ENABLED
    if error_code in _THROTTLED_CODES or http_status == _THROTTLED_STATUS:
        return ErrorType.THROTTLED
    return ErrorType.UNEXPECTED


def _role_refusal(account_id: str, refusal_is_about_it: bool) -> Tuple[ErrorType, str]:
    """Decide which of the two unreachable-account classifications a refusal earns.

    An account's first refusal and its replays from ``_unassumable`` both arrive as
    ``AssumeRoleRefused``, so they reach this through the same branch and cannot describe the same
    fact differently.

    Args:
        account_id: The account the refusal is about.
        refusal_is_about_it: Whether the target account refused, which is what an
            ``AssumeRoleRefused`` says. False declines the stronger claim regardless of what the
            deployment record says.

    Returns:
        The error type and the sentence to append to the message, empty for the ordinary refusal.
    """
    if refusal_is_about_it and role_is_undeployed(account_id):
        return ErrorType.ROLE_NOT_DEPLOYED, _ROLE_NOT_DEPLOYED
    if refusal_is_about_it and is_management_account(account_id):
        # Still access_denied: whether the role is missing or only does not trust this caller is
        # not something the refusal says, and the advice covers both.
        return ErrorType.ACCESS_DENIED, _MANAGEMENT_ROLE_REFUSED
    return ErrorType.ACCESS_DENIED, ""


def _call_error(
    error_type: ErrorType,
    message: str,
    service: str,
    operation: str,
    code: str = "",
    safe_message: str = "",
) -> ErrorResponse:
    """Build a safe_call error response that names the failed operation.

    Args:
        error_type: The error classification.
        message: The full error message.
        service: AWS service name.
        operation: The operation name.
        code: The AWS error code of a ClientError, the class name of an unexpected exception, or
            "" for any other error.
        safe_message: A caller-safe message built from this package's own text, with the AWS
            error code written with quote_untrusted, or "".

    Returns:
        An ErrorResponse carrying ``operation`` as ``"service.operation"``, and ``code`` and
        ``safe_message`` when given. None of the three carries the ARN/endpoint detail of the
        message.
    """
    result = error_response(error_type, message)
    result["operation"] = f"{service}.{operation}"
    if code:
        result["code"] = code
    if safe_message:
        result["safe_message"] = safe_message
    return result


def safe_call(
    service: str,
    region: str,
    operation: str,
    callable_fn: Callable[[Any], Any],
) -> ToolResponse:
    """Execute a boto3 call safely, returning structured success/error responses.

    This is the core error-handling wrapper used by all tools. It classifies
    AWS errors into actionable categories so the agent can reason about failures.

    safe_call owns the client lifecycle: it calls get_client() on each attempt
    and passes the client to callable_fn. On credential expiry the cache is
    cleared and the next attempt gets a fresh client automatically.

    Throttles are retried by botocore in adaptive mode rather than here, so a throttle that
    reaches this function has already exhausted its attempts and its client-side rate limiting.
    It is reported as ``throttled`` and never as a refusal, because the two need opposite
    responses: one says wait, the other says change a policy.

    Inside an assessment whose deadline has passed (``helpers/call_deadline.py``) no call is made
    and the result is ``deadline_exceeded``. Checked before every attempt, so the client fetch --
    which may itself assume a role -- is refused too.

    Thread-safety: The client cache lock ensures correctness. Credential refresh
    under concurrency may produce redundant STS calls but not incorrect behavior.

    Args:
        service: AWS service name (e.g. 'securityhub').
        region: AWS region name (e.g. 'us-east-1').
        operation: Operation name for error context (e.g. 'describe_hub').
        callable_fn: A callable that receives a boto3 client and performs the
            API call. Example: ``lambda c: c.describe_hub()``

    Returns:
        A success ToolResponse carrying the raw API response, or an error ToolResponse
        with the classified error_type and message. Every error carries the caller-safe
        ``operation`` ("service.operation"); a ClientError error also carries ``code``, and an
        unexpected exception carries its class name as ``code``. These are the structured half
        ``sanitized_error`` rebuilds its message from.
    """
    creds_retried = False

    for attempt in range(_MAX_ATTEMPTS):
        if deadline_passed():
            # Not counted with record_call: nothing was sent, and the counters are meant to
            # reconcile with the customer's CloudTrail, where a refused-here call never appears.
            # The run says it ran out of time through the SKIPs this turns into instead.
            msg = (
                f"{service}.{operation} [{region}]: not called, because the assessment reached its "
                "deadline first"
            )
            logger.info(
                msg,
                extra={
                    "service": service,
                    "operation": operation,
                    "error_type": ErrorType.DEADLINE_EXCEEDED,
                    "attempt": attempt,
                },
            )
            # The message is this package's own text, so it is also the caller-safe one.
            return _call_error(
                ErrorType.DEADLINE_EXCEEDED, msg, service, operation, safe_message=msg
            )
        try:
            client = get_client(service, region)
            result = callable_fn(client)
            if result is None:
                msg = f"{service}.{operation} [{region}]: callable returned None"
                logger.warning(msg, extra={"service": service, "operation": operation})
                record_call(service, error_type=ErrorType.UNEXPECTED)
                return _call_error(ErrorType.UNEXPECTED, msg, service, operation)
            record_call(service)
            return {"status": "success", "data": result}
        except ClientError as exc:
            error_info = exc.response.get("Error", {})
            error_code = error_info.get("Code", "UnknownError")
            error_message = error_info.get("Message", str(exc))

            if error_code in _EXPIRED_CREDS_CODES and not creds_retried:
                logger.warning(
                    "%s.%s token expired/invalid, clearing cache and retrying",
                    service,
                    operation,
                    extra={"service": service, "operation": operation, "attempt": attempt},
                )
                clear_client_cache()
                creds_retried = True
                # Counted apart from the call itself: the next attempt terminates somewhere below
                # and is counted there, so counting here too would report one logical call as two.
                record_credential_refresh()
                continue

            http_status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
            error_type = _classify_error(error_code, error_message, service, operation, http_status)
            administrator_only = _is_administrator_only_refusal(service, operation, error_code)
            if not administrator_only and _is_not_enabled_bad_request(error_code, error_message):
                logger.warning(
                    "Classified BadRequestException as not_enabled via message heuristic: %s",
                    for_log(error_message),
                )

            log_extra = {
                "service": service,
                "operation": operation,
                "error_type": error_type,
                "error_code": error_code,
                "attempt": attempt,
            }
            msg = f"{service}.{operation} [{region}]: [{error_code}] {error_message}"
            # Built from this package's own text only, so it also reaches the caller.
            advice = ""
            if error_type == ErrorType.THROTTLED:
                advice += _RATE_LIMITED
            elif error_code == _NOT_DELEGATED_ADMIN or administrator_only:
                # Checked before the grant clause because OrganizationAccessDeniedException
                # classifies as access_denied too, and the two remediations are mutually exclusive.
                # An administrator-only refusal is the same fact from a service that says it with a
                # different code, so it gets the same remediation.
                advice += _REGISTER_DELEGATION
            elif error_code in ACCESS_DENIED_CODES:
                # A refusal reaches a human as a SKIP reason, where "the customer never enabled
                # this" and "the role we asked them to deploy is missing one action" read alike
                # unless the text says which. The manifest is what answers it; an operation it does
                # not list adds nothing rather than a plausible-looking wrong action.
                #
                # Gated on the code and not on ErrorType.ACCESS_DENIED, which is wider than the
                # permission refusals: _classify_error maps the expired-credential codes to it too,
                # so a token still expired after the one-shot refresh would be answered with a
                # grant to add, which is the wrong fix confidently stated. The AssumeRoleFailed
                # branch below is excluded for the same kind of reason -- there the missing thing
                # is the role, and no policy exists yet to add an action to.
                #
                # And gated again on what AWS says it refused, because the operation reaching this
                # function is not always the call that was denied: assuming the customer role is
                # itself authorized, so an account the role cannot be assumed in fails every
                # operation with an AccessDenied naming sts:AssumeRole. Suggesting the operation's
                # own grant there names a permission on a role the run never reached, on every check
                # in that account. A message naming no action at all still gets the suggestion --
                # that is the plain refusal this was written for.
                grant = required_action_for_method(service, operation)
                refused = _DENIED_ACTION.search(error_message)
                if refused is not None and grant and refused.group(1) != grant:
                    # IAM named an action and it is not the one the manifest expects. Usually the
                    # documented case above -- a role that could not be assumed refuses every
                    # operation naming sts:AssumeRole -- which is why that one is excluded rather
                    # than logged, since an undeployed role would otherwise log once per check in
                    # the account. What is left is either a second action the operation needs, such
                    # as kms:Decrypt behind an encrypted resource, which the caller is told about
                    # below ("AWS refused <action>"), or the manifest being wrong about this
                    # operation, which nothing else catches: IAM accepts a policy naming an action
                    # that does not exist, so a mistyped _IAM_ACTION operation is a grant that is
                    # silently inert, and the CDK's check only rejects an unknown service prefix.
                    # Debug rather than warning because the grant suggestion is withheld, not
                    # wrong, so this is a canary and not an incident.
                    if refused.group(1) != "sts:AssumeRole":
                        logger.debug(
                            "%s.%s was refused %s, but the manifest expects %s",
                            service,
                            operation,
                            refused.group(1),
                            grant,
                            extra={"service": service, "operation": operation},
                        )
                # IAM names the policy type that refused. A refusal a grant to the role does not fix
                # -- any explicit deny, or a policy other than the role's own that allows nothing --
                # gets no grant clause (see _role_grant_fixes).
                policy, explicit_deny = _refusing_policy(error_message)
                policy_clause = _policy_clause(policy, explicit_deny)
                if grant and grant_fixes_refusal(error_message, {grant}):
                    identity = _identity_for(current_target_account())
                    advice += f"; {identity}{GRANT_CLAUSE_MARKER}{grant}"
                elif refused is not None and refused.group(1) == _ASSUME_ROLE_ACTION:
                    # Never the customer role: see _AMBIENT_ASSUME_ROLE. Not remembered against any
                    # account and not reclassified as a missing role, because no assessed account
                    # was asked anything. The ambient clause ends on the credentials, so the
                    # policy clause after it names the action rather than saying "it".
                    advice += _AMBIENT_ASSUME_ROLE
                    policy_clause = _policy_clause(policy, explicit_deny, _ASSUME_ROLE_ACTION)
                elif (
                    refused is not None
                    and refused.group(1) != grant
                    and not action_names_method(refused.group(1), service, operation)
                ):
                    # IAM named an action the operation's name does not, such as kms:Decrypt behind
                    # an encrypted resource, or s3:ListBucket for list_objects_v2. An action named
                    # after the call, such as cloudformation:ListStackInstances, is left out, since
                    # it only repeats the operation. _DENIED_ACTION matches only service:Action, so
                    # the action is passed on and AWS's text around it is not.
                    advice += f"; AWS refused {refused.group(1)}"
                # After the action clauses, so its "it" is the action named just before it, or the
                # operation when none is.
                advice += policy_clause
            msg += advice
            if error_type == ErrorType.UNEXPECTED:
                logger.warning(msg, extra=log_extra)
            else:
                logger.info(msg, extra=log_extra)
            # Read from the post-reclassification value, which the assume-role branch above may
            # have rewritten -- counting the pre-classification one would put a mid-rollout
            # account's refusals in whichever tally the original code happened to fall in.
            record_call(service, error_type=error_type)
            # The code is read from the response, so it is only passed on in AWS's own shape, and
            # quoted, since a code of that shape can still spell a sentence.
            code = error_code if _AWS_ERROR_CODE.fullmatch(error_code) else "UnknownError"
            safe = f"{service}.{operation}: {quote_untrusted(code)}{advice}" if advice else ""
            return _call_error(error_type, msg, service, operation, code=code, safe_message=safe)
        except AssumeRoleFailed as exc:
            # Not unexpected, and deliberately: the evidence layer turns both of the values below
            # into a SKIP naming the reason, whereas unexpected reads as a defect in this package.
            #
            # Which of the two takes the subclass, not the base. ``AssumeRoleFailed`` on its own is
            # not "the role is missing" -- ``credentials`` also raises it for a malformed account id
            # and for a process with no ambient credentials to assume from, both defects on our
            # side, and reported as a missing role either one sends the customer to deploy a
            # template to fix a bug of ours.
            #
            # ``AssumeRoleRefused`` is the only shape that is about the target account. It is raised
            # by the fetch that asked for that account's role, so which account refused is known
            # from the request rather than read back out of AWS's message, and a new raise site
            # cannot opt into the stronger claim by omission.
            error_type, advice = _role_refusal(exc.account_id, isinstance(exc, AssumeRoleRefused))
            record_call(service, error_type=error_type)
            msg = f"{service}.{operation} [{region}]: {exc}{advice}"
            logger.info(
                msg,
                extra={
                    "service": service,
                    "operation": operation,
                    "error_type": error_type,
                    "account_id": exc.account_id,
                    "attempt": attempt,
                },
            )
            # The reason can carry botocore's text, so the caller gets the account and the advice
            # without it, and a failure of ours its reason in this package's own words.
            if isinstance(exc, AssumeRoleNotAttempted):
                tail = f"; the agent could not attempt the assume: {exc.safe_reason}"
            elif advice:
                tail = advice
            elif role_is_deployed(exc.account_id):
                tail = _ROLE_REFUSED
            else:
                tail = _ROLE_REFUSED_OR_MISSING
            # An account id that is not one is input this package rejected, so only the log has it.
            account = exc.account_id if is_account_id(exc.account_id) else "a malformed account id"
            safe = f"{service}.{operation}: cannot assume {SRA_CUSTOMER_ROLE_NAME} in "
            safe += f"{account}{tail}"
            return _call_error(error_type, msg, service, operation, safe_message=safe)
        except Exception as exc:
            msg = f"{service}.{operation}: {type(exc).__name__}: {str(exc)}"
            logger.warning(msg, exc_info=True, extra={"service": service, "operation": operation})
            record_call(service, error_type=ErrorType.UNEXPECTED)
            # The class name tells missing credentials from an unreachable endpoint; str(exc) can
            # carry a credential provider's stderr, so it stays in the log.
            name = type(exc).__name__
            code = name if _AWS_ERROR_CODE.fullmatch(name) else "UnknownError"
            return _call_error(ErrorType.UNEXPECTED, msg, service, operation, code=code)

    # Unreachable in practice: every loop iteration either returns or continues, and the
    # continue count is bounded below max_attempts. Kept as a defensive backstop.
    msg = f"{service}.{operation}: max retry attempts exhausted"  # pragma: no cover
    logger.warning(msg, extra={"service": service, "operation": operation})  # pragma: no cover
    return _call_error(ErrorType.UNEXPECTED, msg, service, operation)  # pragma: no cover


# TODO: Return next_token when truncated so the agent can resume pagination


def paginate_all(
    service: str,
    region: str,
    method: str,
    result_key: str,
    max_items: Optional[int] = 1000,
    **kwargs: Any,
) -> PaginatedResponse:
    """Paginate through all results of a boto3 API call.

    Uses boto3's built-in paginator. The method must support pagination
    (have a paginator defined in the service model). If it does not, the
    error will be caught by safe_call and returned as an error response.

    If a page fetch fails mid-pagination (e.g. throttled on page 3), the
    entire pagination restarts from the beginning on retry. No partial results
    are returned — it either succeeds fully or returns an error.

    Inside an assessment, the deadline is checked after each page, since one ``safe_call`` makes
    every request of the walk. Once it has passed, no further page is requested and the result is
    ``deadline_exceeded``, not the pages read so far: a partial account or member list would grade
    a check on part of the evidence. The last page is checked too, so a walk whose final page
    arrives after the deadline is reported the same way although its list is complete. botocore
    knows from that page's token that no request follows, but the token is configured per
    operation (a key, several keys, or an expression) and read through private attributes, and a
    copy of that logic that got it wrong would let a walk run past the deadline. Discarding one
    complete list late in a run is the cheaper error.

    Args:
        service: AWS service name (e.g. 'organizations').
        region: AWS region name (e.g. 'us-east-1').
        method: The API method name to paginate (e.g. 'list_accounts').
        result_key: The key in the response that contains the list of results.
        max_items: Safety cap on total items returned. Prevents unbounded memory
                   growth and oversized responses for the LLM context window.
                   Callers SHOULD override this based on expected item size —
                   1000 SecurityHub findings (~500B each) is much larger than
                   1000 account IDs (~100B each).
                   Set to None to disable. Defaults to 1000.
        **kwargs: Additional keyword arguments passed to the paginator.

    Returns:
        On success, a paginated response carrying the list data and a truncated flag;
        otherwise a standard error response.
    """

    def _do_paginate(client: Any) -> Dict[str, Any]:
        items: List[Any] = []
        truncated = False
        out_of_time = False
        pages = 0
        paginator = client.get_paginator(method)
        for page in paginator.paginate(**kwargs):
            pages += 1
            if pages > 1:
                # Pages after the first are counted here; safe_call records the first page with
                # the call's outcome, so a walk that fails or refreshes credentials after page one
                # is one request short.
                record_call(service)
            items.extend(page.get(result_key, []))
            if max_items is not None and len(items) >= max_items:
                items = items[:max_items]
                truncated = True
                logger.info(
                    "%s.%s hit max_items cap (%d), truncating",
                    service,
                    method,
                    max_items,
                )
                break
            if deadline_passed():
                # Before the iterator's next step, which requests the next page when this one
                # names one. The last page is checked too: see the docstring.
                out_of_time = True
                break
        logger.debug("%s.%s paginated %d items", service, method, len(items))
        return {"items": items, "truncated": truncated, "pages": pages, "out_of_time": out_of_time}

    result = safe_call(service, region, method, _do_paginate)
    if result["status"] == "success" and result["data"]["out_of_time"]:
        msg = (
            f"{service}.{method} [{region}]: stopped after {result['data']['pages']} page(s), "
            "because the assessment reached its deadline before the next one"
        )
        logger.info(
            msg,
            extra={
                "service": service,
                "operation": method,
                "error_type": ErrorType.DEADLINE_EXCEEDED,
            },
        )
        # The message is this package's own text, so it is also the caller-safe one.
        return _call_error(ErrorType.DEADLINE_EXCEEDED, msg, service, method, safe_message=msg)
    if result["status"] == "success":
        data = result["data"]
        return {
            "status": "success",
            "data": data["items"],
            "truncated": data["truncated"],
        }
    return result
