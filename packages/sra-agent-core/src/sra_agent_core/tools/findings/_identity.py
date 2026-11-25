# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Whose account is this, and what is it called.

NOT exposed as @tool functions. A finding needs an account_id and an account_name, and
neither is something a model should be asked to supply: the id is a fact about the
credentials in use, and the name is a fact about the organization. Both are resolved here
and cached, because an assessment records dozens of findings and must not make dozens of
identical sts:GetCallerIdentity or organizations:ListAccounts calls.

Cache scope is the credential set, not the process. Keying on the process would stamp
findings with the previous account after a role switch mid-session, which is the exact
failure the cache is supposed to make impossible to notice.

The credential set includes which account a call is being routed to, not only which ambient
credentials made it. Inside a ``target_account`` block these lookups answer about that account --
``get_caller_identity`` through an assumed role reports the role's account, which is the point --
so an entry keyed on the ambient credentials alone would file the target's account id under the
caller's key and hand it to the next caller that asked.
"""

import logging
import threading
from typing import Dict, Optional, Tuple

from sra_agent_core.helpers import (
    SERVICE_ORGANIZATIONS,
    SERVICE_STS,
    ErrorResponse,
    paginate_all,
    safe_call,
)
from sra_agent_core.helpers.contracts import ErrorType, error_type_of
from sra_agent_core.helpers.credentials import (
    CredentialGeneration,
    ambient_credential_key,
    ambient_of,
    compose_credential_key,
    current_target_account,
)
from sra_agent_core.helpers.untrusted import for_log

logger = logging.getLogger(__name__)

# Resolved account ids and org account-name maps, both keyed by the access key id of the
# credentials that produced them. Guarded by one lock, which also guards
# _unkeyed_credentials_logged below and the generation tracker beneath them -- four pieces of state,
# one lock, so the invalidation story lives in one place (clear_identity_cache resets them all
# together).
#
# _identity_cache_lock is a leaf. Nothing may be called while it is
# held that can acquire any lock, including this one. It is a plain threading.Lock, not an
# RLock, so re-entering it self-deadlocks the process rather than raising, which is why the
# rule is written down rather than left to be inferred from the current call graph.
#
# Three consequences:
#
# 1. _credential_key() must be called OUTSIDE the with-block, never inside. It looks like a
#    pure local read of the boto3 session, but on failure it calls
#    _note_unkeyed_credentials, which takes this lock. Every function here therefore resolves
#    its key first and only then enters a with-block. Moving that call inward to "tidy up"
#    would deadlock on the first session without credentials.
# 2. _note_unkeyed_credentials releases the lock before it logs. Emitting inside the block
#    would run a logging handler, arbitrary code, in this process, with its own locks,
#    under ours. The lock's job there is to make the flag test-and-set atomic, nothing more.
# 3. safe_call and paginate_all are never called under the lock. Both reach get_client, which
#    has its own lock, and safe_call calls clear_client_cache() on token expiry; taking the
#    client lock while holding this one would establish a second ordering to reason about.
#    This lock is a leaf precisely so there is no ordering to get wrong.
#
# The lock covers each dict access, not the lookup-miss-fetch-store sequence around it. So
# the caches are not check-then-act atomic: N threads that miss together each make the AWS
# call before any of them stores a result, and the process makes N calls instead of one
# before converging.
#
# It cannot produce a wrong answer. Every racing thread reads the same credential key, so
# every one of them resolves the same account id and the same name map, and the stores are
# idempotent writes of equal values, there is no interleaving that leaves a cache holding
# a value from credentials other than the ones its key names, which is the only correctness
# property these caches have to hold. The cost of a race is redundant API calls.
#
# Closing it would mean holding this lock across the AWS call, which point 3 above forbids.
# get_client does hold its lock across construction, but that is local object creation; these
# are retrying network calls. Beyond the ordering, serializing every caller behind one
# in-flight STS call to save a duplicate request is the wrong trade for a tool whose slow path
# is the network.
#
# The race is real, not hypothetical: FastMCP dispatches tool calls concurrently and runs sync
# tools in worker threads (see sra-agent-mcp and write_new_export), so callers genuinely reach
# here at once. The N-then-converged behaviour above is what that produces -- a documented cost
# of a few duplicate calls, not a surprise.
_account_id_cache: Dict[str, str] = {}
_account_names_cache: Dict[str, Dict[str, str]] = {}
_identity_cache_lock = threading.Lock()

# The generation both caches are keyed against, guarded by the lock above, so credentials that
# rotate in a long-lived process drop the entries derived from the previous ones instead of
# orphaning them. Worth sweeping here and not only in the client cache because a name map is one
# entry per account in the organization, which for a large one is the largest thing this package
# caches.
_identity_generation = CredentialGeneration()

# Error types that mean "this credential set will never be able to list the organization":
# a member account lacks the permission, and a standalone account has no organization at
# all. Negative-cached as an empty map so a batch of 40 findings makes one failed call
# rather than 40. Throttling and credential expiry are deliberately absent: those are
# transient, and botocore (throttling) or safe_call (an expired credential) already retried them.
_PERMANENT_ORG_FAILURES = frozenset(
    {
        "access_denied",
        "not_found",
        "not_enabled",
        # Also permanent for the length of a run, and added when the value was: an account whose
        # role the rollout never reached will not acquire one mid-assessment. Unreachable today --
        # nothing calls account_names inside a routing block -- but the cost of the omission is the
        # cost this whole set exists to avoid, one ListAccounts per finding, and it would arrive
        # silently the first time some future caller routes.
        ErrorType.ROLE_NOT_DEPLOYED.value,
    }
)

# Whether the "cache is disabled" notice has already been emitted. Every lookup takes the
# same path, so logging each one would put one line per finding in the log; the condition is
# a property of the session, so it is worth saying exactly once.
_unkeyed_credentials_logged = False


def _note_unkeyed_credentials(reason: str) -> None:
    """Report once that the identity caches are disabled for this session.

    Without a key both caches are bypassed, so an assessment recording 40 findings makes 40
    GetCallerIdentity and ListAccounts calls instead of two. That is correct but slow enough
    to look like the tool hanging, and silently degrading leaves no way to tell the two
    apart, so the reason is stated once at info.

    Takes the identity cache lock, so this must never be called from under it, see the lock
    ordering invariant above. That makes _credential_key(), which calls this on failure, a
    function that cannot be called inside a with-block either.

    Args:
        reason: Why no key could be derived, for the log line.
    """
    global _unkeyed_credentials_logged
    with _identity_cache_lock:
        if _unkeyed_credentials_logged:
            return
        _unkeyed_credentials_logged = True
    # Logged after release, not inside the block: a handler is arbitrary code with its own
    # locks, and the lock here is only making the flag test-and-set atomic.
    logger.info(
        "Cannot key the identity caches (%s); account and organization lookups will repeat "
        "for every finding recorded this session",
        for_log(reason),
    )


def _credential_key() -> str:
    """Identify the current credential set, for use as a cache key.

    The ambient access key id, which costs no API call and changes whenever the session
    assumes a different role, together with the account the call is being routed to. That
    pair is a correct cache key for "which account are we" in a way a process-lifetime
    cache is not.

    Must be called before entering a ``_identity_cache_lock`` block, never inside one: the
    failure path below calls _note_unkeyed_credentials, which takes that lock, and it is not
    reentrant. Callers here all resolve the key first for this reason.

    Returns:
        The key, or "" when no credentials resolve (in which case the caller's AWS call is
        about to fail with a clearer error than anything raised here). Unlike
        ``credentials.credential_key``, an unreadable ambient key disables these caches
        rather than falling back to a sentinel: a client serving the wrong account is a
        performance question, and an account id serving the wrong account is a finding
        attributed to an account nobody assessed. That difference is the whole of what these two
        functions disagree about; the pair itself is composed by ``compose_credential_key`` so
        there is one spelling of it.
    """
    ambient, reason = ambient_credential_key()
    if not ambient:
        _note_unkeyed_credentials(reason)
        return ""
    return compose_credential_key(ambient, current_target_account())


def _drop_rotated_identities(key: str) -> None:
    """Evict the resolved identities derived from ambient credentials that have since rotated.

    Called from each cache's writer immediately after its key is resolved, and OUTSIDE every
    ``_identity_cache_lock`` block, per the ordering invariant at the top of this module: this takes
    that lock, and it is not reentrant. Nothing is called while it is held but ``moved`` and
    ``ambient_of``, both of which are pure and take no lock of their own; the log is emitted after
    release, for the reason consequence 2 gives.

    Args:
        key: The composed credential key this call will read and store under, or "" when the ambient
            credentials could not be read. Nothing is swept for an empty key: these caches are
            disabled entirely without one, so there is neither anything to store under it nor any
            evidence that the credentials moved.
    """
    dropped = 0
    ambient = ambient_of(key) if key else ""
    with _identity_cache_lock:
        if _identity_generation.moved(ambient):
            for cache in (_account_id_cache, _account_names_cache):
                for stale in [entry for entry in cache if ambient_of(entry) != ambient]:
                    del cache[stale]
                    dropped += 1
    if dropped:
        logger.debug(
            "Ambient credentials rotated; dropped %d identity cache entr(ies) resolved from the "
            "previous credentials",
            dropped,
        )


def caller_account_id(region: str) -> Tuple[str, Optional[ErrorResponse]]:
    """Resolve the AWS account id the current credentials belong to.

    Args:
        region: Region to make the sts:GetCallerIdentity call in.

    Returns:
        A ``(account_id, error)`` pair; exactly one is meaningful. The error is the
        classified ErrorResponse from safe_call, so a caller can propagate it unchanged.
    """
    # Keyed outside the lock and the hit returned outside it, both required: _credential_key
    # can take the lock, and safe_call below reaches the client cache's lock. See the lock
    # ordering invariant at the top of the module.
    key = _credential_key()
    _drop_rotated_identities(key)
    if key:
        with _identity_cache_lock:
            cached = _account_id_cache.get(key)
        if cached:
            return cached, None

    response = safe_call(
        SERVICE_STS,
        region,
        "get_caller_identity",
        lambda client: client.get_caller_identity(),
    )
    if response["status"] == "error":
        return "", response

    account_id = str(response["data"].get("Account", ""))
    if not account_id:
        # A GetCallerIdentity success with no Account cannot happen against real STS, but a
        # stubbed or proxied endpoint can produce it. Reported rather than cached, so a
        # finding is never stamped with an empty account id.
        return "", {
            "status": "error",
            "error_type": "unexpected",
            "message": "sts:GetCallerIdentity returned no Account field",
        }

    if key:
        with _identity_cache_lock:
            _account_id_cache[key] = account_id
    return account_id, None


def account_names(region: str) -> Dict[str, str]:
    """Map account id to display name for every account in the organization.

    Best-effort by design: a finding must still be recordable from a member account that
    cannot call organizations:ListAccounts, so a failure here returns an empty map and the
    caller falls back to the account id rather than the whole record failing.

    Calls paginate_all directly rather than the list_organization_accounts @tool, because
    @tool returns a DecoratedFunctionTool wrapper and this module must not depend on the
    shape of a third-party decorator's object.

    Args:
        region: Region to make the organizations:ListAccounts call in.

    Returns:
        ``{account_id: name}``, empty when the organization cannot be listed.
    """
    # Keyed outside the lock, for the reason given in caller_account_id: _credential_key can
    # take it, and paginate_all below reaches the client cache's lock. Returning from inside
    # the block is fine, a dict read calls nothing.
    key = _credential_key()
    _drop_rotated_identities(key)
    if key:
        with _identity_cache_lock:
            if key in _account_names_cache:
                return _account_names_cache[key]

    response = paginate_all(
        SERVICE_ORGANIZATIONS,
        region,
        "list_accounts",
        "Accounts",
    )
    if response["status"] == "error":
        classification = error_type_of(response)
        logger.info(
            "Cannot list organization accounts (%s); findings will carry account ids as "
            "names. %s",
            classification,
            for_log(response["message"]),
        )
        if key and classification in _PERMANENT_ORG_FAILURES:
            with _identity_cache_lock:
                _account_names_cache[key] = {}
        return {}

    names = {
        str(account["Id"]): str(account.get("Name") or account["Id"])
        for account in response["data"]
        if account.get("Id")
    }
    if key:
        with _identity_cache_lock:
            _account_names_cache[key] = names
    return names


def resolve_account_name(account_id: str, names: Dict[str, str]) -> str:
    """Pick the display name for one account, never returning an empty string.

    Args:
        account_id: The account the finding is about.
        names: The map from account_names(), possibly empty.

    Returns:
        The organization's name for the account, or the account id itself. Never "": an
        empty account_name in an exported finding is one of the holes this tool exists to
        close, so the id is used as its own label when nothing better is available.
    """
    return names.get(account_id) or account_id


def clear_identity_cache() -> None:
    """Forget the resolved account id and organization account names.

    Exists for the same reason clear_client_cache does: tests need a clean slate, and a
    caller that has deliberately rotated credentials can force re-resolution rather than
    waiting for the key to change.

    Every piece of guarded state is reset in one critical section, which is why they share a
    lock: a caller must never observe the caches emptied but the notice still suppressed.
    Nothing is called from inside the block, per the lock ordering invariant -- the two resets
    below touch a bool and a string.
    """
    global _unkeyed_credentials_logged
    with _identity_cache_lock:
        _account_id_cache.clear()
        _account_names_cache.clear()
        # Reset with the caches: the notice describes the state of the caches, so after they
        # are dropped a session that is still unkeyable should say so again.
        _unkeyed_credentials_logged = False
        # Likewise, so the tracker does not claim to have swept for a generation the caches no
        # longer hold.
        _identity_generation.reset()
