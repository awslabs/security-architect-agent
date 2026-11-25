# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Whose credentials a call is made with, and how a call reaches another account.

NOT exposed as @tool functions. Two questions live here, and they share a module because the
answer to the second changes the answer to the first.

**Which credential set is in play.** ``credential_key`` names it: the ambient access key id
together with the account the call is being routed to. Every cache whose contents are
account-specific has to be keyed on that pair, and the reason is the failure this module was
written after. A boto3 client cached under ``(service, region)`` alone outlives the credentials
that built it, so a session whose credentials change mid-flight goes on reading the previous
account and reports its answers as the current one's -- silently, because a client that works is
indistinguishable from a client that works on the right account. ``findings._identity`` had
already keyed its caches on the credential set for exactly this reason, and said so in its module
docstring; ``helpers.client`` had not.

**How a call reaches another account.** ``target_account`` marks a block of code as being about
one account, and ``session_for`` produces credentials for it by assuming
``SraAgentCustomerRole`` there. No tool signature changes: a tool asks ``get_client`` for a client
as it always has, and gets one belonging to whichever account the surrounding ``target_account``
block named. Threading an account id through all ninety-odd ``@tool`` functions instead would put
the routing decision where a model could make it, which is the one place it must not be -- a
model that can choose the account can attribute one account's findings to another.

Nothing is assumed eagerly. ``session_for`` builds ``DeferredRefreshableCredentials``, so no STS
call happens until a client built from that session signs a request, and a session built for an
account the run then skips costs nothing. Refresh past the one-hour ceiling is botocore's rather
than ours: an assessment of a large organization outlives a single AssumeRole response, and a
hand-rolled expiry check is the kind of code that works until the run that matters.

Every cache here is keyed, and the ambient credentials are one dimension of every key -- including
the assumed sessions', which are derived from them. Keying an assumed session on the target account
alone would reproduce the original defect one layer down: the client cache would correctly miss
when the ambient credentials changed, and then be handed back a session still signing with the
previous identity's derived credentials.

Being keyed on the credentials is what makes rotation *correct*, and ``CredentialGeneration`` is
what makes it *bounded*: the entries under a key that has rotated away are unreachable rather than
wrong, so a process that outlives several refreshes would otherwise accumulate one orphaned
generation per refresh. Every cache keyed this way sweeps -- the sessions here, the clients in
``helpers.client``, the resolved identities in ``findings._identity``.

An AssumeRole that AWS refuses is not raised at the caller. It surfaces inside the signing path,
which is inside ``safe_call``, but typed at the point it is made: the deferred fetch that calls
sts:AssumeRole for this module's own role ARN raises ``AssumeRoleRefused`` for a refusal, and
``AssumeRoleNotAttempted`` when the ambient credentials it would have signed with could not be
resolved. Which account a refusal is about is therefore known from the request, not recovered from
AWS's message text. ``safe_call`` classifies both without a pass, so there is one story: a check
whose evidence could not be read is never a pass, however the reading failed.
"""

import logging
import os
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Dict, Iterator, Optional, Tuple

import boto3
import botocore.session
from botocore.credentials import AssumeRoleCredentialFetcher, DeferredRefreshableCredentials
from botocore.exceptions import ClientError

from sra_agent_core.helpers._client_config import build_client_config
from sra_agent_core.helpers.aws_ids import is_account_id

logger = logging.getLogger(__name__)

# The role customers deploy for cross-account read access. Must match the RoleName in the
# templates under templates/: this package has no build-time relationship with them, so the name
# is duplicated and this comment is the link between them.
SRA_CUSTOMER_ROLE_NAME = "SraAgentCustomerRole"

# Override for the ExternalId, and the reason it exists. The customer role's trust policy requires
# "sra-agent-<its own account id>", built from AWS::AccountId, so the derived default below matches
# every deployment of the shipped templates without configuration. The override is for a role
# deployed some other way with a fixed ExternalId of its own, which makes the role unassumable
# without an override. It applies to every account, so setting it against the shipped templates
# breaks all of them.
EXTERNAL_ID_ENV = "SRA_AGENT_EXTERNAL_ID"

# The derived default, which the templates' trust policy requires. Must match the sts:ExternalId
# condition in the templates under templates/, linked by this comment for the same reason as the
# role name above.
_EXTERNAL_ID_PREFIX = "sra-agent"

# What the assumed session is called in the target account's CloudTrail. Fixed rather than
# per-run: the point of a session name here is that a customer auditing their own trail can tell
# this agent's reads from everything else, which a name carrying a timestamp would defeat.
ROLE_SESSION_NAME = "sra-agent-assessment"

# The account this block of code is about, or "" for the ambient credentials. A ContextVar rather
# than a module global so a worker thread reads what it was handed rather than whatever the last
# thread set: ``contextvars.copy_context().run(...)`` carries the value across the boundary, and a
# global would let one account's fan-out task read another account's target mid-run.
_target_account: ContextVar[str] = ContextVar("sra_target_account", default="")

# Assumed sessions by (ambient credential key, account id). Not on (account, region): the session's
# credentials are global, so one entry per account means one AssumeRole per account per run rather
# than one per account per region, which at twenty regions is the difference between a handful of
# STS calls and hundreds. The ambient half is there because an assumed session is derived from the
# ambient credentials and, for a static provider, captures them by value; see the module docstring.
# Swept on rotation by ``_session_generation`` below, so a process that outlives several credential
# refreshes does not keep a generation of unreachable sessions per refresh.
_session_cache: Dict[Tuple[str, str], boto3.Session] = {}
_session_cache_lock = threading.Lock()

# Accounts whose customer role could not be assumed, by (ambient credential key, account id), with
# when to stop believing it and why it failed.
#
# An account with no role deployed refuses every call the run makes into it, and refuses each one
# the expensive way: the assessment gathers six or seven reads per service per region, every read
# builds a client, every client resolves credentials, and every resolution is an sts:AssumeRole that
# botocore then retries on its adaptive budget. One account with a missing role therefore costs tens
# of doomed STS calls per region rather than one, and an organization mid-rollout has as many such
# accounts as the deployment has not reached, precisely the state a run over a hundred accounts is
# in on the day an auto-deploying StackSet starts filling them in.
#
# Remembering the refusal makes the second read cheap and every read after it. What the run reports
# does not change: ``session_for`` raises the same ``AssumeRoleFailed`` the first attempt produced,
# ``safe_call`` classifies it as access_denied exactly as it classified the original, and the check
# skips with a reason naming the role. The saving is entirely in what is not sent.
#
# The window is short because the fix is quick and outside this process: someone deploys the role,
# or a StackSet reaches the account, and a customer who has just done that should not have to
# restart a session to be believed. Two minutes is longer than one run's fan-out over one account
# and far shorter than the wait for a human to act on the skip.
#
# Bounded by that window rather than by the number of accounts a process sees, which matters because
# the MCP server outlives any one run. ``remember_unassumable`` sweeps what has expired before it
# inserts, so what is resident is one run's refusals -- capped by ``_plan.MAX_ACCOUNTS_PER_RUN`` --
# and not every account ever refused under every credential generation the process has held.
_UNASSUMABLE_TTL_SECONDS = 120.0
_unassumable: Dict[Tuple[str, str], Tuple[float, str]] = {}
_unassumable_lock = threading.Lock()

# The error codes sts:AssumeRole answers with when it refuses the request itself: the role is
# absent, its trust policy does not admit the caller, the ExternalId is wrong, or an SCP denies the
# assumption. STS says all four as AccessDenied. Anything else from the call (an expired ambient
# token, a disabled regional endpoint, a throttle) is not a verdict on the target account and is
# left to propagate as the ClientError it is, which ``safe_call`` already classifies.
_ASSUME_ROLE_REFUSAL_CODES = frozenset({"AccessDenied"})
# Every environment variable that can change which credentials the chain resolves, and below them
# the two files it reads. Together they are the fingerprint the ambient session is cached against,
# so anything that decides the chain's answer has to be named here.
_CREDENTIAL_ENV_VARS = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_EC2_METADATA_DISABLED",
)

_SHARED_CREDENTIALS_FILE_ENV = "AWS_SHARED_CREDENTIALS_FILE"
_CONFIG_FILE_ENV = "AWS_CONFIG_FILE"
_DEFAULT_SHARED_CREDENTIALS_FILE = "~/.aws/credentials"
_DEFAULT_CONFIG_FILE = "~/.aws/config"

# The ambient session, and the fingerprint of the environment it was resolved from. Cached because
# resolving the credential chain is not free and this is the hottest path in the package:
# ``credential_key`` is read on every ``get_client``, which ``safe_call`` calls on every attempt, so
# a fresh session per call costs one full chain resolution per AWS call -- measured at 5.7ms with
# static keys, and a subprocess spawn or SSO token check per call for a ``credential_process`` or
# SSO profile.
#
# Cached against the fingerprint rather than for the process lifetime, because the key derived from
# this session is precisely what tells every other cache that the credentials have changed. What
# still moves it when it should:
#
# * A refreshable provider -- SSO, IMDS, an assume-role profile -- rotating in place, because
#   ``get_frozen_credentials`` re-checks expiry on every read and is read every time.
# * Anything the environment decides, and any edit to the shared credentials or config file, both of
#   which the fingerprint covers.
# * An explicit ``clear_credential_caches``, which ``safe_call`` reaches on token expiry.
#
# What it does not cover: an instance profile or container role swapped underneath a live process
# without the environment changing, whose previous credentials keep answering until they expire.
# That is not a case this package runs in -- it runs locally against a customer's own credentials --
# and covering it costs the 5.7ms on every call.
_ambient_session: Optional[boto3.Session] = None
_ambient_fingerprint: Tuple[Any, ...] = ()
_ambient_lock = threading.Lock()

# Held across the *resolution* of the ambient credentials, which is a separate matter from holding
# the session that resolves them. botocore memoizes the resolved credentials on the session with a
# plain read-modify-write (``if self._credentials is None: self._credentials = ...load()``) and
# takes no lock, so concurrent first-touch callers all walk the provider chain: several IMDS round
# trips where one was wanted, and whichever finishes last is the one that sticks.
#
# The cost is not only the duplicated walk. A chain that returns None under that concurrency, IMDS
# answering one caller and timing out another, makes a caller's key the unkeyed sentinel while
# another caller's key is the real access key id, so two threads asking for the same client in the
# same account get two different cache entries. Serializing resolution is what makes the key a
# property of the credentials rather than of who asked first.
#
# Not the same lock as ``_ambient_lock``: this one is taken while holding a reference to the session
# that lock publishes, and threading.Lock is not reentrant.
_ambient_credentials_lock = threading.Lock()

# Stands in for the ambient credential key when none can be read. Distinct from "" so an
# unreadable key does not silently collapse into "no target account": it keeps the caches working
# exactly as they did before they were keyed at all, which is the behaviour this module is
# replacing and so cannot be worse than.
_UNKEYED = "-"

# The last chain walk that resolved nothing, as (fingerprint, expiry, reason), and the lock it is
# read under. Its own lock rather than _ambient_lock, which ambient_session takes on the same call.
#
# Botocore caches a credential set it resolved and does not cache the absence of one: a session
# whose chain came back empty re-walks it on every get_credentials. That is the hottest path in the
# package -- credential_key is read on every get_client, cache hits included -- and where the chain
# ends in an unreachable IMDS, each walk pays that endpoint's full timeout. Measured at 2.0s per
# call with the metadata endpoint black-holed, which is what a --network-blocked build sandbox looks
# like, and what turned a seven-minute test run into twenty-six.
#
# Bounded two ways rather than kept, because "no credentials" is a fact with an expiry date. A
# fingerprint change means the environment now names credentials this walk never saw, so the cache
# is dropped at once. The TTL is for the source no fingerprint covers: instance metadata that was
# unreachable and has come back, where nothing observable changes and a cache kept for the life of
# the process would answer unkeyable forever.
_UNKEYABLE_TTL_SECONDS = 2.0
_unkeyable: Optional[Tuple[Tuple[Any, ...], float, str]] = None
_unkeyable_lock = threading.Lock()


class CredentialGeneration:
    """The ambient credential key a cache was last observed to be keyed against.

    Every cache in this package that is keyed on the ambient credentials needs one, because
    rotation makes its old entries *unreachable* rather than wrong. A refreshable provider -- SSO,
    IMDS, Roles Anywhere -- rotates every few hours, the ambient key moves with it, and from that
    moment nothing will ever look up an entry keyed on the previous one again. Nothing evicts them
    either. In a process that exits after one assessment that is a rounding error, which is why the
    caches shipped without this. In a long-lived MCP server re-assessing on a schedule it is one
    orphaned generation per rotation, for the life of the process, each holding a session, or a
    client and its connection pool, or an organization-wide account-name map. The client cache's
    worst case is services x regions x accounts per generation.

    A sweep and not ``clear_credential_caches``: the entries under the *current* key are still
    valid, and an SSO refresh that rotated the ambient key did not invalidate an assumed session
    that may have most of an hour left on it. So the previous generation is dropped and the current
    one kept.

    Keyed on the ambient credential key and not on ``_ambient_fingerprint``, which is the other
    available signal and the wrong one. The fingerprint covers the environment variables and the two
    credential files, so it catches a profile being switched; a refreshable provider rotating in
    place -- which is the case that causes this growth, several times a day -- touches nothing it
    covers, and a fingerprint-triggered sweep would simply never fire. What moves is the frozen
    credentials' access key id, which is what ``ambient_credential_key`` reports.

    Lazy, on the path that writes to the cache, so the cost is a string comparison per call in the
    common case where nothing has rotated and a single scan on the call after one has.

    Forgetting an entry is not always all of the eviction, and what remains is the owning cache's
    business rather than this class's. An assumed session holds no sockets, so dropping it suffices.
    A client owns a urllib3 pool manager, so the client cache closes what it evicts -- otherwise
    the dict stops growing and the file descriptors go on accumulating, which is the same leak one
    level down. Neither disturbs a thread mid-call: closing empties the idle pools, and a connection
    checked out for a request in flight is not in them.

    Not bounded by an LRU instead, which is the other shape this could have taken. The growth is
    generational rather than recency-based, so any bound below one generation evicts live entries
    mid-run, and any bound above it is a number tuned against services x regions x accounts. The
    generation is the thing that actually became worthless, so it is what gets dropped.

    Not thread-safe by itself. Each instance is owned by one cache and guarded by that cache's lock,
    so ``moved`` and the eviction it authorizes are one atomic step -- otherwise two threads both
    see the key move, and the second sweeps a cache the first has already swept while a third is
    refilling it.
    """

    def __init__(self) -> None:
        """Start with no key seen, which is also the state a cleared cache is reset to."""
        self._ambient = ""

    def moved(self, ambient: str) -> bool:
        """Ask whether the ambient credentials have changed since the last call, and latch the new.

        Args:
            ambient: The ambient credential key read just now, or "" if it could not be read.

        Returns:
            True when the caller should evict every entry not keyed on ``ambient``. Always False
            for an empty key: an unreadable ambient key is not evidence that anything rotated -- it
            is the ``_UNKEYED`` sentinel standing in for an unknown -- and treating it as a
            generation of its own would throw the whole cache away every time the credential chain
            hiccuped, and again when it recovered. What that leaves behind is bounded rather than
            unbounded: every unkeyable call composes the same sentinel, so they share one
            generation's worth of entries however many times the chain fails, and the next real key
            that differs from the latched one sweeps them.
        """
        if not ambient or ambient == self._ambient:
            return False
        self._ambient = ambient
        return True

    def reset(self) -> None:
        """Forget the last-seen key, for a cache that was just cleared outright.

        Without this a blanket clear leaves the generation latched, so the next write is a miss on a
        key the tracker still believes it swept for -- harmless on an empty cache, but it makes the
        tracker's state a lie about the cache it describes.
        """
        self._ambient = ""


# The generation ``_session_cache`` is keyed against, guarded by ``_session_cache_lock``. Declared
# here rather than beside the cache because the class it needs is defined above.
_session_generation = CredentialGeneration()


class AssumeRoleFailed(Exception):
    """Raised when credentials for another account cannot be obtained.

    Raised either while the session is built or from its deferred fetch, which runs inside the
    signing path of the first request and so inside ``safe_call``. The failures divide in two, and
    the division matters enough to be two subclasses rather than a field: ``AssumeRoleNotAttempted``
    for the failures that are ours, ``AssumeRoleRefused`` for the one that is the target account's.

    Raise a subclass, never this. It stays as the common base so that ``except AssumeRoleFailed``
    keeps catching everything -- the distinction matters to exactly one caller, and every other one
    should go on treating the two alike.

    Both are reported with the account named, because a failure that does not say which account it
    was about is not actionable in a run that touches dozens.
    """

    def __init__(self, account_id: str, reason: str) -> None:
        """Build the error.

        Args:
            account_id: The account the session was for.
            reason: Why it could not be built.
        """
        super().__init__(f"cannot assume {SRA_CUSTOMER_ROLE_NAME} in {account_id}: {reason}")
        self.account_id = account_id
        self.reason = reason


class AssumeRoleNotAttempted(AssumeRoleFailed):
    """The session could not be built for a reason of ours, so no AssumeRole was ever made.

    An account id that is not one (a routing bug here) and a process with no ambient credentials to
    assume *from* (a misconfigured deployment). Neither says anything about the account named, which
    is the whole reason this is a separate type.

    ``safe_call`` reclassifies a refusal as ``role_not_deployed`` when the deployment record says
    the role is absent, and it must never do that for one of these: a malformed account id is absent
    from any real deployment map by construction, so keyed on the map alone it would read as a
    missing role and send the customer to deploy a template into an account that does not exist.

    This was a keyword-only ``refused_by_target=False`` default, which worked but left the invariant
    "the flag means a remembered refusal" as prose a new raise site could quietly get wrong.
    """

    def __init__(self, account_id: str, reason: str, safe_reason: str) -> None:
        """Build the error.

        Args:
            account_id: The account the session was for.
            reason: Why it could not be built, which can carry botocore's text.
            safe_reason: The same reason in this package's own words, which ``safe_call`` sends to
                the caller in place of ``reason``. Never an exception's text: name its type with
                ``_ambient_unresolved`` instead.
        """
        super().__init__(account_id, reason)
        self.safe_reason = safe_reason


def _ambient_unresolved(account_id: str, exc: Exception) -> AssumeRoleNotAttempted:
    """Build the error for ambient credentials that raised while being resolved.

    Args:
        account_id: The account the session was for.
        exc: What botocore or a credential provider raised. Its text can carry the provider's
            stderr, so only ``reason`` holds it; ``safe_reason`` names its type.

    Returns:
        The error to raise from ``exc``.
    """
    name = type(exc).__name__
    return AssumeRoleNotAttempted(
        account_id,
        f"cannot resolve ambient credentials: {exc}",
        f"cannot resolve ambient credentials ({name if name.isidentifier() else 'UnknownError'})",
    )


class AssumeRoleRefused(AssumeRoleFailed):
    """The target account refused the AssumeRole for its customer role.

    Raised from two places, both about the target account and nothing else. The deferred fetch in
    ``_assumed_session`` raises it when sts:AssumeRole for ``role_arn_for(account_id)`` comes back
    AccessDenied, which is the first refusal. ``session_for`` raises it when ``_unassumable`` still
    holds that refusal, which replays it without spending the call again. So it is the one shape of
    this exception the deployment record is allowed to answer for.

    What makes it about the target account is the request, not the response: the fetch that raises
    it only ever asks for this account's role, and it resolves the ambient credentials it signs with
    before asking, so a refusal of the ambient credentials' own assume-role chain surfaces as
    ``AssumeRoleNotAttempted`` instead and is never charged here.
    """


def external_id_for(account_id: str) -> str:
    """Give the ExternalId to present when assuming the customer role in an account.

    Args:
        account_id: The account being assumed into.

    Returns:
        The value of ``SRA_AGENT_EXTERNAL_ID`` when it is set to something non-blank, otherwise
        the derived ``sra-agent-<account_id>``. The override wins for every account rather than
        per account: a role deployed with a fixed ExternalId uses the same one everywhere, and an
        override that applied to one account would be an override that silently did nothing for
        the rest.
    """
    override = os.environ.get(EXTERNAL_ID_ENV, "").strip()
    return override or f"{_EXTERNAL_ID_PREFIX}-{account_id}"


def role_arn_for(account_id: str) -> str:
    """Give the ARN of the customer role in one account.

    Args:
        account_id: The account being assumed into.

    Returns:
        The role ARN. The partition is left as ``aws``, matching the role's own CloudFormation
        output; a China or GovCloud deployment is not something this package has been run in, and
        guessing the partition from the account id is not possible.
    """
    return f"arn:aws:iam::{account_id}:role/{SRA_CUSTOMER_ROLE_NAME}"


def current_target_account() -> str:
    """Read the account the surrounding code is about.

    Returns:
        The account id set by an enclosing ``target_account`` block, or "" when the ambient
        credentials are what should be used.
    """
    return _target_account.get()


@contextmanager
def target_account(account_id: str) -> Iterator[None]:
    """Route every AWS call made inside this block to one account.

    Args:
        account_id: The account to route to. "" routes nowhere, meaning the ambient credentials,
            which is what makes ``with target_account(target.route)`` safe to write
            unconditionally: the caller's own pass, and the pass that reads an evidence-gated
            service, both carry an empty route rather than being a special case at the call site.

    Yields:
        None. The previous target is restored on the way out, including on an exception, so a
        failure inside one account's pass cannot leak that account into the next one's.
    """
    token = _target_account.set(account_id or "")
    try:
        yield
    finally:
        _target_account.reset(token)


def _file_stamp(path: str) -> Tuple[int, int]:
    """Summarize one credential file as something a fingerprint can compare.

    Args:
        path: The file, possibly containing a ``~``.

    Returns:
        Its ``(mtime_ns, size)`` pair, or zeroes when there is no such file. A missing file and an
        empty one compare equal, which is correct here: neither contributes a credential.
    """
    try:
        info = os.stat(os.path.expanduser(path))
    except OSError:
        # Absent, unreadable, or a path the process may not stat. All three mean "this file
        # contributes nothing", and all three stay stable across calls, which is all a fingerprint
        # needs of them.
        return (0, 0)
    return (info.st_mtime_ns, info.st_size)


def _credential_fingerprint() -> Tuple[Any, ...]:
    """Summarize everything that decides which credentials the chain resolves.

    Cheap on purpose: reading a dozen environment variables and stat-ing two files costs a few
    microseconds against the milliseconds a chain resolution costs, which is the whole reason the
    ambient session is cached at all.

    Returns:
        An opaque tuple. Equal fingerprints mean the chain would resolve the same way, so the
        cached session may be reused; unequal ones mean it may not.
    """
    values: Tuple[Any, ...] = tuple(os.environ.get(name, "") for name in _CREDENTIAL_ENV_VARS)
    credentials_file = os.environ.get(_SHARED_CREDENTIALS_FILE_ENV) or (
        _DEFAULT_SHARED_CREDENTIALS_FILE
    )
    config_file = os.environ.get(_CONFIG_FILE_ENV) or _DEFAULT_CONFIG_FILE
    return values + (_file_stamp(credentials_file), _file_stamp(config_file))


def ambient_session() -> boto3.Session:
    """Get the session the ambient credentials resolve through.

    Shared rather than built per call, and shared with ``_assumed_session`` too, so the source
    credentials every assumed session derives from are resolved once. See the cache's own comment
    for what invalidates it and what does not.

    Returns:
        The session. Its credentials may not have been resolved yet: construction is cheap and the
        chain is walked on the first ``get_credentials``.
    """
    global _ambient_session, _ambient_fingerprint

    fingerprint = _credential_fingerprint()
    with _ambient_lock:
        if _ambient_session is None or _ambient_fingerprint != fingerprint:
            _ambient_session = boto3.Session()
            _ambient_fingerprint = fingerprint
        return _ambient_session


def resolved_ambient_credentials() -> Any:
    """Resolve the ambient credentials once for the whole process, not once per thread.

    Every caller that needs the ambient credentials goes through here rather than calling
    ``get_credentials`` on the session itself. See ``_ambient_credentials_lock`` for why that
    matters: botocore's memoization of the resolved chain is not thread-safe, and an assessment
    fans out across accounts precisely at the moment nothing has resolved yet.

    A ``None`` result is deliberately not remembered. It means the chain came up empty, and the case
    worth keeping cheap is the one where credentials appear, a role assumed in another terminal, a
    profile exported mid-session, which a remembered ``None`` would hide until the process
    restarted. Resolution that succeeds is remembered by botocore, and a refreshable provider keeps
    reporting its current key through it, so success costs one walk and rotation still moves the
    key.

    Returns:
        The botocore credentials, or None when the chain resolves to nothing.
    """
    # Read outside the lock: ambient_session takes _ambient_lock itself.
    session = ambient_session()
    with _ambient_credentials_lock:
        return session.get_credentials()


def ambient_credential_key() -> Tuple[str, str]:
    """Identify the ambient credential set, without making an API call.

    The access key id of the frozen credentials, which changes whenever the session resolves a
    different role. Freezing is what makes this a correct key rather than merely a cheap one: for a
    refreshable provider it re-checks expiry and reports the current key, so credentials that rotate
    under a cached session still move every key derived from them.

    Reads the ambient session even inside a ``target_account`` block: the assumed session is
    derived from these credentials, so they are the thing a cache entry's validity depends on.
    The target is added separately by ``credential_key``.

    Not the role ARN, which is the tempting alternative because it is stable across the rotation an
    SSO or Roles Anywhere session does every few hours, and so would leave the caches intact where
    this key moves them. It cannot be this function: an ARN is not derivable from frozen
    credentials, it takes an sts:GetCallerIdentity, and this is read on every ``get_client``, which
    ``safe_call`` calls on every attempt -- a round trip on the hottest path in the package. And
    keying on something that survives rotation means a cache hit can hand back a client bound to
    credentials that have since rotated, so it would need a validity check to be correct, which is
    either that same API call or a re-read of the frozen credentials' expiry -- which is this key
    again.

    What rotation costs is therefore accepted, and bounded: the ambient session itself is not
    rebuilt, since it is one slot keyed on the environment fingerprint and a refreshable provider
    rotating in place does not move that. What is discarded is assumed sessions that may still have
    most of an hour left, lazily rather than all at once, and at most ``MAX_ACCOUNTS_PER_RUN`` of
    them. The orphaned entries they leave behind are what ``CredentialGeneration`` sweeps.

    Returns:
        A ``(key, reason)`` pair; exactly one is non-empty. The reason is for a caller that wants
        to report an unkeyable session once rather than per call.
    """
    fingerprint = _credential_fingerprint()
    cached = _cached_unkeyable(fingerprint)
    if cached is not None:
        return "", cached
    try:
        credentials = resolved_ambient_credentials()
        if credentials is None:
            return "", _remember_unkeyable(fingerprint, "no credentials resolved")
        key = str(credentials.get_frozen_credentials().access_key)
    except Exception as exc:  # botocore raises several unrelated types here
        # Never fatal: an unkeyable credential set costs the caches and nothing else, and the AWS
        # call that follows reports the real problem in AWS's own wording.
        logger.debug("Cannot read credentials for a cache key: %s", exc)
        return "", _remember_unkeyable(fingerprint, str(exc) or type(exc).__name__)
    _forget_unkeyable()
    return key, ""


def _cached_unkeyable(fingerprint: Tuple[Any, ...]) -> Optional[str]:
    """Read the remembered reason this environment resolves no credentials, if it still holds.

    Args:
        fingerprint: The current credential environment fingerprint.

    Returns:
        The reason, or None when nothing is remembered, the remembered walk was of a different
        environment, or its window has passed -- in each of which cases the chain is walked again.
    """
    with _unkeyable_lock:
        if _unkeyable is None:
            return None
        remembered, expiry, reason = _unkeyable
        if remembered != fingerprint or time.monotonic() >= expiry:
            return None
        return reason


def _remember_unkeyable(fingerprint: Tuple[Any, ...], reason: str) -> str:
    """Remember that this environment resolved no credentials, and why.

    Args:
        fingerprint: The credential environment fingerprint the walk was of.
        reason: Why no key could be read, as the caller will report it.

    Returns:
        ``reason``, so the caller can return it in the same statement.
    """
    global _unkeyable

    with _unkeyable_lock:
        _unkeyable = (fingerprint, time.monotonic() + _UNKEYABLE_TTL_SECONDS, reason)
    return reason


def _forget_unkeyable() -> None:
    """Drop the remembered absence, because the chain has just resolved something.

    Called on every successful read rather than only after a remembered failure: it is one
    uncontended lock acquisition, and the alternative is a check whose only saving is that
    acquisition.
    """
    global _unkeyable

    with _unkeyable_lock:
        _unkeyable = None


def compose_credential_key(ambient: str, target: str) -> str:
    """Join the two halves of a credential-set identity into one key.

    One spelling of the pair for both caches that need it, because the pair *is* the concept: which
    ambient credentials, and which account they are being routed to. What each caller does when the
    ambient half is unreadable differs -- see ``credential_key`` and
    ``_identity._credential_key`` -- and that decision stays with the caller; only the composition
    is shared.

    Args:
        ambient: The ambient credential key, from ``ambient_credential_key``.
        target: The account being routed to, or "" for none.

    Returns:
        The composed key.
    """
    return f"{ambient}|{target}"


def ambient_of(key: str) -> str:
    """Read the ambient half back out of a composed credential key.

    The one place that knows the composition can be taken apart, so a cache sweeping its own keys
    does not have to know the format. Exact rather than a heuristic: neither half can contain the
    separator, one being an access key id and the other an account id or "".

    Args:
        key: A key from ``credential_key`` or ``compose_credential_key``.

    Returns:
        The ambient credential key it was composed with, or "" when it was composed without a
        readable one. The sentinel maps back to "" so that a cache sweep reads an unkeyable entry
        the way ``ambient_credential_key`` reported it -- as no evidence about which credentials
        were in play, rather than as a generation of its own.
    """
    ambient = key.split("|", 1)[0]
    return "" if ambient == _UNKEYED else ambient


def credential_key(target: Optional[str] = None) -> str:
    """Identify the credential set a call made right now would use.

    The pair a client cache has to be keyed on: which ambient credentials, and which account they
    are being routed to. Either changing produces a different client, and conflating either is a
    client answering for an account other than the one it is asked about.

    Args:
        target: The account being routed to, or None to read the enclosing ``target_account``
            block. Named explicitly by a caller that was handed an account id directly, so that the
            key describes the client it is about to build rather than the block it happens to be
            inside; "" is a target like any other and means the ambient credentials.

    Returns:
        An opaque key, never "". An unreadable ambient key degrades to a sentinel rather than
        disabling the cache, because caching under a sentinel is exactly what the cache did
        before it was keyed at all.
    """
    ambient, _ = ambient_credential_key()
    resolved = current_target_account() if target is None else target
    return compose_credential_key(ambient or _UNKEYED, resolved)


def _assumed_session(account_id: str, region: str) -> boto3.Session:
    """Build a session whose credentials come from assuming the customer role in an account.

    Args:
        account_id: The account to assume into.
        region: The region to make the AssumeRole call in. A hint only, and not part of the
            session's identity: the credentials it yields work in every region, so this decides
            which STS endpoint is used and nothing else.

    Returns:
        A session that has made no STS call yet.

    Raises:
        AssumeRoleFailed: When there are no ambient credentials to assume from, or the chain
            raises while resolving them.
    """
    # botocore's own session, not boto3's, and two private attributes. There is no public way to
    # hand a botocore session pre-built refreshable credentials, and the alternative -- calling
    # sts:AssumeRole directly and building a session from the three returned strings -- yields
    # credentials that expire in an hour with nothing to refresh them. An assessment of a large
    # organization runs longer than that, so the failure would be a run that dies partway with
    # ExpiredToken, having already written some accounts' findings and not others'. If a future
    # botocore removes these attributes, the fix is a custom CredentialProvider registered on the
    # session, not a return to static keys.
    try:
        ambient = ambient_session()
        # Through the shared resolver, so the accounts a fan-out assumes into at once walk the
        # provider chain once between them rather than once each.
        source = resolved_ambient_credentials()
    except Exception as exc:  # botocore raises several unrelated types here
        # Wrapped rather than left to escape, so the one story this module promises holds. A lazy
        # chain resolves inside this call and can raise rather than return None: an expired SSO
        # token, a credential_process helper that exits non-zero, a profile with source_profile and
        # role_arn naming something that is not there. Unwrapped, it leaves get_client as whatever
        # botocore raised, which safe_call has no handler for, and the check is reported broken
        # rather than as a SKIP naming a credential problem the customer can fix.
        # ``ambient_credential_key`` already swallows this same failure a few frames up, so letting
        # it escape here made one cause report two ways depending on which frame reached it first.
        raise _ambient_unresolved(account_id, exc) from exc
    if source is None:
        reason = "no ambient credentials resolved to assume from"
        raise AssumeRoleNotAttempted(account_id, reason, reason)

    def _create_sts_client(service_name: str, **kwargs: Any) -> Any:
        """Create the client the fetcher calls AssumeRole with, pinned to a region.

        Args:
            service_name: Always "sts", supplied by the fetcher.
            **kwargs: The credentials and config the fetcher chose.

        Returns:
            The client.
        """
        # Defaulted rather than forced, so a fetcher that ever starts passing its own region wins.
        # Set at all because a botocore session with no region configured raises NoRegionError
        # here, and losing every account to an unset AWS_REGION would be a poor trade for one
        # fewer argument.
        kwargs.setdefault("region_name", region)
        # The same config every other client in this package gets, for the same two reasons and one
        # more. Without it this client took botocore's defaults, which meant 60 second timeouts
        # against the 10 and 30 used everywhere else: a hung AssumeRole blocked for a minute, once
        # per account, on the call every member account's assessment begins with. Adaptive retries
        # matter here too, since a hundred-account run makes a hundred of these against one STS
        # quota. Defaulted for the same reason the region is: botocore's own
        # AssumeRoleWithWebIdentityCredentialFetcher passes ``Config(signature_version=UNSIGNED)``,
        # so a fetcher that supplies its own config has to keep winning. Ours passes only the frozen
        # credentials, so today this default always applies.
        kwargs.setdefault("config", build_client_config())
        return ambient._session.create_client(service_name, **kwargs)

    resolved = _ResolvedSource(source)
    fetcher = AssumeRoleCredentialFetcher(
        client_creator=_create_sts_client,
        source_credentials=resolved,
        role_arn=role_arn_for(account_id),
        extra_args={
            "RoleSessionName": ROLE_SESSION_NAME,
            "ExternalId": external_id_for(account_id),
        },
    )
    session = botocore.session.Session()
    session._credentials = DeferredRefreshableCredentials(
        method="assume-role", refresh_using=_typed_fetch(account_id, resolved, fetcher)
    )
    return boto3.Session(botocore_session=session)


class _ResolvedSource:
    """The ambient credentials, resolved before the fetcher is allowed to read them.

    The fetcher reads its source through ``get_frozen_credentials``, and on a refreshable ambient
    provider that read can itself be an AssumeRole, the ambient profile's own. Resolving it here
    first, in ``_typed_fetch``, and handing the fetcher only the result means the one request the
    fetcher can make is the one for the customer role, so every refusal it raises is about the
    target account.

    Resolved on every fetch rather than once, so an assumed session built before the ambient
    credentials refreshed signs its next AssumeRole with the refreshed ones. Only read under
    botocore's refresh lock, which serializes the fetches of one set of credentials.
    """

    def __init__(self, source: Any) -> None:
        """Hold the ambient credentials object.

        Args:
            source: The ambient credentials, as ``resolved_ambient_credentials`` returned them.
        """
        self.source = source
        self._frozen: Any = None

    def resolve(self) -> None:
        """Read the ambient credentials now, refreshing them if they are due.

        Raises:
            Exception: Whatever the ambient provider raises; botocore raises several unrelated
                types here, and ``_typed_fetch`` types all of them.
        """
        self._frozen = self.source.get_frozen_credentials()

    def get_frozen_credentials(self) -> Any:
        """Return what the last ``resolve`` read, without calling anything.

        Returns:
            The ``ReadOnlyCredentials`` the ambient provider last returned.
        """
        return self._frozen


def _typed_fetch(
    account_id: str, resolved: _ResolvedSource, fetcher: AssumeRoleCredentialFetcher
) -> Any:
    """Wrap the deferred AssumeRole so its failures say whose they are.

    The fetch does two things that can fail, and they are about different accounts. Resolving the
    ambient credentials can itself be an AssumeRole, when the ambient profile is an assume-role
    profile, and a refusal there is about the ambient identity. The AssumeRole the fetcher then
    makes is for ``role_arn_for(account_id)`` and nothing else, so a refusal there is about
    ``account_id``. Both reach botocore as the same ClientError, and the only thing that told them
    apart used to be a regex over AWS's message. Here the split is made by which step raised.

    Args:
        account_id: The account whose customer role is being assumed.
        resolved: The ambient credentials the fetcher signs with.
        fetcher: The botocore fetcher that makes the AssumeRole.

    Returns:
        The ``refresh_using`` callable for ``DeferredRefreshableCredentials``.
    """

    def _fetch() -> Dict[str, Any]:
        """Resolve the ambient credentials, then assume the role, typing each failure.

        Returns:
            The credential mapping botocore's refreshable credentials expect.

        Raises:
            AssumeRoleNotAttempted: When the ambient credentials could not be resolved, so the
                role's AssumeRole was never sent.
            AssumeRoleRefused: When sts:AssumeRole refused this account's role. Remembered first,
                so the account's remaining reads replay the refusal rather than repeat it.
        """
        try:
            resolved.resolve()
        except Exception as exc:  # botocore raises several unrelated types here
            raise _ambient_unresolved(account_id, exc) from exc
        try:
            return fetcher.fetch_credentials()
        except ClientError as exc:
            error = exc.response.get("Error", {})
            if error.get("Code") not in _ASSUME_ROLE_REFUSAL_CODES:
                raise
            reason = error.get("Message") or str(exc)
            remember_unassumable(account_id, reason)
            raise AssumeRoleRefused(account_id, reason) from exc

    return _fetch


def _drop_rotated_sessions(ambient: str) -> None:
    """Evict the assumed sessions derived from ambient credentials that have since rotated.

    Called on the way into ``session_for``, which is the only writer, so the cache holds the current
    generation plus at most whatever was in it when the previous session was built. See
    ``CredentialGeneration`` for why the entries are unreachable rather than wrong, and why the
    still-valid ones are kept.

    Args:
        ambient: The ambient credential key read just now, or "" if it could not be read.
    """
    dropped = 0
    with _session_cache_lock:
        if _session_generation.moved(ambient):
            for key in [entry for entry in _session_cache if entry[0] != ambient]:
                del _session_cache[key]
                dropped += 1
    # Outside the lock: a logging handler is arbitrary code with locks of its own, and this one is
    # taken by every assumed session in the run.
    if dropped:
        logger.debug(
            "Ambient credentials rotated; dropped %d assumed session(s) derived from the previous "
            "credentials",
            dropped,
        )


def remember_unassumable(account_id: str, reason: str) -> None:
    """Record that this account's customer role could not be assumed just now.

    Called from the deferred fetch in ``_typed_fetch``, the one place that knows the refusal was for
    this account's role because it made the request.
    Args:
        account_id: The account that refused.
        reason: What AWS said, as the next skip should say it.
    """
    if not is_account_id(account_id):
        return
    ambient, _ = ambient_credential_key()
    now = time.monotonic()
    with _unassumable_lock:
        # Swept on the way in, because the only other eviction is a read of the same key and an
        # account nobody asks about again is never read: without this the map grows with every
        # account ever refused, for the life of the process. It grows on a second axis too, since
        # the key carries the ambient credential generation and neither sweep reaches it,
        # ``_drop_rotated_sessions`` deliberately touches only ``_session_cache``, and
        # ``clear_credential_caches`` is reached on token *expiry* rather than on rotation. A
        # rotation that never surfaces as an expiry would otherwise strand a whole generation here
        # permanently. Expiry collects both: the window is two minutes, so every entry of a previous
        # generation is long past it.
        #
        # What this bounds it to is one run's refusals rather than accounts currently in flight,
        # since nothing sweeps while the process is idle and the last insert leaves its own
        # generation behind. ``_plan.MAX_ACCOUNTS_PER_RUN`` is the cap on that.
        #
        # Keys materialized before deleting: this iterates the map it is about to mutate, and the
        # lock makes the pair atomic rather than making the mutation safe.
        for stale in [key for key, (expiry, _) in _unassumable.items() if now >= expiry]:
            del _unassumable[stale]
        _unassumable[(ambient or _UNKEYED, account_id)] = (
            now + _UNASSUMABLE_TTL_SECONDS,
            reason,
        )


def _remembered_refusal(account_id: str) -> str:
    """Read why this account refused, if it did so recently enough to still believe.

    Args:
        account_id: The account about to be assumed into.

    Returns:
        The reason, or "" when nothing is remembered, the window has passed, or the ambient
        credentials have changed since, a different identity is a different question, and the one
        that failed says nothing about the one asking now.
    """
    ambient, _ = ambient_credential_key()
    key = (ambient or _UNKEYED, account_id)
    with _unassumable_lock:
        remembered = _unassumable.get(key)
        if remembered is None:
            return ""
        expiry, reason = remembered
        if time.monotonic() >= expiry:
            # Dropped on the way past, which is the cheap half of the eviction: it costs nothing on
            # a key somebody asked about anyway. It is not the half that bounds the map, because the
            # only reader of an entry is the account it is about and an account nobody asks about
            # again is never read here at all. ``remember_unassumable`` sweeps for those.
            del _unassumable[key]
            return ""
        return reason


def session_for(account_id: str, region: str) -> boto3.Session:
    """Get or build the session that reads one other account.

    Args:
        account_id: The account to read. Must be a 12-digit account id: routing to something that
            is not an account is a bug in the caller, and building a session for it would produce
            an AssumeRole against a malformed ARN several layers later.
        region: The region to make the AssumeRole call in, a hint only. Not part of the cache key,
            so the first region to need an account's credentials decides where its one STS call
            is made and every later region reuses the result.

    Returns:
        A cached session, which may not have made its STS call yet. Cached against the ambient
        credentials as well as the account, so ambient credentials that change hand back a session
        derived from the new ones rather than one still signing with the old.

    Raises:
        AssumeRoleFailed: When the account id is malformed, when there are no ambient credentials,
            or when this account refused an AssumeRole recently enough to still believe it. That
            last one is the same refusal the first attempt produced, raised without spending the
            call again: see ``_unassumable``.
    """
    if not is_account_id(account_id):
        reason = "not a 12-digit AWS account id"
        raise AssumeRoleNotAttempted(account_id, reason, reason)

    refusal = _remembered_refusal(account_id)
    if refusal:
        # The one raise site that is about the target account rather than about us: this is the
        # refusal AWS gave for this account minutes ago, replayed. Flagged so ``safe_call`` reaches
        # the same classification it reached the first time -- otherwise one account's first check
        # would report a missing role and every check after it a permissions problem.
        raise AssumeRoleRefused(account_id, refusal)

    ambient, _ = ambient_credential_key()
    _drop_rotated_sessions(ambient)
    key = (ambient or _UNKEYED, account_id)
    with _session_cache_lock:
        cached = _session_cache.get(key)
    if cached is not None:
        return cached

    # Built outside the lock: construction resolves the ambient credential chain, which for an
    # SSO or process provider is arbitrary code and can be slow. Two threads racing here build
    # two sessions and one wins, which costs a wasted object and no STS call, since neither has
    # made one yet.
    #
    # The losing session is not a staler session, which is what a per-key build lock would exist to
    # prevent and why there is not one. Two facts make the race benign, and both are properties of
    # what ``_assumed_session`` builds rather than of the timing:
    #
    # * It captures ``ambient.get_credentials()`` -- the credentials *object*, not a frozen snapshot
    #   of it -- and hands that to the fetcher as its source. A refreshable provider re-checks
    #   expiry on every read, so the AssumeRole is signed with whatever the ambient credentials are
    #   when the fetch happens, not when the session was built. And both racers hold the same
    #   object, because ``ambient_session`` is a single slot. So the two sessions are functionally
    #   identical and there is nothing for the winner to be stale about.
    # * Nothing has been assumed yet by either. ``DeferredRefreshableCredentials`` defers the fetch,
    #   and ``_create_sts_client`` is a closure the fetcher only calls when it fetches, so the loser
    #   is a discarded object holding no credentials and no connection. "An AssumeRole is neither
    #   cheap nor idempotent" is true and does not apply: none was made.
    #
    # What rotation mid-build does cause is a stale *key*: the entry files under the ambient key
    # read at the top of this function, the next call reads the new one, misses, and rebuilds. That
    # costs one wasted build, and the entry it orphans is what ``_drop_rotated_sessions`` sweeps. A
    # ``defaultdict(Lock)`` keyed on (ambient, account) would reintroduce exactly the leak that
    # sweep closes, one generation of locks per rotation and nothing to collect them.
    built = _assumed_session(account_id, region)
    with _session_cache_lock:
        return _session_cache.setdefault(key, built)


def clear_credential_caches() -> None:
    """Forget the ambient session and every session assumed from it.

    Rarely needed, now that both caches are keyed on the credentials rather than on the process:
    credentials that change are noticed by the key moving, and this is for the case where a caller
    knows something the key cannot see. ``safe_call`` calls it through ``clear_client_cache`` on
    token expiry, which is exactly that case, an expired token is one the ambient session may
    still be holding and would otherwise go on presenting.
    """
    global _ambient_session, _ambient_fingerprint

    with _session_cache_lock:
        _session_cache.clear()
        # Reset with the cache it describes, under the same lock, so the tracker never claims to
        # have swept for a generation the cache no longer holds.
        _session_generation.reset()
    with _ambient_lock:
        _ambient_session = None
        _ambient_fingerprint = ()
    # The remembered absence goes with the session it was observed through: a caller clearing these
    # caches knows something the key cannot see, and being told to wait out a TTL first would make
    # this call a partial one.
    _forget_unkeyable()
    # Remembered refusals go with them. A caller clearing these knows something the keys cannot see,
    # and the commonest thing it knows is that the credentials changed, under which an account
    # that refused the previous identity says nothing about this one, and being told to wait out a
    # window first would make this call a partial one.
    with _unassumable_lock:
        _unassumable.clear()
