# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""boto3 client management for the agent's tools.

NOT exposed as @tool functions. Owns the client cache and the shared botocore Config. The MCP
server runs locally with the customer's ambient credentials; on credential expiry, safe_call
clears this cache and retries with a fresh client automatically.

**The cache is keyed on the credentials, not just on the service and region.** A client is bound
to the credentials that built it, so an entry keyed on ``(service, region)`` alone goes on
serving the whole process after the credentials change -- returning the previous account's data
under the current account's name, with no error anywhere, because a working client and a working
client for the right account look identical. ``helpers.credentials.credential_key`` supplies the
missing dimension, and it carries two facts: which ambient credentials, and which account the
call is being routed to. ``findings._identity`` keyed its caches this way from the start.

Being keyed that way makes the old entries unreachable when credentials rotate, not evicted, so the
cache is also swept: see ``helpers.credentials.CredentialGeneration`` for why a process that
outlives a credential refresh needs that and a process that exits after one assessment did not.

**And it is bounded.** Keying on the account is what makes the cache correct and also what makes it
grow with the size of the organization being assessed, since the population is (services x regions x
accounts). Left unbounded it is the largest structure in the process -- large enough to be killed
before it can write its findings on an organization the product is meant to serve. See
``MAX_CACHED_CLIENTS``.
"""

import logging
import threading
from collections import OrderedDict
from typing import Any, Iterable, List, Tuple

import boto3

from sra_agent_core.helpers._client_config import build_client_config
from sra_agent_core.helpers.credentials import (
    CredentialGeneration,
    ambient_of,
    clear_credential_caches,
    credential_key,
    current_target_account,
    session_for,
)

logger = logging.getLogger(__name__)

# Client cache keyed by (service, region, credential key) to avoid redundant client creation across
# tool invocations while keeping each entry tied to the identity that built it. The credential key
# carries both halves of that identity -- the ambient credentials and the account being routed to --
# so the target account is not a separate element: naming it twice would let the two copies disagree
# for a caller that passes ``account_id`` explicitly from inside a ``target_account`` block for a
# different account, and cache two clients for the one account.
_client_cache: "OrderedDict[Tuple[str, str, str], Any]" = OrderedDict()
_client_cache_lock = threading.Lock()

# Upper bound on cached clients, evicted least-recently-used first. An OrderedDict rather than a
# dict because that ordering *is* the policy: the recency it maintains is what decides which entry
# leaves.
#
# Without a bound this cache is the largest thing in the process. An entry is a client carrying its
# own service model, endpoint resolver and connection pool -- measured at ~2.2 MB resident -- and
# the population is (per-account services x regions x accounts), because the key names the account.
# Unbounded, an assessment of a synthetic 300-account organization in five Regions reached 4,509
# entries and ~15 GB peak RSS, and the kernel killed it before it could write its findings. Bounded
# here, the same assessment completed at 6.7 GB.
#
# 512 because it covers the concurrent working set, not as a round number. A pass holds clients for
# its own regions while it runs, so the set in use at any moment is
# ``assess._plan.MAX_ACCOUNTS_PER_RUN``-independent: it is
# ``assess._runner.MAX_ACCOUNT_WORKERS`` (8) x the three services a member pass reads (Config,
# GuardDuty, Security Hub) x the regions one run reads, plus the org-level clients the management
# pass adds. 512 covers a scope of ``tools._context_io.MAX_APPROVED_REGIONS`` (20) regions, 480
# clients; a run reads one region, about 24, so the bound has headroom. Named rather than imported:
# those constants live above this module and importing them here would invert the dependency.
#
# Sizing it to the working set is what makes the eviction free rather than a trade. On that
# assessment: 4,209 evictions and 4,509 misses, where 4,509 is exactly the number of *distinct*
# clients it needs -- so not one evicted client was ever rebuilt. Accounts are finished with
# one at a time and never returned to, so the entries that leave are the ones nothing will ask for
# again. At the measured ~2.2 MB an entry this bound is worth ~1.1 GB in the worst case.
MAX_CACHED_CLIENTS = 512

# The generation the cache is keyed against, guarded by the lock above. This cache is the one with
# the most to lose from never being swept: an entry is a client with its own connection pool, and a
# generation of them is services x regions x accounts, so a long-lived server that never clears
# would hold one such set per credential rotation for as long as the process lives.
_client_generation = CredentialGeneration()

# Counts the times the cache has been emptied, so a client built while the lock was not held can
# tell whether the cache it is about to be inserted into is the one it was built for. A separate
# count from ``_client_generation`` above because the two answer different questions: that one asks
# whether the ambient credentials rotated, which authorizes a sweep of the entries they orphaned,
# and this one asks whether the cache was emptied outright. Clearing is not merely eviction here:
# ``clear_client_cache`` is how safe_call responds to an expired token, and a client from before the
# clear was built from credentials that are known bad. Guarded by the cache lock, like the cache
# itself.
_cache_generation = 0

# Whether the ambient credentials have been resolved once since this process started or since the
# last clear. Guards the one part of client construction that is not thread-safe.
#
# botocore resolves a profile chain through AssumeRoleProvider, which walks source_profile links
# while recording the profiles it has visited. That record is not per-thread: two cold builds
# resolving the same chain at once can each observe the other's visit and conclude the
# configuration loops, and one of them raises InfiniteLoopConfigError -- "Attempting to load from
# profile default which has already been visited". The chain is real and finite; only the
# concurrency is wrong. Any profile with a source_profile is exposed, which is to say the ordinary
# way a customer configures role assumption in ~/.aws/config.
#
# Measured on a 30-topic guidance fan-out over a source_profile chain: three runs in five failed
# this way, on a different topic each time. The assessment's own fan-outs have been safe by accident
# rather than by design -- scope resolution runs serially and resolves the credentials before any
# pool starts -- which is exactly the kind of guarantee that holds until someone adds a fan-out that
# does not happen to be preceded by serial work.
#
# Once resolved, the credentials are cached on the session behind the client and later builds do not
# walk the chain again, so this is a once-per-process cost rather than a lock on the hot path. What
# it deliberately does not do is serialize construction generally: see the note in get_client for
# why that width matters.
_credentials_resolved = False

# Held only for the first build. A second lock rather than the cache lock, which is taken by every
# AWS call the run makes and must not be held across a client construction.
_first_build_lock = threading.Lock()


def get_client(service: str, region: str, account_id: str = "") -> Any:
    """Get or create a boto3 client for the given service, region and account.

    Clients are cached to avoid repeated credential resolution and TCP handshake overhead across
    tool invocations. Thread-safe via a module-level lock.

    Args:
        service: AWS service name (e.g. 'organizations', 'securityhub').
        region: AWS region name (e.g. 'us-east-1').
        account_id: The account to read, or "" to use the enclosing ``target_account`` block's
            account, or the ambient credentials when there is no such block. Defaulted so the
            hundreds of existing two-argument call sites keep their meaning exactly: pass nothing
            and the client is the caller's, as it always was.

    Returns:
        A boto3 client instance. Belongs to ``account_id`` when one is in play, which means it
        signs with credentials from assuming the customer role there.

    Raises:
        ValueError: If service or region is empty or not a string.
        AssumeRoleFailed: If a session for another account cannot be built at all -- a malformed
            account id, or an ambient credential chain that resolves to nothing or raises. The
            only exception type this raises for a credential problem, deliberately: safe_call
            classifies it as access_denied, and anything botocore raised on its own would fall
            through to unexpected and report a fixable problem as a broken check. An AssumeRole
            that AWS refuses does not raise here; it is deferred to the first signed request and
            so is raised inside safe_call, which classifies it.
    """
    if not service or not isinstance(service, str):
        raise ValueError(f"service must be a non-empty string, got: {service!r}")
    if not region or not isinstance(region, str):
        raise ValueError(f"region must be a non-empty string, got: {region!r}")
    # An explicit argument wins over the surrounding block, so a caller that knows the account can
    # say so without unwinding the context it happens to be inside.
    target = account_id or current_target_account()
    # Keyed on the target this call resolved rather than on the enclosing block, so an explicit
    # account_id and the same account named by a surrounding block share one cached client.
    key = (service, region, credential_key(target))
    ambient = ambient_of(key[2])
    evicted: List[Any] = []
    with _client_cache_lock:
        # Swept here rather than in a separate pass because this is the only writer, and under the
        # same lock as the store so the sweep cannot race with the entry it is about to make.
        if _client_generation.moved(ambient):
            evicted = _take_rotated_clients(ambient)
        cached = _client_cache.get(key)
        # Read under the same acquisition as the lookup, so no clear can slip between the two.
        generation = _cache_generation
        if cached is not None:
            # A hit is a use, and the bound evicts by recency, so the order has to learn about it
            # here. Under the same lock as the read: the entry cannot be evicted between the two.
            _client_cache.move_to_end(key)
    # Closed after the lock is released, never under it: closing walks urllib3's pools, which is
    # third-party code, and this lock is taken by every AWS call the run makes.
    _close_all(evicted)
    if cached is not None:
        return cached

    # Built outside the lock, and this is the difference between a wider assessment and a slower
    # one. Constructing a boto3 client loads the service model and builds an endpoint resolver --
    # tens of milliseconds cold -- and for another account it also builds the assumed session. Held
    # under one global lock, every distinct (service, region, account) client in the run was
    # constructed in single file: a hundred accounts over three services is three hundred
    # constructions that cannot overlap, however many workers are waiting on them, so widening the
    # fan-out bought queueing on this lock rather than parallelism.
    #
    # Two threads racing for the same key both build, and ``setdefault`` picks the winner. What the
    # loser costs is one discarded object and nothing else: a client that has not been used holds no
    # connection, and neither has made a request yet. ``session_for`` resolves the same race the
    # same way, for the same reason.
    #
    # The generation is read before building and re-checked before inserting, because the other
    # thing that can happen while the lock is not held is a ``clear_client_cache``. safe_call clears
    # on an expired token and retries once, and without this check the retry could find the client
    # built from the credentials that were just cleared, resurrected into an empty cache after the
    # clear, defeating the one refresh the call gets and reporting access_denied for a token that
    # had already been renewed. An entry from before the clear is dropped rather than inserted; the
    # caller still uses the client it built, which is correct for the request it is about to make.
    built = _build_resolving_credentials_once(service, region, target)
    with _client_cache_lock:
        if generation != _cache_generation:
            return built
        client = _client_cache.setdefault(key, built)
        # Newest, so the overflow sweep below cannot pick the entry this call is about to return.
        _client_cache.move_to_end(key)
        overflow = _take_overflow_clients()
    # Closed after the lock is released, for the reason the rotation sweep above is.
    _close_all(overflow)
    return client


def _build_resolving_credentials_once(service: str, region: str, target: str) -> Any:
    """Build one client, serializing only the build that resolves the credentials.

    The comment above ``_credentials_resolved`` has the failure this exists for. In short: the
    caller's note that two threads racing for the same key cost "one discarded object and nothing
    else" holds for the client, and not for the credential resolution underneath it -- botocore's
    profile-chain walk shares its visited-profile record, so concurrent cold resolutions can raise
    InfiniteLoopConfigError against a configuration that is perfectly valid.

    Only the first build waits, and only until the credentials exist. Everything after it is built
    outside any lock, which is what keeps the width that get_client's own comment argues for: a
    hundred accounts across three services still construct in parallel, they just do not all try to
    discover who they are at the same moment.

    A build that raises leaves the flag alone, so the next caller serializes too rather than
    inheriting a resolution that never happened.

    Args:
        service: AWS service name.
        region: AWS region name.
        target: The account to read, or "" for the ambient credentials.

    Returns:
        The client.

    Raises:
        AssumeRoleFailed: When a session for ``target`` cannot be built.
    """
    global _credentials_resolved

    if _credentials_resolved:
        return _new_client(service, region, target)
    with _first_build_lock:
        # Re-checked under the lock: the threads that queued behind the first build are all here to
        # do the thing it has now done. They fall through to the build *below* the lock rather than
        # building here, because building inside it would let them out one at a time and serialize
        # the whole fan-out's construction rather than its first member -- the lock is released the
        # moment the re-check says the credentials exist.
        if not _credentials_resolved:
            client = _new_client(service, region, target)
            _credentials_resolved = True
            return client
    # Resolved by the thread that held the lock first. Built with no lock held, like every build
    # after the flag is set, which is the width the caller's comment argues for.
    return _new_client(service, region, target)


def _take_rotated_clients(ambient: str) -> List[Any]:
    """Remove every cached client built from ambient credentials other than the current ones.

    Caller must hold ``_client_cache_lock`` and must have asked ``_client_generation`` first: this
    does the removal and neither the test nor the latch.

    Args:
        ambient: The ambient credential key the surviving entries are keyed on.

    Returns:
        The evicted clients, for the caller to close once it has released the lock. Returned rather
        than closed here because dropping the reference is only half the eviction -- see
        ``_close_all``.
    """
    stale = [key for key in _client_cache if ambient_of(key[2]) != ambient]
    return [_client_cache.pop(key) for key in stale]


def _take_overflow_clients() -> List[Any]:
    """Remove the least recently used clients above ``MAX_CACHED_CLIENTS``.

    The other half of the eviction story from ``_take_rotated_clients``: that one drops entries a
    credential rotation made wrong, this one drops entries the process cannot afford to keep. See
    ``MAX_CACHED_CLIENTS`` for why an unbounded cache is the largest structure in a large run, and
    why sizing the bound to the concurrent working set means nothing evicted here is asked for
    again.

    Caller must hold ``_client_cache_lock``, and must have made the entry it wants to keep the
    most recent one: this takes from the old end and would otherwise be free to take that entry.

    Returns:
        The evicted clients, for the caller to close once it has released the lock. Returned rather
        than closed here for the reason ``_close_all`` gives -- and because closing under this lock
        would put third-party pool teardown on the path of every AWS call the run makes.
    """
    evicted: List[Any] = []
    while len(_client_cache) > MAX_CACHED_CLIENTS:
        _, client = _client_cache.popitem(last=False)
        evicted.append(client)
    return evicted


def _close_all(clients: Iterable[Any]) -> None:
    """Close evicted clients, releasing the sockets they hold.

    Forgetting a client is not enough. Each one owns a urllib3 pool manager with keep-alive
    connections in it, and those are file descriptors: a cache that evicts without closing stops
    growing while the process goes on accumulating sockets, which is the same leak one level down
    and harder to see. CPython would close them when the client is collected, but "eventually, if
    nothing else holds a reference" is not a file-descriptor budget.

    Safe to do while another thread is still using an evicted client, which is the case a mid-run
    rotation produces. Closing empties the idle pools; a connection checked out for a request in
    flight is not in them, so that request completes and its connection is discarded on release.

    Args:
        clients: The evicted clients. Empty on all but the first call after a rotation.
    """
    for client in clients:
        try:
            client.close()
        except Exception as exc:  # hygiene must never break the call that triggered it
            # Nothing to do about it and nothing depending on it: the entry is already out of the
            # cache, so the worst case is the socket living until collection, which is where it was
            # before this function existed.
            logger.debug("Closing an evicted client failed: %s", exc)


def _new_client(service: str, region: str, target: str) -> Any:
    """Build one client, from the ambient credentials or from another account's.

    Args:
        service: AWS service name.
        region: AWS region name.
        target: The account to read, or "" for the ambient credentials.

    Returns:
        The client.

    Raises:
        AssumeRoleFailed: When a session for ``target`` cannot be built.
    """
    if not target:
        return boto3.client(service, region_name=region, config=build_client_config())
    # No check that target differs from the caller's own account, because this module does not
    # know the caller's account and asking STS would cost a call per client. That rule lives in
    # ``assess._plan.plan_targets``, which gives the caller's own pass an empty route precisely so
    # no run ever assumes a role to read the account it is already in.
    return session_for(target, region).client(
        service, region_name=region, config=build_client_config()
    )


def clear_client_cache() -> None:
    """Clear the cached boto3 clients, and the sessions behind them.

    Call this when credentials have rotated or when you need to force
    fresh client creation (e.g. after an expired token error).

    The sessions go with them, ambient and assumed alike. Each assumed session was derived from the
    ambient credentials, so an expired token is one they may all still be presenting; keeping them
    would mean a token-expiry retry got a fresh client for the caller's own account and a stale one
    for every other account in the run.

    The clients are closed, not merely forgotten. ``safe_call`` reaches this on every token expiry,
    so a run that refreshes a few times would otherwise leave a set of connection pools behind each
    time -- the same file-descriptor leak the rotation sweep exists to avoid, on a path that is hit
    more often.
    """
    global _cache_generation, _credentials_resolved

    with _client_cache_lock:
        discarded = list(_client_cache.values())
        _client_cache.clear()
        _client_generation.reset()
        # Bumped inside the same lock as the clear, so a client mid-construction cannot see the
        # cleared cache and the old generation.
        _cache_generation += 1
    _close_all(discarded)
    # Outside the lock: clear_credential_caches takes its own, and this module must not establish an
    # ordering between them. Nothing reads a session except through get_client, which rebuilds
    # whatever it does not find.
    clear_credential_caches()
    # Reset with them, because that call drops the ambient session: the next resolution walks the
    # profile chain from cold, which is the state the serialization above exists for. Set after the
    # clear rather than before, so a build racing this reset serializes rather than reading True
    # against caches that are already gone. The cost is one serialized construction per token
    # refresh, on a path that already serializes -- safe_call clears here and retries one call.
    _credentials_resolved = False
