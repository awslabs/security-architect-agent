# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which accounts the assessment role was actually deployed to, when that is knowable.

NOT exposed as @tool functions. One fact, held for the length of a run: the set of accounts a
CloudFormation StackSet reports it has put ``SraAgentCustomerRole`` into. ``safe_call`` reads it to
tell two failures apart that AWS reports identically.

**The problem this exists for.** An account the role was never deployed to and an account whose role
exists but lacks one action both answer with ``AccessDenied``. The first is the ordinary state of an
organization mid-rollout, and its remedy is a deployment the customer has already been given a
template for. The second is a policy edit. Reported as one kind, a StackSet that has reached
sixty of a hundred accounts reads as forty accounts with broken permissions, and the report tells
the customer to go fix a role that is not there.

**Why a process-wide registry rather than a threaded value.** The classification is made deep
inside ``safe_call``, in ``helpers/``, from a fact resolved in ``assess/``, before a thread-pool
fan-out. ``helpers`` cannot import ``assess``, and threading a map from ``run_assessment`` down
through ``_evaluate`` -> ``run_service`` -> a gatherer -> ``safe_call`` would put an argument on
every signature in between for one branch at the bottom. ``credentials._unassumable`` is the
same shape for the same reason and its docstring makes the argument: what ``safe_call`` needs to
know about an account, ``safe_call`` reads from a module-level record under a lock.

**Fail-closed, and closed means "say nothing new".** ``role_is_undeployed`` answers True only when a
resolution actually happened *and* named accounts *and* this account is not among them. Every other
state -- no StackSet, a refused ``ListStackInstances``, a truncated list, a run that never ran --
answers False, and the caller keeps the ``access_denied`` it had. That direction is deliberate: this
value ends up in a report as an assertion about the customer's environment, so the only thing worse
than not making it is making it wrong. "This account has no role" told to a customer whose role is
sitting right there sends them to redeploy something that is already deployed, and it discredits
every other row on the page.

**The management account is the one account where the role is optional.** An agent run from the
audit account can leave the management account with no role at all, which is the setup the README
recommends. The customer says so with ``SRA_AGENT_MANAGEMENT_ROLE=none``, and the plan then never
routes there. Without that setting a refusal there has two remedies rather than one, so this module
also holds which account is the management account for the run, and ``safe_call`` names both.
"""

import logging
import os
import threading
from contextlib import contextmanager
from types import MappingProxyType
from typing import Iterator, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

# The customer's statement that the management account has no assessment role. Read once per run by
# ``assess._scope.resolve_scope``; only ``MANAGEMENT_ROLE_NONE`` changes anything. Set in the
# agent's environment, alongside ``SRA_AGENT_EXTERNAL_ID`` and ``SRA_AGENT_ROLE_STACK_SET``.
MANAGEMENT_ROLE_ENV = "SRA_AGENT_MANAGEMENT_ROLE"
MANAGEMENT_ROLE_NONE = "none"

# The authority, or None for "nobody established one". A mapping of account id to whether the
# StackSet reports a successfully-deployed stack instance there.
#
# Deliberately three-valued via the Optional and the membership test, not two: "absent from a map we
# have" and "we have no map" are opposite facts, and collapsing them into a bare set makes the
# no-authority case indistinguishable from the every-account-is-missing-the-role case -- which is
# what an unconfigured deployment and a refused CloudFormation read both look like.
_deployments: Optional[Mapping[str, bool]] = None
# The run's management account, or "" when none was resolved. Held beside the map, under the same
# lock and for the same lifetime, because it is read at the same point for the same purpose.
_management_account = ""
_deployments_lock = threading.Lock()


def management_role_declared_absent() -> bool:
    """Whether the customer has said the management account has no assessment role.

    Returns:
        True when ``SRA_AGENT_MANAGEMENT_ROLE`` is ``none``, in any case. Any other value is
        ignored with a warning, so a typo leaves the run trying the role and its refusal names the
        setting, rather than skipping the management account on a value nobody meant.
    """
    value = os.environ.get(MANAGEMENT_ROLE_ENV, "").strip()
    if not value:
        return False
    if value.lower() == MANAGEMENT_ROLE_NONE:
        return True
    logger.warning(
        "%s is %r; the only recognised value is %r, so it is being ignored",
        MANAGEMENT_ROLE_ENV,
        value,
        MANAGEMENT_ROLE_NONE,
    )
    return False


def _publish(
    deployments: Optional[Mapping[str, bool]], management_account_id: str
) -> Tuple[Optional[Mapping[str, bool]], str]:
    """Replace the map and the management account together, returning what they replaced.

    One lock acquisition for the read of the old values and the write of the new ones, so a caller
    restoring them afterwards cannot capture another thread's publish as "previous". Shared by
    ``record_role_deployments``, which returns the map it replaced, and ``role_deployments``, which
    also needs the management account it replaced.

    Args:
        deployments: Account id to whether a stack instance is deployed there, or None.
        management_account_id: The run's management account, or "".

    Returns:
        The previous map, which may be None, and the previous management account.
    """
    global _deployments, _management_account

    frozen = MappingProxyType(dict(deployments)) if deployments else None
    with _deployments_lock:
        previous = (_deployments, _management_account)
        _deployments = frozen
        _management_account = management_account_id
    if frozen is None:
        logger.debug("No role-deployment authority for this run; refusals classify as before.")
    else:
        logger.info(
            "Role deployment resolved for %d account(s); %d report the role deployed.",
            len(frozen),
            sum(1 for deployed in frozen.values() if deployed),
        )
    return previous


def record_role_deployments(
    deployments: Optional[Mapping[str, bool]], management_account_id: str = ""
) -> Optional[Mapping[str, bool]]:
    """Publish, or withdraw, the run's authority on where the role is deployed.

    Called once per assessment, before any account is read. Called with None as well as with a map,
    and that is the point of accepting None rather than having the caller skip the call: a run that
    could not resolve the StackSet must *withdraw* whatever a previous run in the same process
    established, because a stale map is worse than none -- it would classify against a rollout that
    has moved on, in a process (the MCP server) that outlives many runs.

    Args:
        deployments: Account id to whether a stack instance is deployed there, or None for no
            authority. An empty map is treated as no authority too: a StackSet with no instances at
            all is far more likely to be the wrong StackSet, or one that has not begun, than a real
            claim that every account lacks the role.
        management_account_id: The run's management account, or "" for none. Replaced along with
            the map, for the same reason.

    Returns:
        The authority this call replaced, read under the same lock acquisition as the write. That
        is what lets ``role_deployments`` restore it afterwards without a window between reading
        the old value and publishing the new one, in which another thread's publish would be read
        as "previous" and then silently put back over whatever it wrote.
    """
    previous, _ = _publish(deployments, management_account_id)
    return previous


def role_is_undeployed(account_id: str) -> bool:
    """Whether this run knows, rather than suspects, that the role is not in this account.

    Args:
        account_id: The account a read was routed to. "" means the call used ambient credentials and
            assumed nothing, so there is no customer role in question and nothing to answer.

    Returns:
        True only with authority behind it. See the module docstring for why every uncertain state
        answers False.
    """
    if not account_id:
        return False
    with _deployments_lock:
        deployments = _deployments
    if not deployments:
        return False
    # ``not deployments.get(...)`` rather than ``account_id not in deployments``: an instance that
    # exists but failed, or is still being created, is an account without a usable role just as much
    # as an account with no instance at all, and is the state an in-progress rollout is mostly in.
    return not deployments.get(account_id, False)


def role_is_deployed(account_id: str) -> bool:
    """Whether this run's deployment record says the role is deployed in this account.

    Args:
        account_id: The account a read was routed to. "" means the call assumed nothing.

    Returns:
        True only when a record was published and it lists the account as deployed; False when no
        record was published, the account is not in it, or its instance is not usable.
    """
    if not account_id:
        return False
    with _deployments_lock:
        deployments = _deployments
    if not deployments:
        return False
    return bool(deployments.get(account_id, False))


def is_management_account(account_id: str) -> bool:
    """Whether an account is this run's organization management account.

    Args:
        account_id: The account a read was routed to, or "" for the ambient credentials.

    Returns:
        True only for a non-empty id equal to the management account the run published.
    """
    if not account_id:
        return False
    with _deployments_lock:
        return account_id == _management_account


def clear_role_deployments() -> None:
    """Forget the authority.

    Exists for tests, which would otherwise see one test's resolved map classify another's refusal,
    the same reason ``clear_client_cache`` and ``clear_provenance_cache`` exist.
    """
    record_role_deployments(None)


@contextmanager
def role_deployments(
    deployments: Optional[Mapping[str, bool]], management_account_id: str = ""
) -> Iterator[None]:
    """Hold the authority for the duration of one assessment, and not a moment longer.

    The entry point callers should use. ``record_role_deployments`` publishes; nothing was making
    anyone withdraw, so the map's real lifetime was "until the next run publishes over it" rather
    than "this run". That is not a bug today only because one function enters a routing block,
    which is a fact about call sites rather than anything this module enforces -- and the argument
    for withdrawing at all is about a process that outlives many runs, where the next thing to
    route may be a tool written months from now.

    Restores the previous authority rather than clearing, so a nested or re-entrant run cannot leave
    an outer one classifying against nothing. The capture and the publish are one lock acquisition
    inside ``_publish``, not a read followed by a write: with two, a publish from
    another thread in between would be captured as "previous" and then restored over that thread's
    own value once this block ended.

    Args:
        deployments: The map for this run, or None for no authority.
        management_account_id: The run's management account, or "" for none.

    Yields:
        None, with the authority in effect.
    """
    global _deployments, _management_account

    previous, previous_management = _publish(deployments, management_account_id)
    try:
        yield
    finally:
        with _deployments_lock:
            _deployments = previous
            _management_account = previous_management
