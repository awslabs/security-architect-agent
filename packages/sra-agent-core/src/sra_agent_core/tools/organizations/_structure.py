# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The recursive OU-structure @tool function and its bounded-walk helpers.

get_organization_structure walks the OU tree under each root with recursion bounded by
depth, per-parent fan-out, and a global account budget so a large org cannot overrun the
agent's context window. A partial failure mid-walk still returns the partial tree with
error_detail set, so status=success never contradicts the data.
"""

import logging
from dataclasses import asdict
from typing import Any, Dict, List

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    SERVICE_ORGANIZATIONS,
    ToolResponse,
    ToolResponseBuilder,
    paginate_all,
    resolve_region,
    sanitized_message,
    validation_error,
)
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools.organizations._models import OuAccount, OuWalkState

logger = logging.getLogger(__name__)

# Bound on how deep the OU tree is walked. AWS allows up to 5 levels of nesting below
# the root; capping keeps the call count and response size predictable for the agent.
_MAX_OU_DEPTH = 5

# Bound on how many child OUs are walked under a single parent (limits fan-out at one level).
_MAX_OUS_PER_PARENT = 100

# Default bound on total accounts serialized into the OU tree, for an agent reading it: capping
# keeps the response from overrunning the agent's context window. It was also the bound for the
# assessment, which reads the same tool and needs the whole tree to prove an OU or an account is
# absent from it, so in any organization past 100 accounts the five OU checks skipped whenever they
# were about to report an absence. The assessment now passes MAX_ACCOUNTS_FOR_ASSESSMENT
# instead, the same split ``list_organization_accounts`` makes between its default and its ceiling.
_MAX_TREE_ACCOUNTS = 100


def _accounts_under(region: str, parent_id: str, state: OuWalkState) -> List[Dict[str, Any]]:
    """List accounts directly under an OU or root, recording flags in the walk state.

    Honors the walk's account budget, ``state.max_accounts``, so a large org cannot overrun the
    agent's context window; once the budget is exhausted, remaining accounts are dropped and the
    tree is flagged truncated.

    Args:
        region: AWS region for the API call.
        parent_id: Root or OU id to list accounts under.
        state: Shared walk state (truncated flag, errors, running account count).

    Returns:
        A list of OuAccount dicts; empty on error (error appended to state.errors).
    """
    if state.account_count >= state.max_accounts:
        state.truncated = True
        return []

    result = paginate_all(
        SERVICE_ORGANIZATIONS, region, "list_accounts_for_parent", "Accounts", ParentId=parent_id
    )
    if result["status"] != "success":
        logger.warning(
            "Failed to list accounts under %s: %s", parent_id, for_log(result.get("message", ""))
        )
        state.errors.append(f"accounts under {parent_id}: {sanitized_message(result)}")
        return []
    if result["truncated"]:
        state.truncated = True

    accounts: List[Dict[str, Any]] = []
    for acct in result["data"]:
        if state.account_count >= state.max_accounts:
            state.truncated = True
            break
        accounts.append(asdict(OuAccount.from_boto3(acct)))
        state.account_count += 1
    return accounts


def _walk_ou_tree(
    region: str, parent_id: str, depth: int, state: OuWalkState
) -> List[Dict[str, Any]]:
    """Recursively build the OU subtree under a parent, bounded by depth and fan-out.

    Args:
        region: AWS region for the API calls.
        parent_id: Root or OU id whose child OUs are listed.
        depth: Current recursion depth (0 at the root's direct children).
        state: Shared walk state (truncated flag, errors, running account count).

    Returns:
        A list of OU nodes, each with its accounts and nested organizational_units.
    """
    if depth >= _MAX_OU_DEPTH:
        state.truncated = True
        return []
    result = paginate_all(
        SERVICE_ORGANIZATIONS,
        region,
        "list_organizational_units_for_parent",
        "OrganizationalUnits",
        ParentId=parent_id,
    )
    if result["status"] != "success":
        logger.warning(
            "Failed to list OUs under %s: %s", parent_id, for_log(result.get("message", ""))
        )
        state.errors.append(f"OUs under {parent_id}: {sanitized_message(result)}")
        return []
    if result["truncated"]:
        state.truncated = True

    ous = result["data"]
    if len(ous) > _MAX_OUS_PER_PARENT:
        logger.info(
            "Parent %s has %d child OUs; walking first %d (capped)",
            parent_id,
            len(ous),
            _MAX_OUS_PER_PARENT,
        )
        state.truncated = True
        ous = ous[:_MAX_OUS_PER_PARENT]

    return [_node(region, ou, depth + 1, state) for ou in ous]


def _node(region: str, raw: Dict[str, Any], child_depth: int, state: OuWalkState) -> Dict[str, Any]:
    """Build one tree node (root or OU) with its accounts and child OUs walked at child_depth.

    Args:
        region: AWS region for the API calls.
        raw: A raw Root or OrganizationalUnit entry.
        child_depth: Recursion depth to walk this node's child OUs at.
        state: Shared walk state.

    Returns:
        A serialized OuNode dict.
    """
    node_id = raw.get("Id", "")
    return {
        "id": node_id,
        "name": raw.get("Name", ""),
        "accounts": _accounts_under(region, node_id, state),
        "organizational_units": _walk_ou_tree(region, node_id, child_depth, state),
        "policy_types": _enabled_policy_types(raw),
        "policy_type_statuses": {
            str(entry.get("Type", "")): str(entry.get("Status", ""))
            for entry in raw.get("PolicyTypes", [])
            if entry.get("Type")
        },
    }


def _enabled_policy_types(raw: Dict[str, Any]) -> List[str]:
    """Read which policy types are enabled, from a root's PolicyTypes.

    ``ListRoots`` is the only accurate source for this. ``DescribeOrganization`` reports an
    ``AvailablePolicyTypes`` that AWS documents as deprecated and incomplete, directing callers here
    instead, and the difference is not cosmetic: a policy type is made *available* by enabling all
    features and then enabled or disabled per root, so the two can disagree.

    Empty for an OU, which has no policy types of its own, policy types are enabled on the root.

    Args:
        raw: A raw Root or OrganizationalUnit entry.

    Returns:
        The names of the enabled policy types, e.g. ["SERVICE_CONTROL_POLICY"].
    """
    return [
        entry.get("Type", "")
        for entry in raw.get("PolicyTypes", [])
        if entry.get("Status") == "ENABLED"
    ]


@tool
def get_organization_structure(
    region: str = "", max_accounts: int = _MAX_TREE_ACCOUNTS
) -> ToolResponse:
    """Map the organization's OU hierarchy, which accounts live in each OU, and its policy types.

    Use this tool to understand the multi-account structure AWS SRA is built around -
    e.g. whether a Security OU and Infrastructure OU exist and which accounts they
    contain. A gap exists if security/log-archive accounts are not isolated in a
    dedicated OU; configured is false when the org has no OUs at all (just a bare root).

    Args:
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.
        max_accounts: Maximum number of accounts to place in the tree. Defaults to 100, which keeps
            the response readable; raise it when the whole tree is needed to decide something,
            and read ``truncated`` to tell a complete tree from a prefix of one.

    Returns:
        On success, data has configured (true when at least one OU exists), region,
        message, and roots. Each root and OU node uses the same shape: id, name,
        accounts, organizational_units (child OUs), policy_type_statuses (every policy type the
        root reports, with its status, including PENDING_ENABLE and PENDING_DISABLE), and
        policy_types, the enabled
        policy types, which are a property of the root and are empty on an OU. Sets truncated=true
        if any
        pagination was capped, OU nesting/fan-out exceeded the limits, or the total
        account budget was reached; sets error_detail if any sub-call failed partway
        (the partial tree is still returned).
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    roots_result = paginate_all(SERVICE_ORGANIZATIONS, region, "list_roots", "Roots")
    if roots_result["status"] != "success":
        return roots_result

    state = OuWalkState(max_accounts=max(1, int(max_accounts)))
    roots = [_node(region, root, 0, state) for root in roots_result["data"]]

    # configured reflects whether any OU structure exists, since the agent uses this for
    # gap analysis ("is there a Security/Infrastructure OU?"). A bare root is a gap.
    has_ous = any(root["organizational_units"] for root in roots)
    message = (
        f"{len(roots)} root(s) mapped"
        if has_ous
        else "Organization has no OUs configured (accounts are not isolated by OU)"
    )
    return (
        ToolResponseBuilder(configured=has_ous, region=region, message=message)
        .add(roots=roots)
        .truncated(roots_result.get("truncated", False) or state.truncated)
        .errors(state.errors)
        .build()
    )
