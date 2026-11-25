# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reading the role deployment's own record of where it reached.

NOT exposed as @tool functions. One call, made once per assessment before any account is read, whose
whole purpose is to earn the right to say "the role was never deployed here" instead of "access was
denied here". ``helpers/role_deployment`` holds the answer; this module obtains it.

Why the distinction is worth a call at all is argued once, in ``helpers/role_deployment``. What
matters here is where the answer comes from: the StackSet ``SraAgentCustomerRoleOrg`` creates. That
template is the recommended deployment path precisely because it is the one that keeps a record --
it names every account it reached and the state of each, which is the only authority available for
a question AWS itself will not answer.

Three properties this read has to have, all of them about not overclaiming:

* **Best-effort.** A customer who deployed per-account, or who has not deployed the org template, or
  whose agent role lacks ``cloudformation:ListStackInstances``, gets exactly the assessment they got
  before this module existed. None of those is an error; two of them are documented deployment
  options. So every failure path returns no authority and nothing is logged above ``info``. The one
  exception is a read made as a delegated administrator that failed for a reason other than the
  StackSet not existing or the caller not being registered (both deployment choices). That is
  reported once in the run's errors, with a remedy only when the failure names one. See
  ``_delegated_read_remedy``.
* **All or nothing.** A truncated instance list is discarded rather than used, because the accounts
  past the cap are indistinguishable from accounts with no instance, and using a prefix would report
  the role missing from accounts it is deployed to. This is the rule ``Lookup.require_complete``
  applies for the same reason.
* **Made with the agent's own credentials.** Called from outside the fan-out, so no
  ``target_account`` block is in effect. Inside one, ``safe_call`` would build its client by
  assuming the customer role in whichever account the worker reads -- and asking a member account
  about the StackSet that was supposed to deploy to it is both wrong and circular.
  From the management account that is a plain read. From anywhere else it is a read as a StackSets
  delegated administrator, which works only if the caller is registered as one; see ``_call_as``.
"""

import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Tuple, cast

from sra_agent_core.helpers import sanitized_message
from sra_agent_core.helpers.actions import actions_for_method
from sra_agent_core.helpers.safe_call import (
    grant_fixes_refusal,
    is_stacksets_not_registered,
    paginate_all,
    safe_call,
)
from sra_agent_core.helpers.untrusted import for_log

_SERVICE_MANAGED = "SERVICE_MANAGED"

logger = logging.getLogger(__name__)

# The default of pRoleStackSetName in ``templates/template-org.yaml`` and
# ``templates/template-operator.yaml``. The agent reads the StackSet by name and does not deploy it,
# so it uses the same default; SRA_AGENT_ROLE_STACK_SET overrides it.
DEFAULT_ROLE_STACK_SET = "SraAgentCustomerRole"

# For a customer who renamed the StackSet, or who runs several. Not a required setting: the default
# is what the template we ship creates.
ROLE_STACK_SET_ENV = "SRA_AGENT_ROLE_STACK_SET"

# How the StackSet is addressed. A service-managed StackSet always lives in the management account,
# including one a delegated administrator created, so the read is the default SELF from the
# management account and DELEGATED_ADMIN from any other account, derived from the caller.
_CALL_AS_DELEGATED_ADMIN = "DELEGATED_ADMIN"

# What a DELEGATED_ADMIN read needs, named in the remedy logged when the caller is not registered.
_STACKSETS_PRINCIPAL = "member.org.stacksets.cloudformation.amazonaws.com"

# The one error both reads model: the StackSet does not exist, as opposed to the read being refused.
_STACK_SET_NOT_FOUND = "StackSetNotFoundException"

# The codes IAM returns for a refused CloudFormation call.
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException"})

# The two reads of the management account's StackSet, which the refused-read remedy names as the
# grant to add, from the permissions manifest. Both are NO_CUSTOMER_GRANT: the operator role holds
# them, not SraAgentCustomerRole, so safe_call adds no grant clause for either.
_STACKSET_READS = actions_for_method("cloudformation", "describe_stack_set") | actions_for_method(
    "cloudformation", "list_stack_instances"
)

# The operator role's statement that grants both reads, named so a reader can find it in
# template-operator.yaml, and the parameter that decides which account's StackSet it names.
_COVERAGE_GRANT_SID = "ReadRoleDeploymentCoverage"
_MANAGEMENT_ACCOUNT_PARAMETER = "pManagementAccountId"


@dataclass(frozen=True)
class RoleDeploymentRead:
    """What the StackSet read established, and what the report should say about how it went."""

    # Account id to whether the role is deployed there, or None for no authority.
    deployments: Optional[Dict[str, bool]] = None
    # A report line, set only when a read made as a delegated administrator failed for a reason
    # that is not a deployment choice; see ``_delegated_read_note``.
    note: str = ""


# An organization root id, which is what a StackSet has to be targeting before an account's
# *absence* from its instance list can mean anything. See ``_targets_whole_organization``.
_ORG_ROOT_ID = re.compile(r"^r-[0-9a-z]{4,32}$")

# A ceiling far above any real organization (the AWS default account quota is orders of magnitude
# below it). Reaching it means the list is a prefix, which discards the authority -- so this is not
# a cap on how much we use, it is the point at which we stop believing we have the whole picture.
# Enforced by ``paginate_all``, which bounds the walk by pages rather than by items.
_MAX_INSTANCES = 20000

# The states in which a stack instance that has no stack can be believed to have none. Deliberately
# *not* "anything other than SUCCEEDED", which was this module's first answer and was wrong in the
# direction that matters: ``DetailedStatus`` describes the last *operation* on the instance, not
# whether a role exists in the account now. A FAILED update leaves the role the previous successful
# create put there. INOPERABLE is what a failed *delete* leaves behind, so the stack is still there
# by definition. PENDING and RUNNING may be an update to a working instance.
# SKIPPED_SUSPENDED_ACCOUNT is an account nobody can read anyway.
#
# So the operation status alone never decides this. It is read only to corroborate the direct signal
# below, and only these two values -- a create that reached a terminal failure, or one AWS cancelled
# before it started -- can combine with "no stack" to mean the role never arrived.
_NEVER_CREATED_DETAILED_STATUSES = frozenset({"FAILED", "CANCELLED"})

# The direct signal, and the reason this does not have to guess from operation states: ``StackId``
# is populated only once CloudFormation has actually created a stack in the account. The org
# template's stack contains exactly one resource, the role, so a stack that exists is a role that
# exists. An instance carrying a StackId is therefore an account whose refusal is a permissions
# problem however badly its last operation went, and an instance with no StackId never got as far as
# creating anything.
_STACK_ID = "StackId"


def _call_as(management_account_id: str, caller_id: str) -> Dict[str, str]:
    """Work out how the caller has to address a StackSet that lives in the management account.

    Args:
        management_account_id: The organization's management account, or "" when unresolved.
        caller_id: The account the agent's own credentials belong to, or "" when not known.

    Returns:
        ``{"CallAs": "DELEGATED_ADMIN"}`` when both are known and differ, otherwise no keyword at
        all, so a run from the management account sends exactly the call it always sent.
    """
    if management_account_id and caller_id and caller_id != management_account_id:
        return {"CallAs": _CALL_AS_DELEGATED_ADMIN}
    return {}


def _is_not_registered(result: Mapping[str, Any]) -> bool:
    """Whether a failed read says the caller is not a StackSets delegated administrator.

    Args:
        result: The failed ToolResponse.

    Returns:
        True for the not-registered ValidationError only; ``safe_call`` defines the match.
        Unmatched wording gets no remedy.
    """
    return is_stacksets_not_registered(
        str(result.get("code") or ""), str(result.get("message") or "")
    )


def _delegated_read_remedy(result: Mapping[str, Any], caller_id: str) -> str:
    """Say what would fix a failed delegated-administrator read, when the failure says.

    Only two failures name their own fix, and they need different ones.

    Args:
        result: The failed ToolResponse.
        caller_id: The account the read was made from.

    Returns:
        A remedy clause, or "" when the failure does not say what caused it: throttling, a
        different validation error, anything unexpected. Those are reported without a remedy rather
        than with a guessed one. "" too for a refusal that the grant cannot fix: an explicit deny,
        an implicit deny by a policy other than the role's own, or a refusal of an action other
        than the two StackSet reads (sts:AssumeRole, say). safe_call's own clauses name the fix
        for those.
    """
    code = str(result.get("code") or "")
    if _is_not_registered(result):
        # Optional: the registration also allows StackSet writes to every member account.
        return (
            f"registering {caller_id} as a delegated administrator for {_STACKSETS_PRINCIPAL} "
            f"would let the report tell them apart, but it is optional: it also lets {caller_id} "
            f"deploy StackSets into every member account, so read what it grants in "
            f"'2. The assessment role' in the repository README before adding it"
        )
    if code in _ACCESS_DENIED_CODES:
        # The same test safe_call applies to its own grant clause, on AWS's message.
        if not grant_fixes_refusal(str(result.get("message") or ""), _STACKSET_READS):
            return ""
        # Refused by IAM before CloudFormation looked at the registration, so the registration is
        # not in question. The commonest cause is an operator role deployed outside the management
        # account without the parameter that makes its grant name the management account's StackSet.
        return (
            f"the agent's role needs {' and '.join(sorted(_STACKSET_READS))} "
            f"on the StackSet in the management account "
            f"(template-operator.yaml grants them as {_COVERAGE_GRANT_SID}); an operator role "
            f"deployed outside the management account also needs {_MANAGEMENT_ACCOUNT_PARAMETER} "
            f"set, or that grant names {caller_id}'s StackSet instead"
        )
    return ""


def _reason_before_remedy(result: Mapping[str, Any]) -> str:
    """Name the failure for a note that ``_delegated_read_remedy`` gives the remedy for.

    Args:
        result: The failed ToolResponse, from safe_call or paginate_all.

    Returns:
        safe_call's ``safe_message``, which for the two StackSet reads carries no grant clause
        because both are NO_CUSTOMER_GRANT, so the note gives one remedy and keeps a policy-type or
        refused-action clause; ``"operation: code"`` when there is no ``safe_message``, in place of
        the generic summary that says to check IAM permissions; else the sanitized message.
    """
    safe_message = str(result.get("safe_message") or "")
    if safe_message:
        return safe_message
    operation, code = result.get("operation"), result.get("code")
    return f"{operation}: {code}" if operation and code else sanitized_message(result)


def _delegated_read_note(
    result: Optional[Mapping[str, Any]], stack_set_name: str, caller_id: str
) -> str:
    """Say, once for the report, that a read made as a delegated administrator failed.

    A failure that is a deployment choice stays in the log: a StackSet that does not exist (most
    often because the role was deployed another way), and a caller that is not registered (the
    registration is optional).
    Any other failure is a fault, and without the read every account whose role cannot be assumed
    reads as ``access_denied`` for the whole run, so it gets a report line. The remedy is added only
    when the failure names it; see ``_delegated_read_remedy``.

    Args:
        result: The failed ToolResponse, or None when nothing failed.
        stack_set_name: The StackSet that was read.
        caller_id: The account the read was made from.

    Returns:
        The report line, or "" for no failure, a missing StackSet, or an unregistered caller.
    """
    if result is None or result.get("code") == _STACK_SET_NOT_FOUND or _is_not_registered(result):
        return ""
    remedy = _delegated_read_remedy(result, caller_id)
    # ``result`` is always a safe_call or paginate_all error here, so its message is replaced.
    reason = _reason_before_remedy(result) if remedy else sanitized_message(result)
    note = (
        f"the role-deployment StackSet {stack_set_name} could not be read from {caller_id} as a "
        f"StackSets delegated administrator ({reason}), so an account whose "
        f"role cannot be assumed is reported as access_denied rather than role_not_deployed"
    )
    return f"{note}; {remedy}" if remedy else note


def _targets_whole_organization(
    region: str, stack_set_name: str, call_as: Optional[Mapping[str, str]] = None
) -> Tuple[bool, Optional[Mapping[str, Any]]]:
    """Whether this StackSet is aimed at the organization root, so absence from it means something.

    The check that makes the *absence* half of this module's answer honest, and it was missing. An
    account with no stack instance is the case worth reporting -- it is what an auto-deploying
    rollout that has not arrived yet looks like -- but "no instance" only means "no role" if the
    StackSet was supposed to reach the account in the first place. Aimed at two OUs out of five, it
    says nothing about the other three, and every account in them would have been reported as
    missing a role it may well have.

    Deciding this by joining accounts to OUs would need ``organizations:ListParents`` and a walk up
    the tree per account. Root targeting is the same question answered in one call, and it is what
    the template we ship does by default, so the common case is covered and the uncommon one
    degrades to the behaviour that predates this module.

    Args:
        region: The region the StackSet lives in.
        stack_set_name: The StackSet to describe.
        call_as: The ``CallAs`` keyword from ``_call_as``, or None for none.

    Returns:
        A ``(targets_root, failure)`` pair. ``targets_root`` is True only when every organizational
        unit id the StackSet reports is an organization root, and False for an OU-scoped StackSet,
        a self-managed one, and any read that failed -- all of which mean this module declines to
        interpret absence. ``failure`` is the failed ToolResponse when the describe itself failed,
        and None otherwise.
    """
    addressing = dict(call_as or {})

    def _describe(client: Any) -> Dict[str, Any]:
        """Describe the StackSet.

        Args:
            client: The CloudFormation client safe_call built.

        Returns:
            The ``StackSet`` structure.
        """
        response = client.describe_stack_set(StackSetName=stack_set_name, **addressing)
        return cast(Dict[str, Any], response.get("StackSet", {}))

    result = safe_call("cloudformation", region, "describe_stack_set", _describe)
    if result["status"] != "success":
        # Info like every other failure here. Uses the same remedy as the report's note.
        cause = _delegated_read_remedy(result, "this account") if addressing else ""
        remedy = f" To fix: {cause}." if cause else ""
        logger.info(
            "Could not describe StackSet %s, so an account missing from its instance list cannot "
            "be read as an account the role never reached: %s.%s",
            stack_set_name,
            for_log(result.get("message")),
            remedy,
        )
        return False, result

    stack_set = result["data"]
    if stack_set.get("PermissionModel") != _SERVICE_MANAGED:
        # A self-managed StackSet has no organizational targeting at all, so there is no set of
        # accounts it was supposed to reach and nothing absence can be measured against.
        logger.info(
            "StackSet %s is not SERVICE_MANAGED, so absence from it says nothing about an account.",
            stack_set_name,
        )
        return False, None

    unit_ids = stack_set.get("OrganizationalUnitIds") or []
    if not isinstance(unit_ids, list) or not unit_ids:
        return False, None
    if all(isinstance(unit, str) and _ORG_ROOT_ID.match(unit) for unit in unit_ids):
        return True, None
    logger.info(
        "StackSet %s targets %s rather than the organization root, so accounts outside those units "
        "are not reported as missing the role -- there is no record of whether it was ever sent to "
        "them. Deploy the org template at the root, or expect those accounts to read as refusals.",
        stack_set_name,
        unit_ids,
    )
    return False, None


def _stack_set_name() -> str:
    """The StackSet to ask about.

    Returns:
        The configured name, or the default the shipped template creates.
    """
    return os.environ.get(ROLE_STACK_SET_ENV, "").strip() or DEFAULT_ROLE_STACK_SET


def _deployed_accounts(summaries: List[Any]) -> Optional[Dict[str, bool]]:
    """Reduce stack instance summaries to one answer per account, or decline to answer at all.

    Args:
        summaries: ``ListStackInstances`` summaries, one per (account, region).

    Returns:
        Account id to whether a usable role is deployed there, or None when a summary could not be
        read. Combined with ``or`` rather than the last value seen, so a second region's failed
        instance cannot override a succeeded one.

        ``True`` means a stack exists in the account, so a role exists there. ``False`` is reserved
        for the one case this module is willing to assert: an instance that never created a stack
        and whose create reached a terminal failure. Anything in between -- an instance
        mid-operation, one left INOPERABLE by a failed delete, one whose status the API did not
        spell -- is ``True``, because "we cannot tell" and "the role is there" have to reach a
        reader the same way, and only one of them is safe to say.

        None rather than a partial map for an unreadable summary, because absence from this map is
        itself a claim: silently dropping an account we could not parse would assert the strongest
        thing about the account we understood least. This is the same rule the module's "all or
        nothing" property applies to a truncated list, for the same reason.
    """
    deployments: Dict[str, bool] = {}
    for summary in summaries:
        if not isinstance(summary, Mapping):
            logger.warning(
                "A stack instance summary was not a mapping (%s); discarding the whole answer "
                "rather than treating the account it described as having no role.",
                type(summary).__name__,
            )
            return None
        account_id = str(summary.get("Account", "")).strip()
        if not account_id:
            logger.warning(
                "A stack instance summary named no account; discarding the whole answer rather "
                "than silently omitting an account, since omission is what this map reads as "
                "'the role was never deployed there'."
            )
            return None
        status = summary.get("StackInstanceStatus")
        detailed = ""
        if isinstance(status, Mapping):
            detailed = str(status.get("DetailedStatus", "")).strip()
        has_stack = bool(str(summary.get(_STACK_ID, "")).strip())
        never_created = not has_stack and detailed in _NEVER_CREATED_DETAILED_STATUSES
        deployments[account_id] = deployments.get(account_id, False) or not never_created
    return deployments


def resolve_role_deployments(
    region: str,
    management_account_id: str = "",
    caller_id: str = "",
    management_role_absent: bool = False,
) -> RoleDeploymentRead:
    """Ask the role's StackSet which accounts it has reached.

    Args:
        region: The region to make the CloudFormation call in. A StackSet lives in exactly one
            region, and the assessment's region is where the org template was deployed.
        management_account_id: The organization's management account, when one was resolved. Added
            as deployed rather than looked for among the instances, because the org template creates
            the management account's role as a **direct resource** -- a service-managed StackSet
            targeting the organization root deploys to member accounts only. Without this the
            management account would be the one account confidently reported as missing the role it
            certainly has.
        caller_id: The account the agent's own credentials belong to. When it is not the management
            account, both reads are made as a StackSets delegated administrator.
        management_role_absent: Whether the customer has said the management account has no role.
            The management account is then left out of the map rather than added as deployed.

    Returns:
        The map of account id to whether the role is deployed there, or None for it when no
        authority could be established, which is an ordinary outcome and not a failure (see the
        module docstring). The note is set only when a read made as a delegated administrator
        failed for a reason other than a missing StackSet or an unregistered caller.
    """
    stack_set_name = _stack_set_name()
    call_as = _call_as(management_account_id, caller_id)
    targets_root, failure = _targets_whole_organization(region, stack_set_name, call_as)
    if not targets_root:
        # Asked first, and it is the cheaper call: without root targeting nothing this module could
        # learn from the instance list would be usable, so there is no reason to fetch it.
        return RoleDeploymentRead(
            note=_delegated_read_note(failure, stack_set_name, caller_id) if call_as else ""
        )

    result = paginate_all(
        "cloudformation",
        region,
        "list_stack_instances",
        "Summaries",
        max_items=_MAX_INSTANCES,
        StackSetName=stack_set_name,
        **call_as,
    )
    if result["status"] != "success":
        # info, not warning. The commonest cause by a wide margin is a customer who deployed the
        # per-account template, for whom there is no StackSet and never will be, and telling them
        # once per assessment that a thing they chose not to use is missing is noise.
        cause = _delegated_read_remedy(result, "this account") if call_as else ""
        logger.info(
            "Could not read stack instances for StackSet %s, so a refused account cannot be "
            "distinguished from an undeployed one: %s.%s",
            stack_set_name,
            for_log(result.get("message")),
            f" To fix: {cause}." if cause else "",
        )
        return RoleDeploymentRead(
            note=_delegated_read_note(result, stack_set_name, caller_id) if call_as else ""
        )

    if result.get("truncated"):
        logger.warning(
            "StackSet %s reported more than %d stack instances, so the list is a prefix and is "
            "being discarded: an account past the cap is indistinguishable from an account with no "
            "role, and reporting the role missing where it is deployed is the worse error.",
            stack_set_name,
            _MAX_INSTANCES,
        )
        return RoleDeploymentRead()

    deployments = _deployed_accounts(result["data"])
    if deployments is None:
        return RoleDeploymentRead()
    if not deployments:
        # An empty list from a StackSet that exists. Treated as no authority by
        # ``record_role_deployments``, and said here so the reason appears in a log next to the
        # StackSet name: far more likely the wrong StackSet, or one whose first deployment has not
        # started, than a real claim that no account in the organization has the role.
        logger.info(
            "StackSet %s reports no stack instances; not classifying any account's refusal as an "
            "undeployed role on the strength of it.",
            stack_set_name,
        )
        return RoleDeploymentRead()

    if management_account_id and not management_role_absent:
        deployments[management_account_id] = True
    return RoleDeploymentRead(deployments=deployments)
