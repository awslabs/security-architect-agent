# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What the Organizations predicates read, and the tool calls that produce it.

NOT exposed as @tool functions. Split from the predicates for the reason ``_config`` is: what one
AWS response looks like and what a check concludes from it change for different reasons.

Everything here is organization-wide -- Organizations is a global service and every check is a
global row -- so the lookups are made once, in the first assessed region, and shared by every
region's bundle. Only one bundle is ever read: the engine evaluates a global check against the
first assessed region's bundle. The rest exist so the shape matches the other four services.

**The OU tree is the only source for -02, -03, -04, -08 and -09.** There is no per-OU tool: the
five OU checks all read ``get_organization_structure``'s nested tree, which is bounded (depth 5,
100 child OUs per parent, and MAX_ACCOUNTS_FOR_ASSESSMENT accounts in total, which is what this
module asks for) and sets ``truncated`` when a bound was hit or a sub-call failed partway. That
flag is load-bearing rather than informational. A truncated tree cannot prove an OU is absent or
that an account is not in one, so ``OuTree.require_complete`` raises rather than letting a bound
turn into a FAIL against an organization that is correctly structured.
"""

import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

from sra_agent_core.assess._delegation import DelegatedAdminList, fetch_delegated_admins
from sra_agent_core.assess._evidence import Lookup, gather, not_looked_up
from sra_agent_core.assess._scope import AssessmentScope, merged_context
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.helpers.constants import GUARDDUTY_PRINCIPAL, SECURITYHUB_PRINCIPAL
from sra_agent_core.tools.organizations import (
    BEDROCK_POLICY,
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    RESOURCE_CONTROL_POLICY,
    SERVICE_CONTROL_POLICY,
    describe_organization,
    get_effective_policy,
    get_organization_structure,
    list_organization_accounts,
    list_organization_policies,
)

logger = logging.getLogger(__name__)

# The OUs the SRA names directly under the organization root, and the names SRA-ORGANIZATIONS-02,
# -03 and -04 look for. Compared case-insensitively: an OU named "security" is the Security OU by
# any reading a human would give it, and failing a customer for the capital letter would be a
# finding about spelling rather than about structure.
SECURITY_OU = "Security"
INFRASTRUCTURE_OU = "Infrastructure"
WORKLOADS_OU = "Workloads"

# The service principals whose delegated administrator the SRA places in the security tooling
# account, by the name evidence text gives each service.
SECURITY_TOOLING_PRINCIPALS: Mapping[str, str] = MappingProxyType(
    {GUARDDUTY_PRINCIPAL: "GuardDuty", SECURITYHUB_PRINCIPAL: "Security Hub"}
)


@dataclass(frozen=True)
class OrganizationalUnit:
    """One OU directly under the organization root, and the accounts in it.

    Only the accounts directly in the OU are recorded, not those in its children: an account in a
    child OU of Security is not in the Security OU, and SRA-ORGANIZATIONS-08 and -09 ask about the
    Security OU itself.
    """

    id: str
    name: str
    accounts: Tuple[str, ...] = ()

    def holds(self, account_id: str) -> bool:
        """Whether an account sits directly in this OU.

        Args:
            account_id: The account to look for.

        Returns:
            True when the account is in this OU.
        """
        return account_id in self.accounts


@dataclass(frozen=True)
class OuTree:
    """The organization's root and the OUs directly beneath it.

    Shared by every region's bundle, and the sole evidence for the five structural checks.
    """

    # The first root's id, which is what {root_id} means in every create-organizational-unit
    # remediation. "" when the tree could not be read.
    root_id: str = ""
    # The OUs directly under that root, in the order AWS returned them.
    top_level: Tuple[OrganizationalUnit, ...] = ()
    # The policy types enabled on that root, e.g. ("SERVICE_CONTROL_POLICY",). Read from ListRoots
    # rather than from DescribeOrganization's AvailablePolicyTypes, which AWS documents as
    # deprecated and incomplete: a type is made available by enabling all features and then enabled
    # or disabled per root, so the two can disagree and only this one answers "can a policy of this
    # type be attached today".
    policy_types: Tuple[str, ...] = ()
    # Every policy type the root reports and its status, so a type mid-transition (PENDING_ENABLE,
    # PENDING_DISABLE) is told apart from one that is absent. SRA-ORGANIZATIONS-10 reads this.
    policy_type_statuses: Mapping[str, str] = field(default_factory=dict)
    # Whether a bound was hit or a sub-call failed partway, making an absence unprovable.
    truncated: bool = False
    # What was truncated or which sub-call failed, for the SKIP reason.
    detail: str = ""
    # Why the tree could not be read at all.
    error: str = ""

    @property
    def readable(self) -> bool:
        """Whether the tree was retrieved.

        Returns:
            True when the tree may be reasoned about at all.
        """
        return not self.error

    def require(self) -> None:
        """Assert the tree may be read, raising the SKIP owed when it may not.

        Raises:
            Unassessable: When ``get_organization_structure`` failed, so the OU layout is unknown
                and "no Security OU" would be a false FAIL.
        """
        if not self.readable:
            raise Unassessable(f"the organization's OU structure could not be read: {self.error}")

    def require_complete(self, subject: str) -> None:
        """Assert the tree is complete enough to prove something is absent from it.

        Args:
            subject: What the predicate was about to conclude was absent, e.g. "the Security OU".

        Raises:
            Unassessable: When the tree could not be read, or when it was truncated. A truncated
                tree is evidence of what it does contain and no evidence of what it does not, and
                these predicates only reach here when they are about to report an absence.
        """
        self.require()
        if self.truncated:
            raise Unassessable(
                f"the organization's OU structure was returned incomplete"
                f"{f' ({self.detail})' if self.detail else ''}, so the absence of {subject} "
                f"could not be established"
            )

    def find(self, name: str) -> Optional[OrganizationalUnit]:
        """Look for a top-level OU by name, case-insensitively.

        Args:
            name: The OU name to look for, e.g. "Security".

        Returns:
            The OU, or None when no top-level OU carries that name.
        """
        wanted = name.strip().lower()
        return next((ou for ou in self.top_level if ou.name.strip().lower() == wanted), None)

    @property
    def names(self) -> str:
        """Render the top-level OU names for evidence text.

        Returns:
            The names, comma separated, or a phrase saying there are none.
        """
        if not self.top_level:
            return "no organizational units exist under the root"
        return ", ".join(ou.name or ou.id for ou in self.top_level)


@dataclass(frozen=True)
class OrganizationsEvidence:
    """Everything the Organizations predicates read.

    Frozen, and built once per region by ``gather_organizations_evidence`` -- though every field is
    organization-wide, so all the bundles carry the same lookups. The predicates are pure functions
    of this object, which is what makes them table-testable without an AWS mock.
    """

    region: str
    scope: AssessmentScope
    organization: Lookup
    accounts: Lookup
    tree: OuTree
    # ``list_policies`` per policy type, keyed by type, holding an entry only for a type the root
    # has enabled. A type that is off is not an unreadable lookup but a finding of its own, and the
    # call would answer PolicyTypeNotEnabledException anyway, so it is not made.
    policies: Mapping[str, Lookup] = field(default_factory=dict)
    # ``get_effective_policy(BEDROCK_POLICY)`` per ACTIVE account, keyed by account id, for
    # SRA-ORGANIZATIONS-12. Empty when the type is not enabled on the root, since no Bedrock policy
    # can then be in effect anywhere and the answer for every account is already known, and when
    # the account list could not be read in full, which ``bedrock_accounts_error`` says.
    effective_bedrock: Mapping[str, Lookup] = field(default_factory=dict)
    # Why the per-account reads were not made although the type is enabled, or "".
    bedrock_accounts_error: str = ""
    # The delegated administrators registered for each of SECURITY_TOOLING_PRINCIPALS, in that
    # order, for SRA-ORGANIZATIONS-08 to name. Read only when context.json records that the
    # organization has no security tooling account, and empty otherwise.
    security_tooling_admins: Tuple[DelegatedAdminList, ...] = ()

    def context(self, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
        """Build the remediation placeholder values for a verdict from this evidence.

        Args:
            extra: Per-check facts the predicate observed.

        Returns:
            The merged placeholder map, carrying ``{root_id}`` for the three OU-creation variants
            whenever the root was readable.
        """
        values: Dict[str, Any] = {}
        if self.tree.root_id:
            values["root_id"] = self.tree.root_id
        values.update(extra or {})
        return merged_context(self.scope, self.region, values)

    def account_label(self, account_id: str) -> str:
        """Render an account as "id (name)" for evidence text.

        Args:
            account_id: The account to label.

        Returns:
            The label, falling back to the bare id when the account list was unreadable or the
            account is not in the organization.
        """
        for entry in self.accounts.get("accounts") or ():
            if isinstance(entry, dict) and str(entry.get("account_id") or "") == account_id:
                name = str(entry.get("name") or "")
                return f"{account_id} ({name})" if name else account_id
        return account_id


def _ou_accounts(node: Mapping[str, Any]) -> Tuple[str, ...]:
    """Read the account ids directly under one tree node.

    Args:
        node: One root or OU node from ``get_organization_structure``.

    Returns:
        The account ids, in the order AWS returned them.
    """
    accounts: List[str] = []
    for entry in node.get("accounts") or ():
        if not isinstance(entry, dict):
            continue
        account_id = str(entry.get("account_id") or "")
        if account_id and account_id not in accounts:
            accounts.append(account_id)
    return tuple(accounts)


def _read_tree(lookup: Lookup) -> OuTree:
    """Reduce a ``get_organization_structure`` lookup to the root and its top-level OUs.

    Args:
        lookup: The lookup.

    Returns:
        The tree. Unreadable when the call failed or when it returned no root at all -- an
        organization always has one, so no root means the response says nothing about the layout.
    """
    if not lookup.ok:
        return OuTree(error=lookup.error)

    roots = [r for r in (lookup.get("roots") or ()) if isinstance(r, dict)]
    if not roots:
        return OuTree(
            error="organizations:ListRoots returned no organization root, so the OU layout is "
            "unknown"
        )
    if len(roots) > 1:
        # AWS supports exactly one root today. If that ever changes, the SRA's "directly under the
        # root" wording needs revisiting rather than silently meaning "under the first root".
        logger.warning(
            "The organization reported %d roots; reading the OU layout from the first", len(roots)
        )

    root = roots[0]
    top_level = tuple(
        OrganizationalUnit(
            id=str(ou.get("id") or ""),
            name=str(ou.get("name") or ""),
            accounts=_ou_accounts(ou),
        )
        for ou in (root.get("organizational_units") or ())
        if isinstance(ou, dict)
    )
    return OuTree(
        root_id=str(root.get("id") or ""),
        top_level=top_level,
        policy_types=tuple(
            str(policy_type) for policy_type in (root.get("policy_types") or ()) if policy_type
        ),
        policy_type_statuses=MappingProxyType(
            {
                str(policy_type): str(status)
                for policy_type, status in (root.get("policy_type_statuses") or {}).items()
            }
        ),
        truncated=bool(lookup.get("truncated")),
        detail=lookup.text("error_detail"),
    )


def gather_organizations_evidence(scope: AssessmentScope) -> Mapping[str, OrganizationsEvidence]:
    """Gather every Organizations lookup the predicates read.

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code. All of them carry the same
        lookups: every Organizations check is a global row, so only the first region's bundle is
        ever read.
    """
    region = scope.regions[0]
    # Attempted rather than gated on the caller's identity, which is what this used to do. These
    # four reads answer for a registered delegated administrator as well as for the management
    # account, and refusing to make them cost every such customer all seven gradeable Organizations
    # checks -- reported as unassessed with a reason naming an account they had deliberately chosen
    # not to run from.
    #
    # Attempting them cannot produce a false FAIL, which is the only thing the gate was protecting
    # against. Every predicate in this service calls OuTree.require(), require_complete() or
    # Lookup.require() before it can conclude that anything is absent, and those raise Unassessable,
    # which the engine turns into a SKIP. The one path from a failed lookup to a FAIL is the literal
    # AWSOrganizationsNotInUseException match in ``_no_organization``, and that is AWS stating there
    # is no organization rather than declining to say. So an AccessDenied here reads as "not
    # assessed", with AWS's own wording, from exactly the code an absent OU would take.
    #
    # Which credentials these use is the plan's business, not this module's: ``_scope`` routes the
    # pass that owns the evidence-gated services to the ambient credentials and attributes what it
    # finds to the management account, so this gatherer is never reached at all for an account whose
    # pass does not claim the Organizations checks.
    organization = gather(describe_organization, region, region=region)
    # The whole list, not the tool's default cap: SRA-ORGANIZATIONS-12 reads one effective policy
    # per ACTIVE account and skips when the list is truncated. account_label names accounts from it
    # too.
    accounts = gather(
        list_organization_accounts, region, MAX_ACCOUNTS_FOR_ASSESSMENT, region=region
    )
    # The ceiling, not the tool's default: every OU check reports an absence only from a complete
    # tree, so a tree capped at the agent's 100 accounts made all five skip in any larger
    # organization.
    tree = _read_tree(
        gather(get_organization_structure, region, MAX_ACCOUNTS_FOR_ASSESSMENT, region=region)
    )
    # Only for a type the root has enabled, which the tree above is what reports. One call per
    # enabled type, organization-wide: two at most, and none at all for an organization using
    # neither. A disabled type needs no call to grade, it is the finding.
    policies = MappingProxyType(
        {
            policy_type: gather(list_organization_policies, policy_type, region, region=region)
            for policy_type in (SERVICE_CONTROL_POLICY, RESOURCE_CONTROL_POLICY, BEDROCK_POLICY)
            if policy_type in tree.policy_types
        }
    )
    effective_bedrock, bedrock_accounts_error = _effective_bedrock_policies(tree, accounts, region)
    security_tooling_admins = _security_tooling_admins(scope, region)

    return {
        assessed: OrganizationsEvidence(
            region=assessed,
            scope=scope,
            organization=organization,
            accounts=accounts,
            tree=tree,
            policies=policies,
            effective_bedrock=effective_bedrock,
            bedrock_accounts_error=bedrock_accounts_error,
            security_tooling_admins=security_tooling_admins,
        )
        for assessed in scope.regions
    }


def gather_absent_placement_evidence(
    scope: AssessmentScope,
) -> Mapping[str, OrganizationsEvidence]:
    """Gather what SRA-ORGANIZATIONS-08 and -09 read for a designated account recorded absent.

    The gatherer for a run that leaves Organizations out but still owes those checks (see
    ``absent_placement_checks``). Their absent branch reads the scope and, for -08, the delegated
    administrator lists, so only those lists are read. The organization, account list and OU tree
    are not looked up, and carry why.

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code, all sharing the same reads.
    """
    region = scope.regions[0]
    reason = (
        "Organizations was not selected for this run, which evaluates only the placement check of "
        "a designated account the customer recorded absent"
    )
    skipped = Lookup.not_looked_up(reason)
    tree = OuTree(error=not_looked_up(reason))
    security_tooling_admins = _security_tooling_admins(scope, region)
    return {
        assessed: OrganizationsEvidence(
            region=assessed,
            scope=scope,
            organization=skipped,
            accounts=skipped,
            tree=tree,
            security_tooling_admins=security_tooling_admins,
        )
        for assessed in scope.regions
    }


def _security_tooling_admins(scope: AssessmentScope, region: str) -> Tuple[DelegatedAdminList, ...]:
    """Read the delegated administrators of SECURITY_TOOLING_PRINCIPALS for SRA-ORGANIZATIONS-08.

    Args:
        scope: The resolved assessment scope.
        region: The region to make the calls in.

    Returns:
        One list per principal, in SECURITY_TOOLING_PRINCIPALS order, while the security tooling
        account is recorded absent, and an empty tuple, with no call made, otherwise.
    """
    if not scope.audit_account_absent:
        return ()
    return tuple(
        fetch_delegated_admins(principal, region) for principal in SECURITY_TOOLING_PRINCIPALS
    )


def active_account_ids(accounts: Lookup) -> List[str]:
    """Give the ACTIVE account ids in a ``list_organization_accounts`` lookup.

    The one definition of the accounts SRA-ORGANIZATIONS-12 reads a policy for and grades, so the
    gatherer and the check cannot disagree about which accounts those are.

    Args:
        accounts: ``list_organization_accounts``.

    Returns:
        The account ids, sorted, each once.
    """
    return sorted(
        {
            str(entry.get("account_id") or "")
            for entry in accounts.get("accounts") or ()
            if isinstance(entry, dict) and str(entry.get("status") or "").upper() == "ACTIVE"
        }
        - {""}
    )


def _effective_bedrock_policies(
    tree: OuTree, accounts: Lookup, region: str
) -> Tuple[Mapping[str, Lookup], str]:
    """Read the effective Bedrock policy of every ACTIVE account, when one can be in effect.

    One DescribeEffectivePolicy per account, all from this credential set: the management account
    answers it for any account in the organization. Not made when BEDROCK_POLICY is not enabled on
    the root, because no Bedrock policy can then reach any account. That is SRA-ORGANIZATIONS-10's
    finding, and SRA-ORGANIZATIONS-12 fails every account on it without asking.

    Args:
        tree: The organization's root, whose enabled policy types decide whether to read.
        accounts: ``list_organization_accounts``.
        region: The region to make the calls in.

    Returns:
        The lookups by account id, and why they were not made although they would be needed ("" if
        they were, or were not needed).
    """
    if BEDROCK_POLICY not in tree.policy_types:
        return MappingProxyType({}), ""
    if not accounts.ok:
        return (
            MappingProxyType({}),
            f"the organization's accounts could not be listed: {accounts.error}",
        )
    if accounts.get("truncated"):
        return MappingProxyType({}), "the organization's account list was returned incomplete"
    active = active_account_ids(accounts)
    return (
        MappingProxyType(
            {
                account_id: gather(
                    get_effective_policy,
                    BEDROCK_POLICY,
                    account_id,
                    region,
                    region=region,
                    detail=account_id,
                )
                for account_id in active
            }
        ),
        "",
    )
