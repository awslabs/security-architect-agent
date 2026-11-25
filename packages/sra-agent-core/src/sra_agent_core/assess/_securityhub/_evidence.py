# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What the Security Hub predicates read, and the tool calls that produce it.

NOT exposed as @tool functions. Split from the predicates for the reason ``_config`` is: what one
AWS response looks like and what a check concludes from it change for different reasons.

Three things about the shape are worth knowing before reading the predicates.

**Everything hangs off whether the hub is enabled in the region.** ``describe_hub`` is the only call
that reports a disabled hub as a *fact*, ``helpers.safe_call`` classifies Security Hub's
``InvalidAccessException`` as ``not_enabled``, and ``check_securityhub_status`` turns that into
``configured=false``. Every other Security Hub API answers the same situation with an error, which
is ignorance rather than evidence. So the hub lookup is read first and ``require_hub`` is what the
other predicates call, exactly as GuardDuty's predicates call ``_require_detector``: one missing hub
produces SRA-SECURITYHUB-01's finding and skips the rest, rather than ten findings restating it.

**Two administrator records, and they answer different questions.** ``admins`` is Security Hub's own
``ListOrganizationAdminAccounts`` for this region, who Security Hub thinks administers it, and
whether that registration finished. ``delegated`` is the Organizations view for
``securityhub.amazonaws.com``, which is organization-wide and so fetched once. SRA-SECURITYHUB-03
and -06 exist because those two can disagree, so neither record can stand in for the other.

**The organization accounts are read from the audit account, where the call is often not allowed.**
SRA-SECURITYHUB-08 cross-references ``organizations:ListAccounts`` against Security Hub's member
list, and it is an audit-account row, so the Organizations call is made from an account that is only
permitted to make it if it is *also* a delegated administrator for Organizations itself. When it is
not, the lookup fails and -08 skips, which is the honest outcome: without the organization's
account list there is no way to tell a member that is missing from one that does not exist.
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

from sra_agent_core.assess._delegation import (
    DelegatedAdminList,
    ServiceAdmins,
    fetch_delegated_admins,
    not_looked_up,
)
from sra_agent_core.assess._evidence import Lookup, gather
from sra_agent_core.assess._regions import gather_regions
from sra_agent_core.assess._scope import (
    ACCOUNT_TYPE_AUDIT,
    ACCOUNT_TYPE_MANAGEMENT,
    AssessmentScope,
    merged_context,
)
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.helpers import ErrorType
from sra_agent_core.helpers.constants import SECURITYHUB_PRINCIPAL
from sra_agent_core.tools.organizations import (
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    list_organization_accounts,
)
from sra_agent_core.tools.securityhub import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    check_securityhub_status,
    get_securityhub_administrator_account,
    get_securityhub_configuration_policies,
    get_securityhub_configuration_policy,
    get_securityhub_finding_aggregators,
    get_securityhub_members,
    get_securityhub_org_configuration,
    get_securityhub_product_integrations,
    get_securityhub_standards,
    get_securityhub_v2_status,
)

logger = logging.getLogger(__name__)

# How Security Hub names itself in the SKIP reason its administrator record raises.
SECURITYHUB = "Security Hub"

# The status a standards subscription reports once it is actually evaluating the account. A
# subscription that merely exists (PENDING, FAILED) is enabled and not yet evaluating anything.
# Mirrors tools/securityhub/_checks.py's ``_STATUS_READY``.
STANDARD_READY = "READY"

# The member status that means an account is enrolled and reporting. Mixed case, as Security Hub
# spells it, unlike every other status in this package, which is uppercase. Mirrors
# ``_MEMBER_STATUS_ENABLED``.
MEMBER_ENABLED = "Enabled"

# The organization configuration values SRA-SECURITYHUB-04 and -10 read. CENTRAL means member
# accounts are onboarded by configuration policy rather than by the AutoEnable toggle, and AWS
# forces AutoEnable false in that mode; the status says whether central configuration finished
# applying. Mirrors ``_CONFIG_TYPE_CENTRAL`` and ``_CONFIG_STATUS_ENABLED``.
CONFIGURATION_CENTRAL = "CENTRAL"
CONFIGURATION_LOCAL = "LOCAL"
CONFIGURATION_ENABLED = "ENABLED"

# What AutoEnableStandards has to be for a new member account to receive the default standards.
# The other value is NONE, and SRA-SECURITYHUB-02's remediation names DEFAULT directly.
AUTO_ENABLE_STANDARDS_DEFAULT = "DEFAULT"

# The organization account status SRA-SECURITYHUB-08 counts. A SUSPENDED account is being closed
# and cannot be enrolled as a Security Hub member, which is why the check's title says "active".
ACCOUNT_ACTIVE = "ACTIVE"

# Why the checks needing the hub were not evaluated, when the region has no hub. Names the check
# that reports the missing hub itself, so a reader of the report is not left looking for it.
_NO_HUB = (
    "Security Hub is not enabled in this region, so there is nothing to read its configuration, "
    "standards, members or organization settings from; SRA-SECURITYHUB-01 reports the missing hub "
    "itself"
)


@dataclass(frozen=True)
class SecurityHubEvidence:
    """Everything the Security Hub predicates read, for one region.

    Frozen, and built once per region by ``gather_securityhub_evidence``. The predicates are pure
    functions of this object, which is what makes them table-testable without an AWS mock.
    """

    region: str
    scope: AssessmentScope
    # describe_hub for this region. A successful call reporting configured=false is the FAIL
    # SRA-SECURITYHUB-01 exists for, and the reason every other check may skip.
    hub: Lookup
    # get_enabled_standards for this region.
    standards: Lookup
    # describe_organization_configuration, read from the delegated administrator. Only meaningful
    # from the audit account, which is where the four checks reading it are gated to.
    organization: Lookup
    # list_members, read from the delegated administrator.
    members: Lookup
    # list_enabled_products_for_import: the product integrations this hub is subscribed to. Read
    # instead of the active findings, whose product names can only show an integration that has
    # already sent something.
    products: Lookup
    # Security Hub's own administrators in this region, with their statuses. Per region, because
    # Security Hub registers its administrator per region.
    admins: ServiceAdmins
    # The Organizations view of the same delegation, organization-wide and so fetched once.
    delegated: DelegatedAdminList
    # organizations:ListAccounts, for the SRA-SECURITYHUB-08 cross-reference. Organization-wide and
    # so fetched once, like the delegation record above, and requested to the whole-list ceiling
    # because -08 quantifies over it.
    accounts: Lookup = field(default_factory=Lookup)
    # describe_security_hub_v2 for this region, for SRA-SECURITYHUB-14. Read in every pass: it
    # answers only for the account that calls it.
    hub_v2: Lookup = field(default_factory=Lookup)
    # The central-configuration reads SRA-SECURITYHUB-13 grades on, organization-wide and so read
    # once in the audit pass and shared by every region's bundle: the finding aggregators, which
    # name the home Region, and the configuration policies in that Region with each one's detail,
    # keyed by the policy's ARN (or id when AWS gave no ARN).
    aggregators: Lookup = field(default_factory=Lookup)
    configuration_policies: Lookup = field(default_factory=Lookup)
    policy_details: Mapping[str, Lookup] = field(default_factory=dict)

    def context(self, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
        """Build the remediation placeholder values for a verdict from this evidence.

        Args:
            extra: Per-check facts the predicate observed, such as the administrator a deregister
                command has to name.

        Returns:
            The merged placeholder map. Every Security Hub remediation that carries a placeholder
            carries ``{region}`` or ``{audit_account_id}``, both of which are run-wide; the
            ``{*admin_id}`` names are observations and so arrive through ``extra``.
        """
        return merged_context(self.scope, self.region, dict(extra or {}))

    @property
    def hub_enabled(self) -> bool:
        """Whether Security Hub is enabled in this region.

        Returns:
            True only when the hub lookup succeeded and reported a hub. False for a *failed*
            lookup as well, so a predicate must establish ``hub.ok`` first, which ``require_hub``
            does.
        """
        return self.hub.configured

    def require_hub(self) -> None:
        """Assert this region has a hub whose configuration the predicates may read.

        Raises:
            Unassessable: When the hub lookup failed, so whether Security Hub is enabled is
                unknown, or when it succeeded and reported no hub. The second case is a definite
                answer rather than ignorance, but it belongs to SRA-SECURITYHUB-01: failing every
                other check with it would restate one missing hub ten times, and skipping keeps
                each of those checks out of the resolution sweep as well.
        """
        self.hub.require("Security Hub's status")
        if not self.hub_enabled:
            raise Unassessable(_NO_HUB)

    def require_organization_configuration(self) -> None:
        """Assert the organization configuration may be read.

        Raises:
            Unassessable: When there is no hub, or when
                ``describe_organization_configuration`` failed.
        """
        self.require_hub()
        self.organization.require("Security Hub's organization configuration")

    def require_members(self) -> None:
        """Assert the member list may be read, and that it is the whole list.

        Completeness is required unconditionally, unlike ``OuTree.require_complete``, which guards
        only the branch about to report an absence. Both predicates reading this list quantify over
        every entry -- -08 that no active account is missing from it, -09 that every member reports
        Enabled -- so neither branch of either survives a prefix: a truncated list drops members,
        which reads to -08 as accounts that are not enrolled and to -09 as an organization whose
        every member is fine.

        Raises:
            Unassessable: When there is no hub, when ``list_members`` failed, or when it returned
                only as many members as its pagination cap allows.
        """
        self.require_hub()
        self.members.require_complete("Security Hub's member account list")

    @property
    def standard_subscriptions(self) -> Tuple[Tuple[str, str], ...]:
        """This region's enabled standards.

        Returns:
            An ``(arn, status)`` pair per subscription, in the order AWS returned them. Empty when
            no standard is enabled or the lookup failed.
        """
        subscriptions: List[Tuple[str, str]] = []
        for entry in self.standards.get("standards") or ():
            if not isinstance(entry, dict):
                continue
            arn = str(entry.get("standards_arn") or "")
            if arn:
                subscriptions.append((arn, str(entry.get("status") or "")))
        return tuple(subscriptions)

    @property
    def ready_standards(self) -> Tuple[str, ...]:
        """The standards actually evaluating this account.

        Returns:
            The ARNs whose subscription reports READY.
        """
        return tuple(arn for arn, status in self.standard_subscriptions if status == STANDARD_READY)

    @property
    def standards_listed(self) -> str:
        """Render the enabled standards for evidence text.

        Returns:
            Each standard's short name with its status, comma separated.
        """
        return ", ".join(
            f"{_standard_label(arn)} ({status or 'no status reported'})"
            for arn, status in self.standard_subscriptions
        )

    @property
    def member_accounts(self) -> Tuple[Tuple[str, str], ...]:
        """This region's Security Hub member accounts.

        Returns:
            An ``(account_id, member_status)`` pair per member, in the order AWS returned them.
        """
        members: List[Tuple[str, str]] = []
        for entry in self.members.get("members") or ():
            if not isinstance(entry, dict):
                continue
            account_id = str(entry.get("account_id") or "")
            if account_id:
                members.append((account_id, str(entry.get("member_status") or "")))
        return tuple(members)

    @property
    def active_organization_accounts(self) -> Tuple[str, ...]:
        """The organization's active accounts.

        Returns:
            The ACTIVE account ids, in the order AWS returned them. Empty when the lookup failed,
            which is why SRA-SECURITYHUB-08 requires the lookup before reading this.
        """
        accounts: List[str] = []
        for entry in self.accounts.get("accounts") or ():
            if not isinstance(entry, dict):
                continue
            account_id = str(entry.get("account_id") or "")
            if account_id and str(entry.get("status") or "").upper() == ACCOUNT_ACTIVE:
                accounts.append(account_id)
        return tuple(accounts)

    @property
    def product_integrations(self) -> Tuple[str, ...]:
        """The products this hub is subscribed to import findings from.

        Returns:
            The distinct ``company/product`` labels, in the order Security Hub listed them.
        """
        names: List[str] = []
        for entry in self.products.get("products") or ():
            name = str(entry or "")
            if name and name not in names:
                names.append(name)
        return tuple(names)

    @property
    def configuration_type(self) -> str:
        """How member accounts are configured.

        Returns:
            CENTRAL or LOCAL as AWS reported it, or "" when it reported neither.
        """
        return self.organization.text("configuration_type").upper()

    @property
    def configuration_status(self) -> str:
        """Whether central configuration finished applying.

        Returns:
            The status as AWS reported it, or "" when it reported none.
        """
        return self.organization.text("configuration_status").upper()

    @property
    def is_central(self) -> bool:
        """Whether member accounts are onboarded by configuration policy.

        Returns:
            True when the configuration type is CENTRAL, regardless of whether it has applied,
            SRA-SECURITYHUB-04 is the check that judges the status.
        """
        return self.configuration_type == CONFIGURATION_CENTRAL

    @property
    def auto_enable(self) -> bool:
        """Whether Security Hub turns itself on in new member accounts.

        Returns:
            True when AutoEnable is set. Always false under central configuration, which AWS
            forces, so a predicate reading this has to consider ``is_central`` first.
        """
        return bool(self.organization.get("auto_enable"))

    @property
    def auto_enable_standards(self) -> str:
        """Whether new member accounts receive the default standards.

        Returns:
            DEFAULT or NONE as AWS reported it, or "" when it reported neither.
        """
        return self.organization.text("auto_enable_standards").upper()

    @property
    def member_limit_reached(self) -> bool:
        """Whether Security Hub reports the organization at its member account limit.

        Returns:
            True when the delegated administrator cannot enroll more member accounts.
        """
        return bool(self.organization.get("member_account_limit_reached"))


def _standard_label(arn: str) -> str:
    """Shorten a standards ARN to the part a human recognises.

    Args:
        arn: The standards ARN, e.g. ``arn:aws:securityhub:us-east-1::standards/
            aws-foundational-security-best-practices/v/1.0.0``.

    Returns:
        Everything after ``standards/``, or the ARN itself when it does not carry that segment.
    """
    _, _, tail = arn.partition("standards/")
    return tail or arn


def gather_securityhub_evidence(scope: AssessmentScope) -> Mapping[str, SecurityHubEvidence]:
    """Gather every Security Hub lookup the predicates read, once per assessed region.

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code.
    """
    # The delegation rows are management-account rows and everything reading the organization
    # configuration, the members or the product integrations is an audit-account row, so from
    # anywhere else those calls return AccessDenied and making them in every region would only
    # spend the calls.
    admin_gate = scope.gate(ACCOUNT_TYPE_MANAGEMENT)
    audit_gate = scope.gate(ACCOUNT_TYPE_AUDIT)

    if admin_gate:
        delegated = not_looked_up(SECURITYHUB_PRINCIPAL, admin_gate)
    else:
        delegated = fetch_delegated_admins(SECURITYHUB_PRINCIPAL, scope.regions[0])

    # Fetched once rather than per region, like the delegation record above and for a stronger
    # reason: the organization's account list is the same list in every region, and it is the
    # longest call the assessment makes. ListAccounts pages 20 accounts at a time, so a
    # 5000-account organization is 250 requests -- once, not 250 for each region the run reads.
    if audit_gate:
        accounts = Lookup.not_looked_up(audit_gate)
    else:
        accounts = gather(
            list_organization_accounts,
            scope.regions[0],
            MAX_ACCOUNTS_FOR_ASSESSMENT,
            region=scope.regions[0],
        )

    aggregators, configuration_policies, policy_details = _central_configuration(
        scope, audit_gate or scope.home_region_gate()
    )

    def _one_region(region: str) -> SecurityHubEvidence:
        """Read one region's Security Hub evidence.

        Args:
            region: The region to read.

        Returns:
            That region's bundle. Security Hub is enabled, configured and given members per region,
            so every lookup below is region-scoped; the account list above is the one thing the
            whole pass shares.
        """
        hub = gather(check_securityhub_status, region, region=region)
        if admin_gate:
            admins = ServiceAdmins.not_looked_up(SECURITYHUB, admin_gate)
        else:
            admins = ServiceAdmins.of(
                SECURITYHUB, gather(get_securityhub_administrator_account, region, region=region)
            )

        # Not conditioned on the hub being enabled, unlike GuardDuty's detector-scoped calls: each
        # of these is one call whose own failure is the SKIP reason the predicates report, and
        # ``require_hub`` runs before any of them is read anyway.
        standards = gather(get_securityhub_standards, region, region=region)
        if audit_gate:
            unread = Lookup.not_looked_up(audit_gate)
            organization, members, products = unread, unread, unread
        else:
            organization = gather(get_securityhub_org_configuration, region, region=region)
            # The ceiling, not the default: -08 and -09 quantify over every member, so a prefix
            # gives them a wrong verdict rather than a partial one. Per region, unlike the account
            # list, because Security Hub registers its members per region.
            members = gather(
                get_securityhub_members, region, MAX_MEMBERS_FOR_ASSESSMENT, region=region
            )
            products = gather(get_securityhub_product_integrations, region, region=region)

        return SecurityHubEvidence(
            region=region,
            scope=scope,
            hub=hub,
            standards=standards,
            organization=organization,
            members=members,
            products=products,
            admins=admins,
            delegated=delegated,
            accounts=accounts,
            hub_v2=gather(get_securityhub_v2_status, region, region=region),
            aggregators=aggregators,
            configuration_policies=configuration_policies,
            policy_details=policy_details,
        )

    return gather_regions(scope.regions, _one_region)


def _central_configuration(
    scope: AssessmentScope, audit_gate: str
) -> Tuple[Lookup, Lookup, Mapping[str, Lookup]]:
    """Read central configuration's home Region, its configuration policies, and each policy.

    Only SRA-SECURITYHUB-13 reads these, and it is global, so the caller passes the home-Region
    gate in with the audit one and every other run makes none of these calls.

    Args:
        scope: The resolved assessment scope.
        audit_gate: Why this pass makes none of these reads, or "" when it makes them.

    Returns:
        The aggregator lookup, the policy list, and each policy's detail by ARN. The policies are
        read only in central configuration's home Region, and only when that Region is approved:
        the approved regions are the ones the run may call, and a home Region outside them is
        reported by SRA-SECURITYHUB-13 as a reason it could not be read. Approved rather than
        assessed, because this run assesses one Region and central configuration's home Region can
        be any of them.
    """
    if audit_gate:
        unread = Lookup.not_looked_up(audit_gate)
        return unread, unread, {}
    # ListFindingAggregators answers from any Region with a hub, so a Region without one moves on
    # to the next rather than reading as "no hub anywhere". Any other error stops the search.
    for probe in scope.approved_regions:
        aggregators = gather(get_securityhub_finding_aggregators, probe, region=probe)
        if aggregators.ok or aggregators.error_type != ErrorType.NOT_ENABLED.value:
            break
    home = aggregators.text("home_region") if aggregators.ok else ""
    if not home:
        return aggregators, Lookup.not_looked_up("there is no home Region to read from"), {}
    if home not in scope.approved_regions:
        return (
            aggregators,
            Lookup.not_looked_up(
                f"central configuration is managed from home Region {home}, which is not among "
                f"the approved Regions ({', '.join(scope.approved_regions)}); approve it to read "
                f"the configuration policies"
            ),
            {},
        )
    policies = gather(get_securityhub_configuration_policies, home, region=home)
    details: Dict[str, Lookup] = {}
    for policy in (policies.get("policies") or ()) if policies.ok else ():
        if not isinstance(policy, dict):
            continue
        key = str(policy.get("arn") or policy.get("id") or "")
        if key and key not in details:
            details[key] = gather(
                get_securityhub_configuration_policy, key, home, region=home, detail=key
            )
    return aggregators, policies, details


# Re-exported so the predicates can name the exception without importing _verdict twice.
__all__ = [
    "ACCOUNT_ACTIVE",
    "AUTO_ENABLE_STANDARDS_DEFAULT",
    "CONFIGURATION_CENTRAL",
    "CONFIGURATION_ENABLED",
    "MEMBER_ENABLED",
    "SECURITYHUB",
    "STANDARD_READY",
    "SecurityHubEvidence",
    "Unassessable",
    "gather_securityhub_evidence",
]
