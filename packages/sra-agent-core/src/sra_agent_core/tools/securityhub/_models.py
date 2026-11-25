# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses for the returned AWS Security Hub sub-shapes.

Each returned sub-shape is a frozen dataclass with a ``from_boto3`` classmethod so the
check tools normalize raw boto3 entries the same way.

Security Hub returns SubscribedAt and the finding timestamps as ISO 8601 strings, but the
member timestamps (InvitedAt/UpdatedAt) as datetimes, so those go through fmt_ts while the
string fields pass through as-is.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from sra_agent_core.helpers import fmt_ts


@dataclass(frozen=True)
class HubSummary:
    """A Security Hub hub's account-level configuration (from describe_hub)."""

    hub_arn: str
    subscribed_at: str
    auto_enable_controls: bool
    control_finding_generator: str

    @classmethod
    def from_boto3(cls, hub: Dict[str, Any]) -> "HubSummary":
        """Build a HubSummary from a raw describe_hub response.

        Args:
            hub: A raw describe_hub response.

        Returns:
            A HubSummary.
        """
        return cls(
            hub_arn=hub.get("HubArn", ""),
            subscribed_at=hub.get("SubscribedAt", ""),
            auto_enable_controls=hub.get("AutoEnableControls", False),
            control_finding_generator=hub.get("ControlFindingGenerator", ""),
        )


@dataclass(frozen=True)
class StandardSubscription:
    """A single enabled Security Hub standard subscription."""

    standards_arn: str
    subscription_arn: str
    status: str
    status_reason: str

    @classmethod
    def from_boto3(cls, sub: Dict[str, Any]) -> "StandardSubscription":
        """Build a StandardSubscription from a raw GetEnabledStandards entry.

        Args:
            sub: A raw StandardsSubscriptions entry from get_enabled_standards.

        Returns:
            A StandardSubscription. status_reason is the code AWS gives when a standard is
            not READY (e.g. still installing), so the agent can tell "enabled" from
            "enabled and ready".
        """
        reason = sub.get("StandardsStatusReason") or {}
        return cls(
            standards_arn=sub.get("StandardsArn", ""),
            subscription_arn=sub.get("StandardsSubscriptionArn", ""),
            status=sub.get("StandardsStatus", ""),
            status_reason=reason.get("StatusReasonCode", ""),
        )


@dataclass(frozen=True)
class OrganizationConfiguration:
    """Security Hub organization-level auto-enable configuration."""

    auto_enable: bool
    auto_enable_standards: str
    member_account_limit_reached: bool
    configuration_type: str
    configuration_status: str

    @classmethod
    def from_boto3(cls, org_config: Dict[str, Any]) -> "OrganizationConfiguration":
        """Build an OrganizationConfiguration from a raw describe_organization_configuration.

        Args:
            org_config: A raw describe_organization_configuration response.

        Returns:
            An OrganizationConfiguration. auto_enable governs whether new accounts get
            Security Hub, auto_enable_standards (NONE/DEFAULT) whether they get the default
            standards, and member_account_limit_reached flags the org being at capacity.
            configuration_type/status come from the nested OrganizationConfiguration block
            (CENTRAL vs LOCAL, and whether central config finished applying).
        """
        nested = org_config.get("OrganizationConfiguration") or {}
        return cls(
            auto_enable=org_config.get("AutoEnable", False),
            auto_enable_standards=org_config.get("AutoEnableStandards", ""),
            member_account_limit_reached=org_config.get("MemberAccountLimitReached", False),
            configuration_type=nested.get("ConfigurationType", ""),
            configuration_status=nested.get("Status", ""),
        )


@dataclass(frozen=True)
class PolicyAssociationSummary:
    """One central-configuration target and the configuration policy associated with it."""

    configuration_policy_id: str
    target_id: str
    target_type: str
    association_type: str
    association_status: str
    association_status_message: str
    updated_at: Optional[str]

    @classmethod
    def from_boto3(cls, association: Dict[str, Any]) -> "PolicyAssociationSummary":
        """Build a PolicyAssociationSummary from a raw association summary entry.

        Args:
            association: A raw ConfigurationPolicyAssociationSummary entry from
                list_configuration_policy_associations.

        Returns:
            A PolicyAssociationSummary. target_type says whether the target is an ACCOUNT, an
            ORGANIZATIONAL_UNIT or the ROOT, and association_type whether the policy was APPLIED
            to the target directly or INHERITED from a parent -- both count as configuring the
            target. association_status is the load-bearing field: a FAILED association means the
            policy the administrator intends is not in force on that target.
        """
        return cls(
            configuration_policy_id=association.get("ConfigurationPolicyId", ""),
            target_id=association.get("TargetId", ""),
            target_type=association.get("TargetType", ""),
            association_type=association.get("AssociationType", ""),
            association_status=association.get("AssociationStatus", ""),
            association_status_message=association.get("AssociationStatusMessage", ""),
            updated_at=fmt_ts(association.get("UpdatedAt")),
        )


@dataclass(frozen=True)
class ConfigurationPolicyDetail:
    """A Security Hub configuration policy: what it enables for every target associated with it."""

    policy_id: str
    arn: str
    name: str
    service_enabled: bool
    enabled_standard_identifiers: Tuple[str, ...]
    enabled_control_identifiers: Tuple[str, ...]
    disabled_control_identifiers: Tuple[str, ...]
    updated_at: Optional[str]

    @classmethod
    def from_boto3(cls, policy: Dict[str, Any]) -> "ConfigurationPolicyDetail":
        """Build a ConfigurationPolicyDetail from a raw get_configuration_policy response.

        Args:
            policy: A raw get_configuration_policy response.

        Returns:
            A ConfigurationPolicyDetail. service_enabled is whether the policy turns Security Hub
            on at all, and enabled_standard_identifiers which standards it enables where it does --
            together they are what an account associated with the policy has, without reading
            anything inside that account. A policy may enable standards and list neither enabled
            nor disabled controls, which means every control of those standards.
        """
        configuration = (policy.get("ConfigurationPolicy") or {}).get("SecurityHub") or {}
        controls = configuration.get("SecurityControlsConfiguration") or {}
        return cls(
            policy_id=policy.get("Id", ""),
            arn=policy.get("Arn", ""),
            name=policy.get("Name", ""),
            service_enabled=configuration.get("ServiceEnabled", False),
            enabled_standard_identifiers=tuple(
                configuration.get("EnabledStandardIdentifiers") or ()
            ),
            enabled_control_identifiers=tuple(
                controls.get("EnabledSecurityControlIdentifiers") or ()
            ),
            disabled_control_identifiers=tuple(
                controls.get("DisabledSecurityControlIdentifiers") or ()
            ),
            updated_at=fmt_ts(policy.get("UpdatedAt")),
        )


@dataclass(frozen=True)
class MemberSummary:
    """A single Security Hub member account, flattened to the fields the agent needs."""

    account_id: str
    member_status: str
    administrator_id: str
    invited_at: Optional[str]
    updated_at: Optional[str]

    @classmethod
    def from_boto3(cls, member: Dict[str, Any]) -> "MemberSummary":
        """Build a MemberSummary from a raw list_members Members entry.

        Args:
            member: A raw Members entry from list_members.

        Returns:
            A MemberSummary. member_status is the discriminator the agent keys off
            ("Enabled" means the account is active and reporting).
        """
        return cls(
            account_id=member.get("AccountId", ""),
            member_status=member.get("MemberStatus", ""),
            administrator_id=member.get("AdministratorId", ""),
            invited_at=fmt_ts(member.get("InvitedAt")),
            updated_at=fmt_ts(member.get("UpdatedAt")),
        )


# Severity ordering for ranking, highest last. SeverityLabel is the canonical, always-present
# severity field (Severity.Normalized is deprecated per the ASFF docs); an unknown/absent
# label ranks below INFORMATIONAL so it never outranks a real severity.
_SEVERITY_ORDER = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")


def severity_rank(label: str) -> int:
    """Return the sort rank for a severity label (higher is more severe).

    Args:
        label: The finding's SeverityLabel (e.g. 'CRITICAL').

    Returns:
        The label's index in the severity order, or -1 for an unknown/empty label so it
        sorts below every recognized severity.
    """
    return _SEVERITY_ORDER.index(label) if label in _SEVERITY_ORDER else -1


@dataclass(frozen=True)
class FindingSummary:
    """A single Security Hub finding, flattened to the fields the agent needs for triage."""

    finding_id: str
    title: str
    severity_label: str
    workflow_status: str
    compliance_status: str
    product_name: str
    generator_id: str
    account_id: str
    region: str
    created_at: str
    updated_at: str

    @classmethod
    def from_boto3(cls, finding: Dict[str, Any]) -> "FindingSummary":
        """Build a FindingSummary from a raw get_findings Findings entry.

        Args:
            finding: A raw Findings entry from get_findings.

        Returns:
            A FindingSummary. severity_label, workflow_status, and compliance_status are the
            flat discriminators the agent triages on; severity_label also drives ranking (via
            severity_rank), since it is the canonical always-present severity field.
        """
        severity = finding.get("Severity") or {}
        workflow = finding.get("Workflow") or {}
        compliance = finding.get("Compliance") or {}
        return cls(
            finding_id=finding.get("Id", ""),
            title=finding.get("Title", ""),
            severity_label=severity.get("Label", ""),
            workflow_status=workflow.get("Status", ""),
            compliance_status=compliance.get("Status", ""),
            product_name=finding.get("ProductName", ""),
            generator_id=finding.get("GeneratorId", ""),
            account_id=finding.get("AwsAccountId", ""),
            region=finding.get("Region", ""),
            created_at=finding.get("CreatedAt", ""),
            updated_at=finding.get("UpdatedAt", ""),
        )
