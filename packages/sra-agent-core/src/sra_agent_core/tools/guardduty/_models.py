# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses for the returned Amazon GuardDuty sub-shapes.

Each returned sub-shape is a frozen dataclass with a ``from_boto3`` classmethod so the
check tools normalize raw boto3 entries the same way.

GuardDuty returns CreatedAt/UpdatedAt as ISO 8601 strings (not datetimes like Config), so
those fields are passed through as-is rather than formatted via fmt_ts.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

# The legacy per-data-source block, mapped to the name the same data source carries in the modern
# Features list, as the path through that block to the object holding its Status. The table is
# exactly what that block can report, which is why the OrgFeature names with no legacy
# representation -- RDS_LOGIN_EVENTS, LAMBDA_NETWORK_LOGS, RUNTIME_MONITORING and the rest -- are
# not in it.
#
# Only read for a *member* account, and only as the lower-precedence source: where both surfaces
# report a data source, Features wins.
#
# Three of the six are reachable nowhere else. GetMemberDetectors types its Features list as
# OrgFeature, which has no CLOUD_TRAIL, DNS_LOGS or FLOW_LOGS entry, while a detector's own Features
# list is typed DetectorFeatureResult, which does. Those three data sources are reported for a
# member account in the deprecated DataSources block alone, and SRA-GUARDDUTY-04, -05 and -08 are
# exactly the checks that read them, so a member's configuration reduced to Features would leave
# three checks looking like features AWS never mentioned. Reading both, under the modern names, is
# what lets one set of predicates judge a member account and an administrator's own detector.
#
# The other three are in OrgFeature and usually reported there, so their entries here seldom fire.
# They are not vestigial and not a hedge against AWS retiring Features: that list carries what AWS
# holds configuration for, and a feature it does not mention is deliberately absent rather than
# DISABLED (see ``_data_source_features``), so a member whose list omits one is a member the checks
# cannot read. The legacy block is what recovers a status in that case, and S3Logs is a required
# member of DataSourceConfigurationsResult, so for S3_DATA_EVENTS the recovery always has an answer.
# Kubernetes and MalwareProtection are optional there, so EKS_AUDIT_LOGS and EBS_MALWARE_PROTECTION
# can be missing from both surfaces and stay absent. Dropping any of the six as unreachable would
# turn a member feature that can be read into one that cannot.
#
# Merging the two surfaces under one set of names is safe because their status vocabularies agree:
# FeatureStatus and DataSourceStatus are both ENABLED/DISABLED. Worth re-checking before adding a
# name here, since a divergence would put two vocabularies in one list.
#
# The names are spelled here rather than imported from ``assess._guardduty``: this package must not
# depend on the assessment layer, and these are what AWS calls the features rather than what any
# check calls them.
_DATA_SOURCE_FEATURES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("CLOUD_TRAIL", ("CloudTrail",)),
    ("DNS_LOGS", ("DNSLogs",)),
    ("FLOW_LOGS", ("FlowLogs",)),
    ("S3_DATA_EVENTS", ("S3Logs",)),
    ("EKS_AUDIT_LOGS", ("Kubernetes", "AuditLogs")),
    ("EBS_MALWARE_PROTECTION", ("MalwareProtection", "ScanEc2InstanceWithFindings", "EbsVolumes")),
)


def _normalized_features(features: Any) -> List[Dict[str, Any]]:
    """Flatten a boto3 Features list to the shape every consumer of a detector reads.

    Args:
        features: The raw ``Features`` list from a detector or member-detector response. Not
            assumed to be a list: a response shape that changed should read as "nothing was
            reported" rather than raise inside a model.

    Returns:
        One ``{name, status, additional_configuration}`` entry per feature, with
        additional_configuration carrying the same ``{name, status}`` shape for a feature's
        sub-components -- RUNTIME_MONITORING's EKS_ADDON_MANAGEMENT, ECS_FARGATE_AGENT_MANAGEMENT
        and EC2_AGENT_MANAGEMENT, which are each their own SRA check and cannot be read off the
        parent feature's status.
    """
    if not isinstance(features, (list, tuple)):
        return []
    return [
        {
            "name": f.get("Name", ""),
            "status": f.get("Status", ""),
            "additional_configuration": [
                {"name": a.get("Name", ""), "status": a.get("Status", "")}
                for a in f.get("AdditionalConfiguration", [])
            ],
        }
        for f in features
        if isinstance(f, dict)
    ]


def _data_source_features(data_sources: Any) -> List[Dict[str, Any]]:
    """Read the legacy DataSources block as feature entries under the modern feature names.

    Args:
        data_sources: The raw ``DataSources`` block from a member-detector response.

    Returns:
        One ``{name, status, additional_configuration}`` entry per data source AWS reported a
        status for, so the caller can merge them with whatever the Features list already covered.
        A data source AWS did not mention is absent rather than present as DISABLED, matching how
        an absent feature is treated: the two are different observations.
    """
    if not isinstance(data_sources, dict):
        return []
    entries: List[Dict[str, Any]] = []
    for name, path in _DATA_SOURCE_FEATURES:
        node: Any = data_sources
        for key in path:
            node = node.get(key) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            continue
        status = node.get("Status")
        if not status:
            continue
        entries.append({"name": name, "status": status, "additional_configuration": []})
    return entries


@dataclass(frozen=True)
class DetectorConfiguration:
    """A GuardDuty detector's recording configuration."""

    detector_id: str
    status: str
    service_role: str
    finding_publishing_frequency: str
    created_at: Optional[str]
    updated_at: Optional[str]
    features: List[Dict[str, Any]]

    @classmethod
    def from_boto3(cls, detector_id: str, detector: Dict[str, Any]) -> "DetectorConfiguration":
        """Build a DetectorConfiguration from a raw get_detector response.

        Args:
            detector_id: The detector ID (get_detector does not echo it in the response).
            detector: A raw get_detector response.

        Returns:
            A DetectorConfiguration. features is normalized to a flat list of
            {name, status, additional_configuration} so the agent sees which data sources
            are enabled. Only the Features list is read, not the deprecated DataSources block
            beside it: a detector's own Features entries are typed DetectorFeatureResult, which
            names CLOUD_TRAIL, DNS_LOGS and FLOW_LOGS, and the checks reading those three have
            always been graded from here. A member account's are typed OrgFeature, which does not,
            which is why MemberDetectorConfiguration has to read both.
        """
        features = _normalized_features(detector.get("Features"))
        return cls(
            detector_id=detector_id,
            status=detector.get("Status", ""),
            service_role=detector.get("ServiceRole", ""),
            finding_publishing_frequency=detector.get("FindingPublishingFrequency", ""),
            created_at=detector.get("CreatedAt"),
            updated_at=detector.get("UpdatedAt"),
            features=features,
        )


@dataclass(frozen=True)
class OrganizationConfiguration:
    """GuardDuty organization-level auto-enable configuration."""

    auto_enable_organization_members: Optional[str]
    member_account_limit_reached: bool
    features: List[Dict[str, Any]]

    @classmethod
    def from_boto3(cls, org_config: Dict[str, Any]) -> "OrganizationConfiguration":
        """Build an OrganizationConfiguration from a raw describe_organization_configuration.

        Args:
            org_config: A raw describe_organization_configuration response.

        Returns:
            An OrganizationConfiguration. auto_enable_organization_members is the modern
            replacement for the deprecated AutoEnable boolean (NEW/ALL/NONE). features
            normalizes the per-feature auto-enable status to {name, auto_enable,
            additional_configuration} so the agent can spot a feature left disabled even when
            the top-level toggle is on. additional_configuration carries the same shape for a
            feature's sub-components, which is where RUNTIME_MONITORING's per-agent
            auto-enablement lives.
        """
        features = [
            {
                "name": f.get("Name", ""),
                "auto_enable": f.get("AutoEnable", ""),
                "additional_configuration": [
                    {"name": a.get("Name", ""), "auto_enable": a.get("AutoEnable", "")}
                    for a in f.get("AdditionalConfiguration", [])
                ],
            }
            for f in org_config.get("Features", [])
        ]
        return cls(
            auto_enable_organization_members=org_config.get("AutoEnableOrganizationMembers"),
            member_account_limit_reached=org_config.get("MemberAccountLimitReached", False),
            features=features,
        )


@dataclass(frozen=True)
class MemberSummary:
    """One GuardDuty member account, as the delegated administrator reports it."""

    account_id: str
    detector_id: str
    relationship_status: str
    administrator_id: str
    invited_at: str
    updated_at: str

    @classmethod
    def from_boto3(cls, member: Dict[str, Any]) -> "MemberSummary":
        """Build a MemberSummary from a raw list_members Members entry.

        Args:
            member: A raw Members entry from list_members.

        Returns:
            A MemberSummary. relationship_status is the discriminator, and the only field always
            present that speaks to it: "Enabled" means the account is an active member whose
            detector the administrator manages, where GetMemberDetectors reports a member's
            features without reporting whether its detector exists or is enabled. detector_id is
            optional in the API, so an empty one means AWS did not name a detector for this member
            and never that the member has none. The account's email address is deliberately not
            carried: it is personal data the checks have no use for.
        """
        return cls(
            account_id=member.get("AccountId", ""),
            detector_id=member.get("DetectorId", ""),
            relationship_status=member.get("RelationshipStatus", ""),
            # MasterId is the pre-rename spelling of the same field and the one AWS marks required;
            # AdministratorId is the current name and optional, so the modern spelling is preferred
            # and the guaranteed one is the fallback.
            administrator_id=member.get("AdministratorId") or member.get("MasterId", ""),
            invited_at=member.get("InvitedAt", ""),
            updated_at=member.get("UpdatedAt", ""),
        )


@dataclass(frozen=True)
class MemberDetectorConfiguration:
    """One member account's GuardDuty feature configuration, read from the administrator."""

    account_id: str
    features: List[Dict[str, Any]]

    @classmethod
    def from_boto3(cls, member: Dict[str, Any]) -> "MemberDetectorConfiguration":
        """Build a MemberDetectorConfiguration from a MemberDataSourceConfigurations entry.

        Args:
            member: A raw MemberDataSourceConfigurations entry from get_member_detectors.

        Returns:
            A MemberDetectorConfiguration whose ``features`` carries the same
            {name, status, additional_configuration} shape ``DetectorConfiguration`` produces, so
            one reader serves both. The Features list is taken first and the deprecated DataSources
            block fills in only the data sources it did not name: Features is the modern, growing
            surface, and CLOUD_TRAIL, DNS_LOGS and FLOW_LOGS appear for a member account nowhere
            else. Where both report a data source, Features wins.
        """
        features = _normalized_features(member.get("Features"))
        named = {str(feature.get("name") or "").upper() for feature in features}
        features.extend(
            entry
            for entry in _data_source_features(member.get("DataSources"))
            if entry["name"] not in named
        )
        return cls(account_id=member.get("AccountId", ""), features=features)


@dataclass(frozen=True)
class PublishingDestination:
    """A GuardDuty findings publishing destination (e.g. S3)."""

    destination_id: str
    destination_type: str
    status: str

    @classmethod
    def from_boto3(cls, destination: Dict[str, Any]) -> "PublishingDestination":
        """Build a PublishingDestination from a raw describe_publishing_destination response.

        Args:
            destination: A raw describe_publishing_destination response.

        Returns:
            A PublishingDestination.
        """
        return cls(
            destination_id=destination.get("DestinationId", ""),
            destination_type=destination.get("DestinationType", ""),
            status=destination.get("Status", ""),
        )


@dataclass(frozen=True)
class FindingSummary:
    """A single GuardDuty finding, flattened to the fields the agent needs for triage."""

    finding_id: str
    finding_type: str
    severity: float
    title: str
    resource_type: str
    action_type: str
    count: int
    created_at: str
    updated_at: str
    region: str
    account_id: str

    @classmethod
    def from_boto3(cls, finding: Dict[str, Any]) -> "FindingSummary":
        """Build a FindingSummary from a raw get_findings Findings entry.

        Args:
            finding: A raw Findings entry from get_findings.

        Returns:
            A FindingSummary. resource_type and action_type are the flat discriminators
            (the Resource/Service.Action objects are deeply nested variants) so the agent
            sees what was affected and what happened without an unbounded payload.
        """
        service = finding.get("Service") or {}
        return cls(
            finding_id=finding.get("Id", ""),
            finding_type=finding.get("Type", ""),
            severity=finding.get("Severity", 0.0),
            title=finding.get("Title", ""),
            resource_type=(finding.get("Resource") or {}).get("ResourceType", ""),
            action_type=(service.get("Action") or {}).get("ActionType", ""),
            count=service.get("Count", 0),
            created_at=finding.get("CreatedAt", ""),
            updated_at=finding.get("UpdatedAt", ""),
            region=finding.get("Region", ""),
            account_id=finding.get("AccountId", ""),
        )
