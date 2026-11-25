# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses for the returned AWS Config sub-shapes.

Each returned sub-shape is a frozen dataclass with a ``from_boto3`` classmethod so the
check tools normalize raw boto3 entries the same way. The recording-status and compliance
shapes also carry an ``available`` envelope (with ``unavailable``) so a secondary lookup
that fails stays scoped to its sub-object rather than failing the whole tool.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, Literal, Optional

from sra_agent_core.helpers import fmt_ts

logger = logging.getLogger(__name__)

# boto3 response key on a Config aggregator's aggregation source; its boolean is True when the
# aggregator covers every region instead of an explicit list. Local to this model (only parsed
# in AggregatorSummary.from_boto3), so it lives here rather than in the shared constants.
_ALL_AWS_REGIONS = "AllAwsRegions"


@dataclass(frozen=True)
class DeliveryInfo:
    """Delivery health for one Config delivery stream (snapshot, history, or stream)."""

    last_status: Optional[str]
    last_error_code: str
    last_error_message: str
    last_successful_time: Optional[str]

    @classmethod
    def from_boto3(cls, info: Dict[str, Any]) -> "DeliveryInfo":
        """Build a DeliveryInfo from a raw delivery-info block.

        Args:
            info: A configSnapshotDeliveryInfo, configHistoryDeliveryInfo, or
                configStreamDeliveryInfo dict from describe_delivery_channel_status.

        Returns:
            A DeliveryInfo.
        """
        return cls(
            last_status=info.get("lastStatus"),
            last_error_code=info.get("lastErrorCode", ""),
            last_error_message=info.get("lastErrorMessage", ""),
            last_successful_time=fmt_ts(info.get("lastSuccessfulTime")),
        )


@dataclass(frozen=True)
class AggregatorSummary:
    """The fields of a Config aggregator the agent needs for gap analysis."""

    name: str
    arn: str
    scope: Literal["organization", "account"]
    all_aws_regions: bool
    organization_role_arn: str
    creation_time: Optional[str]
    last_updated_time: Optional[str]

    @classmethod
    def from_boto3(cls, agg: Dict[str, Any]) -> "AggregatorSummary":
        """Build an AggregatorSummary from a raw describe_configuration_aggregators entry.

        Args:
            agg: A raw ConfigurationAggregator entry.

        Returns:
            An AggregatorSummary.
        """
        org_source = agg.get("OrganizationAggregationSource", {})
        account_sources = agg.get("AccountAggregationSources", [])
        if org_source:
            all_aws_regions = org_source.get(_ALL_AWS_REGIONS, False)
        else:
            all_aws_regions = any(s.get(_ALL_AWS_REGIONS, False) for s in account_sources)
        return cls(
            name=agg.get("ConfigurationAggregatorName", ""),
            arn=agg.get("ConfigurationAggregatorArn", ""),
            scope="organization" if org_source else "account",
            all_aws_regions=all_aws_regions,
            organization_role_arn=org_source.get("RoleArn", ""),
            creation_time=fmt_ts(agg.get("CreationTime")),
            last_updated_time=fmt_ts(agg.get("LastUpdatedTime")),
        )


@dataclass(frozen=True)
class AggregatedSourceStatus:
    """One source's sync status with a Config aggregator.

    A source is an account or an organization, which is the distinction ``source_type`` carries and
    the one that decides what a status can be evidence *of*: an account-based aggregator reports one
    row per (account, region), so a row is evidence about that account, while an organization
    aggregator's source is the organization itself, so a row says the organization's data is
    arriving without saying which accounts' did.
    """

    source_id: str
    source_type: str
    aws_region: str
    last_update_status: str
    last_error_code: str
    last_error_message: str
    last_update_time: Optional[str]

    @classmethod
    def from_boto3(cls, status: Dict[str, Any]) -> "AggregatedSourceStatus":
        """Build an AggregatedSourceStatus from a raw AggregatedSourceStatusList entry.

        Args:
            status: A raw AggregatedSourceStatus entry from
                describe_configuration_aggregator_sources_status.

        Returns:
            An AggregatedSourceStatus.
        """
        return cls(
            source_id=status.get("SourceId", ""),
            source_type=status.get("SourceType", ""),
            aws_region=status.get("AwsRegion", ""),
            last_update_status=status.get("LastUpdateStatus", ""),
            last_error_code=status.get("LastErrorCode", ""),
            last_error_message=status.get("LastErrorMessage", ""),
            last_update_time=fmt_ts(status.get("LastUpdateTime")),
        )

    @property
    def label(self) -> str:
        """Render the source and its status for a message or a finding's evidence.

        Returns:
            "TYPE:id (STATUS)", naming the region too when AWS reported one, which is what makes
            a failing source identifiable rather than merely counted. A property rather than a
            field, so ``asdict`` still returns only what AWS said.
        """
        where = f" in {self.aws_region}" if self.aws_region else ""
        return (
            f"{self.source_type or 'UNKNOWN'}:{self.source_id or 'unnamed'}{where} "
            f"({self.last_update_status or 'no status reported'})"
        )


@dataclass(frozen=True)
class ConfigRuleSummary:
    """A single Config rule's identity and state."""

    name: str
    owner: str
    state: str

    @classmethod
    def from_boto3(cls, rule: Dict[str, Any]) -> "ConfigRuleSummary":
        """Build a ConfigRuleSummary from a raw describe_config_rules entry.

        Args:
            rule: A raw ConfigRule entry.

        Returns:
            A ConfigRuleSummary.
        """
        return cls(
            name=rule.get("ConfigRuleName", ""),
            owner=rule.get("Source", {}).get("Owner", ""),
            state=rule.get("ConfigRuleState", ""),
        )


@dataclass(frozen=True)
class RecordingStatus:
    """The recorder's recording-status sub-object, with an availability envelope.

    ``available`` is false (with ``error`` set) when the separate status lookup fails or
    reports nothing, so a partial failure stays scoped here rather than contradicting the
    tool's overall success.
    """

    available: bool
    recording: Optional[bool]
    last_status: Optional[str]
    last_error_code: str
    last_error_message: str
    last_start_time: Optional[str]
    last_stop_time: Optional[str]
    error: str

    @classmethod
    def unavailable(cls, error: str) -> "RecordingStatus":
        """Build the not-available status (lookup failed or reported nothing).

        Args:
            error: Why the status is unavailable.

        Returns:
            A RecordingStatus with available=false.
        """
        return cls(
            available=False,
            recording=None,
            last_status=None,
            last_error_code="",
            last_error_message="",
            last_start_time=None,
            last_stop_time=None,
            error=error,
        )

    @classmethod
    def from_boto3(cls, status: Dict[str, Any]) -> "RecordingStatus":
        """Build an available RecordingStatus from a raw ConfigurationRecordersStatus entry.

        Args:
            status: A raw ConfigurationRecordersStatus entry.

        Returns:
            A RecordingStatus with available=true.
        """
        return cls(
            available=True,
            recording=status.get("recording", False),
            last_status=status.get("lastStatus"),
            last_error_code=status.get("lastErrorCode", ""),
            last_error_message=status.get("lastErrorMessage", ""),
            last_start_time=fmt_ts(status.get("lastStartTime")),
            last_stop_time=fmt_ts(status.get("lastStopTime")),
            error="",
        )


@dataclass(frozen=True)
class ComplianceSummary:
    """The aggregate Config rule compliance sub-object, with an availability envelope.

    ``available`` is false (with ``error`` set) when the summary lookup fails. The summary
    API caps each count at 25, so ``cap_exceeded`` is true when the real count is higher.
    """

    available: bool
    compliant_rule_count: int
    non_compliant_rule_count: int
    cap_exceeded: bool
    error: str

    @classmethod
    def unavailable(cls, error: str) -> "ComplianceSummary":
        """Build the not-available summary (lookup failed).

        Args:
            error: Why the summary is unavailable.

        Returns:
            A ComplianceSummary with available=false.
        """
        return cls(
            available=False,
            compliant_rule_count=0,
            non_compliant_rule_count=0,
            cap_exceeded=False,
            error=error,
        )

    @classmethod
    def from_boto3(cls, summary: Dict[str, Any]) -> "ComplianceSummary":
        """Build an available ComplianceSummary from a raw ComplianceSummary block.

        Args:
            summary: A raw ComplianceSummary block from get_compliance_summary_by_config_rule.

        Returns:
            A ComplianceSummary with available=true.
        """
        # Despite the *ResourceCount field names, this API counts rules (capped at 25 each).
        compliant = summary.get("CompliantResourceCount", {})
        non_compliant = summary.get("NonCompliantResourceCount", {})
        return cls(
            available=True,
            compliant_rule_count=compliant.get("CappedCount", 0),
            non_compliant_rule_count=non_compliant.get("CappedCount", 0),
            cap_exceeded=bool(compliant.get("CapExceeded") or non_compliant.get("CapExceeded")),
            error="",
        )


@dataclass(frozen=True)
class ConformancePackSummary:
    """A single Config conformance pack's identity and delivery target."""

    name: str
    arn: str
    delivery_s3_bucket: str
    last_update_requested_time: Optional[str]

    @classmethod
    def from_boto3(cls, pack: Dict[str, Any]) -> "ConformancePackSummary":
        """Build a ConformancePackSummary from a raw describe_conformance_packs entry.

        Args:
            pack: A raw ConformancePackDetail entry.

        Returns:
            A ConformancePackSummary.
        """
        return cls(
            name=pack.get("ConformancePackName", ""),
            arn=pack.get("ConformancePackArn", ""),
            delivery_s3_bucket=pack.get("DeliveryS3Bucket", ""),
            last_update_requested_time=fmt_ts(pack.get("LastUpdateRequestedTime")),
        )


@dataclass(frozen=True)
class OrganizationConformancePackSummary:
    """A single organization-wide Config conformance pack."""

    name: str
    arn: str
    delivery_s3_bucket: str
    excluded_account_count: int
    last_update_time: Optional[str]

    @classmethod
    def from_boto3(cls, pack: Dict[str, Any]) -> "OrganizationConformancePackSummary":
        """Build a summary from a raw describe_organization_conformance_packs entry.

        Args:
            pack: A raw OrganizationConformancePack entry.

        Returns:
            An OrganizationConformancePackSummary.
        """
        return cls(
            name=pack.get("OrganizationConformancePackName", ""),
            arn=pack.get("OrganizationConformancePackArn", ""),
            delivery_s3_bucket=pack.get("DeliveryS3Bucket", ""),
            excluded_account_count=len(pack.get("ExcludedAccounts", [])),
            last_update_time=fmt_ts(pack.get("LastUpdateTime")),
        )


@dataclass(frozen=True)
class OrganizationConfigRuleSummary:
    """A single organization-managed Config rule's identity and rule type."""

    name: str
    arn: str
    rule_type: Literal["managed", "custom_lambda", "custom_policy", "unknown"]
    excluded_account_count: int
    last_update_time: Optional[str]

    @classmethod
    def from_boto3(cls, rule: Dict[str, Any]) -> "OrganizationConfigRuleSummary":
        """Build a summary from a raw describe_organization_config_rules entry.

        The rule carries exactly one of three metadata blocks; the present one tells the
        agent whether the org rule is an AWS-managed rule, a custom Lambda rule, or a
        custom Guard policy rule.

        Args:
            rule: A raw OrganizationConfigRule entry.

        Returns:
            An OrganizationConfigRuleSummary.
        """
        # Key presence, not truthiness: AWS returns exactly one metadata block to discriminate
        # the rule type. An empty block ({}) during a degraded response is still that type, so
        # checking membership avoids silently misclassifying it as "unknown".
        rule_type: Literal["managed", "custom_lambda", "custom_policy", "unknown"]
        if "OrganizationManagedRuleMetadata" in rule:
            rule_type = "managed"
        elif "OrganizationCustomRuleMetadata" in rule:
            rule_type = "custom_lambda"
        elif "OrganizationCustomPolicyRuleMetadata" in rule:
            rule_type = "custom_policy"
        else:
            # No known metadata block — most likely AWS added a new org-rule type. This is
            # expected API evolution, not an error, and would fire on every listing once a new
            # type ships, so log at INFO (a signal to extend the classifier, not an alarm).
            rule_type = "unknown"
            logger.info(
                "Unrecognized organization Config rule metadata for %s; keys=%s",
                rule.get("OrganizationConfigRuleName", ""),
                sorted(rule.keys()),
            )
        return cls(
            name=rule.get("OrganizationConfigRuleName", ""),
            arn=rule.get("OrganizationConfigRuleArn", ""),
            rule_type=rule_type,
            excluded_account_count=len(rule.get("ExcludedAccounts", [])),
            last_update_time=fmt_ts(rule.get("LastUpdateTime")),
        )
