# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses for the returned AWS CloudTrail sub-shapes.

Each returned sub-shape is a frozen dataclass with a ``from_boto3`` classmethod so the
check tools normalize raw boto3 entries the same way.

CloudTrail omits several fields when the corresponding feature is off (KmsKeyId when not
encrypted, CloudWatchLogsLogGroupArn when not integrated, the delivery-error fields unless
a delivery failed), so those are Optional and carry None through as the "not configured" /
"no error" signal rather than a placeholder string.
"""

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from sra_agent_core.helpers import fmt_ts


@dataclass(frozen=True)
class TrailConfiguration:
    """A CloudTrail trail's security-relevant configuration."""

    name: str
    s3_bucket_name: str
    trail_arn: str
    home_region: str
    is_multi_region_trail: bool
    is_organization_trail: bool
    include_global_service_events: bool
    log_file_validation_enabled: bool
    kms_key_id: Optional[str]
    cloudwatch_logs_log_group_arn: Optional[str]
    cloudwatch_logs_role_arn: Optional[str]
    sns_topic_arn: Optional[str]

    @classmethod
    def from_boto3(cls, trail: Dict[str, Any]) -> "TrailConfiguration":
        """Build a TrailConfiguration from a raw describe_trails entry.

        Args:
            trail: A raw Trail entry from describe_trails.

        Returns:
            A TrailConfiguration. kms_key_id, the two cloudwatch_logs fields, and
            sns_topic_arn are None when absent (that protection / integration is not
            configured), which is the gap the agent looks for.
        """
        return cls(
            name=trail.get("Name", ""),
            s3_bucket_name=trail.get("S3BucketName", ""),
            trail_arn=trail.get("TrailARN", ""),
            home_region=trail.get("HomeRegion", ""),
            is_multi_region_trail=trail.get("IsMultiRegionTrail", False),
            is_organization_trail=trail.get("IsOrganizationTrail", False),
            include_global_service_events=trail.get("IncludeGlobalServiceEvents", False),
            log_file_validation_enabled=trail.get("LogFileValidationEnabled", False),
            kms_key_id=trail.get("KmsKeyId"),
            cloudwatch_logs_log_group_arn=trail.get("CloudWatchLogsLogGroupArn"),
            cloudwatch_logs_role_arn=trail.get("CloudWatchLogsRoleArn"),
            sns_topic_arn=trail.get("SnsTopicARN"),
        )


@dataclass(frozen=True)
class TrailLoggingStatus:
    """A CloudTrail trail's delivery/logging status from get_trail_status."""

    is_logging: bool
    start_logging_time: Optional[str]
    stop_logging_time: Optional[str]
    latest_delivery_time: Optional[str]
    latest_delivery_error: Optional[str]
    latest_cloudwatch_logs_delivery_time: Optional[str]
    latest_cloudwatch_logs_delivery_error: Optional[str]
    latest_digest_delivery_time: Optional[str]
    latest_digest_delivery_error: Optional[str]

    @classmethod
    def from_boto3(cls, status: Dict[str, Any]) -> "TrailLoggingStatus":
        """Build a TrailLoggingStatus from a raw get_trail_status response.

        Args:
            status: A raw get_trail_status response.

        Returns:
            A TrailLoggingStatus. start_logging_time / stop_logging_time let the agent judge
            how long a gap has existed (recent incident vs chronic). The three delivery-time
            fields (S3, CloudWatch Logs, digest) are None until the first delivery of that
            kind; each paired error field is present only when that delivery last failed.
        """
        return cls(
            is_logging=status.get("IsLogging", False),
            start_logging_time=fmt_ts(status.get("StartLoggingTime")),
            stop_logging_time=fmt_ts(status.get("StopLoggingTime")),
            latest_delivery_time=fmt_ts(status.get("LatestDeliveryTime")),
            latest_delivery_error=status.get("LatestDeliveryError"),
            latest_cloudwatch_logs_delivery_time=fmt_ts(
                status.get("LatestCloudWatchLogsDeliveryTime")
            ),
            latest_cloudwatch_logs_delivery_error=status.get("LatestCloudWatchLogsDeliveryError"),
            latest_digest_delivery_time=fmt_ts(status.get("LatestDigestDeliveryTime")),
            latest_digest_delivery_error=status.get("LatestDigestDeliveryError"),
        )


# Field names within an advanced selector's FieldSelectors (get_event_selectors).
_EVENT_CATEGORY_FIELD = "eventCategory"
_RESOURCES_TYPE_FIELD = "resources.type"


def _advanced_categories(advanced: List[Dict[str, Any]]) -> List[str]:
    """Collect the eventCategory values captured by advanced event selectors.

    Args:
        advanced: The AdvancedEventSelectors list from get_event_selectors.

    Returns:
        The distinct eventCategory values (e.g. Management, Data, NetworkActivity).
    """
    # Category-level only; flattening across selectors is intentional. Other fields (e.g.
    # resources.type) must be scoped per selector's category (see _selector_data_types).
    categories = set()
    for selector in advanced:
        for field in selector.get("FieldSelectors", []):
            if field.get("Field") == _EVENT_CATEGORY_FIELD:
                categories.update(field.get("Equals", []))
    return sorted(categories)


def _data_resource_types(
    classic: List[Dict[str, Any]], advanced: List[Dict[str, Any]]
) -> List[str]:
    """Collect the data-event resource types captured by classic and advanced selectors.

    Args:
        classic: The EventSelectors list from get_event_selectors.
        advanced: The AdvancedEventSelectors list from get_event_selectors.

    Returns:
        The distinct AWS resource types (e.g. AWS::S3::Object, AWS::Lambda::Function) whose
        data events are captured. Classic selectors carry them under DataResources[].Type;
        advanced selectors under a resources.type field selector.
    """
    types = {dr["Type"] for s in classic for dr in s.get("DataResources", []) if "Type" in dr}
    for selector in advanced:
        types.update(_selector_data_types(selector))
    return sorted(t for t in types if t)


def _selector_data_types(selector: Dict[str, Any]) -> List[str]:
    """Return an advanced selector's resources.type values, but only if it is Data-scoped.

    A selector's field list is walked once, collecting both its eventCategory and its
    resources.type values; the types are returned only when eventCategory includes "Data",
    so a NetworkActivity or Management selector's resources.type never leaks into data-event
    coverage.

    Args:
        selector: One AdvancedEventSelectors entry from get_event_selectors.

    Returns:
        The resource types this selector captures data events for, or [] if not Data-scoped.
    """
    categories: List[str] = []
    resource_types: List[str] = []
    for field in selector.get("FieldSelectors", []):
        if field.get("Field") == _EVENT_CATEGORY_FIELD:
            categories = field.get("Equals", [])
        elif field.get("Field") == _RESOURCES_TYPE_FIELD:
            resource_types = field.get("Equals", [])
    return resource_types if "Data" in categories else []


def _selector_narrowing(selector: Dict[str, Any]) -> List[str]:
    """Name the field selectors that narrow an advanced selector below its whole resource types.

    eventCategory and resources.type (which take only Equals) select every event of a type. Any
    other field (resources.ARN, eventName, readOnly, ...) selects only some of them.

    Args:
        selector: One AdvancedEventSelectors entry from get_event_selectors.

    Returns:
        The narrowing field names, sorted; empty when the selector captures its types in full.
    """
    fields = (field.get("Field", "") for field in selector.get("FieldSelectors", []))
    return sorted({f for f in fields if f not in (_EVENT_CATEGORY_FIELD, _RESOURCES_TYPE_FIELD)})


def _narrowed_data_resource_types(advanced: List[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Map each data-event resource type that no selector captures in full to what narrows it.

    Args:
        advanced: The AdvancedEventSelectors list from get_event_selectors.

    Returns:
        Resource type to the sorted narrowing field names across its selectors. A type that one
        selector captures in full is absent, whatever other selectors do.
    """
    full = set()
    narrowed: Dict[str, set] = {}
    for selector in advanced:
        narrowing = _selector_narrowing(selector)
        for resource_type in _selector_data_types(selector):
            if narrowing:
                narrowed.setdefault(resource_type, set()).update(narrowing)
            else:
                full.add(resource_type)
    return {t: sorted(f) for t, f in sorted(narrowed.items()) if t not in full}


@dataclass(frozen=True)
class EventSelectorSummary:
    """What a CloudTrail trail's event selectors capture (classic + advanced)."""

    management_events_enabled: bool
    management_read_write_type: Optional[str]
    data_event_resource_types: List[str]
    # Advanced selectors only: the types in data_event_resource_types that are captured only
    # through a narrowed selector, each with the fields that narrow it.
    narrowed_data_event_resource_types: Dict[str, List[str]]
    network_activity_events_enabled: bool
    excluded_management_event_sources: List[str]
    advanced_event_selectors_used: bool

    @classmethod
    def from_boto3(cls, response: Dict[str, Any]) -> "EventSelectorSummary":
        """Build an EventSelectorSummary from a raw get_event_selectors response.

        Args:
            response: A raw get_event_selectors response (classic EventSelectors and/or
                AdvancedEventSelectors).

        Returns:
            An EventSelectorSummary. Advanced selectors express coverage via an
            eventCategory field (Management/Data/NetworkActivity) and carry data-event
            resource types under resources.type; classic selectors use
            IncludeManagementEvents/DataResources and cannot express network activity, so
            network_activity_events_enabled reflects advanced selectors only.
            management_read_write_type is the classic selector's scope (ReadOnly/WriteOnly/
            All) and is None when management coverage comes only from advanced selectors,
            which do not carry a single read/write scope.
        """
        classic = response.get("EventSelectors", [])
        advanced = response.get("AdvancedEventSelectors", [])
        categories = _advanced_categories(advanced)

        read_write = next(
            (s.get("ReadWriteType") for s in classic if s.get("IncludeManagementEvents")), None
        )
        management = (
            any(s.get("IncludeManagementEvents") for s in classic) or "Management" in categories
        )
        excluded = sorted(
            {src for s in classic for src in s.get("ExcludeManagementEventSources", [])}
        )
        return cls(
            management_events_enabled=management,
            management_read_write_type=read_write,
            data_event_resource_types=_data_resource_types(classic, advanced),
            narrowed_data_event_resource_types=_narrowed_data_resource_types(advanced),
            network_activity_events_enabled="NetworkActivity" in categories,
            excluded_management_event_sources=excluded,
            advanced_event_selectors_used=len(advanced) > 0,
        )


@dataclass(frozen=True)
class InsightSelectorSummary:
    """A CloudTrail trail's enabled Insights selectors."""

    insight_types: List[str]

    @classmethod
    def from_boto3(cls, response: Dict[str, Any]) -> "InsightSelectorSummary":
        """Build an InsightSelectorSummary from a raw get_insight_selectors response.

        Args:
            response: A raw get_insight_selectors response.

        Returns:
            An InsightSelectorSummary listing the enabled insight types (empty when
            Insights is not enabled).
        """
        selectors = response.get("InsightSelectors") or []
        return cls(insight_types=[s.get("InsightType", "") for s in selectors])
