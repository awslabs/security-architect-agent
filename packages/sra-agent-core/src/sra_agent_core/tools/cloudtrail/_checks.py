# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The AWS CloudTrail check @tool functions.

Each tool checks one CloudTrail posture aspect (trail presence, trail configuration,
logging/delivery health, event-selector coverage, and Insights) and returns a ToolResponse
whose data carries the common ``configured``/``message`` envelope so the agent can judge
SRA gaps consistently.
"""

from dataclasses import asdict
from typing import Any, Callable, Dict, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    SERVICE_CLOUDTRAIL,
    ErrorType,
    ToolResponse,
    ToolResponseBuilder,
    require_non_empty,
    resolve_region,
    safe_call,
    validation_error,
)
from sra_agent_core.tools.cloudtrail._models import (
    EventSelectorSummary,
    InsightSelectorSummary,
    TrailConfiguration,
    TrailLoggingStatus,
)


def _fetch(
    region: str,
    operation: str,
    call: Callable[[Any], Any],
    **required: Optional[str],
) -> Tuple[str, Dict[str, Any], Optional[ToolResponse]]:
    """Resolve the region, validate required params, then run a CloudTrail call.

    Shared preamble for every check tool: resolves region (explicit value or AWS_REGION),
    rejects a blank region and any blank required param (e.g. trail_name), invokes the API,
    and surfaces any safe_call error. Returns the resolved region (so the caller reports the
    effective region) plus exactly one of (data, None) on success or ({}, error) on failure.

    Args:
        region: Caller-supplied region (may be empty; resolved here).
        operation: The API operation name, for error context.
        call: A callable taking a boto3 client and performing the API call.
        **required: Additional named params (e.g. trail_name) that must be non-empty.

    Returns:
        A (resolved_region, data, error) tuple: on success the resolved region, the raw API
        response, and None; on failure the resolved region (may be ""), an empty dict, and
        the error ToolResponse.
    """
    region = resolve_region(region)
    invalid = validation_error(REGION_REQUIRED_MSG) if not region else require_non_empty(**required)
    if invalid is not None:
        return region, {}, invalid
    result = safe_call(SERVICE_CLOUDTRAIL, region, operation, call)
    if result["status"] != "success":
        return region, {}, result
    return region, result["data"], None


def _distinct_trails(raw_trails: list) -> list:
    """Flatten describe_trails output to distinct trail summaries, deduped by TrailARN.

    Shadow copies of a multi-region/organization trail share one TrailARN, so dedupe on it;
    entries with an empty/missing ARN are kept as-is so distinct trails are never collapsed.

    Args:
        raw_trails: The trailList entries from describe_trails.

    Returns:
        A list of {name, home_region, is_multi_region_trail, is_organization_trail} dicts.
    """
    seen = set()
    trails = []
    for trail in raw_trails:
        arn = trail.get("TrailARN")
        if arn and arn in seen:
            continue
        if arn:
            seen.add(arn)
        trails.append(
            {
                "name": trail.get("Name", ""),
                "home_region": trail.get("HomeRegion", ""),
                "is_multi_region_trail": trail.get("IsMultiRegionTrail", False),
                "is_organization_trail": trail.get("IsOrganizationTrail", False),
            }
        )
    return trails


@tool
def get_cloudtrail_status(region: str = "") -> ToolResponse:
    """Check whether AWS CloudTrail is configured in a region by listing trails.

    Use this tool to verify audit logging is in place. A gap exists if no trail is
    configured (nothing is recording API activity).

    Args:
        region: AWS region to check CloudTrail status in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one trail exists), region,
        message, trail_count, organization_trail_count, non_organization_trail_count (to
        spot duplicate/conflicting trails alongside an org trail), and trails (each with
        name, home_region, is_multi_region_trail, is_organization_trail).
    """
    # Keep shadow trails (the default) so a multi-region/organization trail homed in another
    # region is still detected as covering this region; includeShadowTrails=False would
    # falsely report "not configured" in every non-home region.
    region, data, error = _fetch(region, "describe_trails", lambda c: c.describe_trails())
    if error is not None:
        return error

    trails = _distinct_trails(data.get("trailList", []))
    org_count = sum(1 for t in trails if t["is_organization_trail"])
    configured = len(trails) > 0
    message = (
        f"CloudTrail is configured ({len(trails)} trail(s))"
        if configured
        else "CloudTrail is not configured in this region"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            trails=trails,
            trail_count=len(trails),
            organization_trail_count=org_count,
            non_organization_trail_count=len(trails) - org_count,
        )
        .build()
    )


@tool
def get_cloudtrail_trail_configuration(trail_name: str, region: str = "") -> ToolResponse:
    """Get a CloudTrail trail's security-relevant configuration.

    Use this tool to inspect a trail's coverage and protections: multi-region, organization
    trail, global service events, log file validation, KMS encryption, CloudWatch Logs
    integration, and the S3 destination. configured here means the trail was found; the
    agent reads the individual fields to judge which SRA controls are missing.

    Args:
        trail_name: The CloudTrail trail name or ARN to inspect.
        region: AWS region that sees the trail (its home region or a region it spans).
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when the trail is found), region, message,
        and the trail fields (name, s3_bucket_name, trail_arn, home_region,
        is_multi_region_trail, is_organization_trail, include_global_service_events,
        log_file_validation_enabled, kms_key_id, cloudwatch_logs_log_group_arn,
        cloudwatch_logs_role_arn, sns_topic_arn). kms_key_id, the cloudwatch_logs fields,
        and sns_topic_arn are null when those controls are not configured. A missing trail
        can surface two ways: a valid but unknown name returns configured=false, while a
        malformed ARN returns a not_found error, so a caller checking for absence should
        treat both as "trail not found".
    """
    # describe_trails(trailNameList=...) returns the same Trail shape as get_trail (verified
    # identical field sets), so it covers every field this tool needs in one call.
    region, data, error = _fetch(
        region,
        "describe_trails",
        lambda c: c.describe_trails(trailNameList=[trail_name]),
        trail_name=trail_name,
    )
    if error is not None:
        return error

    trails = data.get("trailList", [])
    if trails:
        config = TrailConfiguration.from_boto3(trails[0])
        builder = ToolResponseBuilder(
            configured=True, region=region, message=_config_message(config)
        ).add(**asdict(config))
    else:
        builder = ToolResponseBuilder(
            configured=False, region=region, message=f"Trail {trail_name} not found"
        )
    return builder.build()


def _trail_scope(config: TrailConfiguration) -> str:
    """Describe a trail's coverage scope (org / multi-region / single-region).

    Args:
        config: The parsed trail configuration.

    Returns:
        A short scope phrase.
    """
    region_scope = "multi-region" if config.is_multi_region_trail else "single-region"
    return f"{region_scope} org" if config.is_organization_trail else region_scope


def _config_message(config: TrailConfiguration) -> str:
    """Summarize a trail's scope, encryption, and log-file-validation posture for the agent.

    Args:
        config: The parsed trail configuration.

    Returns:
        A human-readable one-line summary.
    """
    encrypted = "KMS-encrypted" if config.kms_key_id else "unencrypted"
    validation = "with" if config.log_file_validation_enabled else "without"
    posture = f"{_trail_scope(config)}, {encrypted}, {validation} log file validation"
    return f"Trail {config.name} is {posture}"


@tool
def check_cloudtrail_logging_status(trail_name: str, region: str = "") -> ToolResponse:
    """Check whether a CloudTrail trail is actively logging and delivering without error.

    Use this tool to confirm a trail is not just configured but actually recording and
    delivering to S3, CloudWatch Logs, and digest files. A gap exists if logging is stopped
    or the most recent delivery of any kind failed. configured reflects logging state and
    delivery errors only; a trail that is logging but has never delivered reports
    configured=true with null delivery times, so also check latest_delivery_time is set.

    Args:
        trail_name: The CloudTrail trail name or ARN to check.
        region: AWS region where the trail's home region is.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when logging and no delivery error), region,
        message, is_logging, start_logging_time, stop_logging_time, latest_delivery_time,
        latest_delivery_error, latest_cloudwatch_logs_delivery_time,
        latest_cloudwatch_logs_delivery_error, latest_digest_delivery_time, and
        latest_digest_delivery_error (each error is null unless that delivery failed).
    """
    region, data, error = _fetch(
        region,
        "get_trail_status",
        lambda c: c.get_trail_status(Name=trail_name),
        trail_name=trail_name,
    )
    if error is not None:
        return error

    status = TrailLoggingStatus.from_boto3(data)
    delivery_error = (
        status.latest_delivery_error
        or status.latest_cloudwatch_logs_delivery_error
        or status.latest_digest_delivery_error
    )
    configured = status.is_logging and not delivery_error
    if not status.is_logging:
        message = f"Trail {trail_name} is not logging"
    elif delivery_error:
        message = f"Trail {trail_name} is logging but a recent delivery failed"
    else:
        message = f"Trail {trail_name} is logging and delivering"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(**asdict(status))
        .build()
    )


@tool
def get_cloudtrail_event_selectors(trail_name: str, region: str = "") -> ToolResponse:
    """Check which events a CloudTrail trail captures via its event selectors.

    Use this tool to verify a trail records the right events: management events (and their
    read/write scope), data events (S3/Lambda/...), and network activity events, and that it
    is not excluding key management event sources. A gap exists if management events are not
    captured.

    Args:
        trail_name: The CloudTrail trail name or ARN to inspect.
        region: AWS region where the trail's home region is.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when management events are captured), region,
        message, management_events_enabled, management_read_write_type,
        data_event_resource_types, narrowed_data_event_resource_types,
        network_activity_events_enabled, excluded_management_event_sources, and
        advanced_event_selectors_used. narrowed_data_event_resource_types maps each type
        that advanced selectors capture only in part (a resources.ARN, eventName, readOnly or
        other field selector) to the fields narrowing it.
        excluded_management_event_sources reflects classic selectors only; advanced
        selectors express exclusion implicitly (by omitting a source), so an empty list
        does not guarantee nothing is excluded when advanced_event_selectors_used is true.
    """
    region, data, error = _fetch(
        region,
        "get_event_selectors",
        lambda c: c.get_event_selectors(TrailName=trail_name),
        trail_name=trail_name,
    )
    if error is not None:
        return error

    selectors = EventSelectorSummary.from_boto3(data)
    message = (
        "Trail captures management events"
        if selectors.management_events_enabled
        else "Trail does not capture management events"
    )
    return (
        ToolResponseBuilder(
            configured=selectors.management_events_enabled, region=region, message=message
        )
        .add(**asdict(selectors))
        .build()
    )


@tool
def get_cloudtrail_insight_selectors(trail_name: str, region: str = "") -> ToolResponse:
    """Check whether CloudTrail Insights (anomaly detection) is enabled for a trail.

    Use this tool to verify Insights event selectors are configured. A gap exists if
    Insights is not enabled (no anomaly detection on the trail's activity).

    Args:
        trail_name: The CloudTrail trail name or ARN to inspect.
        region: AWS region where the trail's home region is.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one insight type is enabled),
        region, message, insight_types, and insight_type_count.
    """
    region, data, error = _fetch(
        region,
        "get_insight_selectors",
        lambda c: c.get_insight_selectors(TrailName=trail_name),
        trail_name=trail_name,
    )
    # Insights-off surfaces as InsightNotEnabledException (classified not_enabled); that is
    # the gap this tool reports (configured=false), not a failure. Other errors propagate.
    if error is not None and error.get("error_type") != ErrorType.NOT_ENABLED:
        return error
    # NOT_ENABLED left data as _fetch's empty dict; parse it as zero insight types.
    insights = InsightSelectorSummary.from_boto3(data)
    configured = len(insights.insight_types) > 0
    message = (
        f"CloudTrail Insights is enabled ({len(insights.insight_types)} type(s))"
        if configured
        else "CloudTrail Insights is not enabled for this trail"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(insight_types=insights.insight_types, insight_type_count=len(insights.insight_types))
        .build()
    )
