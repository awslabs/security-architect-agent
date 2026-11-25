# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The individual AWS Config check @tool functions.

Each tool checks one Config aspect (recorder, delivery channel, delivery health,
aggregator, rule compliance) and returns a ToolResponse whose data carries the common
``configured``/``message`` envelope. Secondary lookups that can fail independently
(recording status, rule compliance) are returned as self-contained sub-objects with an
``available`` flag, so a partial failure never contradicts status=success.
"""

from dataclasses import asdict
from typing import Any, Callable, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    SERVICE_CONFIG,
    ToolResponse,
    ToolResponseBuilder,
    paginate_all,
    require_non_empty,
    resolve_region,
    safe_call,
    sanitized_message,
    validation_error,
)
from sra_agent_core.tools.config_service._models import (
    AggregatedSourceStatus,
    AggregatorSummary,
    ComplianceSummary,
    ConfigRuleSummary,
    ConformancePackSummary,
    DeliveryInfo,
    OrganizationConfigRuleSummary,
    OrganizationConformancePackSummary,
    RecordingStatus,
)

# The only aggregator source status that means the data arrived and is current. FAILED means Config
# could not move the data and OUTDATED that what arrived is stale; both leave the aggregated view
# reporting something other than what the source accounts actually look like.
_SOURCE_STATUS_SUCCEEDED = "SUCCEEDED"

# Cap on the source-status rows read for one aggregator, well above paginate_all's default because
# an account-based aggregator reports one row per (account, region): the default 1000 would truncate
# a 50-account aggregator covering every commercial region, and a truncated list cannot show that
# every source succeeded. An organization aggregator reports far fewer, its source being the
# organization rather than each account.
#
# Inert on the assessment's own path, and deliberately so: ``_search_aggregators`` skips every
# aggregator that is not organization-scoped, so the only name the gatherer hands this tool has the
# organization as its single source and answers in a handful of rows. This ceiling is here for an
# agent calling the tool directly over MCP, which is the only way the account-based shape is
# reached at all.
#
# No fixed number is right for that shape. An account-based aggregator with AllAwsRegions covers
# every enabled region, so a 300-account organization reports 9,000-odd sources, and raising this
# constant only moves the account count at which the same silence begins -- at 100 rows per API
# call, the API's own Limit maximum, each 5,000 rows costs 50 calls. So truncation is the contract
# instead: the response reports ``truncated`` and the predicate turns that into a SKIP, which is
# what keeps a partial read from being read as a clean one. A caller that needs completeness in the
# account-based path needs its own ceiling passed in, not a larger one here.
_MAX_AGGREGATOR_SOURCES = 5000


def _fetch_paginated(
    region: str, method: str, result_key: str, **kwargs: Any
) -> Tuple[str, List[Any], bool, Optional[ToolResponse]]:
    """Resolve the region, reject a blank one, then paginate a Config list API.

    Shared preamble for the paginated check tools (mirrors cloudtrail/securityhub _fetch):
    resolves the region, validates it, runs paginate_all, and surfaces any error. Returns the
    resolved region plus (items, truncated, None) on success or (region, [], False, error).

    Args:
        region: Caller-supplied region (may be empty; resolved here).
        method: The paginated API method (e.g. 'describe_conformance_packs').
        result_key: The response key holding the result list.
        **kwargs: Extra keyword arguments forwarded to the paginator.

    Returns:
        A (resolved_region, items, truncated, error) tuple.
    """
    region = resolve_region(region)
    if not region:
        return "", [], False, validation_error(REGION_REQUIRED_MSG)
    result = paginate_all(SERVICE_CONFIG, region, method, result_key, **kwargs)
    if result["status"] != "success":
        return region, [], False, result
    return region, result["data"], result["truncated"], None


def _list_and_report(
    region: str,
    method: str,
    result_key: str,
    from_boto3: Callable[[Dict[str, Any]], Any],
    data_key: str,
    resource_type: str,
) -> ToolResponse:
    """Run a paginated list API and report presence as configured (the shared list-tool body).

    Collapses the identical resolve/paginate/map/empty-check/build flow the presence-based
    list tools share. ``configured`` reflects only that at least one item exists; deploy-state
    (CREATE_FAILED etc.) is not evaluated here, so these are declaration-only checks. See each
    tool's docstring for the companion status API that verifies a pack/rule is actually
    active.

    Note: this helper reports configured=false whenever zero items are returned; it does not
    distinguish "no items exist" from "no items match a server-side filter". The current
    callers list unconditionally. A future caller that passes filter kwargs (through the
    ``describe_*`` call) and needs that distinction should handle the empty case itself.

    Args:
        region: Caller-supplied region.
        method: The paginated API method.
        result_key: The response key holding the result list.
        from_boto3: The model's from_boto3 classmethod, applied to each raw entry.
        data_key: The response field name for the serialized list.
        resource_type: Human-readable name for the not-configured message.

    Returns:
        A ToolResponse: configured=true with the list when items exist, else configured=false.
    """
    region, items, truncated, error = _fetch_paginated(region, method, result_key)
    if error is not None:
        return error
    parsed = [asdict(from_boto3(item)) for item in items]
    if not parsed:
        return not_configured_response(region, resource_type)
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"{len(parsed)} {resource_type}(s) configured",
        )
        .add(**{data_key: parsed, "count": len(parsed)})
        .truncated(truncated)
        .build()
    )


def not_configured_response(region: str, resource_type: str) -> ToolResponse:
    """Build the standard response for a resource that is not configured.

    Args:
        region: AWS region that was checked.
        resource_type: Human-readable resource name (e.g. 'Config recorder').

    Returns:
        A success ToolResponse with configured=false and an explanatory message.
    """
    return ToolResponseBuilder(
        configured=False,
        region=region,
        message=f"No {resource_type} configured in this region",
    ).build()


def _recording_status(region: str) -> Dict[str, Any]:
    """Fetch the recorder's recording status as a self-contained sub-object.

    Split out from check_config_recorder_status so the recorder configuration and the
    separate recording-status API call are handled independently. ``available`` is false
    (with ``error`` set) when the status call fails or reports nothing, so a partial
    failure stays scoped here rather than contradicting the tool's overall success.

    Args:
        region: AWS region to check.

    Returns:
        A serialized RecordingStatus dict.
    """
    result = safe_call(
        SERVICE_CONFIG,
        region,
        "describe_configuration_recorder_status",
        lambda c: c.describe_configuration_recorder_status(),
    )
    if result["status"] != "success":
        return asdict(RecordingStatus.unavailable(sanitized_message(result)))

    statuses = result["data"].get("ConfigurationRecordersStatus", [])
    if not statuses:
        return asdict(RecordingStatus.unavailable("No recording status reported for the recorder"))

    return asdict(RecordingStatus.from_boto3(statuses[0]))


def _compliance_summary(region: str) -> Dict[str, Any]:
    """Fetch the aggregate Config rule compliance summary as a self-contained sub-object.

    ``available`` is false (with ``error`` set) when the summary call fails, keeping a
    partial failure scoped here. Note the summary API caps each count at 25, so
    ``cap_exceeded`` is true when the real count is higher.

    Args:
        region: AWS region to check.

    Returns:
        A serialized ComplianceSummary dict.
    """
    result = safe_call(
        SERVICE_CONFIG,
        region,
        "get_compliance_summary_by_config_rule",
        lambda c: c.get_compliance_summary_by_config_rule(),
    )
    if result["status"] != "success":
        return asdict(ComplianceSummary.unavailable(sanitized_message(result)))

    summary = result["data"].get("ComplianceSummary", {})
    return asdict(ComplianceSummary.from_boto3(summary))


def _recording_strategy(group: Dict[str, Any]) -> str:
    """Read a recording group's strategy, deriving it for a recorder that predates the field.

    Args:
        group: A recorder's ``recordingGroup``.

    Returns:
        ``ALL_SUPPORTED_RESOURCE_TYPES``, ``INCLUSION_BY_RESOURCE_TYPES`` or
        ``EXCLUSION_BY_RESOURCE_TYPES``. A group with no ``recordingStrategy`` is all-supported when
        ``allSupported`` is set and an inclusion list otherwise, which is how AWS reads it.
    """
    strategy = (group.get("recordingStrategy") or {}).get("useOnly")
    if strategy:
        return str(strategy)
    return (
        "ALL_SUPPORTED_RESOURCE_TYPES"
        if group.get("allSupported")
        else ("INCLUSION_BY_RESOURCE_TYPES")
    )


def _excluded_types(group: Dict[str, Any]) -> List[str]:
    """Read a recording group's exclusion list.

    Args:
        group: A recorder's ``recordingGroup``.

    Returns:
        The excluded resource types, empty when there is no exclusion list.
    """
    return list((group.get("exclusionByResourceTypes") or {}).get("resourceTypes") or [])


@tool
def check_config_recorder_status(region: str = "") -> ToolResponse:
    """Check if AWS Config has a recorder configured and whether it is actively recording.

    Use this tool to verify that AWS Config is capturing resource configuration changes.
    A gap exists if no recorder is configured, if recording is stopped, or if all_supported
    is false (meaning only a subset of resource types are being tracked).

    Args:
        region: AWS region to check the Config recorder status in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured, region, message, and (when configured) the
        recorder fields plus a recording_status sub-object. recording_status.available
        is false (with an error) if the separate status lookup did not succeed.
        recording_strategy and excluded_resource_types say which resource types it records.
        The recorder is the region's customer-managed one: service-linked recorders are not
        returned.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    recorders_result = safe_call(
        SERVICE_CONFIG,
        region,
        "describe_configuration_recorders",
        lambda c: c.describe_configuration_recorders(),
    )
    if recorders_result["status"] != "success":
        return recorders_result

    recorders = recorders_result["data"].get("ConfigurationRecorders", [])
    if not recorders:
        return not_configured_response(region, "Config recorder")

    # Called with no arguments, DescribeConfigurationRecorders returns only the customer-managed
    # recorder, at most one per region; a service-linked one has to be named to be returned.
    recorder = recorders[0]
    recording_group = recorder.get("recordingGroup", {})
    name = recorder.get("name")

    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"Config recorder '{name}' is configured",
        )
        .add(
            name=name,
            role_arn=recorder.get("roleARN"),
            all_supported=recording_group.get("allSupported", False),
            include_global_resource_types=recording_group.get("includeGlobalResourceTypes", False),
            resource_types=recording_group.get("resourceTypes", []),
            recording_strategy=_recording_strategy(recording_group),
            excluded_resource_types=_excluded_types(recording_group),
            recording_frequency=recorder.get("recordingMode", {}).get("recordingFrequency"),
            recording_status=_recording_status(region),
        )
        .build()
    )


@tool
def check_config_delivery_channel(region: str = "") -> ToolResponse:
    """Check if AWS Config has a delivery channel configured for exporting configuration data.

    Use this tool to verify that Config is delivering configuration snapshots and history
    to an S3 bucket. A gap exists if no delivery channel is configured, or if no
    customer-managed KMS key is set (s3_kms_key_arn is empty; S3 default encryption
    still applies).

    Args:
        region: AWS region to check the Config delivery channel in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured, region, message, and (when configured) the
        delivery channel target details. If no channel exists, configured is false.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = safe_call(
        SERVICE_CONFIG,
        region,
        "describe_delivery_channels",
        lambda c: c.describe_delivery_channels(),
    )
    if result["status"] != "success":
        return result

    channels = result["data"].get("DeliveryChannels", [])
    if not channels:
        return not_configured_response(region, "Config delivery channel")

    # AWS allows a single delivery channel per account per region.
    channel = channels[0]
    snapshot_props = channel.get("configSnapshotDeliveryProperties", {})
    name = channel.get("name")

    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"Config delivery channel '{name}' is configured",
        )
        .add(
            name=name,
            s3_bucket_name=channel.get("s3BucketName"),
            s3_key_prefix=channel.get("s3KeyPrefix", ""),
            s3_kms_key_arn=channel.get("s3KmsKeyArn", ""),
            sns_topic_arn=channel.get("snsTopicARN", ""),
            snapshot_delivery_frequency=snapshot_props.get("deliveryFrequency", ""),
        )
        .build()
    )


@tool
def check_config_delivery_status(region: str = "") -> ToolResponse:
    """Check whether AWS Config is successfully delivering configuration data to its targets.

    Use this tool to detect a delivery channel that is configured but failing - for example,
    snapshots that cannot be written to S3 due to a bucket policy or KMS permission issue.
    A gap exists if any delivery stream reports a last_status of 'Failure'; the accompanying
    last_error_code and last_error_message say why. 'Success' and 'Not_Applicable' are both
    healthy, and a null last_status means that stream has not delivered yet (a stream with no
    SNS topic configured, or a snapshot schedule that has not come due, never delivers) which
    is not itself a gap. Compare case-insensitively, AWS Config returns these mixed-case.

    Args:
        region: AWS region to check the Config delivery status in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured, region, message, and (when configured) the
        config_snapshot, config_history, and config_stream delivery health objects.
        If no channel exists, configured is false.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = safe_call(
        SERVICE_CONFIG,
        region,
        "describe_delivery_channel_status",
        lambda c: c.describe_delivery_channel_status(),
    )
    if result["status"] != "success":
        return result

    statuses = result["data"].get("DeliveryChannelsStatus", [])
    if not statuses:
        return not_configured_response(region, "Config delivery channel")

    status = statuses[0]
    name = status.get("name")
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"Config delivery channel '{name}' delivery status retrieved",
        )
        .add(
            name=name,
            config_snapshot=asdict(
                DeliveryInfo.from_boto3(status.get("configSnapshotDeliveryInfo", {}))
            ),
            config_history=asdict(
                DeliveryInfo.from_boto3(status.get("configHistoryDeliveryInfo", {}))
            ),
            config_stream=asdict(
                DeliveryInfo.from_boto3(status.get("configStreamDeliveryInfo", {}))
            ),
        )
        .build()
    )


@tool
def check_config_aggregator(region: str = "") -> ToolResponse:
    """Check if an AWS Config aggregator is configured for multi-account/multi-region visibility.

    Use this tool to verify that Config data is being aggregated across the organization.
    SRA best practices require an organization-level aggregator in the delegated admin account.
    A gap exists if no aggregator is configured, or if it is account-scoped rather than
    organization-scoped.

    Args:
        region: AWS region to check for Config aggregators.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured, region, message, count, and the list of
        aggregators with scope (organization vs account). If none exist, configured is false.
    """
    region, aggregators, truncated, error = _fetch_paginated(
        region, "describe_configuration_aggregators", "ConfigurationAggregators"
    )
    if error is not None:
        return error
    if not aggregators:
        return not_configured_response(region, "Config aggregator")

    parsed = [asdict(AggregatorSummary.from_boto3(agg)) for agg in aggregators]
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"{len(parsed)} Config aggregator(s) configured",
        )
        .add(aggregators=parsed, count=len(parsed))
        .truncated(truncated)
        .build()
    )


@tool
def check_config_aggregator_sources_status(aggregator_name: str, region: str = "") -> ToolResponse:
    """Check whether every source feeding a Config aggregator is delivering data successfully.

    Use this tool from the account that owns the aggregator, normally the delegated admin, after
    check_config_aggregator has named one. It reports the sync status Config last recorded for each
    source, which is how an aggregated view that looks complete but is stale gets caught. A gap
    exists if any source reports anything other than SUCCEEDED: FAILED means Config could not move
    that source's data, usually an authorization problem between the source and the aggregator, and
    OUTDATED means what arrived is not current. An aggregator reporting no sources at all is also a
    gap, since it aggregates nothing.

    What a source is depends on the aggregator: an account-based aggregator reports one source per
    (account, region), while an organization aggregator's source is the organization, so a status
    here is evidence that the organization's data is arriving and not that any particular member
    account's recorder is running. Read a member account's recorder with
    check_config_recorder_status instead.

    Args:
        aggregator_name: The configuration aggregator's name, as check_config_aggregator reports it.
        region: AWS region the aggregator lives in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one source exists and all report
        SUCCEEDED), region, message, aggregator_name, source_count, succeeded_count,
        failing_sources (each rendered as "TYPE:id in region (STATUS)"), and sources (each with
        source_id, source_type, aws_region, last_update_status, last_error_code,
        last_error_message, last_update_time). truncated is true when more sources exist than were
        read, in which case the absence of a failing source is not evidence that none exists.
    """
    validation = require_non_empty(aggregator_name=aggregator_name)
    if validation is not None:
        return validation

    region, raw_statuses, truncated, error = _fetch_paginated(
        region,
        "describe_configuration_aggregator_sources_status",
        "AggregatedSourceStatusList",
        max_items=_MAX_AGGREGATOR_SOURCES,
        ConfigurationAggregatorName=aggregator_name,
    )
    if error is not None:
        return error

    statuses = [AggregatedSourceStatus.from_boto3(status) for status in raw_statuses]
    failing = [
        status.label for status in statuses if status.last_update_status != _SOURCE_STATUS_SUCCEEDED
    ]
    configured = bool(statuses) and not failing
    if not statuses:
        message = f"Aggregator '{aggregator_name}' reports no sources"
    elif configured:
        message = (
            f"All {len(statuses)} source(s) of aggregator '{aggregator_name}' report "
            f"{_SOURCE_STATUS_SUCCEEDED}"
        )
    else:
        message = (
            f"{len(failing)} of {len(statuses)} source(s) of aggregator '{aggregator_name}' do "
            f"not report {_SOURCE_STATUS_SUCCEEDED}"
        )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            aggregator_name=aggregator_name,
            sources=[asdict(status) for status in statuses],
            source_count=len(statuses),
            succeeded_count=len(statuses) - len(failing),
            failing_sources=failing,
        )
        .truncated(truncated)
        .build()
    )


@tool
def check_config_rules_compliance(region: str = "") -> ToolResponse:
    """List AWS Config rules in a region and summarize their compliance.

    Use this tool to assess whether Config rules are deployed and how many are compliant.
    A gap exists if no rules are configured, or if rules report non-compliance.

    Args:
        region: AWS region to check Config rules in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when rules exist), region, message,
        rule_count, the list of rules, and a compliance sub-object. compliance.available
        is false (with an error) if the separate compliance summary lookup did not succeed.
    """
    region, raw_rules, truncated, error = _fetch_paginated(
        region, "describe_config_rules", "ConfigRules"
    )
    if error is not None:
        return error

    rules = [asdict(ConfigRuleSummary.from_boto3(rule)) for rule in raw_rules]
    configured = len(rules) > 0
    message = (
        f"{len(rules)} Config rule(s) found"
        if configured
        else "No Config rules configured in this region"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(rules=rules, rule_count=len(rules), compliance=_compliance_summary(region))
        .truncated(truncated)
        .build()
    )


@tool
def check_config_conformance_packs(region: str = "") -> ToolResponse:
    """List AWS Config conformance packs (grouped compliance rule collections) in a region.

    Use this tool to verify that account-level conformance packs are deployed. A gap exists
    if no conformance pack is configured. This is a declaration-only check: configured means
    a pack exists, not that it deployed successfully — a pack in CREATE_FAILED still counts
    here. Use describe_conformance_pack_status to confirm a pack is actually evaluating.

    Args:
        region: AWS region to check Config conformance packs in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one pack exists), region,
        message, count, and conformance_packs (each with name, arn, delivery_s3_bucket,
        last_update_requested_time).
    """
    return _list_and_report(
        region,
        "describe_conformance_packs",
        "ConformancePackDetails",
        ConformancePackSummary.from_boto3,
        "conformance_packs",
        "Config conformance pack",
    )


@tool
def check_config_organization_conformance_packs(region: str = "") -> ToolResponse:
    """List organization-wide AWS Config conformance packs from the delegated admin account.

    Use this tool from the delegated admin account to verify organization conformance packs
    are deployed across accounts. A gap exists if no organization conformance pack is
    configured. This is a declaration-only check: configured means a pack exists, not that it
    deployed successfully (a pack in CREATE_FAILED/UPDATE_FAILED still counts). Use
    describe_organization_conformance_pack_statuses to confirm one is actually active.

    Args:
        region: AWS region to check in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one pack exists), region,
        message, count, and organization_conformance_packs (each with name, arn,
        delivery_s3_bucket, excluded_account_count, last_update_time).
    """
    return _list_and_report(
        region,
        "describe_organization_conformance_packs",
        "OrganizationConformancePacks",
        OrganizationConformancePackSummary.from_boto3,
        "organization_conformance_packs",
        "Config organization conformance pack",
    )


@tool
def check_config_organization_rules(region: str = "") -> ToolResponse:
    """List organization-managed AWS Config rules from the delegated admin account.

    Use this tool from the delegated admin account to verify organization-managed Config
    rules are deployed across accounts. A gap exists if no organization Config rule is
    configured. This is a declaration-only check: configured means a rule exists, not that it
    deployed successfully (a rule in CREATE_FAILED/UPDATE_FAILED still counts). Use
    describe_organization_config_rule_statuses to confirm one is actually active.

    Args:
        region: AWS region to check in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one rule exists), region,
        message, count, and organization_config_rules (each with name, arn, rule_type,
        excluded_account_count, last_update_time).
    """
    return _list_and_report(
        region,
        "describe_organization_config_rules",
        "OrganizationConfigRules",
        OrganizationConfigRuleSummary.from_boto3,
        "organization_config_rules",
        "Config organization rule",
    )
