# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pass/fail logic for the SRA-CLOUDTRAIL checks.

NOT exposed as @tool functions. One predicate per check, over one evidence bundle per region
gathered by ``_evidence``.

Three things about the shape are worth knowing before reading them.

**A region with no trail FAILs, it does not skip.** ``describe_trails`` succeeding and reporting
nothing is evidence: there is no trail, so the trail is not encrypted, not validating log files and
not delivering. Upstream fails -02 through -10 with "no trail found", and each
row carries a remediation variant written for exactly that case, create the trail. A *failed*
``describe_trails`` is the opposite and skips everything, which is ``Lookup.require``'s job.

**The subject trail is chosen once, in ``_evidence``.** Twelve of these checks are about *a* trail
rather than about every trail, and the subject is the first organization trail, else the first
trail. That is upstream's rule, and matching it is what lets a verdict be diffed
against upstream's.
"""

import logging
from types import MappingProxyType
from typing import Mapping, Tuple

from sra_agent_core.assess._buckets import CLOUDTRAIL_BUCKET_PATTERNS, bucket_ownership
from sra_agent_core.assess._cloudtrail._evidence import (
    CloudTrailEvidence,
    within_freshness_window,
)
from sra_agent_core.assess._delegation import (
    audit_account_purpose,
    nothing_delegated_gap,
    wrong_account_delegated_gap,
)
from sra_agent_core.assess._verdict import (
    PredicateEntry,
    PredicateTable,
    Unassessable,
    Verdict,
    failed,
    passed,
)
from sra_agent_core.helpers.constants import CLOUDTRAIL_PRINCIPAL
from sra_agent_core.tools.findings import REGION_GLOBAL

logger = logging.getLogger(__name__)

# The registry's service string for these checks.
SERVICE = "CloudTrail"

_CLOUDTRAIL_01 = "SRA-CLOUDTRAIL-01"
_CLOUDTRAIL_02 = "SRA-CLOUDTRAIL-02"
_CLOUDTRAIL_03 = "SRA-CLOUDTRAIL-03"
_CLOUDTRAIL_04 = "SRA-CLOUDTRAIL-04"
_CLOUDTRAIL_05 = "SRA-CLOUDTRAIL-05"
_CLOUDTRAIL_06 = "SRA-CLOUDTRAIL-06"
_CLOUDTRAIL_07 = "SRA-CLOUDTRAIL-07"
_CLOUDTRAIL_08 = "SRA-CLOUDTRAIL-08"
_CLOUDTRAIL_09 = "SRA-CLOUDTRAIL-09"
_CLOUDTRAIL_10 = "SRA-CLOUDTRAIL-10"
_CLOUDTRAIL_11 = "SRA-CLOUDTRAIL-11"
_CLOUDTRAIL_12 = "SRA-CLOUDTRAIL-12"
_CLOUDTRAIL_13 = "SRA-CLOUDTRAIL-13"
_CLOUDTRAIL_14 = "SRA-CLOUDTRAIL-14"

# The Amazon Bedrock and Bedrock AgentCore data-event resource types SRA-CLOUDTRAIL-14 requires the
# organization trail to select, as upstream lists them at sraverify 121271f.
AI_DATA_EVENT_RESOURCE_TYPES: Tuple[str, ...] = (
    "AWS::Bedrock::AdvancedOptimizePromptJob",
    "AWS::Bedrock::AgentAlias",
    "AWS::Bedrock::AsyncInvoke",
    "AWS::Bedrock::AutomatedReasoningPolicy",
    "AWS::Bedrock::AutomatedReasoningPolicyVersion",
    "AWS::Bedrock::Blueprint",
    "AWS::Bedrock::DataAutomationInvocation",
    "AWS::Bedrock::DataAutomationProfile",
    "AWS::Bedrock::DataAutomationProject",
    "AWS::Bedrock::FlowAlias",
    "AWS::Bedrock::FlowExecution",
    "AWS::Bedrock::Guardrail",
    "AWS::Bedrock::InlineAgent",
    "AWS::Bedrock::KnowledgeBase",
    "AWS::Bedrock::Model",
    "AWS::Bedrock::PromptVersion",
    "AWS::Bedrock::Session",
    "AWS::Bedrock::Tool",
    "AWS::BedrockAgentCore::APIKeyCredentialProvider",
    "AWS::BedrockAgentCore::Browser",
    "AWS::BedrockAgentCore::BrowserCustom",
    "AWS::BedrockAgentCore::CodeInterpreter",
    "AWS::BedrockAgentCore::CodeInterpreterCustom",
    "AWS::BedrockAgentCore::Evaluator",
    "AWS::BedrockAgentCore::Gateway",
    "AWS::BedrockAgentCore::Memory",
    "AWS::BedrockAgentCore::OAuth2CredentialProvider",
    "AWS::BedrockAgentCore::Runtime",
    "AWS::BedrockAgentCore::RuntimeEndpoint",
    "AWS::BedrockAgentCore::TokenVault",
    "AWS::BedrockAgentCore::WorkloadIdentity",
    "AWS::BedrockAgentCore::WorkloadIdentityDirectory",
)

# Every CloudTrail check has a predicate, so nothing is deliberately unassessed. Declared anyway,
# and empty, because the service contract carries it and an absent name would read as an omission.
UNASSESSABLE: Mapping[str, str] = MappingProxyType({})

# What a human reads on the checks that fail because the region has no trail at all.
_NO_TRAIL = "No CloudTrail trail covers this region"


def _subject(ev: CloudTrailEvidence) -> None:
    """Assert this region's trail configuration may be read.

    Args:
        ev: This region's evidence.

    Raises:
        Unassessable: When ``describe_trails`` failed, so whether a trail exists is unknown, or
            when the subject trail vanished between listing it and describing it.
    """
    ev.status.require("the CloudTrail trail list")
    if not ev.trail_name:
        return
    ev.config.require(f"the configuration of trail '{ev.trail_name}'")
    if not ev.config.configured:
        raise Unassessable(
            f"trail '{ev.trail_name}' was listed in {ev.region} but AWS then reported it as not "
            f"found, so its configuration could not be read"
        )


def _organization_trail_exists(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-01: at least one organization trail covers this region.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list could not be read.
    """
    ev.status.require("the CloudTrail trail list")

    if ev.organization_trail_count:
        return passed(
            _CLOUDTRAIL_01,
            ev.region,
            f"{ev.organization_trail_count} of {ev.trail_count} trail(s) covering this region "
            f"are organization trails, including '{ev.trail_name}'",
        )

    observed = (
        f"{_NO_TRAIL}"
        if not ev.trail_count
        else f"{ev.trail_count} trail(s) cover this region and none is an organization trail"
    )
    return failed(
        _CLOUDTRAIL_01,
        ev.region,
        observed,
        "Without an organization trail each account has to configure its own logging, so an "
        "account that never did, or that stopped, leaves no record of its API activity for "
        "the organization to investigate",
        variant=0,
        remediation_context=ev.context(),
    )


def _trail_encrypted(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-02: the trail's log files are encrypted with a KMS key.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list or the trail's configuration could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_02,
            ev.region,
            _NO_TRAIL,
            "There is no trail whose log files could be encrypted, so nothing in this region is "
            "logged at all, let alone protected at rest by a customer-managed key",
            variant=0,
            remediation_context=ev.context(),
        )

    key = ev.config.text("kms_key_id")
    if key:
        return passed(
            _CLOUDTRAIL_02, ev.region, f"{ev.trail_label} encrypts its log files with {key}"
        )
    return failed(
        _CLOUDTRAIL_02,
        ev.region,
        f"{ev.trail_label} has no KMS key configured",
        "Log files encrypted only by S3's default encryption are readable by anyone with "
        "s3:GetObject on the bucket, where a KMS key adds a second, separately administered "
        "authorization step on the audit record itself",
        variant=1,
        remediation_context=ev.context(),
    )


def _log_file_validation_enabled(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-03: the trail has log file validation enabled.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list or the trail's configuration could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_03,
            ev.region,
            _NO_TRAIL,
            "There is no trail to validate log files for, so nothing records this region's API "
            "activity and nothing could prove the record was not altered",
            variant=0,
            remediation_context=ev.context(),
        )

    if ev.config.get("log_file_validation_enabled"):
        return passed(
            _CLOUDTRAIL_03, ev.region, f"{ev.trail_label} has log file validation enabled"
        )
    return failed(
        _CLOUDTRAIL_03,
        ev.region,
        f"{ev.trail_label} does not have log file validation enabled",
        "Without the signed digest files log file validation produces, a log file that was "
        "modified or deleted after delivery is indistinguishable from one that was not, which is "
        "exactly what an attacker covering their tracks would do",
        variant=1,
        remediation_context=ev.context(),
    )


def _trail_is_multi_region(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-04: the trail is a multi-region trail.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list or the trail's configuration could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_04,
            ev.region,
            _NO_TRAIL,
            "There is no trail, so no region is covered, least of all the regions nobody "
            "operates in, which is where unauthorized activity is least likely to be noticed",
            variant=0,
            remediation_context=ev.context(),
        )

    if ev.config.get("is_multi_region_trail"):
        return passed(_CLOUDTRAIL_04, ev.region, f"{ev.trail_label} is a multi-region trail")
    return failed(
        _CLOUDTRAIL_04,
        ev.region,
        f"{ev.trail_label} is a single-region trail homed in "
        f"{ev.trail_home_region or ev.region}",
        "A single-region trail records nothing in any other region, so activity in a region the "
        "organization does not use is invisible, which is where an attacker who can choose a "
        "region will operate",
        variant=1,
        remediation_context=ev.context(),
    )


def _cloudwatch_logs_configured(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-05: the trail delivers to a CloudWatch Logs log group.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list or the trail's configuration could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_05,
            ev.region,
            _NO_TRAIL,
            "There is no trail to integrate with CloudWatch Logs, so no metric filter or alarm "
            "can be raised on this region's API activity",
            variant=0,
            remediation_context=ev.context(),
        )

    group = ev.config.text("cloudwatch_logs_log_group_arn")
    role = ev.config.text("cloudwatch_logs_role_arn")
    # Both, deliberately: a log group with no role to write it is a configuration that delivers
    # nothing.
    if group and role:
        return passed(
            _CLOUDTRAIL_05, ev.region, f"{ev.trail_label} delivers to CloudWatch Logs group {group}"
        )

    if not group and not role:
        observed = f"{ev.trail_label} has no CloudWatch Logs log group or role configured"
    elif group:
        observed = (
            f"{ev.trail_label} names CloudWatch Logs group {group} but no role to write to it"
        )
    else:
        observed = f"{ev.trail_label} names CloudWatch Logs role {role} but no log group"
    return failed(
        _CLOUDTRAIL_05,
        ev.region,
        observed,
        "Events that only reach S3 can be searched after the fact but cannot raise an alarm, so "
        "detections built on CloudWatch metric filters, root login, policy change, trail "
        "deletion, never fire",
        variant=1,
        remediation_context=ev.context(),
    )


def _global_service_events_included(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-06: the trail records events from global services.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list or the trail's configuration could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_06,
            ev.region,
            _NO_TRAIL,
            "There is no trail, so nothing records the global-service events, IAM, STS, "
            "CloudFront, Route 53, that an attacker uses to establish and keep access",
            variant=0,
            remediation_context=ev.context(),
        )

    if ev.config.get("include_global_service_events"):
        return passed(_CLOUDTRAIL_06, ev.region, f"{ev.trail_label} includes global service events")
    return failed(
        _CLOUDTRAIL_06,
        ev.region,
        f"{ev.trail_label} does not include global service events",
        "IAM, STS and the other global services publish their events only to a trail that opted "
        "in, so every identity and credential change goes unrecorded, the activity most worth "
        "recording",
        variant=1,
        remediation_context=ev.context(),
    )


def _trail_is_logging(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-07: the trail is actively logging.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list, its configuration or its status could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_07,
            ev.region,
            _NO_TRAIL,
            "There is no trail, so nothing is publishing this region's API activity anywhere",
            variant=0,
            remediation_context=ev.context(),
        )

    ev.logging_status.require(f"the logging status of trail '{ev.trail_name}'")
    if ev.logging_status.get("is_logging"):
        return passed(
            _CLOUDTRAIL_07,
            ev.region,
            f"{ev.trail_label} is logging (started "
            f"{ev.logging_status.text('start_logging_time') or 'at an unreported time'})",
        )

    stopped = ev.logging_status.text("stop_logging_time")
    return failed(
        _CLOUDTRAIL_07,
        ev.region,
        f"{ev.trail_label} is not logging" + (f", stopped at {stopped}" if stopped else ""),
        "A stopped trail exists in the console and records nothing, so the configuration looks "
        "correct while the audit record for this region simply ends, and stopping a trail is "
        "within reach of anyone holding CloudTrail write access",
        variant=1,
        remediation_context=ev.context(),
    )


def _s3_delivery_fresh(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-08: the trail delivered to its S3 bucket within the last 24 hours.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list, its configuration or its status could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_08,
            ev.region,
            _NO_TRAIL,
            "There is no trail delivering log files to S3, so this region's API activity is "
            "retained nowhere",
            variant=0,
            remediation_context=ev.context(),
        )

    ev.logging_status.require(f"the logging status of trail '{ev.trail_name}'")
    delivered = ev.logging_status.text("latest_delivery_time")
    error = ev.logging_status.text("latest_delivery_error")
    if within_freshness_window(delivered):
        return passed(
            _CLOUDTRAIL_08,
            ev.region,
            f"{ev.trail_label} last delivered to S3 at {delivered}",
        )

    observed = (
        f"{ev.trail_label} last delivered to S3 at {delivered}, more than 24 hours ago"
        if delivered
        else f"{ev.trail_label} has never delivered a log file to S3"
    )
    return failed(
        _CLOUDTRAIL_08,
        ev.region,
        observed + (f" (last delivery error: {error})" if error else ""),
        "A trail that is configured but not delivering leaves a gap in the audit record that "
        "nothing else fills, usually the S3 bucket policy, the KMS key policy or a bucket that "
        "no longer exists",
        variant=1,
        remediation_context=ev.context(),
    )


def _cloudwatch_delivery_fresh(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-09: the trail delivered to CloudWatch Logs within the last 24 hours.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list, its configuration or its status could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_09,
            ev.region,
            _NO_TRAIL,
            "There is no trail delivering to CloudWatch Logs, so no alarm can be raised on this "
            "region's API activity",
            variant=0,
            remediation_context=ev.context(),
        )

    configured = bool(ev.config.text("cloudwatch_logs_log_group_arn")) and bool(
        ev.config.text("cloudwatch_logs_role_arn")
    )
    if not configured:
        # Nothing is stale, because nothing was ever set up. Variant 1 is the one that configures
        # the integration; variant 2 assumes it exists and only delivery broke.
        return failed(
            _CLOUDTRAIL_09,
            ev.region,
            f"{ev.trail_label} has no CloudWatch Logs integration configured, so it has "
            f"delivered nothing to CloudWatch Logs",
            "Without the CloudWatch Logs integration the events reach S3 only, so a detection "
            "built on a metric filter never sees them",
            variant=1,
            remediation_context=ev.context(),
        )

    ev.logging_status.require(f"the logging status of trail '{ev.trail_name}'")
    delivered = ev.logging_status.text("latest_cloudwatch_logs_delivery_time")
    error = ev.logging_status.text("latest_cloudwatch_logs_delivery_error")
    if within_freshness_window(delivered):
        return passed(
            _CLOUDTRAIL_09,
            ev.region,
            f"{ev.trail_label} last delivered to CloudWatch Logs at {delivered}",
        )

    observed = (
        f"{ev.trail_label} last delivered to CloudWatch Logs at {delivered}, more than 24 hours "
        f"ago"
        if delivered
        else f"{ev.trail_label} is integrated with CloudWatch Logs but has never delivered to it"
    )
    return failed(
        _CLOUDTRAIL_09,
        ev.region,
        observed + (f" (last delivery error: {error})" if error else ""),
        "The integration is configured but is not delivering, so every alarm built on this log "
        "group is silent, and a silent alarm reads exactly like nothing happening",
        variant=2,
        remediation_context=ev.context(),
    )


def _digest_delivery_fresh(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-10: the trail delivered a validation digest within the last 24 hours.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the trail list, its configuration or its status could not be read.
    """
    _subject(ev)

    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_10,
            ev.region,
            _NO_TRAIL,
            "There is no trail, so no digest files are produced and nothing could prove this "
            "region's log files were not tampered with",
            variant=0,
            remediation_context=ev.context(),
        )

    ev.logging_status.require(f"the logging status of trail '{ev.trail_name}'")
    validation = bool(ev.config.get("log_file_validation_enabled"))
    is_logging = bool(ev.logging_status.get("is_logging"))
    delivered = ev.logging_status.text("latest_digest_delivery_time")
    error = ev.logging_status.text("latest_digest_delivery_error")

    if validation and within_freshness_window(delivered):
        return passed(
            _CLOUDTRAIL_10,
            ev.region,
            f"{ev.trail_label} last delivered a validation digest at {delivered}",
        )

    if not validation:
        # The two variants that turn validation on; the second also restarts a stopped trail,
        # because enabling validation on a trail that is not logging produces no digest either.
        return failed(
            _CLOUDTRAIL_10,
            ev.region,
            f"{ev.trail_label} does not have log file validation enabled"
            + ("" if is_logging else " and is not logging"),
            "No digest files are being produced, so there is no way to demonstrate that a "
            "delivered log file was not modified or removed after the fact",
            variant=1 if is_logging else 2,
            remediation_context=ev.context(),
        )

    observed = (
        f"{ev.trail_label} has log file validation enabled but last delivered a digest at "
        f"{delivered}, more than 24 hours ago"
        if delivered
        else f"{ev.trail_label} has log file validation enabled but has never delivered a digest"
    )
    # Variant 3 is the only one written for validation already being on: it leads with checking the
    # trail's configuration and S3 bucket permissions, which is the real remediation for a stale
    # digest, and its start-logging call is a no-op on a trail that is already logging.
    return failed(
        _CLOUDTRAIL_10,
        ev.region,
        observed
        + (f" (last digest delivery error: {error})" if error else "")
        + ("" if is_logging else "; the trail is not logging"),
        "Validation is enabled but the digests are not arriving, so the log files delivered "
        "since cannot be validated, the control is configured and not working",
        variant=3,
        remediation_context=ev.context(),
    )


def _logs_centralized(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-11: the trail delivers to a bucket in the log archive account.

    Args:
        ev: The evidence for the first assessed region; the registry marks this row global, so it
            is evaluated once against the organization trail that region sees.

    Returns:
        The verdict, reporting REGION_GLOBAL.

    Raises:
        Unassessable: When no log archive account is recorded, or the trail could not be read.
    """
    log_archive = ev.scope.require_log_archive_account(
        "nothing to compare the trail's S3 bucket against"
    )

    _subject(ev)

    # The bucket upstream's remediation suggests when it has to name one, and the value
    # {recommended_bucket_name} carries in variant 1.
    recommended = f"aws-controltower-logs-{log_archive}-{ev.region}"
    if not ev.trail_name:
        return failed(
            _CLOUDTRAIL_11,
            REGION_GLOBAL,
            _NO_TRAIL,
            f"There is no trail, so nothing is delivered to the log archive account "
            f"{log_archive} and no audit record survives the loss of the account that produced "
            f"it",
            variant=0,
            remediation_context=ev.context({"recommended_bucket_name": recommended}),
        )

    bucket = ev.config.text("s3_bucket_name")
    if not bucket:
        return failed(
            _CLOUDTRAIL_11,
            REGION_GLOBAL,
            f"{ev.trail_label} names no S3 bucket",
            f"The trail names no destination bucket, so nothing reaches the log archive account "
            f"{log_archive}",
            variant=1,
            remediation_context=ev.context({"recommended_bucket_name": recommended}),
        )

    ownership = bucket_ownership(
        bucket, log_archive, ev.scope.log_archive_buckets, CLOUDTRAIL_BUCKET_PATTERNS
    )
    if ownership.owned is None:
        raise Unassessable(ownership.evidence, skip_type=ownership.skip_type)
    if ownership.owned:
        return passed(
            _CLOUDTRAIL_11,
            REGION_GLOBAL,
            f"{ev.trail_label} delivers to S3 bucket '{bucket}', {ownership.evidence}",
        )
    return failed(
        _CLOUDTRAIL_11,
        REGION_GLOBAL,
        f"{ev.trail_label} delivers to S3 bucket '{bucket}', {ownership.evidence}",
        "Log files kept in the account they describe can be deleted by whoever compromises that "
        "account, which is the one thing centralizing them in a separate log archive account "
        "prevents",
        variant=1,
        remediation_context=ev.context({"recommended_bucket_name": recommended}),
    )


def _admin_delegated(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-12: CloudTrail administration is delegated out of the management account.

    Args:
        ev: The evidence bundle; only its organization-wide delegated admin lookup is read.

    Returns:
        The verdict, reporting REGION_GLOBAL: delegation is an organization-wide fact.

    Raises:
        Unassessable: When the delegated administrator list could not be read.
    """
    admins = ev.admins
    admins.require()

    if admins.accounts:
        return passed(
            _CLOUDTRAIL_12,
            REGION_GLOBAL,
            f"CloudTrail administration is delegated to {admins.listed} for "
            f"{CLOUDTRAIL_PRINCIPAL}",
        )
    return failed(
        _CLOUDTRAIL_12,
        REGION_GLOBAL,
        f"No delegated administrator is registered for {CLOUDTRAIL_PRINCIPAL}",
        "Administering CloudTrail from the management account means everyone who manages the "
        "organization's audit logging needs access to the account that can change the "
        "organization itself",
        variant=0,
        remediation_context=ev.context(),
    )


def _admin_is_audit_account(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-13: CloudTrail's delegated administrator is the audit account.

    Args:
        ev: The evidence bundle; only its organization-wide delegated admin lookup is read.

    Returns:
        The verdict, reporting REGION_GLOBAL for the same reason SRA-CLOUDTRAIL-12 does.

    Raises:
        Unassessable: When no audit account is recorded, or the admin list could not be read.
    """
    audit = ev.scope.require_audit_account(audit_account_purpose(SERVICE))

    admins = ev.admins
    admins.require()

    if not admins.accounts:
        return failed(
            _CLOUDTRAIL_13,
            REGION_GLOBAL,
            f"No delegated administrator is registered for {CLOUDTRAIL_PRINCIPAL}",
            nothing_delegated_gap(
                SERVICE, audit, "so it is still performed from the management account"
            ),
            variant=0,
            remediation_context=ev.context(),
        )

    if audit in admins.accounts:
        return passed(
            _CLOUDTRAIL_13,
            REGION_GLOBAL,
            f"CloudTrail's delegated administrator is the security tooling account "
            f"{admins.label(audit)}",
        )

    # {admin_id} names the account the deregister command has to remove, which is this observed
    # administrator and not any designated account, see findings._remediation._SYNONYMS, which
    # deliberately refuses to alias it run-wide.
    return failed(
        _CLOUDTRAIL_13,
        REGION_GLOBAL,
        f"CloudTrail's delegated administrator(s) {admins.listed} are not the security tooling "
        f"account {audit}",
        wrong_account_delegated_gap(
            SERVICE,
            "which spreads control of the organization's audit logging into an account that is "
            "not managed for it",
        ),
        variant=1,
        remediation_context=ev.context({"admin_id": admins.admin}),
    )


def _bedrock_data_events_selected(ev: CloudTrailEvidence) -> Verdict:
    """SRA-CLOUDTRAIL-14: the organization trail selects every Bedrock and AgentCore data event.

    Graded on the subject trail, the first organization trail, as every other row here is. Upstream
    grades each organization trail separately; an organization with more than one gets one verdict
    here, about the trail the rest of the CloudTrail rows describe.

    Args:
        ev: The evidence for the first assessed region; the registry marks this row global.

    Returns:
        The verdict, reporting REGION_GLOBAL. Variant 0 when there is no organization trail,
        variant 2 when the trail uses only basic event selectors, which cannot select these
        resource types, and variant 1 when advanced selectors leave some out.

    Raises:
        Unassessable: When the trail list, the trail, or its event selectors could not be read.
    """
    _subject(ev)
    gap = (
        "Invocations of models, agents, guardrails and knowledge bases leave no data-event record "
        "in the organization trail, so misuse of AI resources cannot be investigated centrally"
    )
    if not ev.trail_name or not ev.subject_is_organization_trail:
        return failed(
            _CLOUDTRAIL_14,
            REGION_GLOBAL,
            (
                _NO_TRAIL
                if not ev.trail_name
                else f"No organization trail covers {ev.region}; {ev.trail_label} is per-account"
            ),
            gap,
            variant=0,
            remediation_context=ev.context(),
        )
    ev.selectors.require(f"the event selectors of {ev.trail_label}")
    context = ev.context({"trail_arn": ev.config.text("trail_arn") or ev.trail_name})
    if not ev.selectors.get("advanced_event_selectors_used"):
        return failed(
            _CLOUDTRAIL_14,
            REGION_GLOBAL,
            f"{ev.trail_label} uses basic event selectors, which cannot select Bedrock or "
            f"AgentCore data events",
            gap,
            variant=2,
            remediation_context=context,
        )
    # A type selected only through a narrowed selector (one model's ARN, say) is not captured.
    narrowed = ev.selectors.get("narrowed_data_event_resource_types") or {}
    captured = {str(t) for t in ev.selectors.get("data_event_resource_types") or ()}
    missing = [t for t in AI_DATA_EVENT_RESOURCE_TYPES if t not in captured or t in narrowed]
    total = len(AI_DATA_EVENT_RESOURCE_TYPES)
    if not missing:
        return passed(
            _CLOUDTRAIL_14,
            REGION_GLOBAL,
            f"{ev.trail_label} selects all {total} Bedrock and AgentCore resource types as data "
            f"events",
        )
    partial = [f"{t} (narrowed by {', '.join(narrowed[t])})" for t in missing if t in narrowed]
    absent = [t for t in missing if t not in narrowed]
    observed = f"{ev.trail_label} does not select {len(missing)} of {total} Bedrock and AgentCore "
    observed += "resource types as data events in full"
    if absent:
        observed += f": {', '.join(absent)}"
    if partial:
        observed += f"{'; and' if absent else ':'} selects only some events of {', '.join(partial)}"
    return failed(
        _CLOUDTRAIL_14,
        REGION_GLOBAL,
        observed,
        gap,
        variant=1,
        remediation_context=context,
    )


# The registration table. A check absent from here is reported as unassessed, never as a pass.
PREDICATES: PredicateTable = (
    PredicateEntry(_CLOUDTRAIL_01, _organization_trail_exists),
    PredicateEntry(_CLOUDTRAIL_02, _trail_encrypted),
    PredicateEntry(_CLOUDTRAIL_03, _log_file_validation_enabled),
    PredicateEntry(_CLOUDTRAIL_04, _trail_is_multi_region),
    PredicateEntry(_CLOUDTRAIL_05, _cloudwatch_logs_configured),
    PredicateEntry(_CLOUDTRAIL_06, _global_service_events_included),
    PredicateEntry(_CLOUDTRAIL_07, _trail_is_logging),
    PredicateEntry(_CLOUDTRAIL_08, _s3_delivery_fresh),
    PredicateEntry(_CLOUDTRAIL_09, _cloudwatch_delivery_fresh),
    PredicateEntry(_CLOUDTRAIL_10, _digest_delivery_fresh),
    # -11 to -14 are global rows: evaluated once, against the first assessed region's bundle, and
    # reporting REGION_GLOBAL.
    PredicateEntry(_CLOUDTRAIL_11, _logs_centralized),
    PredicateEntry(_CLOUDTRAIL_12, _admin_delegated),
    PredicateEntry(_CLOUDTRAIL_13, _admin_is_audit_account),
    PredicateEntry(_CLOUDTRAIL_14, _bedrock_data_events_selected),
)
