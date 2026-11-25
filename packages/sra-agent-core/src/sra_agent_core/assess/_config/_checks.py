# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pass/fail logic for SRA-CONFIGs.

NOT exposed as @tool functions. Nine predicates over one evidence bundle per region, gathered by
``_evidence``. The verdicts are ported from upstream sraverify's check modules.

Every predicate is a pure function of a ``ConfigEvidence``, which is what makes them table-testable
without an AWS mock: no predicate here makes a call.

Two things about the shape are worth knowing before reading them.

**The aggregator checks search, they do not iterate.** CONFIG-04, -05 and -09 read one organization
aggregator found *anywhere* in the approved regions and report a single verdict; upstream emits one
global finding for each. checks.json marks them regional because the extractor derives
scope from whether ``execute()`` touches the region list and these three touch it to search;
``checks._registry._SCOPE_OVERRIDES`` corrects that, so they report ``REGION_GLOBAL`` like the two
delegated-administrator rows and the search itself is made once and shared by every region's
bundle. The correction is what keeps the region out of the finding's identity: reported per region,
one gap would be recorded under whichever region happened to sort first in context.json and
resolved again the moment that order changed.

**An unreadable recording status is a FAIL, not a SKIP.** Everywhere else a failed lookup skips
the checks that needed it. The recorder's recording status is the exception: it arrives as an
``available: false`` sub-object inside a *successful* response, which does not distinguish "AWS
reported no status for this recorder" from "the status call itself failed", and either way AWS
cannot confirm the recorder is recording. Upstream fails it, the registry carries a remediation
variant written for exactly that case ("check the configuration recorder status"), and that
remediation is safe advice under both readings, so it is reported as a gap.
"""

import logging
from types import MappingProxyType
from typing import Any, List, Mapping, Tuple

from sra_agent_core.assess._buckets import CONFIG_BUCKET_PATTERNS, bucket_ownership
from sra_agent_core.assess._config._evidence import CONFIG_PRINCIPALS, ConfigEvidence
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
from sra_agent_core.helpers.constants import CONFIG_MULTIACCOUNT_PRINCIPAL, CONFIG_PRINCIPAL
from sra_agent_core.tools.findings import REGION_GLOBAL

logger = logging.getLogger(__name__)

# The registry's service string for these checks.
SERVICE = "Config"

_CONFIG_01 = "SRA-CONFIG-01"
_CONFIG_02 = "SRA-CONFIG-02"
_CONFIG_03 = "SRA-CONFIG-03"
_CONFIG_04 = "SRA-CONFIG-04"
_CONFIG_05 = "SRA-CONFIG-05"
_CONFIG_06 = "SRA-CONFIG-06"
_CONFIG_07 = "SRA-CONFIG-07"
_CONFIG_08 = "SRA-CONFIG-08"
_CONFIG_09 = "SRA-CONFIG-09"
_CONFIG_10 = "SRA-CONFIG-10"

# The AI/ML resource types SRA-CONFIG-10 requires a recorder to record, as upstream lists them at
# sraverify 121271f.
AI_ML_RESOURCE_TYPES: Tuple[str, ...] = (
    "AWS::Bedrock::DataSource",
    "AWS::BedrockAgentCore::BrowserCustom",
    "AWS::BedrockAgentCore::CodeInterpreterCustom",
    "AWS::BedrockAgentCore::Gateway",
    "AWS::BedrockAgentCore::Memory",
    "AWS::BedrockAgentCore::Runtime",
    "AWS::SageMaker::FeatureGroup",
    "AWS::SageMaker::InferenceExperiment",
    "AWS::SageMaker::Model",
    "AWS::SageMaker::ModelExplainabilityJobDefinition",
    "AWS::SageMaker::ModelQualityJobDefinition",
    "AWS::SageMaker::MonitoringSchedule",
    "AWS::SageMaker::NotebookInstance",
)
_ALL_SUPPORTED = "ALL_SUPPORTED_RESOURCE_TYPES"
_EXCLUSION = "EXCLUSION_BY_RESOURCE_TYPES"

# Checks the registry lists that this module deliberately does not evaluate, and why. Reported
# as unassessed rather than defaulted, so the report says "not looked at" and not "fine".
#
# Empty: every Config row now has a predicate. CONFIG-09 was the one entry here, waiting on
# config:DescribeConfigurationAggregatorSourcesStatus, and the mapping is kept rather than deleted
# because the runner reads it from every service module and a row that upstream adds without an
# implementation belongs in it.
UNASSESSABLE: Mapping[str, str] = MappingProxyType({})

# The delivery stream CONFIG-03 judges on. Snapshot delivery is legitimately UNKNOWN before the
# first snapshot is due and stream delivery NOT_APPLICABLE when no SNS topic is configured, so
# only configuration-history delivery is evidence that Config is actually shipping data.
# Upstream judges on this stream alone; the other two are reported in the
# evidence text as context.
_HISTORY_STREAM = "config_history"
_SNAPSHOT_STREAM = "config_snapshot"
_STREAM_STREAM = "config_stream"

_SUCCESS = "SUCCESS"
_UNKNOWN = "UNKNOWN"


def _status_detail(status: Mapping[str, Any], last_status: str) -> str:
    """Render a recorder status's error fields for a verdict's evidence.

    Args:
        status: The recording_status sub-object.
        last_status: Its last_status, already defaulted.

    Returns:
        "lastStatus: X" plus the error code when AWS reported one. AWS's error message is left
        out, since it can name the delivery bucket, KMS key or role.
    """
    detail = f"lastStatus: {last_status}"
    code = str(status.get("last_error_code") or "")
    if code:
        detail += f", errorCode: {code}"
    return detail


def _stream_status(ev: ConfigEvidence, stream: str) -> str:
    """Read one delivery stream's last status.

    Args:
        ev: This region's evidence.
        stream: The sub-object name, e.g. "config_history".

    Returns:
        The status, or "UNKNOWN" when AWS reported none.
    """
    return str(ev.delivery_status.section(stream).get("last_status") or _UNKNOWN)


def _recorder_exists(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-01: a configuration recorder exists in this region and is recording.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the recorder could not be read.
    """
    ev.recorder.require("the AWS Config recorder")

    if not ev.recorder.configured:
        return failed(
            _CONFIG_01,
            ev.region,
            "No configuration recorder found in this region",
            "AWS Config cannot detect resource configuration changes in a region with no "
            "configuration recorder, so nothing in this region is being recorded",
            variant=0,
            remediation_context=ev.context(),
        )

    name = ev.recorder_name
    status = ev.recorder.section("recording_status")
    if not status.get("available"):
        return failed(
            _CONFIG_01,
            ev.region,
            f"Configuration recorder '{name}' exists but its recording status could not be "
            f"determined: {status.get('error') or 'AWS reported no status for it'}",
            "AWS cannot confirm the recorder is recording, so there is no evidence that "
            "configuration changes in this region are being captured",
            variant=2,
            remediation_context=ev.context({"recorder_name": name}),
        )
    if not status.get("recording"):
        return failed(
            _CONFIG_01,
            ev.region,
            f"Configuration recorder '{name}' exists but is not recording",
            "A stopped recorder captures no configuration items, so resource changes in this "
            "region go unrecorded even though Config is set up",
            variant=1,
            remediation_context=ev.context({"recorder_name": name}),
        )
    return passed(_CONFIG_01, ev.region, f"Configuration recorder '{name}' exists and is recording")


def _recorder_running(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-02: the configuration recorder is running and its last status is SUCCESS.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the recorder could not be read.
    """
    ev.recorder.require("the AWS Config recorder")

    if not ev.recorder.configured:
        return failed(
            _CONFIG_02,
            ev.region,
            "No configuration recorder found in this region",
            "There is no recorder to be running, so no resource configurations are recorded in "
            "this region",
            variant=0,
            remediation_context=ev.context(),
        )

    name = ev.recorder_name
    status = ev.recorder.section("recording_status")
    if not status.get("available"):
        return failed(
            _CONFIG_02,
            ev.region,
            f"Configuration recorder '{name}' exists but its status could not be determined: "
            f"{status.get('error') or 'AWS reported no status for it'}",
            "AWS cannot confirm the recorder is running, so there is no evidence that "
            "configuration recording is healthy in this region",
            variant=1,
            remediation_context=ev.context({"recorder_name": name}),
        )

    if not status.get("recording"):
        return failed(
            _CONFIG_02,
            ev.region,
            f"Configuration recorder '{name}' is not recording",
            "A recorder that has been stopped records nothing, and stopping one is within reach "
            "of anyone holding Config write access in this account",
            variant=3,
            remediation_context=ev.context({"recorder_name": name}),
        )

    last_status = str(status.get("last_status") or _UNKNOWN)
    if last_status != _SUCCESS:
        return failed(
            _CONFIG_02,
            ev.region,
            f"Configuration recorder '{name}' is recording but reports "
            f"{_status_detail(status, last_status)}",
            "The recorder is started but its last recording attempt did not succeed, so recent "
            "configuration changes may not have been captured",
            variant=2,
            remediation_context=ev.context({"recorder_name": name}),
        )
    return passed(
        _CONFIG_02,
        ev.region,
        f"Configuration recorder '{name}' is recording with lastStatus: {_SUCCESS}",
    )


def _delivery_succeeding(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-03: the latest configuration-history delivery succeeded.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the delivery channel or its status could not be read.
    """
    ev.delivery_channel.require("the AWS Config delivery channel")

    if not ev.delivery_channel.configured:
        return failed(
            _CONFIG_03,
            ev.region,
            "No delivery channel found in this region",
            "Without a delivery channel Config records configuration items but delivers neither "
            "history nor notifications, so nothing outside this region's Config console can "
            "consume them",
            variant=0,
            remediation_context=ev.context(),
        )

    ev.delivery_status.require("the AWS Config delivery channel status")
    name = ev.channel_name
    if not ev.delivery_status.configured:
        return failed(
            _CONFIG_03,
            ev.region,
            "No delivery channel status found in this region",
            "A delivery channel exists but AWS reports no delivery status for it, so there is "
            "no evidence that configuration history is reaching its destination",
            variant=1,
            remediation_context=ev.context({"channel_name": name}),
        )

    history = ev.delivery_status.section(_HISTORY_STREAM)
    history_status = str(history.get("last_status") or _UNKNOWN)
    observed = (
        f"Delivery channel '{name}': Config History: {history_status}, "
        f"Config Snapshot: {_stream_status(ev, _SNAPSHOT_STREAM)}, "
        f"Config Stream: {_stream_status(ev, _STREAM_STREAM)}"
    )

    if history_status != _SUCCESS:
        detail = str(history.get("last_error_code") or "")
        return failed(
            _CONFIG_03,
            ev.region,
            observed + (f" (last error: {detail})" if detail else ""),
            "The last configuration-history delivery did not succeed, so configuration changes "
            "are being recorded but not delivered, usually an S3 bucket policy, KMS key policy "
            "or Config role permission problem",
            variant=2,
            remediation_context=ev.context({"channel_name": name}),
        )
    last_success = str(history.get("last_successful_time") or "unknown")
    return passed(
        _CONFIG_03, ev.region, f"{observed} (last successful history delivery: {last_success})"
    )


def _organization_aggregator_exists(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-04: an organization-scoped Config aggregator exists somewhere.

    Args:
        ev: The evidence for the home region; the aggregator search inside it spans every
            approved region.

    Returns:
        The verdict, reporting REGION_GLOBAL: one organization aggregator anywhere satisfies this
        check, so the finding is about the organization and not about any one region.

    Raises:
        Unassessable: When no region's aggregator list could be read, or when some region's lookup
            failed and no aggregator was found in the regions that were read.
    """
    search = ev.aggregator
    search.require()

    if not search.found:
        # A found aggregator is proof however many regions went unread, but an absence is only
        # evidence when every region was read: the aggregator could be in one that failed.
        search.require_complete("an organization aggregator")
        return failed(
            _CONFIG_04,
            REGION_GLOBAL,
            f"No organization aggregator found in any of the approved regions "
            f"({', '.join(search.searched)})",
            "Without an organization aggregator the security tooling account has no single view "
            "of configuration and compliance data across the organization's accounts",
            variant=0,
            remediation_context=ev.context(),
        )
    return passed(
        _CONFIG_04,
        REGION_GLOBAL,
        f"Configuration aggregator '{search.display_name}' in region {search.region} aggregates "
        f"the organization",
    )


def _aggregator_covers_all_regions(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-05: the organization aggregator aggregates all current and future regions.

    Args:
        ev: The evidence for the first assessed region.

    Returns:
        The verdict, reporting REGION_GLOBAL for the same reason SRA-CONFIG-04 does.

    Raises:
        Unassessable: When no region's aggregator list could be read, or when some region's lookup
            failed and no all-regions aggregator was found in the regions that were read.
    """
    search = ev.aggregator
    search.require()

    if search.all_regions_found:
        return passed(
            _CONFIG_05,
            REGION_GLOBAL,
            f"Configuration aggregator '{search.all_regions_display_name}' in region "
            f"{search.all_regions_region} aggregates all current and future AWS regions",
        )

    # Both branches below conclude the organization has no all-regions aggregator, so both need
    # every region read -- including the one where a region-scoped aggregator was found, since
    # finding that one says nothing about what an unread region holds.
    search.require_complete("an organization aggregator covering all regions")

    if search.found:
        observed = (
            f"Organization aggregator '{search.display_name}' in region {search.region} does not "
            f"have AllAwsRegions enabled"
        )
    else:
        observed = (
            f"No organization aggregator with AllAwsRegions enabled found in any of the approved "
            f"regions ({', '.join(search.searched)})"
        )
    return failed(
        _CONFIG_05,
        REGION_GLOBAL,
        observed,
        "An aggregator scoped to an explicit region list stops collecting the moment a workload "
        "appears in a region nobody added, so activity outside the listed regions is invisible "
        "to the security tooling account",
        variant=0,
        remediation_context=ev.context(),
    )


def _aggregator_sources_succeeding(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-09: every source feeding the organization aggregator is delivering data.

    Args:
        ev: The evidence for the home region; the aggregator search inside it spans every
            approved region and the source statuses are the found aggregator's.

    Returns:
        The verdict, reporting REGION_GLOBAL for the same reason SRA-CONFIG-04 does: one aggregator
        anywhere is what the check is about.

        A source's status is a statement about the organization's aggregation, not about any
        member account's recorder: an organization aggregator's source is the organization, so a
        failing source says the aggregated view is incomplete and does not say whose recorder
        stopped. That is why this grades -09 and leaves CONFIG-01/02/03 on the per-account
        recorder read, and why the gap text names what the source covers rather than naming
        accounts.

    Raises:
        Unassessable: When no region's aggregator list could be read, when some region's lookup
            failed and no aggregator was found in the regions that were read, when the source
            statuses could not be read, or when they were returned truncated and none of the
            sources read was failing.
    """
    search = ev.aggregator
    search.require()

    # The missing aggregator is this check's own FAIL and not a reason to skip: upstream reports it
    # against CONFIG-09 as well as CONFIG-04, with its own remediation, because an aggregator that
    # does not exist is trivially not aggregating anything successfully. Missing has to mean
    # missing, though, and not merely unread, hence the same completeness guard CONFIG-04 takes.
    if not search.found:
        search.require_complete("an organization aggregator")
        return failed(
            _CONFIG_09,
            REGION_GLOBAL,
            f"No organization aggregator found in any of the approved regions "
            f"({', '.join(search.searched)})",
            "With no organization aggregator there is nothing aggregating configuration data, so "
            "no source is delivering it to the security tooling account",
            variant=0,
            remediation_context=ev.context(),
        )

    sources = ev.aggregator_sources
    sources.require()
    # The remediation for a sourceless aggregator names the region the aggregator is in, which is
    # not the region this verdict reports: the finding is global, and the command has to be run
    # where the aggregator lives.
    context = ev.context({"org_aggregator_region": search.region})
    located = f"Organization aggregator '{search.display_name}' in region {search.region}"

    # A FAIL rather than the SKIP the truncated case gets, and the asymmetry is upstream's: a
    # successful call reporting no sources is what sraverify's own CONFIG-09 fails on, and the row's
    # second remediation variant ("check the aggregator configuration ... and ensure it has valid
    # sources") is written for exactly it. A truncated list is a different situation, evidence that
    # does not cover the question rather than evidence of nothing.
    if not sources.source_count:
        return failed(
            _CONFIG_09,
            REGION_GLOBAL,
            f"{located} reports no sources",
            "An aggregator with no sources collects nothing, so the organization's configuration "
            "data is not reaching the security tooling account however healthy each account's own "
            "recorder is",
            variant=1,
            remediation_context=context,
        )

    if sources.failing:
        return failed(
            _CONFIG_09,
            REGION_GLOBAL,
            f"{located} has {len(sources.failing)} of {sources.source_count} source(s) not "
            f"reporting SUCCEEDED: {', '.join(sources.failing)}",
            "A source reporting FAILED is not delivering its configuration data at all, and one "
            "reporting OUTDATED is delivering data that is no longer current, so the aggregated "
            "view is missing or stale for whatever that source covers",
            variant=2,
            remediation_context=context,
        )

    if sources.truncated:
        # Every source read succeeded, but a prefix of the list cannot show that the ones past the
        # cap did, and those are exactly where a failure would be. A PASS here would report the
        # organization's aggregation healthy on evidence that does not cover it.
        raise Unassessable(
            f"{located} reported more sources than could be read in one pass, so that every "
            f"source is delivering could not be established"
        )

    return passed(
        _CONFIG_09,
        REGION_GLOBAL,
        f"{located} has all {sources.source_count} source(s) reporting SUCCEEDED",
    )


def _delivery_bucket_centralized(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-06: the delivery channel's S3 bucket belongs to the log archive account.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When no log archive account is recorded, or the channel could not be read.
    """
    log_archive = ev.scope.require_log_archive_account(
        "nothing to compare the delivery bucket against"
    )

    ev.delivery_channel.require("the AWS Config delivery channel")
    if not ev.delivery_channel.configured:
        return failed(
            _CONFIG_06,
            ev.region,
            "No delivery channel found in this region",
            f"With no delivery channel there is no bucket to centralize, so this region's "
            f"configuration data never reaches the log archive account {log_archive}",
            variant=0,
            remediation_context=ev.context(),
        )

    name = ev.channel_name
    bucket = ev.delivery_channel.text("s3_bucket_name")
    if not bucket:
        return failed(
            _CONFIG_06,
            ev.region,
            f"Delivery channel '{name}' has no S3 bucket configured",
            f"The delivery channel names no bucket, so nothing is delivered to the log archive "
            f"account {log_archive}",
            variant=1,
            remediation_context=ev.context({"channel_name": name}),
        )

    ownership = bucket_ownership(
        bucket, log_archive, ev.scope.log_archive_buckets, CONFIG_BUCKET_PATTERNS
    )
    if ownership.owned is None:
        raise Unassessable(ownership.evidence, skip_type=ownership.skip_type)
    if ownership.owned:
        return passed(
            _CONFIG_06,
            ev.region,
            f"Delivery channel '{name}' delivers to S3 bucket '{bucket}', {ownership.evidence}",
        )
    return failed(
        _CONFIG_06,
        ev.region,
        f"Delivery channel '{name}' delivers to S3 bucket '{bucket}', {ownership.evidence}",
        "Configuration data kept in the same account it describes can be deleted by whoever "
        "compromises that account, which is what centralizing it in the log archive account "
        "prevents",
        variant=2,
        remediation_context=ev.context({"channel_name": name}),
    )


def _config_admin_delegated(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-07: Config administration is delegated out of the management account.

    Args:
        ev: The evidence bundle; only its organization-wide delegated admin lookup is read.

    Returns:
        The verdict, reporting REGION_GLOBAL: delegation is an organization-wide fact, and the
        registry marks this row global, so a region here would be rejected as a predicate bug.

    Raises:
        Unassessable: When the delegated administrator list could not be read.
    """
    admins = ev.admins
    admins.require()

    accounts = admins.accounts
    if not accounts:
        return failed(
            _CONFIG_07,
            REGION_GLOBAL,
            "No delegated administrator is registered for either Config service principal",
            "Administering Config from the management account means everyone who administers "
            "Config needs access to the account that can change the organization itself",
            variant=0,
            remediation_context=ev.context(),
        )

    both = [a for a in accounts if admins.principals_for(a) == len(CONFIG_PRINCIPALS)]
    if both:
        return passed(
            _CONFIG_07,
            REGION_GLOBAL,
            f"Config administration is delegated to {admins.label(both[0])} for both "
            f"{CONFIG_PRINCIPAL} and {CONFIG_MULTIACCOUNT_PRINCIPAL}",
        )

    listed = ", ".join(admins.label(account) for account in accounts)
    return failed(
        _CONFIG_07,
        REGION_GLOBAL,
        f"Config has delegated administrator(s) {listed}, but no account is registered for both "
        f"{CONFIG_PRINCIPAL} and {CONFIG_MULTIACCOUNT_PRINCIPAL}",
        "A delegated administrator registered for only one of Config's two service principals "
        "cannot use the multi-account setup APIs, so organization-wide Config administration "
        "still falls back to the management account",
        variant=0,
        remediation_context=ev.context(),
    )


def _config_admin_is_audit_account(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-08: Config's delegated administrator is the security tooling account.

    Args:
        ev: The evidence bundle; only its organization-wide delegated admin lookup is read.

    Returns:
        The verdict, reporting REGION_GLOBAL for the same reason SRA-CONFIG-07 does.

    Raises:
        Unassessable: When no audit account is recorded, or the admin list could not be read.
    """
    audit = ev.scope.require_audit_account(audit_account_purpose(SERVICE))

    admins = ev.admins
    admins.require()

    # Both of this row's remediation variants name the audit account through the leaked upstream
    # fragment {self._audit_accounts[0]} rather than a clean placeholder. Nothing extra is passed
    # for it here: findings._remediation aliases that exact fragment to the audit account id, so
    # the run-wide context this predicate already supplies resolves it.
    accounts = admins.accounts
    if not accounts:
        return failed(
            _CONFIG_08,
            REGION_GLOBAL,
            "No delegated administrator is registered for either Config service principal",
            nothing_delegated_gap(
                SERVICE, audit, "so it is still performed from the management account"
            ),
            variant=0,
            remediation_context=ev.context(),
        )

    registered = admins.principals_for(audit)
    if registered == len(CONFIG_PRINCIPALS):
        return passed(
            _CONFIG_08,
            REGION_GLOBAL,
            f"Config's delegated administrator is the security tooling account "
            f"{admins.label(audit)}, registered for both service principals",
        )
    if registered:
        return failed(
            _CONFIG_08,
            REGION_GLOBAL,
            f"The security tooling account {admins.label(audit)} is Config's delegated "
            f"administrator for only {registered} of {len(CONFIG_PRINCIPALS)} service principals",
            "Registered for one principal only, the security tooling account cannot use Config's "
            "multi-account setup APIs, so part of Config administration still runs from the "
            "management account",
            variant=0,
            remediation_context=ev.context(),
        )

    listed = ", ".join(admins.label(account) for account in accounts)
    return failed(
        _CONFIG_08,
        REGION_GLOBAL,
        f"Config's delegated administrator(s) {listed} are not the security tooling account "
        f"{audit}",
        wrong_account_delegated_gap(
            SERVICE, "which spreads security tooling across accounts that are not managed for it"
        ),
        variant=1,
        remediation_context=ev.context(),
    )


def _missing_ai_ml_types(ev: ConfigEvidence) -> List[str]:
    """Say which AI/ML resource types the region's recorder does not record.

    Args:
        ev: This region's evidence.

    Returns:
        The types it leaves out, in AI_ML_RESOURCE_TYPES order: none under the all-supported
        strategy, the excluded ones under an exclusion list, and the unlisted ones under an
        inclusion list.
    """
    strategy = ev.recorder.text("recording_strategy")
    if strategy == _ALL_SUPPORTED:
        return []
    if strategy == _EXCLUSION:
        excluded = set(ev.recorder.get("excluded_resource_types") or ())
        return [t for t in AI_ML_RESOURCE_TYPES if t in excluded]
    included = set(ev.recorder.get("resource_types") or ())
    return [t for t in AI_ML_RESOURCE_TYPES if t not in included]


def _ai_ml_types_recorded(ev: ConfigEvidence) -> Verdict:
    """SRA-CONFIG-10: the configuration recorder records every AI/ML resource type.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict. Variant 0 when there is no recorder, variant 1 naming the recorder and the
        types it leaves out.

    Raises:
        Unassessable: When the recorder could not be read.
    """
    ev.recorder.require("the AWS Config recorder")
    total = len(AI_ML_RESOURCE_TYPES)
    gap = (
        "Configuration changes to these AI/ML resources are not recorded, so AWS Config cannot "
        "evaluate or show the history of Bedrock, AgentCore and SageMaker resources in this region"
    )
    if not ev.recorder.configured:
        return failed(
            _CONFIG_10,
            ev.region,
            "No configuration recorder found in this region, so none of the AI/ML resource types "
            "are recorded",
            gap,
            variant=0,
            remediation_context=ev.context(),
        )
    missing = _missing_ai_ml_types(ev)
    name = ev.recorder_name
    if not missing:
        return passed(
            _CONFIG_10,
            ev.region,
            f"Configuration recorder '{name}' records all {total} AI/ML resource types",
        )
    return failed(
        _CONFIG_10,
        ev.region,
        f"Configuration recorder '{name}' does not record {len(missing)} of {total} AI/ML "
        f"resource types: {', '.join(missing)}",
        gap,
        variant=1,
        remediation_context=ev.context({"recorder_name": name}),
    )


# The registration table. A check absent from here is reported as unassessed, never as a pass.
PREDICATES: PredicateTable = (
    PredicateEntry(_CONFIG_01, _recorder_exists),
    PredicateEntry(_CONFIG_02, _recorder_running),
    PredicateEntry(_CONFIG_03, _delivery_succeeding),
    # -04 and -05 search every assessed region for one organization aggregator and report a single
    # global verdict; see the module docstring. Nothing is declared about that here, because
    # _SCOPE_OVERRIDES makes both rows global and the engine evaluates a global check once.
    PredicateEntry(_CONFIG_04, _organization_aggregator_exists),
    PredicateEntry(_CONFIG_05, _aggregator_covers_all_regions),
    PredicateEntry(_CONFIG_06, _delivery_bucket_centralized),
    PredicateEntry(_CONFIG_07, _config_admin_delegated),
    PredicateEntry(_CONFIG_08, _config_admin_is_audit_account),
    # -09 is the third of the aggregator rows and global for the same reason, reading the sources of
    # whichever aggregator the search found rather than searching again.
    PredicateEntry(_CONFIG_09, _aggregator_sources_succeeding),
    PredicateEntry(_CONFIG_10, _ai_ml_types_recorded),
)
