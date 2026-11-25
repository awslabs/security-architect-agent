# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._config -- the Config verdicts.

Table-driven over synthetic ConfigEvidence bundles, which is what the frozen evidence dataclass
buys: every predicate is a pure function of it, so a PASS, a FAIL per remediation branch and a SKIP
per skip reason are all expressible without an AWS mock.

Two properties get asserted for every check rather than only per branch, because they are the ones
that turn a verdict into a usable finding: every FAIL selects a variant the registry actually has,
and every verdict reports the region the registry says the check reports. The second is a
regression, CONFIG-07 and -08 are global rows, and reporting ``ev.region`` for them made the
engine reject both verdicts as predicate bugs, so two real gaps went unrecorded.
"""

import pytest
from assess_shape import (
    assert_a_healthy_environment_passes_every_check,
    assert_every_check_fails_in_at_least_one_bundle,
    assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap,
    assert_every_fail_resolves_every_placeholder_it_knew,
    assert_every_fail_selects_a_variant_the_registry_has,
    assert_every_verdict_reports_the_registrys_scope,
    assert_no_check_reaches_a_verdict_on_an_unreadable_environment,
    assert_the_bundle_is_frozen,
    assert_the_table_is_well_formed,
    denied_for,
    fails,
    ok,
)
from conftest import admin_tool_response, confirmed

from sra_agent_core.assess._buckets import LogArchiveBuckets
from sra_agent_core.assess._config import (
    PREDICATES,
    SERVICE,
    UNASSESSABLE,
    AggregatorSearch,
    AggregatorSources,
    ConfigEvidence,
    DelegatedAdmins,
    gather_config_evidence,
)
from sra_agent_core.assess._config._checks import AI_ML_RESOURCE_TYPES
from sra_agent_core.assess._scope import AssessmentScope, _unconfirmed_reason
from sra_agent_core.assess._verdict import (
    VERDICT_FAIL,
    VERDICT_PASS,
    Unassessable,
)
from sra_agent_core.checks import get_check
from sra_agent_core.tools._context_io import get_sra_dir, read_context_json
from sra_agent_core.tools._designated_accounts import AUDIT_ACCOUNT_PATH, proposal_for
from sra_agent_core.tools.save_sra_context import save_sra_context

# The module that imports the tool objects, which is where a monkeypatch has to land: _config is a
# package now, and patching the facade would replace a name nothing calls.
CONFIG_MODULE = "sra_agent_core.assess._config._evidence"

CALLER = "111111111111"
AUDIT = "222222222222"
LOG_ARCHIVE = "333333333333"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"

CONFIG_PRINCIPAL = "config.amazonaws.com"
MULTIACCOUNT_PRINCIPAL = "config-multiaccountsetup.amazonaws.com"

BY_ID = {entry.check_id: entry.evaluate for entry in PREDICATES}


denied = denied_for("config:Describe")


def recorder(recording=True, available=True, last_status="SUCCESS", **extra):
    """Build a recorder Lookup for a configured, healthy recorder unless overridden.

    Args:
        recording: Whether the recorder is recording.
        available: Whether AWS reported a recording status at all.
        last_status: The status's last_status.
        **extra: Further recording_status fields, or top-level overrides.

    Returns:
        The Lookup.
    """
    status = {"available": available, "recording": recording, "last_status": last_status}
    status.update(extra.pop("status", {}))
    extra.setdefault("all_supported", True)
    extra.setdefault("recording_strategy", "ALL_SUPPORTED_RESOURCE_TYPES")
    return ok(configured=True, name=extra.pop("name", "default"), recording_status=status, **extra)


def recording(strategy="INCLUSION_BY_RESOURCE_TYPES", types=(), excluded=(), **extra):
    """Build a recorder Lookup whose recording group is not all-supported.

    Args:
        strategy: Its recording strategy.
        types: Its inclusion list.
        excluded: Its exclusion list.
        **extra: Passed to ``recorder``.

    Returns:
        The Lookup.
    """
    return recorder(
        all_supported=False,
        recording_strategy=strategy,
        resource_types=list(types),
        excluded_resource_types=list(excluded),
        **extra,
    )


def channel(bucket=f"aws-controltower-logs-{LOG_ARCHIVE}-{REGION}", name="default"):
    """Build a delivery channel Lookup delivering to a log-archive-named bucket by default.

    Args:
        bucket: The channel's S3 bucket name.
        name: The channel name.

    Returns:
        The Lookup.
    """
    return ok(configured=True, name=name, s3_bucket_name=bucket)


def delivery(history="SUCCESS", snapshot="SUCCESS", stream="SUCCESS", **extra):
    """Build a delivery status Lookup with all three streams succeeding unless overridden.

    Args:
        history: The configuration-history stream's last status.
        snapshot: The snapshot stream's last status.
        stream: The SNS stream's last status.
        **extra: Further config_history fields, e.g. last_error_message.

    Returns:
        The Lookup.
    """
    history_section = {"last_status": history, "last_successful_time": "2026-08-06T00:00:00Z"}
    history_section.update(extra)
    return ok(
        configured=True,
        config_history=history_section,
        config_snapshot={"last_status": snapshot},
        config_stream={"last_status": stream},
    )


def admins(
    config_accounts=(CALLER,), multi_accounts=(CALLER,), names=None, readable=True, error=""
):
    """Build a DelegatedAdmins holding the given accounts per principal.

    Args:
        config_accounts: Accounts registered for config.amazonaws.com.
        multi_accounts: Accounts registered for config-multiaccountsetup.amazonaws.com.
        names: Account id to display name.
        readable: When false, only one principal is present, which is what an unreadable list
            looks like.
        error: The lookup error.

    Returns:
        The DelegatedAdmins.
    """
    by_principal = {CONFIG_PRINCIPAL: tuple(config_accounts)}
    if readable:
        by_principal[MULTIACCOUNT_PRINCIPAL] = tuple(multi_accounts)
    return DelegatedAdmins(by_principal=by_principal, names=dict(names or {}), error=error)


def aggregator(found=True, all_regions=True, searched=(REGION,), error=""):
    """Build an AggregatorSearch that found a fully-scoped organization aggregator by default.

    Args:
        found: Whether an organization aggregator was found.
        all_regions: Whether one with AllAwsRegions was found.
        searched: The regions whose lookup succeeded.
        error: Why a region could not be read. Empty is a search that covered everywhere it was
            asked to, which is what lets a predicate conclude an aggregator is absent.

    Returns:
        The AggregatorSearch.
    """
    return AggregatorSearch(
        found=found,
        name="organization-aggregator" if found else "",
        region=REGION if found else "",
        all_regions_found=found and all_regions,
        all_regions_name="organization-aggregator" if found and all_regions else "",
        all_regions_region=REGION if found and all_regions else "",
        searched=tuple(searched),
        error=error,
    )


def _found_organization_aggregator(region):
    """Stand in for check_config_aggregator finding one fully-scoped organization aggregator.

    Args:
        region: The region being described, ignored: the point of the stub is that whichever
            region is asked reports the aggregator.

    Returns:
        The ToolResponse.
    """
    return {
        "status": "success",
        "data": {
            "configured": True,
            "aggregators": [
                {
                    "name": "organization-aggregator",
                    "scope": "organization",
                    "all_aws_regions": True,
                }
            ],
        },
    }


def aggregator_sources(failing=(), source_count=3, truncated=False, error=""):
    """Build an AggregatorSources whose every source is delivering by default.

    Args:
        failing: Sources not reporting SUCCEEDED, as the tool renders them.
        source_count: How many sources were reported.
        truncated: Whether the tool capped the list.
        error: Why the statuses could not be read. Non-empty is what makes the record unread;
            there is no separate flag to disagree with it.

    Returns:
        The AggregatorSources.
    """
    if error:
        return AggregatorSources(
            failing=tuple(failing), source_count=source_count, truncated=truncated, error=error
        )
    return AggregatorSources.of(
        failing=tuple(failing), source_count=source_count, truncated=truncated
    )


def scope(**overrides):
    """Build a scope whose caller is the management account, with audit elsewhere.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": CALLER,
        "caller_name": "Mgmt",
        "regions": [REGION],
        "management_account_id": CALLER,
        "audit_account_id": AUDIT,
        "log_archive_account_id": LOG_ARCHIVE,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def gathering_scope(**overrides):
    """Build a scope whose caller holds every SRA role, so no lookup is gated out.

    The gatherer declines the organization-wide lookups from an account they would be denied
    from, so a scope for testing what it *does* call must pass every gate.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {"audit_account_id": CALLER, "log_archive_account_id": CALLER}
    kwargs.update(overrides)
    return scope(**kwargs)


def evidence(**overrides):
    """Build a healthy evidence bundle, overriding one lookup at a time.

    Args:
        **overrides: ConfigEvidence fields to replace.

    Returns:
        The evidence bundle.
    """
    kwargs = {
        "region": REGION,
        "scope": scope(),
        "recorder": recorder(),
        "delivery_channel": channel(),
        "delivery_status": delivery(),
        "aggregator": aggregator(),
        "aggregator_sources": aggregator_sources(),
        "admins": admins(config_accounts=(AUDIT,), multi_accounts=(AUDIT,)),
    }
    kwargs.update(overrides)
    return ConfigEvidence(**kwargs)


def unreadable():
    """Build a bundle in which every Config lookup failed.

    What an account the customer role was never deployed to produces: every call returns
    AccessDenied, so nothing here is evidence of anything and no check may reach a verdict.

    Returns:
        The bundle.
    """
    return evidence(
        recorder=denied(),
        delivery_channel=denied(),
        delivery_status=denied(),
        aggregator=AggregatorSearch(error="us-east-1: AccessDenied"),
        aggregator_sources=aggregator_sources(error="AccessDenied"),
        admins=admins(readable=False, error="AccessDenied"),
    )


def verdict_for(check_id, **overrides):
    """Evaluate one check against an otherwise-healthy bundle.

    Args:
        check_id: The check to evaluate.
        **overrides: ConfigEvidence fields to replace.

    Returns:
        The verdict.
    """
    return BY_ID[check_id](evidence(**overrides))


class TestTable:
    """The registration table itself, before any predicate runs."""

    def test_the_table_is_well_formed(self):
        assert_the_table_is_well_formed(PREDICATES, BY_ID, SERVICE, UNASSESSABLE)

    def test_no_config_check_is_declared_unassessable(self):
        # CONFIG-09 was the one entry, waiting on DescribeConfigurationAggregatorSourcesStatus.
        # It has a predicate now, and a Config row reaching this mapping again would mean a check
        # went from graded to not looked at.
        assert dict(UNASSESSABLE) == {}

    def test_the_aggregator_search_checks_are_global_in_the_registry(self):
        # They search the region list rather than iterating it, so upstream reports one finding
        # each; see the module docstring. The correction lives in checks._registry, and this
        # asserts the predicates are running against a registry that carries it, reported per
        # region, one gap would be recorded under whichever region sorted first in context.json
        # and resolved again the moment that order changed.
        for check_id in ("SRA-CONFIG-04", "SRA-CONFIG-05", "SRA-CONFIG-09"):
            assert not get_check(check_id).is_regional, check_id


class TestRecorderExists:
    """SRA-CONFIG-01."""

    def test_a_recording_recorder_passes(self):
        assert verdict_for("SRA-CONFIG-01").verdict == VERDICT_PASS

    def test_the_passing_evidence_names_the_recorder(self):
        assert "'default'" in verdict_for("SRA-CONFIG-01").evidence

    def test_no_recorder_fails_on_the_create_branch(self):
        result = verdict_for("SRA-CONFIG-01", recorder=ok(configured=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "No configuration recorder" in result.evidence

    def test_a_stopped_recorder_fails_on_the_start_branch(self):
        result = verdict_for("SRA-CONFIG-01", recorder=recorder(recording=False))
        assert result.variant == 1
        assert "is not recording" in result.evidence

    def test_an_unreadable_status_fails_on_the_check_status_branch(self):
        # The documented exception to "a failed lookup skips": available: false arrives inside a
        # successful response and cannot be told from a failed status call, and either way AWS
        # cannot confirm the recorder is recording.
        result = verdict_for("SRA-CONFIG-01", recorder=recorder(available=False))
        assert result.variant == 2
        assert "could not be determined" in result.evidence

    def test_an_unreadable_status_reports_the_aws_error_when_there_is_one(self):
        result = verdict_for(
            "SRA-CONFIG-01", recorder=recorder(available=False, status={"error": "throttled"})
        )
        assert "throttled" in result.evidence

    def test_a_failed_recorder_lookup_skips_rather_than_failing(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-CONFIG-01", recorder=denied())

    def test_a_fail_carries_the_recorder_name_for_the_remediation_command(self):
        result = verdict_for("SRA-CONFIG-01", recorder=recorder(recording=False, name="sra-rec"))
        assert result.remediation_context["recorder_name"] == "sra-rec"


class TestRecorderRunning:
    """SRA-CONFIG-02."""

    def test_a_recorder_reporting_success_passes(self):
        assert verdict_for("SRA-CONFIG-02").verdict == VERDICT_PASS

    def test_no_recorder_fails_on_the_create_branch(self):
        assert verdict_for("SRA-CONFIG-02", recorder=ok(configured=False)).variant == 0

    def test_an_unreadable_status_fails_on_its_own_branch(self):
        assert verdict_for("SRA-CONFIG-02", recorder=recorder(available=False)).variant == 1

    def test_a_failing_last_status_fails_on_the_investigate_branch(self):
        result = verdict_for("SRA-CONFIG-02", recorder=recorder(last_status="FAILURE"))
        assert result.variant == 2
        assert "FAILURE" in result.evidence

    def test_a_stopped_recorder_fails_on_the_restart_branch(self):
        assert verdict_for("SRA-CONFIG-02", recorder=recorder(recording=False)).variant == 3

    def test_a_stopped_recorder_is_judged_before_its_last_status(self):
        # A recorder stopped after a successful run reports recording: false with lastStatus
        # SUCCESS; the actionable gap is that it is stopped.
        result = verdict_for(
            "SRA-CONFIG-02", recorder=recorder(recording=False, last_status="SUCCESS")
        )
        assert result.variant == 3

    def test_a_missing_last_status_is_reported_as_unknown_not_assumed_successful(self):
        result = verdict_for("SRA-CONFIG-02", recorder=recorder(last_status=None))
        assert result.verdict == VERDICT_FAIL
        assert "UNKNOWN" in result.evidence

    def test_the_aws_error_code_reaches_the_evidence_and_its_message_does_not(self):
        result = verdict_for(
            "SRA-CONFIG-02",
            recorder=recorder(
                last_status="FAILURE",
                status={
                    "last_error_code": "InsufficientDeliveryPolicy",
                    "last_error_message": "arn:aws:s3:::example-bucket denies config",
                },
            ),
        )
        assert "InsufficientDeliveryPolicy" in result.evidence
        assert "arn:aws" not in result.evidence

    def test_a_failed_recorder_lookup_skips(self):
        with pytest.raises(Unassessable):
            verdict_for("SRA-CONFIG-02", recorder=denied())


class TestDeliverySucceeding:
    """SRA-CONFIG-03."""

    def test_a_succeeding_history_delivery_passes(self):
        assert verdict_for("SRA-CONFIG-03").verdict == VERDICT_PASS

    def test_the_passing_evidence_reports_the_last_successful_delivery(self):
        assert "2026-08-06" in verdict_for("SRA-CONFIG-03").evidence

    def test_no_delivery_channel_fails_on_the_create_branch(self):
        result = verdict_for("SRA-CONFIG-03", delivery_channel=ok(configured=False))
        assert result.variant == 0

    def test_no_delivery_status_fails_on_its_own_branch(self):
        result = verdict_for("SRA-CONFIG-03", delivery_status=ok(configured=False))
        assert result.variant == 1

    def test_a_failing_history_delivery_fails_on_the_permissions_branch(self):
        result = verdict_for("SRA-CONFIG-03", delivery_status=delivery(history="FAILURE"))
        assert result.variant == 2
        assert "Config History: FAILURE" in result.evidence

    def test_the_delivery_error_code_reaches_the_evidence_and_its_message_does_not(self):
        result = verdict_for(
            "SRA-CONFIG-03",
            delivery_status=delivery(
                history="FAILURE",
                last_error_code="AccessDenied",
                last_error_message="Access Denied to arn:aws:s3:::example-bucket",
            ),
        )
        assert "last error: AccessDenied" in result.evidence
        assert "arn:aws" not in result.evidence

    def test_only_history_delivery_decides_the_verdict(self):
        # Snapshot delivery is legitimately UNKNOWN before the first snapshot is due and stream
        # delivery NOT_APPLICABLE with no SNS topic, so judging on them would fail a healthy
        # account. Both are still reported as context.
        result = verdict_for(
            "SRA-CONFIG-03", delivery_status=delivery(snapshot="UNKNOWN", stream="NOT_APPLICABLE")
        )
        assert result.verdict == VERDICT_PASS
        assert "Config Snapshot: UNKNOWN" in result.evidence
        assert "Config Stream: NOT_APPLICABLE" in result.evidence

    def test_a_missing_history_status_is_unknown_and_a_gap(self):
        result = verdict_for("SRA-CONFIG-03", delivery_status=ok(configured=True))
        assert result.verdict == VERDICT_FAIL
        assert "Config History: UNKNOWN" in result.evidence

    def test_a_failed_channel_lookup_skips(self):
        with pytest.raises(Unassessable, match="delivery channel"):
            verdict_for("SRA-CONFIG-03", delivery_channel=denied())

    def test_a_failed_status_lookup_skips(self):
        with pytest.raises(Unassessable, match="status"):
            verdict_for("SRA-CONFIG-03", delivery_status=denied())

    def test_an_absent_channel_is_reported_before_the_status_lookup_is_required(self):
        # A region with no channel has no status either; the gap is the channel, and skipping on
        # the status would hide it.
        result = verdict_for(
            "SRA-CONFIG-03", delivery_channel=ok(configured=False), delivery_status=denied()
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0


class TestOrganizationAggregatorExists:
    """SRA-CONFIG-04."""

    def test_an_organization_aggregator_passes(self):
        assert verdict_for("SRA-CONFIG-04").verdict == VERDICT_PASS

    def test_no_aggregator_anywhere_fails_naming_the_regions_searched(self):
        result = verdict_for(
            "SRA-CONFIG-04", aggregator=aggregator(found=False, searched=(REGION, OTHER_REGION))
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert REGION in result.evidence
        assert OTHER_REGION in result.evidence

    def test_an_unreadable_search_skips_rather_than_reporting_none(self):
        # An unreadable list is not evidence of absence: reporting "no aggregator" off a denied
        # DescribeConfigurationAggregators would be a false FAIL against an org that has one.
        # What the message says is TestAggregatorSearch's business now that the guard lives on
        # the record; what this asserts is that the predicate consults it at all.
        with pytest.raises(Unassessable, match="could not be listed"):
            verdict_for("SRA-CONFIG-04", aggregator=aggregator(searched=(), error="denied"))

    def test_an_account_scoped_aggregator_does_not_satisfy_the_check(self):
        # Only organization scope counts: _search_aggregators filters on it, so a search that
        # found only account-scoped aggregators reports found=False.
        result = verdict_for("SRA-CONFIG-04", aggregator=aggregator(found=False))
        assert result.verdict == VERDICT_FAIL

    def test_nothing_found_across_a_partially_read_region_set_skips(self):
        # One region readable is enough to read the search at all and not enough to conclude the
        # organization has no aggregator: the one region that was throttled is exactly where it
        # could be. Reporting "none in us-east-1" here would be a false FAIL.
        with pytest.raises(Unassessable, match="every assessed region"):
            verdict_for(
                "SRA-CONFIG-04",
                aggregator=aggregator(
                    found=False, searched=(REGION,), error=f"{OTHER_REGION}: throttled"
                ),
            )

    def test_an_aggregator_found_still_passes_when_another_region_was_unread(self):
        # The completeness guard belongs to the absence branch and not to readable: a found
        # aggregator answers the check whatever the unread regions hold, and skipping here would
        # trade a false FAIL for a check that stops working whenever one region throttles.
        result = verdict_for(
            "SRA-CONFIG-04",
            aggregator=aggregator(searched=(REGION,), error=f"{OTHER_REGION}: throttled"),
        )
        assert result.verdict == VERDICT_PASS


class TestAggregatorCoversAllRegions:
    """SRA-CONFIG-05."""

    def test_an_all_regions_aggregator_passes(self):
        result = verdict_for("SRA-CONFIG-05")
        assert result.verdict == VERDICT_PASS
        assert "all current and future" in result.evidence

    def test_a_region_scoped_organization_aggregator_fails_saying_which_one(self):
        # Satisfies CONFIG-04 and fails here, which is the distinction the two checks draw.
        result = verdict_for("SRA-CONFIG-05", aggregator=aggregator(all_regions=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "organization-aggregator" in result.evidence
        assert "AllAwsRegions" in result.evidence

    def test_no_aggregator_at_all_fails_naming_the_regions_searched(self):
        result = verdict_for(
            "SRA-CONFIG-05", aggregator=aggregator(found=False, searched=(REGION, OTHER_REGION))
        )
        assert result.verdict == VERDICT_FAIL
        assert OTHER_REGION in result.evidence

    def test_an_unreadable_search_skips(self):
        with pytest.raises(Unassessable, match="could not be listed"):
            verdict_for("SRA-CONFIG-05", aggregator=aggregator(searched=()))

    def test_a_region_scoped_aggregator_skips_when_another_region_was_unread(self):
        # This check's guard keys on the all-regions aggregator and not on found, because finding
        # a region-scoped one says nothing about what the unread region holds. "Aggregator X does
        # not have AllAwsRegions" is true of X and not of the organization, which is the question.
        with pytest.raises(Unassessable, match="covering all regions"):
            verdict_for(
                "SRA-CONFIG-05",
                aggregator=aggregator(
                    all_regions=False, searched=(REGION,), error=f"{OTHER_REGION}: throttled"
                ),
            )

    def test_nothing_found_across_a_partially_read_region_set_skips(self):
        with pytest.raises(Unassessable, match="every assessed region"):
            verdict_for(
                "SRA-CONFIG-05",
                aggregator=aggregator(
                    found=False, searched=(REGION,), error=f"{OTHER_REGION}: throttled"
                ),
            )

    def test_an_all_regions_aggregator_still_passes_when_another_region_was_unread(self):
        result = verdict_for(
            "SRA-CONFIG-05",
            aggregator=aggregator(searched=(REGION,), error=f"{OTHER_REGION}: throttled"),
        )
        assert result.verdict == VERDICT_PASS


class TestAggregatorSourcesSucceeding:
    """SRA-CONFIG-09."""

    def test_every_source_succeeding_passes(self):
        result = verdict_for("SRA-CONFIG-09")
        assert result.verdict == VERDICT_PASS
        assert "all 3 source(s)" in result.evidence

    def test_the_passing_evidence_names_the_aggregator_and_its_region(self):
        result = verdict_for("SRA-CONFIG-09")
        assert "organization-aggregator" in result.evidence
        assert REGION in result.evidence

    def test_no_aggregator_fails_on_the_create_branch_rather_than_skipping(self):
        # Upstream reports the missing aggregator against this row as well as CONFIG-04, and the
        # row carries its own create-an-aggregator remediation for it. A FAIL rather than a SKIP
        # only holds if the search is checked before the statuses are required, which the unread
        # record here is what proves.
        result = verdict_for(
            "SRA-CONFIG-09",
            aggregator=aggregator(found=False, searched=(REGION, OTHER_REGION)),
            aggregator_sources=AggregatorSources(),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert OTHER_REGION in result.evidence

    def test_an_aggregator_with_no_sources_fails_naming_its_region_for_the_remediation(self):
        result = verdict_for("SRA-CONFIG-09", aggregator_sources=aggregator_sources(source_count=0))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "no sources" in result.evidence
        # The remediation names the region the aggregator is in, which is not the region this
        # global verdict reports.
        assert result.remediation_context["org_aggregator_region"] == REGION

    def test_a_failing_source_fails_naming_it(self):
        result = verdict_for(
            "SRA-CONFIG-09",
            aggregator_sources=aggregator_sources(
                failing=("ACCOUNT:222222222222 in us-east-1 (FAILED)",)
            ),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2
        assert "222222222222" in result.evidence
        assert "1 of 3" in result.evidence

    def test_unreadable_statuses_skip_carrying_the_aws_reason(self):
        # "No source is delivering" off a failed call would be a false FAIL against an
        # organization whose aggregation is healthy.
        with pytest.raises(Unassessable, match="could not be read: denied"):
            verdict_for("SRA-CONFIG-09", aggregator_sources=aggregator_sources(error="denied"))

    def test_a_truncated_source_list_with_nothing_failing_skips(self):
        # Every source read succeeded, but the ones past the cap are exactly where a failure would
        # be, so a PASS would report the organization healthy on evidence that does not cover it.
        with pytest.raises(Unassessable, match="more sources than could be read"):
            verdict_for("SRA-CONFIG-09", aggregator_sources=aggregator_sources(truncated=True))

    def test_a_truncated_list_that_already_shows_a_failure_still_fails(self):
        # A prefix cannot show that no source is failing; it can perfectly well show that one is.
        result = verdict_for(
            "SRA-CONFIG-09",
            aggregator_sources=aggregator_sources(truncated=True, failing=("ACCOUNT:2 (FAILED)",)),
        )
        assert result.verdict == VERDICT_FAIL

    def test_an_unreadable_search_skips_before_the_statuses_are_read(self):
        with pytest.raises(Unassessable, match="could not be listed"):
            verdict_for("SRA-CONFIG-09", aggregator=aggregator(searched=()))

    def test_nothing_found_across_a_partially_read_region_set_skips(self):
        # The create-an-aggregator FAIL this row shares with CONFIG-04 needs the aggregator to be
        # actually missing rather than merely unlooked-for, so it takes the same guard.
        with pytest.raises(Unassessable, match="every assessed region"):
            verdict_for(
                "SRA-CONFIG-09",
                aggregator=aggregator(
                    found=False, searched=(REGION,), error=f"{OTHER_REGION}: throttled"
                ),
                aggregator_sources=AggregatorSources(),
            )

    def test_an_aggregator_found_is_still_assessed_when_another_region_was_unread(self):
        # The unread region cannot change which aggregator's sources these are, so the guard has
        # no business stopping the check once the search found one.
        result = verdict_for(
            "SRA-CONFIG-09",
            aggregator=aggregator(searched=(REGION,), error=f"{OTHER_REGION}: throttled"),
        )
        assert result.verdict == VERDICT_PASS


class TestDeliveryBucketCentralized:
    """SRA-CONFIG-06, judged on the log archive account's own bucket list."""

    @staticmethod
    def listing(*names, **fields):
        """Build a scope carrying a reading of the log archive account's buckets.

        Args:
            *names: The buckets the list reports.
            **fields: LogArchiveBuckets fields to set, such as ``error``.

        Returns:
            The scope.
        """
        return scope().with_log_archive_buckets(
            LogArchiveBuckets(account_id=LOG_ARCHIVE, names=frozenset(names), **fields)
        )

    def test_a_bucket_the_log_archive_account_owns_passes_whatever_its_name(self):
        result = verdict_for(
            "SRA-CONFIG-06",
            scope=self.listing("central-config"),
            delivery_channel=channel(bucket="central-config"),
        )
        assert result.verdict == VERDICT_PASS
        assert "bucket list" in result.evidence

    def test_a_bucket_it_does_not_own_fails_on_the_centralize_branch(self):
        result = verdict_for(
            "SRA-CONFIG-06",
            scope=self.listing("central-config"),
            delivery_channel=channel(bucket=f"config-bucket-{LOG_ARCHIVE}"),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2
        assert "does not own" in result.evidence

    @pytest.mark.parametrize(
        "bucket",
        [
            f"aws-controltower-logs-{LOG_ARCHIVE}-us-east-1",
            f"config-bucket-{LOG_ARCHIVE}",
            f"aws-config-{LOG_ARCHIVE}",
            f"config-{LOG_ARCHIVE}",
            f"acme-logs-{LOG_ARCHIVE}-config",
        ],
    )
    def test_without_a_list_a_recognized_name_passes_and_says_so(self, bucket):
        result = verdict_for("SRA-CONFIG-06", delivery_channel=channel(bucket=bucket))
        assert result.verdict == VERDICT_PASS
        assert "judged on the bucket name" in result.evidence

    def test_without_a_list_a_bucket_named_for_another_account_skips(self):
        with pytest.raises(Unassessable, match="could not be established"):
            verdict_for("SRA-CONFIG-06", delivery_channel=channel(bucket=f"config-bucket-{CALLER}"))

    def test_an_unreadable_list_skips_with_its_own_error_type(self):
        listing = self.listing(error="[AccessDenied] no", error_type="role_not_deployed")
        with pytest.raises(Unassessable, match="AccessDenied") as raised:
            verdict_for(
                "SRA-CONFIG-06",
                scope=listing,
                delivery_channel=channel(bucket=f"config-bucket-{CALLER}"),
            )
        assert raised.value.skip_type == "role_not_deployed"

    def test_no_delivery_channel_fails_on_the_create_branch(self):
        result = verdict_for("SRA-CONFIG-06", delivery_channel=ok(configured=False))
        assert result.variant == 0

    def test_a_channel_with_no_bucket_fails_on_its_own_branch(self):
        result = verdict_for("SRA-CONFIG-06", delivery_channel=channel(bucket=""))
        assert result.variant == 1

    def test_no_recorded_log_archive_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="log_archive_account_id"):
            verdict_for("SRA-CONFIG-06", scope=scope(log_archive_account_id=""))

    def test_the_missing_context_is_reported_before_the_channel_is_read(self):
        # Ordered so an unrecorded log archive account reports the actionable reason rather than
        # an AccessDenied that says nothing about what to fix.
        with pytest.raises(Unassessable, match="context.json"):
            verdict_for(
                "SRA-CONFIG-06", scope=scope(log_archive_account_id=""), delivery_channel=denied()
            )

    def test_a_failed_channel_lookup_skips(self):
        with pytest.raises(Unassessable, match="delivery channel"):
            verdict_for("SRA-CONFIG-06", delivery_channel=denied())


class TestAiMlResourceTypesRecorded:
    """SRA-CONFIG-10."""

    def test_an_all_supported_recorder_passes(self):
        assert verdict_for("SRA-CONFIG-10").verdict == VERDICT_PASS

    def test_an_inclusion_list_naming_every_type_passes(self):
        listed = recording(types=AI_ML_RESOURCE_TYPES)
        assert verdict_for("SRA-CONFIG-10", recorder=listed).verdict == VERDICT_PASS

    def test_an_inclusion_list_missing_types_fails_naming_them_and_the_recorder(self):
        listed = recording(name="mine", types=AI_ML_RESOURCE_TYPES[2:])
        result = verdict_for("SRA-CONFIG-10", recorder=listed)
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert AI_ML_RESOURCE_TYPES[0] in result.evidence
        assert "2 of 13" in result.evidence
        assert result.remediation_context["recorder_name"] == "mine"

    def test_an_exclusion_list_fails_only_on_the_types_it_excludes(self):
        listed = recording(
            strategy="EXCLUSION_BY_RESOURCE_TYPES",
            excluded=("AWS::S3::Bucket", "AWS::SageMaker::Model"),
        )
        result = verdict_for("SRA-CONFIG-10", recorder=listed)
        assert result.verdict == VERDICT_FAIL
        assert "1 of 13" in result.evidence
        assert "AWS::SageMaker::Model" in result.evidence

    def test_no_recorder_fails_on_the_default_branch(self):
        result = verdict_for("SRA-CONFIG-10", recorder=ok(configured=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_recorder_skips(self):
        with pytest.raises(Unassessable, match="recorder"):
            verdict_for("SRA-CONFIG-10", recorder=denied())


class TestConfigAdminDelegated:
    """SRA-CONFIG-07."""

    def test_an_account_registered_for_both_principals_passes(self):
        result = verdict_for("SRA-CONFIG-07")
        assert result.verdict == VERDICT_PASS
        assert MULTIACCOUNT_PRINCIPAL in result.evidence

    def test_no_delegated_administrator_fails(self):
        result = verdict_for("SRA-CONFIG-07", admins=admins(config_accounts=(), multi_accounts=()))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_account_registered_for_only_one_principal_fails(self):
        # A real and distinct posture: the account appears as a delegated admin and cannot run the
        # multi-account setup APIs, so administration still falls back to the management account.
        result = verdict_for(
            "SRA-CONFIG-07", admins=admins(config_accounts=(AUDIT,), multi_accounts=())
        )
        assert result.verdict == VERDICT_FAIL
        assert AUDIT in result.evidence
        assert "no account is registered for both" in result.evidence

    def test_any_account_registered_for_both_passes_even_alongside_a_partial_one(self):
        result = verdict_for(
            "SRA-CONFIG-07",
            admins=admins(config_accounts=("999999999999", AUDIT), multi_accounts=(AUDIT,)),
        )
        assert result.verdict == VERDICT_PASS

    def test_the_evidence_names_the_account_when_a_name_is_known(self):
        result = verdict_for(
            "SRA-CONFIG-07",
            admins=admins(
                config_accounts=(AUDIT,), multi_accounts=(AUDIT,), names={AUDIT: "Audit"}
            ),
        )
        assert f"{AUDIT} (Audit)" in result.evidence

    def test_a_partially_read_admin_list_skips_rather_than_reporting_none(self):
        # readable is false unless both principals were retrieved, because a partial read cannot
        # tell "not registered under this principal" from "could not ask". The reason's wording is
        # TestDelegatedAdmins' business; this asserts the predicate consults the guard at all.
        with pytest.raises(Unassessable, match="could not be listed"):
            verdict_for("SRA-CONFIG-07", admins=admins(readable=False, error="denied"))


class TestConfigAdminIsAuditAccount:
    """SRA-CONFIG-08."""

    def test_the_audit_account_registered_for_both_principals_passes(self):
        result = verdict_for("SRA-CONFIG-08")
        assert result.verdict == VERDICT_PASS
        assert AUDIT in result.evidence

    def test_no_delegated_administrator_fails_on_the_delegate_branch(self):
        result = verdict_for("SRA-CONFIG-08", admins=admins(config_accounts=(), multi_accounts=()))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert AUDIT in result.gap

    def test_the_audit_account_registered_for_one_principal_fails_saying_how_many(self):
        result = verdict_for(
            "SRA-CONFIG-08", admins=admins(config_accounts=(AUDIT,), multi_accounts=())
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "only 1 of 2" in result.evidence

    def test_a_different_account_delegated_fails_on_the_deregister_branch(self):
        result = verdict_for(
            "SRA-CONFIG-08",
            admins=admins(config_accounts=("999999999999",), multi_accounts=("999999999999",)),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "999999999999" in result.evidence
        assert AUDIT in result.evidence

    def test_no_recorded_audit_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="security_tooling_account_id"):
            verdict_for("SRA-CONFIG-08", scope=scope(audit_account_id=""))

    def test_a_proposal_derived_from_config_is_graded_only_once_the_customer_confirms_it(
        self, tmp_path, monkeypatch
    ):
        # The whole proposal-then-confirm chain, through the real code at every link: the derivation
        # reads Config's registration, the writer records the unconfirmed save as proposed, the
        # scope's reason is built from what is on disk, and SRA-CONFIG-08 then compares Config's
        # administrator against an account read from that same registration. That must skip until
        # the customer confirms, and grade once they have.
        nothing = admin_tool_response()
        proposals = "sra_agent_core.tools._designated_accounts"
        monkeypatch.setattr(f"{proposals}.check_guardduty_delegated_admin", lambda **_: nothing)
        monkeypatch.setattr(
            f"{proposals}.get_securityhub_administrator_account", lambda **_: nothing
        )
        monkeypatch.setattr(
            f"{proposals}.list_delegated_administrators",
            lambda service_principal="", region="": {
                "status": "success",
                "data": {
                    "delegated_administrators": (
                        [{"account_id": AUDIT}]
                        if service_principal == "config.amazonaws.com"
                        else []
                    )
                },
            },
        )
        project = str(tmp_path)
        proposal = proposal_for(AUDIT_ACCOUNT_PATH, REGION, project)
        assert proposal.account_id == AUDIT
        assert "Config" in proposal.source

        def _save(**organization):
            """Save the organization section the way the interview does, customer approved.

            Args:
                **organization: The organization keys to write.
            """
            result = confirmed(save_sra_context)(
                updates={"organization": organization}, working_directory=project
            )
            assert result["status"] == "success"

        def _graded():
            """Grade SRA-CONFIG-08 against whatever context.json now records.

            Returns:
                The verdict.
            """
            document, error = read_context_json(get_sra_dir(project))
            assert error is None and document is not None
            organization = document["organization"]
            recorded = organization["security_tooling_account_id"]
            return verdict_for(
                "SRA-CONFIG-08",
                scope=scope(
                    audit_account_id=recorded,
                    audit_account_unconfirmed=_unconfirmed_reason(organization, recorded),
                ),
            )

        _save(security_tooling_account_id=AUDIT)
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            _graded()

        _save(security_tooling_account_id=AUDIT, security_tooling_account_source="customer")
        assert _graded().verdict == VERDICT_PASS

    def test_an_audit_account_nobody_confirmed_skips_rather_than_passing_by_construction(self):
        # The default evidence registers AUDIT for both Config principals, so the first test in
        # this class passes on it. A proposal can now be derived from Config's own registration, and
        # a PASS comparing that registration with an account read from it says nothing.
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            verdict_for(
                "SRA-CONFIG-08",
                scope=scope(
                    audit_account_unconfirmed=(
                        "the security tooling (audit) account recorded in .sra/context.json is a "
                        "value this package derived, which nobody has confirmed"
                    )
                ),
            )

    def test_the_missing_context_is_reported_before_the_admin_list_is_required(self):
        with pytest.raises(Unassessable, match="context.json"):
            verdict_for(
                "SRA-CONFIG-08",
                scope=scope(audit_account_id=""),
                admins=admins(readable=False, error="denied"),
            )

    def test_a_partially_read_admin_list_skips(self):
        with pytest.raises(Unassessable, match="could not be listed"):
            verdict_for("SRA-CONFIG-08", admins=admins(readable=False))


class TestVerdictShapeAcrossEveryCheck:
    """Properties every predicate must hold, asserted once over the whole table.

    The five generic ones live in ``assess_shape`` and are asserted the same way for every service;
    only the Config-specific expectations are spelled out here.
    """

    def test_every_verdict_reports_the_region_the_registry_says_it_reports(self):
        # The regression this catches: CONFIG-07 and -08 are global rows, and reporting ev.region
        # for them made _engine._region_mismatch reject both verdicts as predicate bugs and turn
        # them into SKIPs, so two real gaps went unrecorded. Handed a region other than the
        # default, so a global check cannot report the right value by accident.
        assert_every_verdict_reports_the_registrys_scope(
            BY_ID, evidence(region=OTHER_REGION), OTHER_REGION
        )

    def test_every_fail_selects_a_variant_the_registry_has(self):
        assert_every_fail_selects_a_variant_the_registry_has(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_carries_both_the_observation_and_why_it_is_a_gap(self):
        assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_leaves_no_placeholder_the_predicate_knew_unresolved(self):
        assert_every_fail_resolves_every_placeholder_it_knew(BY_ID, BROKEN_BUNDLES, CALLER)

    def test_every_fail_supplies_the_region_and_the_account_under_test(self):
        # Config-specific: every one of these remediations is a regional aws configservice call,
        # and four rows name the account through the leaked {self.account_id} fragment.
        for check_id, label, result in fails(BY_ID, BROKEN_BUNDLES):
            assert result.remediation_context.get("region"), f"{check_id} {label}"
            assert result.remediation_context["self.account_id"] == CALLER, f"{check_id} {label}"

    def test_at_least_one_broken_bundle_fails_every_check(self):
        assert_every_check_fails_in_at_least_one_bundle(BY_ID, BROKEN_BUNDLES)

    def test_a_healthy_environment_passes_every_check(self):
        assert_a_healthy_environment_passes_every_check(BY_ID, evidence())

    def test_no_check_grades_an_environment_it_could_not_read(self):
        assert_no_check_reaches_a_verdict_on_an_unreadable_environment(BY_ID, unreadable())


# Bundles broken one way each, used to sweep every predicate's FAIL branches at once.
BROKEN_BUNDLES = {
    "nothing configured": evidence(
        recorder=ok(configured=False),
        delivery_channel=ok(configured=False),
        delivery_status=ok(configured=False),
        aggregator=aggregator(found=False),
        # No aggregator means there was nothing to read source statuses for, which is what the
        # gatherer records and what CONFIG-09 must fail on rather than skip.
        aggregator_sources=aggregator_sources(error="no organization aggregator"),
        admins=admins(config_accounts=(), multi_accounts=()),
    ),
    "configured but unhealthy": evidence(
        recorder=recording(recording=False, types=("AWS::S3::Bucket",)),
        delivery_status=delivery(history="FAILURE"),
        aggregator=aggregator(all_regions=False),
        aggregator_sources=aggregator_sources(failing=("ACCOUNT:222222222222 (FAILED)",)),
        admins=admins(config_accounts=(AUDIT,), multi_accounts=()),
        delivery_channel=channel(bucket=f"config-bucket-{CALLER}"),
    ),
    "status unreadable": evidence(
        recorder=recorder(available=False),
        delivery_channel=channel(bucket=""),
        admins=admins(config_accounts=("999999999999",), multi_accounts=("999999999999",)),
    ),
}


class TestGatherConfigEvidence:
    """Which calls the gatherer makes, and which it declines to make."""

    @pytest.fixture
    def tools(self, monkeypatch):
        """Record every Config tool call and return healthy responses.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list of called tool names, appended to as the gatherer runs.
        """
        calls = []

        def responder(label, payload):
            """Build a recorded stub for one tool.

            Args:
                label: What to record the call as.
                payload: The data the stub returns.

            Returns:
                The stub.
            """

            def stub(*args, **kwargs):
                """Record the call and return the payload.

                Args:
                    *args: Ignored.
                    **kwargs: Ignored.

                Returns:
                    The ToolResponse.
                """
                calls.append(label)
                return {"status": "success", "data": dict(payload)}

            return stub

        stubs = {
            "check_config_recorder_status": ("recorder", {"configured": True, "name": "default"}),
            "check_config_delivery_channel": ("channel", {"configured": True, "name": "default"}),
            "check_config_delivery_status": ("status", {"configured": True}),
            "check_config_aggregator": ("aggregator", {"configured": True, "aggregators": []}),
            "check_config_aggregator_sources_status": (
                "sources",
                {"configured": True, "source_count": 2, "failing_sources": []},
            ),
            "list_delegated_administrators": ("admins", {"delegated_administrators": []}),
        }
        for tool, (label, payload) in stubs.items():
            monkeypatch.setattr(f"{CONFIG_MODULE}.{tool}", responder(label, payload))
        return calls

    def test_one_bundle_per_assessed_region(self, tools):
        bundles = gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert sorted(bundles) == sorted([REGION, OTHER_REGION])
        assert bundles[REGION].region == REGION

    def test_each_region_gets_its_own_per_region_lookups(self, tools):
        gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert tools.count("recorder") == 2
        assert tools.count("channel") == 2
        assert tools.count("status") == 2

    def test_the_delegated_admin_lookup_is_made_once_for_both_principals(self, tools):
        # Organizations is global, so it is looked up in the first region only but once per
        # principal, because "registered for one but not both" is what CONFIG-07 turns on.
        gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert tools.count("admins") == 2

    def test_the_organization_wide_lookups_are_shared_by_every_regions_bundle(self, tools):
        bundles = gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert bundles[REGION].aggregator is bundles[OTHER_REGION].aggregator
        assert bundles[REGION].admins is bundles[OTHER_REGION].admins
        assert bundles[REGION].aggregator_sources is bundles[OTHER_REGION].aggregator_sources

    def test_the_source_statuses_are_not_read_when_no_aggregator_was_found(self, tools):
        # The API takes the aggregator's name, so there is nothing to ask. CONFIG-09 fails on the
        # absence rather than skipping, which is why this costs no verdict.
        bundles = gather_config_evidence(gathering_scope())
        assert "sources" not in tools
        sources = bundles[REGION].aggregator_sources
        assert not sources.read
        assert "no organization aggregator" in sources.error

    def test_the_source_statuses_are_read_once_for_the_aggregator_that_was_found(
        self, monkeypatch, tools
    ):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator", _found_organization_aggregator
        )
        bundles = gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        # Once, not once per region: the aggregator is one resource.
        assert tools.count("sources") == 1
        sources = bundles[REGION].aggregator_sources
        assert sources.read
        assert sources.source_count == 2
        assert sources.failing == ()

    def test_the_source_statuses_are_read_in_the_aggregators_own_region(self, monkeypatch, tools):
        asked = []

        def stub(aggregator_name, region):
            """Record which aggregator and region were asked about.

            Args:
                aggregator_name: The aggregator's name.
                region: The region the call is made in.

            Returns:
                The ToolResponse.
            """
            asked.append((aggregator_name, region))
            return {"status": "success", "data": {"configured": True, "source_count": 1}}

        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: (
                _found_organization_aggregator(region)
                if region == OTHER_REGION
                else {
                    "status": "success",
                    "data": {"configured": True, "aggregators": []},
                }
            ),
        )
        monkeypatch.setattr(f"{CONFIG_MODULE}.check_config_aggregator_sources_status", stub)
        gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        # The aggregator was found in the second region, so that is where its sources are reported.
        assert asked == [("organization-aggregator", OTHER_REGION)]

    def test_an_aggregator_reported_without_a_name_is_not_asked_about(self, monkeypatch, tools):
        # The name is left empty rather than filled with the display placeholder, and the empty
        # name is what stops the call: sending "unnamed" would ask AWS about an aggregator that
        # does not exist.
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "aggregators": [{"scope": "organization", "all_aws_regions": True}],
                },
            },
        )
        sources = gather_config_evidence(gathering_scope())[REGION].aggregator_sources
        assert "sources" not in tools
        assert not sources.read
        assert "without a name" in sources.error

    def test_an_aggregator_a_customer_named_unnamed_is_still_asked_about(self, monkeypatch, tools):
        # The complement of the test above, and the reason the placeholder is never stored on the
        # search. "unnamed" is a name Config accepts, so treating it as the nameless case would
        # cost CONFIG-09 its verdict and record that AWS reported no name for an aggregator that
        # has one -- a SKIP indistinguishable from an organization with no aggregation at all.
        asked = []

        def stub(aggregator_name, region):
            """Record the aggregator asked about and report one healthy source.

            Args:
                aggregator_name: The aggregator's name.
                region: The region the call is made in.

            Returns:
                The ToolResponse.
            """
            asked.append(aggregator_name)
            return {"status": "success", "data": {"configured": True, "source_count": 1}}

        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "aggregators": [
                        {"name": "unnamed", "scope": "organization", "all_aws_regions": True}
                    ],
                },
            },
        )
        monkeypatch.setattr(f"{CONFIG_MODULE}.check_config_aggregator_sources_status", stub)
        sources = gather_config_evidence(gathering_scope())[REGION].aggregator_sources
        assert asked == ["unnamed"]
        assert sources.read
        assert sources.source_count == 1

    def test_a_failed_source_status_call_leaves_the_statuses_unread(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator", _found_organization_aggregator
        )
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator_sources_status",
            lambda name, region: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        sources = gather_config_evidence(gathering_scope())[REGION].aggregator_sources
        assert not sources.read
        assert "AccessDenied" in sources.error

    def test_a_failing_source_is_carried_through_to_the_predicate(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator", _found_organization_aggregator
        )
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator_sources_status",
            lambda name, region: {
                "status": "success",
                "data": {
                    "configured": False,
                    "source_count": 2,
                    "failing_sources": ["ACCOUNT:222222222222 in us-east-1 (FAILED)"],
                },
            },
        )
        sources = gather_config_evidence(gathering_scope())[REGION].aggregator_sources
        assert sources.read
        assert sources.failing == ("ACCOUNT:222222222222 in us-east-1 (FAILED)",)

    def test_the_home_regions_run_searches_every_approved_region_for_the_aggregator(
        self, monkeypatch, tools
    ):
        # One Region per run, and the aggregator can live in any approved Region: searching only
        # the assessed one would fail CONFIG-04 for an aggregator in the next.
        searched = []

        def stub(region):
            """Record the Region searched, and find the aggregator in OTHER_REGION alone.

            Args:
                region: The region the call is made in.

            Returns:
                The ToolResponse.
            """
            searched.append(region)
            if region == OTHER_REGION:
                return _found_organization_aggregator(region)
            return {"status": "success", "data": {"configured": True, "aggregators": []}}

        monkeypatch.setattr(f"{CONFIG_MODULE}.check_config_aggregator", stub)
        bundles = gather_config_evidence(
            gathering_scope(regions=[REGION], approved_regions=[REGION, OTHER_REGION])
        )
        assert searched == [REGION, OTHER_REGION]
        assert bundles[REGION].aggregator.found
        assert bundles[REGION].aggregator.region == OTHER_REGION

    def test_any_other_regions_run_makes_no_organization_wide_read(self, tools):
        # CONFIG-04, -05, -07, -08 and -09 are global and graded only in the home Region's run.
        bundles = gather_config_evidence(
            gathering_scope(regions=[OTHER_REGION], approved_regions=[REGION, OTHER_REGION])
        )
        assert "aggregator" not in tools
        assert "sources" not in tools
        assert "admins" not in tools
        assert REGION in bundles[OTHER_REGION].aggregator.error
        assert tools.count("recorder") == 1

    def test_the_aggregator_search_is_not_made_from_a_non_audit_account(self, tools):
        # The checks are already gated out and the call would return AccessDenied, so making it
        # would only spend the call.
        bundles = gather_config_evidence(gathering_scope(audit_account_id="999999999999"))
        assert "aggregator" not in tools
        assert "sources" not in tools
        assert not bundles[REGION].aggregator.readable
        # The source statuses carry the same gate reason, not a "no aggregator found" one: nothing
        # was looked for, so nothing can be said about what exists.
        assert bundles[REGION].aggregator_sources.error.startswith("not looked up: ")
        # The gate's own reason, which names both accounts. "not the audit account" would leave
        # the reader to work out which account was, and the reason is the whole point of the SKIP.
        error = bundles[REGION].aggregator.error
        assert error.startswith("not looked up: ")
        assert "999999999999" in error and CALLER in error

    def test_the_admin_lookup_is_not_made_from_a_non_management_account(self, tools):
        bundles = gather_config_evidence(gathering_scope(management_account_id="999999999999"))
        assert "admins" not in tools
        assert not bundles[REGION].admins.readable
        error = bundles[REGION].admins.error
        assert error.startswith("not looked up: ")
        assert "999999999999" in error and CALLER in error

    def management_pass(self, route):
        """Give one of the management account's passes, as a run from elsewhere plans them.

        Args:
            route: "" for the evidence-gated pass, the management account id for the routed one.

        Returns:
            The scope narrowed to that pass.
        """
        resolved = gathering_scope(management_account_id="999999999999")
        target = next(
            t for t in resolved.targets if t.account_id == "999999999999" and t.route == route
        )
        return resolved.for_target(target)

    def test_the_evidence_gated_pass_reads_the_admins_and_nothing_account_local(self, tools):
        # SRA-CONFIG-07 and -08 are graded here, with the caller's credentials. A recorder read in
        # this pass would be the caller's recorder filed under the management account.
        bundles = gather_config_evidence(self.management_pass(""))
        assert tools.count("admins") == 2
        assert not {"recorder", "channel", "status"} & set(tools)
        assert bundles[REGION].recorder.error.startswith("not looked up: ")
        assert bundles[REGION].admins.readable

    def test_the_routed_management_pass_reads_its_own_recorder(self, tools):
        gather_config_evidence(self.management_pass("999999999999"))
        assert tools.count("recorder") == 1

    def test_a_denied_region_is_recorded_as_unsearched_rather_than_as_empty(
        self, monkeypatch, tools
    ):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        bundles = gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        search = bundles[REGION].aggregator
        assert search.searched == ()
        assert not search.readable
        assert REGION in search.error and OTHER_REGION in search.error

    def test_a_readable_region_with_no_aggregator_is_evidence_of_absence(self, tools):
        bundles = gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        search = bundles[REGION].aggregator
        assert search.readable
        assert not search.found

    def test_the_search_stops_once_a_fully_scoped_aggregator_is_found(self, monkeypatch):
        # Nothing found later could change CONFIG-04 or -05, so the remaining regions are not
        # described.
        searched = []

        def stub(region):
            """Return an all-regions organization aggregator for whatever region is asked.

            Args:
                region: The region being described.

            Returns:
                The ToolResponse.
            """
            searched.append(region)
            return {
                "status": "success",
                "data": {
                    "configured": True,
                    "aggregators": [
                        {"name": "org-agg", "scope": "organization", "all_aws_regions": True}
                    ],
                },
            }

        monkeypatch.setattr(f"{CONFIG_MODULE}.check_config_aggregator", stub)
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_recorder_status",
            lambda region: {"status": "success", "data": {"configured": False}},
        )
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_delivery_channel",
            lambda region: {"status": "success", "data": {"configured": False}},
        )
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_delivery_status",
            lambda region: {"status": "success", "data": {"configured": False}},
        )
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.list_delegated_administrators",
            lambda principal, region: {
                "status": "success",
                "data": {"delegated_administrators": []},
            },
        )
        gather_config_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert searched == [REGION]

    def test_a_region_scoped_organization_aggregator_is_recorded_as_partial(
        self, monkeypatch, tools
    ):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "aggregators": [
                        {"name": "org-agg", "scope": "organization", "all_aws_regions": False}
                    ],
                },
            },
        )
        search = gather_config_evidence(gathering_scope())[REGION].aggregator
        assert search.found
        assert not search.all_regions_found

    def test_an_account_scoped_aggregator_is_not_counted(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "aggregators": [{"name": "acct-agg", "scope": "account"}],
                },
            },
        )
        assert not gather_config_evidence(gathering_scope())[REGION].aggregator.found

    def test_a_malformed_aggregator_entry_is_skipped_rather_than_raising(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.check_config_aggregator",
            lambda region: {
                "status": "success",
                "data": {"configured": True, "aggregators": ["org-agg", None]},
            },
        )
        search = gather_config_evidence(gathering_scope())[REGION].aggregator
        assert search.readable
        assert not search.found

    def test_a_denied_principal_leaves_the_admin_list_unreadable(self, monkeypatch, tools):
        def stub(principal, region):
            """Deny the multi-account principal only.

            Args:
                principal: The service principal being listed.
                region: The region.

            Returns:
                The ToolResponse.
            """
            if principal == MULTIACCOUNT_PRINCIPAL:
                return {"status": "error", "error_type": "access_denied", "message": "denied"}
            return {
                "status": "success",
                "data": {"delegated_administrators": [{"account_id": AUDIT, "name": "Audit"}]},
            }

        monkeypatch.setattr(f"{CONFIG_MODULE}.list_delegated_administrators", stub)
        admin_list = gather_config_evidence(gathering_scope())[REGION].admins
        assert not admin_list.readable
        assert MULTIACCOUNT_PRINCIPAL in admin_list.error

    def test_the_admin_account_ids_and_names_are_read(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.list_delegated_administrators",
            lambda principal, region: {
                "status": "success",
                "data": {"delegated_administrators": [{"account_id": AUDIT, "name": "Audit"}]},
            },
        )
        admin_list = gather_config_evidence(gathering_scope())[REGION].admins
        assert admin_list.accounts == (AUDIT,)
        assert admin_list.label(AUDIT) == f"{AUDIT} (Audit)"

    def test_an_admin_entry_with_no_account_id_is_dropped(self, monkeypatch, tools):
        # DelegatedAdmin.from_boto3 emits account_id; an entry without one names no account, and
        # counting it would report a delegated administrator that does not exist.
        monkeypatch.setattr(
            f"{CONFIG_MODULE}.list_delegated_administrators",
            lambda principal, region: {
                "status": "success",
                "data": {"delegated_administrators": [{"name": "Audit"}, "not-a-dict"]},
            },
        )
        admin_list = gather_config_evidence(gathering_scope())[REGION].admins
        assert admin_list.readable
        assert admin_list.accounts == ()


class TestEvidenceHelpers:
    """The readers the predicates use rather than touching the lookups directly."""

    def test_an_unnamed_recorder_is_called_default_so_remediation_stays_runnable(self):
        assert evidence(recorder=recorder(name="")).recorder_name == "default"

    def test_an_unnamed_channel_is_called_default(self):
        assert evidence(delivery_channel=channel(name="")).channel_name == "default"

    def test_an_aggregator_reported_without_a_name_displays_as_unnamed(self):
        search = AggregatorSearch(found=True, all_regions_found=True)
        assert search.display_name == "unnamed"
        assert search.all_regions_display_name == "unnamed"

    def test_the_placeholder_is_applied_on_the_way_out_rather_than_stored(self):
        # Which is the whole point of the property: an aggregator a customer called "unnamed"
        # displays the same as a nameless one but keeps a name to ask AWS about, so CONFIG-09
        # still gets graded. Storing the label would make the two indistinguishable.
        search = AggregatorSearch(found=True, name="unnamed")
        assert search.display_name == "unnamed"
        assert search.name == "unnamed"

    def test_the_context_carries_this_regions_code_not_the_home_region(self):
        bundle = evidence(region=OTHER_REGION, scope=scope(regions=[REGION, OTHER_REGION]))
        assert bundle.context()["region"] == OTHER_REGION
        assert bundle.context()["home_region"] == REGION

    def test_the_context_merges_a_predicates_own_facts(self):
        assert evidence().context({"recorder_name": "sra"})["recorder_name"] == "sra"

    def test_an_evidence_bundle_cannot_be_edited(self):
        assert_the_bundle_is_frozen(evidence())


class TestDelegatedAdmins:
    """The delegated-administrator record's own logic."""

    def test_accounts_deduplicates_across_principals_in_first_seen_order(self):
        record = admins(config_accounts=(AUDIT, CALLER), multi_accounts=(CALLER,))
        assert record.accounts == (AUDIT, CALLER)

    @pytest.mark.parametrize(
        "config_accounts,multi_accounts,expected",
        [((), (), 0), ((AUDIT,), (), 1), ((), (AUDIT,), 1), ((AUDIT,), (AUDIT,), 2)],
    )
    def test_principals_for_counts_both_registrations(
        self, config_accounts, multi_accounts, expected
    ):
        record = admins(config_accounts=config_accounts, multi_accounts=multi_accounts)
        assert record.principals_for(AUDIT) == expected

    def test_an_unnamed_account_is_labelled_by_its_id_alone(self):
        assert admins().label(CALLER) == CALLER

    def test_a_record_missing_a_principal_is_not_readable(self):
        assert not admins(readable=False).readable

    def test_a_record_holding_both_principals_is_readable(self):
        assert admins().readable

    def test_an_empty_record_is_not_readable(self):
        # The default: nothing looked up is not the same as nothing registered.
        assert not DelegatedAdmins().readable

    def test_require_passes_a_readable_record_through(self):
        assert admins().require() is None

    def test_require_raises_on_a_partial_read_carrying_the_aws_reason(self):
        with pytest.raises(Unassessable, match="could not be listed: denied"):
            admins(readable=False, error="denied").require()

    def test_require_explains_itself_when_no_reason_was_reported(self):
        with pytest.raises(Unassessable, match="not every service principal was readable"):
            DelegatedAdmins().require()


class TestAggregatorSearch:
    """The aggregator search record's own logic."""

    def test_a_search_that_read_no_region_is_not_readable(self):
        assert not AggregatorSearch().readable

    def test_a_search_that_read_one_region_is_readable(self):
        assert AggregatorSearch(searched=(REGION,)).readable

    def test_require_passes_a_readable_search_through(self):
        assert AggregatorSearch(searched=(REGION,)).require() is None

    def test_require_raises_on_an_unreadable_search_carrying_the_aws_reason(self):
        # The guard sits on the record beside readable rather than in the predicates, so both
        # CONFIG-04 and -05 skip on one rule and cannot drift into disagreeing about it.
        with pytest.raises(Unassessable, match="could not be listed.*denied"):
            AggregatorSearch(error=f"{REGION}: denied").require()

    def test_require_explains_itself_when_no_reason_was_reported(self):
        with pytest.raises(Unassessable, match="no region was readable"):
            AggregatorSearch().require()

    def test_require_complete_passes_a_search_that_read_every_region_through(self):
        search = AggregatorSearch(searched=(REGION, OTHER_REGION))
        assert search.require_complete("an organization aggregator") is None

    def test_require_complete_raises_when_a_region_failed_though_another_was_readable(self):
        # The distinction between the two guards: this search is readable, so require lets it
        # through, and it cannot support an absence because the failed region could hold the
        # aggregator. One rule on the record, so all three checks apply it identically.
        search = AggregatorSearch(searched=(REGION,), error=f"{OTHER_REGION}: throttled")
        assert search.require() is None
        with pytest.raises(Unassessable, match="every assessed region.*throttled"):
            search.require_complete("an organization aggregator")

    def test_require_complete_names_what_could_not_be_shown_absent(self):
        with pytest.raises(Unassessable, match="absence of an organization aggregator"):
            AggregatorSearch(searched=(REGION,), error="denied").require_complete(
                "an organization aggregator"
            )

    def test_require_complete_defers_to_require_when_nothing_was_readable(self):
        # An unreadable search is the stronger failure and keeps the message that names it, rather
        # than reporting an incomplete read of a region set none of which was read.
        with pytest.raises(Unassessable, match="could not be listed in any assessed region"):
            AggregatorSearch(error="denied").require_complete("an organization aggregator")


class TestAggregatorSources:
    """The aggregator source-status record's own logic."""

    def test_a_record_nothing_was_read_into_is_not_read(self):
        # The default: nothing looked up is not the same as no source delivering, which is why the
        # default carries a reason rather than an empty one.
        assert not AggregatorSources().read

    def test_require_passes_a_read_record_through(self):
        assert aggregator_sources().require() is None

    def test_require_raises_carrying_the_aws_reason(self):
        with pytest.raises(Unassessable, match="could not be read: denied"):
            aggregator_sources(error="denied").require()

    def test_require_on_a_record_nobody_gathered_says_nothing_was_looked_up(self):
        with pytest.raises(Unassessable, match="were not looked up"):
            AggregatorSources().require()

    def test_read_and_the_reason_cannot_disagree(self):
        # read is derived from the reason rather than stored beside it, so there is no state a
        # construction site can leave inconsistent.
        assert aggregator_sources(error="denied").read is False
        assert aggregator_sources().read is True

    def test_a_read_record_reporting_no_sources_is_still_read(self):
        # Evidence of absence rather than absence of evidence: an aggregator with no sources is a
        # gap CONFIG-09 reports, not a lookup that failed.
        record = aggregator_sources(source_count=0)
        assert record.read
        assert record.require() is None


class TestAPartlyUnreadableAggregatorSearch:
    """A region that refused makes "the organization has no aggregator" unanswerable, not false.

    The bug these guard: ``readable`` was ``bool(searched)``, so one readable region was enough to
    satisfy ``require()`` and the three aggregator checks reported "no organization aggregator found
    in any of the assessed regions" while naming only the regions that answered. An organization
    with an aggregator in the region that refused was told it had none -- a FAIL invented from
    ignorance, and the direction that costs a customer time on a gap they do not have.
    """

    PARTLY_READ = {
        "aggregator": aggregator(
            found=False,
            searched=(REGION,),
            error=f"{OTHER_REGION}: AccessDenied",
        )
    }

    @pytest.mark.parametrize("check_id", ["SRA-CONFIG-04", "SRA-CONFIG-05", "SRA-CONFIG-09"])
    def test_a_check_that_would_report_an_absent_aggregator_skips_instead(self, check_id):
        with pytest.raises(Unassessable, match="could not be listed in"):
            verdict_for(check_id, **self.PARTLY_READ)

    @pytest.mark.parametrize("check_id", ["SRA-CONFIG-04", "SRA-CONFIG-05", "SRA-CONFIG-09"])
    def test_the_skip_names_the_region_that_went_unread(self, check_id):
        # The reason is what a reader acts on, and "some region" is not actionable where the region
        # name plus the AWS message is.
        with pytest.raises(Unassessable) as raised:
            verdict_for(check_id, **self.PARTLY_READ)
        assert OTHER_REGION in str(raised.value)
        assert "AccessDenied" in str(raised.value)

    def test_a_search_that_covered_every_region_still_fails(self):
        # The other half: making absence conditional on completeness must not stop a complete
        # search from reporting a genuinely missing aggregator, which is the check's whole purpose.
        result = verdict_for(
            "SRA-CONFIG-04", aggregator=aggregator(found=False, searched=(REGION, OTHER_REGION))
        )
        assert result.verdict == VERDICT_FAIL

    def test_an_aggregator_that_was_found_still_grades_despite_an_unread_region(self):
        # What the search found it found, and one refused region does not weaken it. Guarding at the
        # absence branch rather than at the top of the predicate is what keeps this verdict.
        result = verdict_for(
            "SRA-CONFIG-04",
            aggregator=aggregator(searched=(REGION,), error=f"{OTHER_REGION}: denied"),
        )
        assert result.verdict == VERDICT_PASS

    def test_config_05_skips_even_when_it_found_an_aggregator_that_is_not_all_regions(self):
        # -05's guard is wider than -04's, and this is the case that shows why. It found an
        # aggregator without AllAwsRegions, which looks like positive evidence, but the check asks
        # whether the organization has an all-regions aggregator anywhere -- and one could be in the
        # region that refused. So this is an absence claim too, and it has to skip.
        with pytest.raises(Unassessable, match="could not be listed in"):
            verdict_for(
                "SRA-CONFIG-05",
                aggregator=aggregator(
                    all_regions=False,
                    searched=(REGION,),
                    error=f"{OTHER_REGION}: denied",
                ),
            )

    def test_config_05_still_passes_on_an_all_regions_aggregator_despite_an_unread_region(self):
        # The one -05 branch that survives an incomplete search: finding one is positive evidence,
        # and no unread region can take it away.
        result = verdict_for(
            "SRA-CONFIG-05",
            aggregator=aggregator(searched=(REGION,), error=f"{OTHER_REGION}: denied"),
        )
        assert result.verdict == VERDICT_PASS
