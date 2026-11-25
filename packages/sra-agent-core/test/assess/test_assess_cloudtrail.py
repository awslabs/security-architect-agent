# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._cloudtrail -- the CloudTrail verdicts.

Table-driven over synthetic CloudTrailEvidence bundles, the same style as test_assess_config.

Two things here are not in the other service files.

**The 24-hour freshness rule.** -08, -09 and -10 judge a timestamp, so their tests build one
relative to an injected ``now`` rather than hard-coding a date. ``within_freshness_window`` takes
``now`` for exactly this reason, and its own edges are covered in ``TestFreshnessWindow``.

**Three global rows.** -11, -12 and -13 report REGION_GLOBAL, which the engine requires of them,
a global check reporting a real region is rejected as a bug and records no finding at all. The
whole-table sweep asserts the split rather than trusting the registry and the predicate to agree.
"""

import logging
import threading
from datetime import datetime, timedelta, timezone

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
    evaluate_or_none,
    ok,
)

from sra_agent_core.assess._buckets import LogArchiveBuckets
from sra_agent_core.assess._cloudtrail import (
    DELIVERY_FRESHNESS,
    PREDICATES,
    SERVICE,
    UNASSESSABLE,
    CloudTrailEvidence,
    gather_cloudtrail_evidence,
    within_freshness_window,
)
from sra_agent_core.assess._cloudtrail._checks import AI_DATA_EVENT_RESOURCE_TYPES
from sra_agent_core.assess._cloudtrail._evidence import _SubjectCache
from sra_agent_core.assess._delegation import DelegatedAdminList
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import VERDICT_FAIL, VERDICT_PASS, Unassessable
from sra_agent_core.checks import checks_for_service
from sra_agent_core.helpers.constants import CLOUDTRAIL_PRINCIPAL
from sra_agent_core.tools.findings import REGION_GLOBAL

# The modules that import the tool objects, which is where a monkeypatch has to land. The
# Organizations delegation lookup is made by _delegation.fetch_delegated_admins, so its tool is
# patched there rather than on the CloudTrail evidence module.
CLOUDTRAIL_MODULE = "sra_agent_core.assess._cloudtrail._evidence"
DELEGATION_MODULE = "sra_agent_core.assess._delegation"

MGMT = "111111111111"
AUDIT = "222222222222"
LOG_ARCHIVE = "333333333333"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"
TRAIL = "sra-org-trail"
BUCKET = f"aws-controltower-logs-{LOG_ARCHIVE}-{REGION}"
GROUP = f"arn:aws:logs:{REGION}:{MGMT}:log-group:aws-controltower/CloudTrailLogs:*"
ROLE = f"arn:aws:iam::{MGMT}:role/service-role/AWSControlTowerCloudTrailRole"
KEY = f"arn:aws:kms:{REGION}:{AUDIT}:key/1234abcd-12ab-34cd-56ef-1234567890ab"

# The three rows the registry marks global. Named here so the whole-table sweep can assert the
# split both ways rather than reading the registry it is meant to be cross-checking.
GLOBAL_CHECKS = (
    "SRA-CLOUDTRAIL-11",
    "SRA-CLOUDTRAIL-12",
    "SRA-CLOUDTRAIL-13",
    "SRA-CLOUDTRAIL-14",
)

# The checks that report a region's missing trail as a FAIL rather than skipping. -01 reports it
# too; -12 and -13 never read a trail.
NO_TRAIL_CHECKS = tuple(f"SRA-CLOUDTRAIL-{n:02d}" for n in range(2, 12))

NOW = datetime(2026, 8, 3, 12, 0, 0, tzinfo=timezone.utc)
FRESH = (NOW - timedelta(hours=1)).isoformat()
STALE = (NOW - timedelta(days=3)).isoformat()

BY_ID = {entry.check_id: entry.evaluate for entry in PREDICATES}


denied = denied_for("cloudtrail:DescribeTrails")


def status(*trails):
    """Build a describe_trails Lookup, defaulting to one organization trail homed here.

    Args:
        *trails: ``(name, is_organization_trail, home_region)`` triples. Omit for the default.

    Returns:
        The Lookup, with the two counts derived from the trails so they cannot disagree.
    """
    listed = trails or ((TRAIL, True, REGION),)
    entries = [
        {"name": name, "is_organization_trail": is_org, "home_region": home}
        for name, is_org, home in listed
    ]
    return ok(
        configured=bool(entries),
        trails=entries,
        trail_count=len(entries),
        organization_trail_count=sum(1 for entry in entries if entry["is_organization_trail"]),
    )


def no_trails():
    """Build a successful describe_trails Lookup reporting no trail.

    Returns:
        The Lookup. Successful and empty is evidence that no trail exists, which is a FAIL rather
        than a SKIP, the distinction the whole module turns on.
    """
    return ok(configured=False, trails=[], trail_count=0, organization_trail_count=0)


def configuration(**overrides):
    """Build a healthy get_trail_configuration Lookup.

    Args:
        **overrides: Response fields to replace.

    Returns:
        The Lookup.
    """
    data = {
        "configured": True,
        "name": TRAIL,
        "home_region": REGION,
        "s3_bucket_name": BUCKET,
        "kms_key_id": KEY,
        "log_file_validation_enabled": True,
        "is_multi_region_trail": True,
        "is_organization_trail": True,
        "include_global_service_events": True,
        "cloudwatch_logs_log_group_arn": GROUP,
        "cloudwatch_logs_role_arn": ROLE,
    }
    data.update(overrides)
    return ok(**data)


def logging_status(**overrides):
    """Build a healthy get_trail_status Lookup, with all three deliveries inside the window.

    Args:
        **overrides: Response fields to replace.

    Returns:
        The Lookup.
    """
    data = {
        "configured": True,
        "is_logging": True,
        "start_logging_time": STALE,
        "latest_delivery_time": FRESH,
        "latest_cloudwatch_logs_delivery_time": FRESH,
        "latest_digest_delivery_time": FRESH,
    }
    data.update(overrides)
    return ok(**data)


def admins(*account_ids):
    """Build the Organizations delegated administrator record, defaulting to the audit account.

    Args:
        *account_ids: The registered accounts, in registration order. Omit for the default.

    Returns:
        The record.
    """
    listed = account_ids or (AUDIT,)
    return DelegatedAdminList(
        principal=CLOUDTRAIL_PRINCIPAL,
        accounts=tuple(listed),
        names={account: f"Account {account}" for account in listed},
    )


def no_admins():
    """Build a readable administrator record reporting no delegation.

    Returns:
        The record. Readable and empty is evidence that nothing is delegated, which is a FAIL;
        unreadable and empty is a SKIP.
    """
    return DelegatedAdminList(principal=CLOUDTRAIL_PRINCIPAL)


def unreadable_admins():
    """Build an administrator record that could not be read.

    Returns:
        The record.
    """
    return DelegatedAdminList(principal=CLOUDTRAIL_PRINCIPAL, error="AccessDenied")


def scope(**overrides):
    """Build a scope for a run from the management account of a fully configured organization.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": MGMT,
        "caller_name": "Management",
        "regions": [REGION],
        "management_account_id": MGMT,
        "audit_account_id": AUDIT,
        "log_archive_account_id": LOG_ARCHIVE,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def evidence(**overrides):
    """Build a healthy evidence bundle, overriding one lookup at a time.

    Args:
        **overrides: CloudTrailEvidence fields to replace.

    Returns:
        The evidence bundle.
    """
    kwargs = {
        "region": REGION,
        "scope": scope(),
        "status": status(),
        "trail_name": TRAIL,
        "subject_is_organization_trail": True,
        "trail_home_region": REGION,
        "config": configuration(),
        "logging_status": logging_status(),
        "admins": admins(),
        "selectors": selectors(),
    }
    kwargs.update(overrides)
    return CloudTrailEvidence(**kwargs)


def selectors(types=AI_DATA_EVENT_RESOURCE_TYPES, advanced=True, narrowed=None):
    """Build a get_cloudtrail_event_selectors Lookup, defaulting to every Bedrock type selected.

    Args:
        types: The data-event resource types the trail selects.
        advanced: Whether the trail uses advanced event selectors.
        narrowed: Types selected only in part, mapped to the fields narrowing them.

    Returns:
        The Lookup.
    """
    return ok(
        configured=True,
        management_events_enabled=True,
        data_event_resource_types=list(types),
        narrowed_data_event_resource_types=dict(narrowed or {}),
        advanced_event_selectors_used=advanced,
    )


def trail_free():
    """Build a bundle for a region no trail covers.

    Returns:
        The bundle. Every field a subject would fill is empty, and both subject lookups carry the
        reason there was nothing to ask about, exactly as the gatherer builds it.
    """
    unread = Lookup.failed("no trail was found in this region, so no trail configuration was read")
    return evidence(
        status=no_trails(),
        trail_name="",
        subject_is_organization_trail=False,
        trail_home_region="",
        config=unread,
        logging_status=unread,
        selectors=unread,
    )


def unreadable():
    """Build a bundle in which every CloudTrail lookup failed.

    Distinct from ``trail_free``, and this is the service where the distinction bites hardest:
    ``describe_trails`` succeeding and reporting nothing *is* evidence there is no trail, so
    CloudTrail's dependent checks FAIL there where Security Hub's and GuardDuty's skip. That makes
    a forgotten guard here fail an environment nobody could read, which is why the property is
    asserted rather than assumed.

    Returns:
        The bundle.
    """
    return evidence(
        status=denied(),
        trail_name="",
        subject_is_organization_trail=False,
        trail_home_region="",
        config=denied(),
        logging_status=denied(),
        selectors=denied(),
        admins=DelegatedAdminList(principal=CLOUDTRAIL_PRINCIPAL, error="denied"),
    )


def verdict_for(check_id, **overrides):
    """Evaluate one check against an otherwise-healthy bundle.

    Args:
        check_id: The check to evaluate.
        **overrides: CloudTrailEvidence fields to replace.

    Returns:
        The verdict.
    """
    return BY_ID[check_id](evidence(**overrides))


@pytest.fixture(autouse=True)
def frozen_clock(monkeypatch):
    """Measure the freshness window from a fixed moment, so FRESH and STALE stay what they say.

    Args:
        monkeypatch: The pytest fixture.
    """
    monkeypatch.setattr(
        f"{CLOUDTRAIL_MODULE}.within_freshness_window",
        lambda timestamp, now=None: within_freshness_window(timestamp, now or NOW),
    )
    # _checks imported the function directly, so patching the evidence module alone would leave
    # the predicates calling the unpatched one.
    monkeypatch.setattr(
        "sra_agent_core.assess._cloudtrail._checks.within_freshness_window",
        lambda timestamp, now=None: within_freshness_window(timestamp, now or NOW),
    )


class TestTable:
    """The registration table itself, before any predicate runs."""

    def test_the_table_is_well_formed(self):
        assert_the_table_is_well_formed(PREDICATES, BY_ID, SERVICE, UNASSESSABLE)

    def test_nothing_is_declared_unassessable(self):
        # Stronger than the well-formedness property, which accepts an UNASSESSABLE entry as an
        # explanation: every CloudTrail check has a predicate, and demoting one to a declared
        # skip should be a deliberate edit here rather than a quiet way to make a test pass.
        assert dict(UNASSESSABLE) == {}

    def test_the_registry_agrees_with_this_files_idea_of_which_rows_are_global(self):
        for check in checks_for_service(SERVICE):
            assert check.is_regional is (check.check_id not in GLOBAL_CHECKS), check.check_id

    def test_every_check_is_a_management_account_check(self):
        # describe_trails from a member account sees only that account's trails, so a member-account
        # verdict would report a gap that is really a vantage point.
        for check in checks_for_service(SERVICE):
            assert check.account_type == "management", check.check_id


class TestOrganizationTrailExists:
    """SRA-CLOUDTRAIL-01."""

    def test_an_organization_trail_passes_and_is_counted(self):
        result = verdict_for("SRA-CLOUDTRAIL-01")
        assert result.verdict == VERDICT_PASS
        assert TRAIL in result.evidence

    def test_no_trail_at_all_fails_saying_so(self):
        result = BY_ID["SRA-CLOUDTRAIL-01"](trail_free())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "No CloudTrail trail" in result.evidence

    def test_trails_that_are_none_of_them_organization_trails_fail_differently(self):
        # Same variant, there is one, but the evidence has to distinguish "nothing is logging"
        # from "something is logging, per account", because they are different situations to fix.
        result = verdict_for(
            "SRA-CLOUDTRAIL-01",
            status=status(("local", False, REGION)),
            trail_name="local",
            subject_is_organization_trail=False,
        )
        assert result.verdict == VERDICT_FAIL
        assert "none is an organization trail" in result.evidence

    def test_an_unreadable_trail_list_skips(self):
        with pytest.raises(Unassessable, match="trail list"):
            verdict_for("SRA-CLOUDTRAIL-01", status=denied())


class TestTrailEncrypted:
    """SRA-CLOUDTRAIL-02."""

    def test_a_kms_key_passes_and_is_named(self):
        result = verdict_for("SRA-CLOUDTRAIL-02")
        assert result.verdict == VERDICT_PASS
        assert KEY in result.evidence

    def test_no_key_fails_on_the_configure_branch(self):
        result = verdict_for("SRA-CLOUDTRAIL-02", config=configuration(kms_key_id=""))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_no_trail_fails_on_the_create_branch(self):
        result = BY_ID["SRA-CLOUDTRAIL-02"](trail_free())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0


class TestLogFileValidation:
    """SRA-CLOUDTRAIL-03."""

    def test_validation_enabled_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-03").verdict == VERDICT_PASS

    def test_validation_disabled_fails_on_the_enable_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-03", config=configuration(log_file_validation_enabled=False)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_no_trail_fails_on_the_create_branch(self):
        assert BY_ID["SRA-CLOUDTRAIL-03"](trail_free()).variant == 0


class TestMultiRegionTrail:
    """SRA-CLOUDTRAIL-04."""

    def test_a_multi_region_trail_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-04").verdict == VERDICT_PASS

    def test_a_single_region_trail_fails_and_names_its_home_region(self):
        result = verdict_for("SRA-CLOUDTRAIL-04", config=configuration(is_multi_region_trail=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert REGION in result.evidence

    def test_a_trail_whose_home_region_aws_did_not_report_falls_back_to_this_region(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-04",
            config=configuration(is_multi_region_trail=False),
            trail_home_region="",
            region=OTHER_REGION,
        )
        assert OTHER_REGION in result.evidence


class TestCloudWatchLogsConfigured:
    """SRA-CLOUDTRAIL-05."""

    def test_a_group_and_a_role_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-05").verdict == VERDICT_PASS

    def test_neither_fails_saying_neither(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-05",
            config=configuration(cloudwatch_logs_log_group_arn="", cloudwatch_logs_role_arn=""),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "no CloudWatch Logs log group or role" in result.evidence

    def test_a_group_with_no_role_fails_saying_which_half_is_missing(self):
        # Half-configured is the case a reader most needs told apart, because the remediation is
        # smaller than creating the integration from nothing.
        result = verdict_for("SRA-CLOUDTRAIL-05", config=configuration(cloudwatch_logs_role_arn=""))
        assert result.verdict == VERDICT_FAIL
        assert "no role" in result.evidence

    def test_a_role_with_no_group_fails_saying_which_half_is_missing(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-05", config=configuration(cloudwatch_logs_log_group_arn="")
        )
        assert "no log group" in result.evidence

    def test_no_trail_fails_on_the_create_branch(self):
        assert BY_ID["SRA-CLOUDTRAIL-05"](trail_free()).variant == 0


class TestGlobalServiceEvents:
    """SRA-CLOUDTRAIL-06."""

    def test_included_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-06").verdict == VERDICT_PASS

    def test_excluded_fails_on_the_enable_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-06", config=configuration(include_global_service_events=False)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1


class TestTrailIsLogging:
    """SRA-CLOUDTRAIL-07."""

    def test_a_logging_trail_passes_and_says_when_it_started(self):
        result = verdict_for("SRA-CLOUDTRAIL-07")
        assert result.verdict == VERDICT_PASS
        assert STALE in result.evidence

    def test_a_logging_trail_with_no_start_time_still_passes(self):
        unstamped = logging_status(start_logging_time="")
        result = verdict_for("SRA-CLOUDTRAIL-07", logging_status=unstamped)
        assert result.verdict == VERDICT_PASS
        assert "unreported" in result.evidence

    def test_a_stopped_trail_fails_and_says_when_it_stopped(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-07",
            logging_status=logging_status(is_logging=False, stop_logging_time=STALE),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert STALE in result.evidence

    def test_an_unreadable_logging_status_skips(self):
        with pytest.raises(Unassessable, match="logging status"):
            verdict_for("SRA-CLOUDTRAIL-07", logging_status=denied())

    def test_no_trail_fails_before_the_logging_status_is_required(self):
        # Otherwise the honest "there is no trail" would be replaced by a SKIP about a lookup that
        # was never going to happen.
        assert BY_ID["SRA-CLOUDTRAIL-07"](trail_free()).variant == 0


class TestS3DeliveryFresh:
    """SRA-CLOUDTRAIL-08."""

    def test_a_delivery_inside_the_window_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-08").verdict == VERDICT_PASS

    def test_a_delivery_outside_the_window_fails_and_says_how_stale(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-08", logging_status=logging_status(latest_delivery_time=STALE)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "more than 24 hours ago" in result.evidence

    def test_a_trail_that_never_delivered_says_never_rather_than_stale(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-08", logging_status=logging_status(latest_delivery_time="")
        )
        assert result.verdict == VERDICT_FAIL
        assert "never delivered" in result.evidence

    def test_the_last_delivery_error_is_carried_into_the_evidence(self):
        # It is the actual cause almost every time: bucket policy, KMS key policy, missing
        # bucket, so leaving it out would make the finding un-actionable.
        result = verdict_for(
            "SRA-CLOUDTRAIL-08",
            logging_status=logging_status(
                latest_delivery_time="", latest_delivery_error="AccessDenied on the bucket policy"
            ),
        )
        assert "AccessDenied on the bucket policy" in result.evidence

    def test_a_logging_trail_that_is_not_delivering_still_fails(self):
        # -07 passes here, so the two rows are not restating each other.
        stale = logging_status(latest_delivery_time=STALE)
        assert verdict_for("SRA-CLOUDTRAIL-07", logging_status=stale).verdict == VERDICT_PASS
        assert verdict_for("SRA-CLOUDTRAIL-08", logging_status=stale).verdict == VERDICT_FAIL


class TestCloudWatchDeliveryFresh:
    """SRA-CLOUDTRAIL-09, the one delivery check that has to tell two failures apart."""

    def test_a_delivery_inside_the_window_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-09").verdict == VERDICT_PASS

    def test_an_unconfigured_integration_fails_on_the_configure_branch(self):
        # Nothing is stale, because nothing was ever set up: variant 1 creates the integration.
        result = verdict_for(
            "SRA-CLOUDTRAIL-09",
            config=configuration(cloudwatch_logs_log_group_arn="", cloudwatch_logs_role_arn=""),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_a_configured_but_stale_integration_fails_on_the_repair_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-09",
            logging_status=logging_status(latest_cloudwatch_logs_delivery_time=STALE),
        )
        assert result.variant == 2
        assert "more than 24 hours" in result.evidence

    def test_a_configured_integration_that_never_delivered_fails_on_the_repair_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-09",
            logging_status=logging_status(latest_cloudwatch_logs_delivery_time=""),
        )
        assert result.variant == 2
        assert "never delivered" in result.evidence

    def test_a_half_configured_integration_counts_as_unconfigured(self):
        # A log group with no role to write it delivers nothing, so it is the configure branch
        # rather than the repair one.
        result = verdict_for("SRA-CLOUDTRAIL-09", config=configuration(cloudwatch_logs_role_arn=""))
        assert result.variant == 1

    def test_the_logging_status_is_not_required_when_the_integration_is_absent(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-09",
            config=configuration(cloudwatch_logs_log_group_arn="", cloudwatch_logs_role_arn=""),
            logging_status=denied(),
        )
        assert result.variant == 1

    def test_the_last_delivery_error_is_carried_into_the_evidence(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-09",
            logging_status=logging_status(
                latest_cloudwatch_logs_delivery_time=STALE,
                latest_cloudwatch_logs_delivery_error="AccessDenied on the log group",
            ),
        )
        assert "AccessDenied on the log group" in result.evidence


class TestDigestDeliveryFresh:
    """SRA-CLOUDTRAIL-10, which has four branches because two things can be wrong at once."""

    def test_validation_on_and_a_fresh_digest_passes(self):
        assert verdict_for("SRA-CLOUDTRAIL-10").verdict == VERDICT_PASS

    def test_validation_off_on_a_logging_trail_fails_on_the_enable_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-10", config=configuration(log_file_validation_enabled=False)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_validation_off_on_a_stopped_trail_fails_on_the_branch_that_restarts_it(self):
        # Enabling validation on a trail that is not logging produces no digest either, so the
        # remediation has to do both.
        result = verdict_for(
            "SRA-CLOUDTRAIL-10",
            config=configuration(log_file_validation_enabled=False),
            logging_status=logging_status(is_logging=False),
        )
        assert result.variant == 2
        assert "is not logging" in result.evidence

    def test_validation_on_but_a_stale_digest_fails_on_the_repair_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-10", logging_status=logging_status(latest_digest_delivery_time=STALE)
        )
        assert result.variant == 3
        assert "more than 24 hours" in result.evidence

    def test_validation_on_but_no_digest_ever_fails_on_the_repair_branch(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-10", logging_status=logging_status(latest_digest_delivery_time="")
        )
        assert result.variant == 3
        assert "never delivered a digest" in result.evidence

    def test_validation_off_is_reported_before_the_stale_digest(self):
        # A trail with validation off has no digest by definition, so reporting staleness would
        # name a consequence instead of the cause.
        result = verdict_for(
            "SRA-CLOUDTRAIL-10",
            config=configuration(log_file_validation_enabled=False),
            logging_status=logging_status(latest_digest_delivery_time=""),
        )
        assert result.variant == 1

    def test_a_stopped_trail_with_validation_on_still_reports_the_stale_digest(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-10",
            logging_status=logging_status(is_logging=False, latest_digest_delivery_time=STALE),
        )
        assert result.variant == 3
        assert "not logging" in result.evidence

    def test_the_digest_delivery_error_is_carried_into_the_evidence(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-10",
            logging_status=logging_status(
                latest_digest_delivery_time=STALE,
                latest_digest_delivery_error="NoSuchBucket",
            ),
        )
        assert "NoSuchBucket" in result.evidence


class TestLogsCentralized:
    """SRA-CLOUDTRAIL-11, judged on the log archive account's own bucket list.

    The trail's bucket in ``configuration()`` is the Control Tower name, so the fallback tests use
    the default scope, which carries no bucket list, and the list tests attach one.
    """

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
        # The false gap the name-based check reported: a centralized bucket named without the
        # account id.
        result = verdict_for(
            "SRA-CLOUDTRAIL-11",
            scope=self.listing("org-trail", "other"),
            config=configuration(s3_bucket_name="org-trail"),
        )
        assert result.verdict == VERDICT_PASS
        assert result.region == REGION_GLOBAL
        assert "bucket list" in result.evidence
        assert "judged on the bucket name" not in result.evidence

    def test_a_bucket_it_does_not_own_fails_even_when_named_for_it(self):
        # The over-pass the name heuristic allowed: the id in a name is not ownership.
        bucket = f"aws-controltower-logs-{LOG_ARCHIVE}-{REGION}"
        result = verdict_for(
            "SRA-CLOUDTRAIL-11",
            scope=self.listing("something-else"),
            config=configuration(s3_bucket_name=bucket),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert bucket in result.evidence
        assert "does not own" in result.evidence

    @pytest.mark.parametrize(
        "bucket",
        [
            f"aws-controltower-logs-{LOG_ARCHIVE}-{REGION}",
            f"cloudtrail-logs-{LOG_ARCHIVE}",
            f"aws-cloudtrail-logs-{LOG_ARCHIVE}-abc123",
            f"my-org-{LOG_ARCHIVE}-trail-logs",
        ],
    )
    def test_without_a_list_a_recognized_name_passes_and_says_so(self, bucket):
        result = verdict_for("SRA-CLOUDTRAIL-11", config=configuration(s3_bucket_name=bucket))
        assert result.verdict == VERDICT_PASS
        assert "judged on the bucket name" in result.evidence

    def test_without_a_list_an_unrecognized_name_skips_rather_than_failing(self):
        with pytest.raises(Unassessable, match="could not be established") as raised:
            verdict_for(
                "SRA-CLOUDTRAIL-11", config=configuration(s3_bucket_name="local-trail-logs")
            )
        assert raised.value.skip_type == "not_looked_up"

    def test_an_unreadable_list_skips_with_its_own_error(self):
        listing = self.listing(error="[AccessDenied] no", error_type="access_denied")
        with pytest.raises(Unassessable, match="AccessDenied") as raised:
            verdict_for(
                "SRA-CLOUDTRAIL-11",
                scope=listing,
                config=configuration(s3_bucket_name="local-trail-logs"),
            )
        assert raised.value.skip_type == "access_denied"

    def test_a_trail_naming_no_bucket_fails_on_its_own_branch(self):
        result = verdict_for("SRA-CLOUDTRAIL-11", config=configuration(s3_bucket_name=""))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "names no S3 bucket" in result.evidence

    def test_no_trail_fails_on_the_create_branch(self):
        result = BY_ID["SRA-CLOUDTRAIL-11"](trail_free())
        assert result.variant == 0
        assert result.region == REGION_GLOBAL

    def test_no_recorded_log_archive_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="log_archive_account_id"):
            verdict_for("SRA-CLOUDTRAIL-11", scope=scope(log_archive_account_id=""))

    def test_the_missing_context_is_reported_before_the_trail_is_required(self):
        with pytest.raises(Unassessable, match="context.json"):
            verdict_for(
                "SRA-CLOUDTRAIL-11", scope=scope(log_archive_account_id=""), status=denied()
            )

    def test_the_recommended_bucket_name_is_supplied_for_the_remediation(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-11",
            scope=self.listing("other"),
            config=configuration(s3_bucket_name="local-trail-logs"),
        )
        recommended = result.remediation_context["recommended_bucket_name"]
        assert LOG_ARCHIVE in recommended
        assert REGION in recommended


class TestAdminDelegated:
    """SRA-CLOUDTRAIL-12."""

    def test_a_registered_administrator_passes(self):
        result = verdict_for("SRA-CLOUDTRAIL-12")
        assert result.verdict == VERDICT_PASS
        assert result.region == REGION_GLOBAL
        assert AUDIT in result.evidence

    def test_nothing_registered_fails_on_its_only_variant(self):
        result = verdict_for("SRA-CLOUDTRAIL-12", admins=no_admins())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_list_skips_rather_than_reporting_nothing_delegated(self):
        # The one mistake these two rows are most able to make: an AccessDenied read as a gap
        # against an organization that may be correctly delegated.
        with pytest.raises(Unassessable, match=CLOUDTRAIL_PRINCIPAL):
            verdict_for("SRA-CLOUDTRAIL-12", admins=unreadable_admins())

    def test_no_trail_is_required_by_this_check(self):
        assert BY_ID["SRA-CLOUDTRAIL-12"](trail_free()).verdict == VERDICT_PASS


class TestAdminIsAuditAccount:
    """SRA-CLOUDTRAIL-13."""

    def test_the_audit_account_passes_and_is_labelled(self):
        result = verdict_for("SRA-CLOUDTRAIL-13")
        assert result.verdict == VERDICT_PASS
        assert f"Account {AUDIT}" in result.evidence

    def test_the_audit_account_alongside_another_administrator_still_passes(self):
        # The check is that the audit account administers CloudTrail, not that it is alone.
        result = verdict_for("SRA-CLOUDTRAIL-13", admins=admins(MGMT, AUDIT))
        assert result.verdict == VERDICT_PASS

    def test_nothing_registered_fails_on_the_delegate_branch(self):
        result = verdict_for("SRA-CLOUDTRAIL-13", admins=no_admins())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_different_account_fails_on_the_realign_branch(self):
        result = verdict_for("SRA-CLOUDTRAIL-13", admins=admins(LOG_ARCHIVE))
        assert result.variant == 1
        assert LOG_ARCHIVE in result.evidence

    def test_the_wrong_administrator_is_supplied_for_the_deregister_command(self):
        # {admin_id} names the account to deregister, which is the observed administrator and not
        # any designated account, _remediation._SYNONYMS deliberately refuses to alias it.
        result = verdict_for("SRA-CLOUDTRAIL-13", admins=admins(LOG_ARCHIVE))
        assert result.remediation_context["admin_id"] == LOG_ARCHIVE

    def test_no_recorded_audit_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="security_tooling_account_id"):
            verdict_for("SRA-CLOUDTRAIL-13", scope=scope(audit_account_id=""))

    def test_an_audit_account_nobody_confirmed_skips_rather_than_passing_by_construction(self):
        # A proposal can now be derived from CloudTrail's own registration, which is what this
        # check compares against the audit account.
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            verdict_for(
                "SRA-CLOUDTRAIL-13",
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
                "SRA-CLOUDTRAIL-13",
                scope=scope(audit_account_id=""),
                admins=unreadable_admins(),
            )

    def test_an_unreadable_list_skips(self):
        with pytest.raises(Unassessable, match=CLOUDTRAIL_PRINCIPAL):
            verdict_for("SRA-CLOUDTRAIL-13", admins=unreadable_admins())


# Bundles broken one way each, used to sweep every predicate's FAIL branches at once.
BROKEN_BUNDLES = {
    "nothing configured": evidence(
        config=configuration(
            kms_key_id="",
            log_file_validation_enabled=False,
            is_multi_region_trail=False,
            include_global_service_events=False,
            cloudwatch_logs_log_group_arn="",
            cloudwatch_logs_role_arn="",
            s3_bucket_name="local-trail-logs",
        ),
        logging_status=logging_status(
            is_logging=False,
            stop_logging_time=STALE,
            latest_delivery_time="",
            latest_cloudwatch_logs_delivery_time="",
            latest_digest_delivery_time="",
        ),
        admins=no_admins(),
        selectors=selectors(advanced=False, types=()),
    ),
    "configured but not delivering": evidence(
        logging_status=logging_status(
            latest_delivery_time=STALE,
            latest_cloudwatch_logs_delivery_time=STALE,
            latest_digest_delivery_time=STALE,
        ),
        admins=admins(LOG_ARCHIVE),
        selectors=selectors(types=AI_DATA_EVENT_RESOURCE_TYPES[:5]),
    ),
    "a per-account trail only": evidence(
        status=status(("local", False, OTHER_REGION)),
        trail_name="local",
        subject_is_organization_trail=False,
        trail_home_region=OTHER_REGION,
    ),
    "no trail": trail_free(),
}


class TestBedrockDataEventsSelected:
    """SRA-CLOUDTRAIL-14."""

    def test_every_type_selected_passes(self):
        result = verdict_for("SRA-CLOUDTRAIL-14")
        assert result.verdict == VERDICT_PASS
        assert result.region == REGION_GLOBAL
        assert f"all {len(AI_DATA_EVENT_RESOURCE_TYPES)}" in result.evidence

    def test_some_types_missing_fails_listing_them(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-14", selectors=selectors(types=AI_DATA_EVENT_RESOURCE_TYPES[1:])
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert AI_DATA_EVENT_RESOURCE_TYPES[0] in result.evidence
        assert "1 of 32" in result.evidence

    def test_a_type_selected_only_in_part_fails_naming_what_narrows_it(self):
        # A selector narrowed to one model's ARN does not capture every model's data events.
        first = AI_DATA_EVENT_RESOURCE_TYPES[0]
        result = verdict_for(
            "SRA-CLOUDTRAIL-14",
            selectors=selectors(narrowed={first: ["resources.ARN"]}),
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "1 of 32" in result.evidence
        assert f"{first} (narrowed by resources.ARN)" in result.evidence

    def test_missing_and_narrowed_types_are_both_named(self):
        first, second = AI_DATA_EVENT_RESOURCE_TYPES[:2]
        result = verdict_for(
            "SRA-CLOUDTRAIL-14",
            selectors=selectors(
                types=AI_DATA_EVENT_RESOURCE_TYPES[1:], narrowed={second: ["eventName"]}
            ),
        )
        assert result.verdict == VERDICT_FAIL
        assert "2 of 32" in result.evidence
        assert f": {first}; and selects only some events of {second} (narrowed by eventName)" in (
            result.evidence
        )

    def test_basic_selectors_fail_on_the_replace_branch_naming_the_trail(self):
        result = verdict_for("SRA-CLOUDTRAIL-14", selectors=selectors(types=(), advanced=False))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 2
        assert result.remediation_context["trail_arn"]

    def test_no_trail_fails_on_the_create_branch(self):
        result = BY_ID["SRA-CLOUDTRAIL-14"](trail_free())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_per_account_trail_is_not_an_organization_trail(self):
        result = verdict_for(
            "SRA-CLOUDTRAIL-14",
            status=status(("local", False, REGION)),
            trail_name="local",
            subject_is_organization_trail=False,
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "per-account" in result.evidence

    def test_unreadable_selectors_skip(self):
        with pytest.raises(Unassessable, match="event selectors"):
            verdict_for("SRA-CLOUDTRAIL-14", selectors=denied())


class TestVerdictShapeAcrossEveryCheck:
    """Properties every predicate must hold, asserted once over the whole table."""

    def test_every_verdict_reports_the_scope_the_registry_declares(self):
        assert_every_verdict_reports_the_registrys_scope(
            BY_ID, evidence(region=OTHER_REGION), OTHER_REGION
        )

    def test_every_fail_selects_a_variant_the_registry_has(self):
        assert_every_fail_selects_a_variant_the_registry_has(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_carries_both_the_observation_and_why_it_is_a_gap(self):
        assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_leaves_no_placeholder_the_predicate_knew_unresolved(self):
        assert_every_fail_resolves_every_placeholder_it_knew(BY_ID, BROKEN_BUNDLES, MGMT)

    def test_every_fail_about_a_trail_supplies_the_trails_name_and_home_region(self):
        # Both are observations rather than run-wide values, and most of these remediations are
        # ``aws cloudtrail update-trail --name {trail_name} --region {home_region}``.
        for check_id, evaluate in BY_ID.items():
            result = evaluate_or_none(evaluate, BROKEN_BUNDLES["a per-account trail only"])
            if result is None or result.verdict != VERDICT_FAIL:
                continue
            context = result.remediation_context
            assert context.get("trail_name") == "local", check_id
            assert context.get("home_region") == OTHER_REGION, check_id

    def test_the_trails_own_home_region_wins_over_the_region_being_assessed(self):
        # An update-trail call has to name the region the trail is homed in, not the first region
        # the customer approved, or it resolves the bare name against nothing.
        result = verdict_for(
            "SRA-CLOUDTRAIL-03",
            config=configuration(log_file_validation_enabled=False),
            trail_home_region=OTHER_REGION,
        )
        assert result.remediation_context["home_region"] == OTHER_REGION
        assert result.remediation_context["region"] == REGION

    def test_at_least_one_broken_bundle_fails_every_check(self):
        assert_every_check_fails_in_at_least_one_bundle(BY_ID, BROKEN_BUNDLES)

    def test_a_healthy_environment_passes_every_check(self):
        assert_a_healthy_environment_passes_every_check(BY_ID, evidence())

    def test_no_check_grades_an_environment_it_could_not_read(self):
        assert_no_check_reaches_a_verdict_on_an_unreadable_environment(BY_ID, unreadable())

    def test_a_region_with_no_trail_fails_the_trail_checks_rather_than_skipping_them(self):
        # The distinction the module turns on: describe_trails succeeding and reporting nothing is
        # evidence, so each of these rows has a create-the-trail remediation branch to select.
        bundle = trail_free()
        for check_id in NO_TRAIL_CHECKS:
            result = evaluate_or_none(BY_ID[check_id], bundle)
            assert result is not None, check_id
            assert result.verdict == VERDICT_FAIL, check_id
            assert result.variant == 0, check_id

    def test_an_unreadable_trail_list_skips_every_check_that_reads_a_trail(self):
        # The opposite case, and the one an AccessDenied produces: ignorance, not a gap.
        bundle = evidence(status=denied())
        for check_id, evaluate in BY_ID.items():
            result = evaluate_or_none(evaluate, bundle)
            if check_id in ("SRA-CLOUDTRAIL-12", "SRA-CLOUDTRAIL-13"):
                # Delegation is organization-wide and read from Organizations, not from a trail.
                continue
            assert result is None, check_id


class TestFreshnessWindow:
    """The 24-hour rule upstream applies to the delivery timestamps."""

    def test_the_window_is_twenty_four_hours(self):
        assert DELIVERY_FRESHNESS == timedelta(hours=24)

    def test_a_recent_delivery_is_fresh(self):
        assert within_freshness_window((NOW - timedelta(hours=23)).isoformat(), NOW)

    def test_a_delivery_just_outside_the_window_is_not(self):
        assert not within_freshness_window((NOW - timedelta(hours=25)).isoformat(), NOW)

    def test_no_delivery_is_not_fresh(self):
        assert not within_freshness_window("", NOW)
        assert not within_freshness_window(None, NOW)

    def test_a_timestamp_that_cannot_be_parsed_is_not_fresh(self):
        # Neither an absent nor an unparseable timestamp is evidence that CloudTrail delivered
        # recently.
        assert not within_freshness_window("yesterday, about lunchtime", NOW)

    def test_a_datetime_is_accepted_as_well_as_a_string(self):
        assert within_freshness_window(NOW - timedelta(minutes=5), NOW)

    def test_a_trailing_z_is_accepted(self):
        # helpers.fmt_ts renders isoformat(), but a hand-written or replayed response can carry Z.
        assert within_freshness_window("2026-08-03T11:00:00Z", NOW)

    def test_a_naive_timestamp_is_read_as_utc(self):
        assert within_freshness_window("2026-08-03T11:00:00", NOW)

    def test_a_value_of_the_wrong_type_is_not_fresh(self):
        assert not within_freshness_window(12345, NOW)


class TestGatherCloudTrailEvidence:
    """Which calls the gatherer makes, and which it declines to make."""

    @pytest.fixture
    def tools(self, monkeypatch):
        """Record every CloudTrail tool call and return healthy responses.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list of ``(label, args)`` pairs, appended to as the gatherer runs.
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
                    *args: Recorded, so a test can assert which region a call was made in.
                    **kwargs: Ignored.

                Returns:
                    The ToolResponse.
                """
                calls.append((label, args))
                return {"status": "success", "data": dict(payload)}

            return stub

        stubs = {
            "get_cloudtrail_status": (
                "status",
                {
                    "configured": True,
                    "trails": [
                        {"name": TRAIL, "is_organization_trail": True, "home_region": REGION}
                    ],
                    "trail_count": 1,
                    "organization_trail_count": 1,
                },
            ),
            "get_cloudtrail_trail_configuration": ("config", {"configured": True, "name": TRAIL}),
            "check_cloudtrail_logging_status": ("logging", {"is_logging": True}),
            "get_cloudtrail_event_selectors": ("selectors", {"configured": True}),
        }
        for tool, (label, payload) in stubs.items():
            monkeypatch.setattr(f"{CLOUDTRAIL_MODULE}.{tool}", responder(label, payload))
        monkeypatch.setattr(
            f"{DELEGATION_MODULE}.list_delegated_administrators",
            responder("delegated", {"delegated_administrators": [{"account_id": AUDIT}]}),
        )
        return calls

    def labels(self, calls):
        """Reduce the recorded calls to their labels.

        Args:
            calls: The recorded ``(label, args)`` pairs.

        Returns:
            The labels, in call order.
        """
        return [label for label, _ in calls]

    def test_one_bundle_per_assessed_region(self, tools):
        bundles = gather_cloudtrail_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert sorted(bundles) == sorted([REGION, OTHER_REGION])
        assert bundles[REGION].region == REGION

    def test_the_trail_list_is_read_in_every_region(self, tools):
        # A trail homed elsewhere appears here as a shadow copy, but whether *this* region is
        # covered is still a per-region question.
        gather_cloudtrail_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert self.labels(tools).count("status") == 2

    def test_one_trail_covering_two_regions_is_described_once(self, tools):
        # The point of the subject cache: twenty regions covered by one organization trail cost
        # one pair of calls rather than twenty.
        gather_cloudtrail_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert self.labels(tools).count("config") == 1
        assert self.labels(tools).count("logging") == 1
        assert self.labels(tools).count("selectors") == 1

    def test_a_region_arriving_while_the_trail_is_being_read_waits_for_that_answer(
        self, monkeypatch
    ):
        # The dedupe half of the contract, under the race it is actually for: two regions covered by
        # one organization trail, the second arriving while the first is mid-lookup. It has to wait
        # and take the recorded answer rather than make the same two calls again,
        # test_one_trail_covering_two_regions_is_described_once asserts the same property when the
        # regions do not overlap, which is the easy case.
        inside = threading.Event()
        release = threading.Event()
        calls = []

        def reading(*args, **kwargs):
            """Record one lookup and hold it open until the test lets go.

            Args:
                *args: The tool arguments, unused.
                **kwargs: The tool arguments, unused.

            Returns:
                A successful ToolResponse.
            """
            calls.append(args)
            inside.set()
            release.wait(timeout=10)
            return {"status": "success", "data": {}}

        monkeypatch.setattr(f"{CLOUDTRAIL_MODULE}.get_cloudtrail_trail_configuration", reading)
        monkeypatch.setattr(f"{CLOUDTRAIL_MODULE}.check_cloudtrail_logging_status", reading)
        cache = _SubjectCache()
        answers = []
        first = threading.Thread(target=lambda: answers.append(cache.facts(TRAIL, REGION, REGION)))
        first.start()
        assert inside.wait(timeout=10)
        second = threading.Thread(target=lambda: answers.append(cache.facts(TRAIL, REGION, REGION)))
        second.start()
        release.set()
        for thread in (first, second):
            thread.join(timeout=15)

        # One pair of calls between them, and both callers holding the same pair of lookups.
        assert len(calls) == 2
        assert len(answers) == 2
        assert answers[0] is answers[1]

    def test_two_different_trails_are_read_at_the_same_time(self, monkeypatch):
        # The other half of the cache's contract, and the one a single lock held across the AWS
        # calls would quietly break: regions wanting the *same* trail queue behind whoever is
        # reading it, regions wanting different trails do not. Getting this wrong costs region
        # concurrency for exactly the customer with the most regions to read, one local trail in
        # each of them.
        #
        # Asserted with a barrier rather than a clock: it releases only when both readers are inside
        # a lookup together, so a cache that serialized them cannot satisfy it.
        #
        # What it is asserted *on* is the point, and the reason this test used to prove nothing. It
        # asserted only that neither thread was still alive, which a serializing cache satisfies:
        # the barrier broke at its timeout and both readers finished early rather than together.
        # Verified -- serializing the cache left it passing, in 10.01s against 0.07s, the runtime
        # being the only surviving evidence.
        both_inside = threading.Barrier(2, timeout=10)
        calls = []

        def reading(*args, **kwargs):
            """Stand in for a trail lookup that waits for its counterpart.

            Args:
                *args: The tool arguments, unused.
                **kwargs: The tool arguments, unused.

            Returns:
                A successful ToolResponse.
            """
            calls.append(args)
            both_inside.wait()
            return {"status": "success", "data": {}}

        monkeypatch.setattr(f"{CLOUDTRAIL_MODULE}.get_cloudtrail_trail_configuration", reading)
        monkeypatch.setattr(f"{CLOUDTRAIL_MODULE}.check_cloudtrail_logging_status", reading)
        cache = _SubjectCache()
        answers = []
        threads = [
            threading.Thread(target=lambda n=name: answers.append(cache.facts(n, REGION, REGION)))
            for name in ("trail-one", "trail-two")
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)

        # The barrier released rather than timing out. Measured on the barrier and on the lookups'
        # own outcome, because the obvious assertions do not survive a serializing cache: ``gather``
        # catches everything a tool raises and returns a failed Lookup, so the BrokenBarrierError
        # never reaches the thread. Both readers still return, both still append, and every read is
        # still attempted -- so "two answers came back" and "four lookups happened" are both true of
        # a cache that never overlapped anything. Verified against the serialized implementation:
        # of everything below, these first two are the only assertions that fail.
        assert not both_inside.broken
        assert all(lookup.ok for pair in answers for lookup in pair), answers
        # Both readers returned at all, for a failure ``gather`` does not absorb.
        assert len(answers) == 2, answers
        # Neither thread is still running, which catches one that cleared the barrier and then hung.
        assert not any(thread.is_alive() for thread in threads)
        # Two lookups per trail, both trails read: the overlap was between two real reads rather
        # than one read and one cache hit, which is what a key too coarse to tell the trails apart
        # would produce.
        assert len(calls) == 4, calls

    def test_the_subject_is_described_in_its_own_home_region(self, monkeypatch, tools):
        # describe_trails resolves a bare name only against a trail homed in the region the call
        # is made in, so reading it anywhere else concludes "trail not found".
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "trails": [
                        {"name": TRAIL, "is_organization_trail": True, "home_region": OTHER_REGION}
                    ],
                    "trail_count": 1,
                    "organization_trail_count": 1,
                },
            },
        )
        gather_cloudtrail_evidence(scope(regions=[REGION]))
        described = [args for label, args in tools if label == "config"]
        assert described == [(TRAIL, OTHER_REGION)]

    def test_a_subject_with_no_reported_home_region_is_described_here(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "trails": [{"name": TRAIL, "is_organization_trail": True}],
                    "trail_count": 1,
                    "organization_trail_count": 1,
                },
            },
        )
        gather_cloudtrail_evidence(scope(regions=[OTHER_REGION]))
        assert [args for label, args in tools if label == "config"] == [(TRAIL, OTHER_REGION)]

    def test_the_organization_trail_wins_over_a_per_account_one(self, monkeypatch, tools):
        # Upstream picks the organization trail too, so the two verdicts can be compared.
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "trails": [
                        {"name": "local", "is_organization_trail": False, "home_region": REGION},
                        {"name": TRAIL, "is_organization_trail": True, "home_region": REGION},
                    ],
                    "trail_count": 2,
                    "organization_trail_count": 1,
                },
            },
        )
        bundles = gather_cloudtrail_evidence(scope())
        assert bundles[REGION].trail_name == TRAIL
        assert bundles[REGION].subject_is_organization_trail

    def test_the_first_trail_is_the_subject_when_none_is_an_organization_trail(
        self, monkeypatch, tools
    ):
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "trails": [
                        {"name": "first", "is_organization_trail": False, "home_region": REGION},
                        {"name": "second", "is_organization_trail": False, "home_region": REGION},
                    ],
                    "trail_count": 2,
                    "organization_trail_count": 0,
                },
            },
        )
        bundles = gather_cloudtrail_evidence(scope())
        assert bundles[REGION].trail_name == "first"
        assert not bundles[REGION].subject_is_organization_trail

    def test_a_trail_aws_reported_without_a_name_is_not_a_subject(self, monkeypatch, tools, caplog):
        # A nameless trail cannot be looked up by name, so there is nothing to read its
        # configuration from.
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "trails": [{"is_organization_trail": True, "home_region": REGION}],
                    "trail_count": 1,
                    "organization_trail_count": 1,
                },
            },
        )
        with caplog.at_level(logging.WARNING):
            bundles = gather_cloudtrail_evidence(scope())
        assert bundles[REGION].trail_name == ""
        assert "config" not in self.labels(tools)
        assert any("no name" in r.getMessage() for r in caplog.records)

    def test_a_region_with_no_trail_makes_neither_subject_call(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "success",
                "data": {"configured": False, "trails": [], "trail_count": 0},
            },
        )
        bundles = gather_cloudtrail_evidence(scope())
        assert "config" not in self.labels(tools)
        assert bundles[REGION].trail_name == ""
        assert "no trail was found" in bundles[REGION].config.error

    def test_a_failed_trail_list_makes_neither_subject_call(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{CLOUDTRAIL_MODULE}.get_cloudtrail_status",
            lambda region: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        bundles = gather_cloudtrail_evidence(scope())
        assert "config" not in self.labels(tools)
        assert "AccessDenied" in bundles[REGION].status.error

    def test_the_delegation_list_is_fetched_once_and_shared(self, tools):
        # -12 and -13 ask about the organization, not about a region.
        bundles = gather_cloudtrail_evidence(scope(regions=[REGION, OTHER_REGION]))
        assert self.labels(tools).count("delegated") == 1
        assert bundles[REGION].admins is bundles[OTHER_REGION].admins

    def test_the_delegation_call_is_not_made_from_another_account(self, tools):
        bundles = gather_cloudtrail_evidence(scope(caller_id=AUDIT))
        assert "delegated" not in self.labels(tools)
        assert not bundles[REGION].admins.readable
        assert "management account" in bundles[REGION].admins.error


class TestEvidenceHelpers:
    """The readers on the evidence bundle, at their edges."""

    def test_the_context_carries_the_trail_and_its_home_region(self):
        context = evidence().context()
        assert context["trail_name"] == TRAIL
        assert context["home_region"] == REGION

    def test_the_context_omits_the_trail_when_there_is_none(self):
        # Dropped rather than passed as "", so an unsubstituted {trail_name} stays literal and
        # visible instead of rendering as an empty argument in a copy-pasted command.
        assert "trail_name" not in trail_free().context()

    def test_the_home_region_falls_back_to_the_runs_when_there_is_no_trail(self):
        # Unlike {trail_name}, {home_region} has a sensible run-wide value, the first approved
        # region, and the create-the-trail remediations need it to name a region.
        assert trail_free().context()["home_region"] == REGION

    def test_a_predicates_own_fact_wins_over_the_bundles(self):
        assert evidence().context({"trail_name": "other"})["trail_name"] == "other"

    def test_an_evidence_bundle_cannot_be_edited(self):
        assert_the_bundle_is_frozen(evidence())

    def test_a_failed_trail_list_counts_no_trails(self):
        bundle = evidence(status=denied())
        assert bundle.trail_count == 0
        assert bundle.organization_trail_count == 0

    def test_a_count_aws_reported_as_something_other_than_a_number_reads_as_zero(self):
        # A response shape that changed should read as nothing found rather than raise inside a
        # predicate, where it would lose the whole region.
        assert evidence(status=ok(trail_count="two")).trail_count == 0

    def test_the_label_distinguishes_an_organization_trail_from_a_per_account_one(self):
        assert evidence().trail_label == f"Organization trail '{TRAIL}'"
        assert evidence(subject_is_organization_trail=False).trail_label == f"Trail '{TRAIL}'"

    def test_a_trail_that_vanished_between_listing_and_describing_skips(self):
        # describe_trails listed it and get_trail_configuration reported it as not found, which is
        # neither a gap nor a readable configuration.
        with pytest.raises(Unassessable, match="not found"):
            verdict_for("SRA-CLOUDTRAIL-02", config=ok(configured=False))
