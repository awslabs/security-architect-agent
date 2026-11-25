# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for assess._buckets: the log archive account's bucket list and what it decides.

SRA-CONFIG-06 and SRA-CLOUDTRAIL-11 used to judge ownership on a bucket's name. They now
judge it on the list of buckets the log archive account itself owns, read once per run with that
account's credentials, and fall back to the name only when the list could not be read.
"""

from unittest.mock import patch

import pytest
from conftest import safe_call_error, sanitized

from sra_agent_core.assess import _runner
from sra_agent_core.assess._buckets import (
    CLOUDTRAIL_BUCKET_PATTERNS,
    LogArchiveBuckets,
    bucket_ownership,
    list_log_archive_buckets,
)
from sra_agent_core.assess._runner import ServiceModule
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import PredicateEntry, passed
from sra_agent_core.helpers.credentials import current_target_account

LOG_ARCHIVE = "333333333333"
CALLER = "111111111111"
REGION = "us-east-1"
_MODULE = "sra_agent_core.assess._buckets"


class TestListLogArchiveBuckets:
    """The read itself: where it is routed, and what a failure returns."""

    def test_it_is_read_inside_the_log_archive_account(self):
        routed = []

        def fake(service, region, method, result_key, **kwargs):
            routed.append((current_target_account(), service, method, kwargs.get("max_items")))
            return {"status": "success", "data": [{"Name": "a"}, {"Name": "b"}], "truncated": False}

        with patch(f"{_MODULE}.paginate_all", fake):
            listing = list_log_archive_buckets(LOG_ARCHIVE, CALLER, REGION)

        # ListBuckets answers only for the account that calls it, so it has to be that account.
        assert routed == [(LOG_ARCHIVE, "s3", "list_buckets", None)]
        assert listing == LogArchiveBuckets(account_id=LOG_ARCHIVE, names=frozenset({"a", "b"}))
        assert listing.readable

    def test_it_uses_the_run_s_own_credentials_when_they_are_the_log_archive_accounts(self):
        routed = []

        def fake(*args, **kwargs):
            routed.append(current_target_account())
            return {"status": "success", "data": [], "truncated": False}

        with patch(f"{_MODULE}.paginate_all", fake):
            list_log_archive_buckets(LOG_ARCHIVE, LOG_ARCHIVE, REGION)
        assert routed == [""]

    def test_no_recorded_log_archive_account_reads_nothing(self):
        with patch(f"{_MODULE}.paginate_all") as fake:
            assert list_log_archive_buckets("", CALLER, REGION) is None
        fake.assert_not_called()

    def test_a_failed_read_carries_the_sanitized_message(self):
        with patch(f"{_MODULE}.paginate_all", return_value=safe_call_error("s3.list_buckets")):
            listing = list_log_archive_buckets(LOG_ARCHIVE, CALLER, REGION)
        assert listing.error == sanitized("s3.list_buckets")

    def test_a_failed_read_is_returned_with_its_error_rather_than_raised(self):
        failure = {"status": "error", "error_type": "role_not_deployed", "message": "no role"}
        with patch(f"{_MODULE}.paginate_all", return_value=failure):
            listing = list_log_archive_buckets(LOG_ARCHIVE, CALLER, REGION)
        assert not listing.readable
        assert listing.error == "no role"
        assert listing.error_type == "role_not_deployed"
        assert listing.names == frozenset()


class TestBucketOwnership:
    """The decision, from the list when there is one and from the name when there is not."""

    def listing(self, *names):
        """Build a readable listing.

        Args:
            *names: The buckets it reports.

        Returns:
            The listing.
        """
        return LogArchiveBuckets(account_id=LOG_ARCHIVE, names=frozenset(names))

    def test_a_listed_bucket_is_owned(self):
        decided = bucket_ownership("x", LOG_ARCHIVE, self.listing("x"), CLOUDTRAIL_BUCKET_PATTERNS)
        assert decided.owned is True

    def test_an_unlisted_bucket_is_not_owned_whatever_its_name_says(self):
        bucket = f"aws-cloudtrail-logs-{LOG_ARCHIVE}-x"
        decided = bucket_ownership(bucket, LOG_ARCHIVE, self.listing(), CLOUDTRAIL_BUCKET_PATTERNS)
        assert decided.owned is False
        assert "0 bucket(s)" in decided.evidence

    @pytest.mark.parametrize(
        "listing",
        [None, LogArchiveBuckets(account_id=LOG_ARCHIVE, error="denied", error_type="x")],
    )
    def test_without_a_list_a_recognized_name_is_owned_on_the_name(self, listing):
        bucket = f"aws-cloudtrail-logs-{LOG_ARCHIVE}-x"
        decided = bucket_ownership(bucket, LOG_ARCHIVE, listing, CLOUDTRAIL_BUCKET_PATTERNS)
        assert decided.owned is True
        assert "judged on the bucket name" in decided.evidence

    def test_without_a_list_any_other_name_is_undecided_and_typed(self):
        listing = LogArchiveBuckets(account_id=LOG_ARCHIVE, error="denied", error_type="x")
        decided = bucket_ownership("plain", LOG_ARCHIVE, listing, CLOUDTRAIL_BUCKET_PATTERNS)
        assert decided.owned is None
        assert decided.skip_type == "x"
        assert "denied" in decided.evidence

    def test_with_no_read_at_all_the_skip_says_it_was_not_looked_up(self):
        decided = bucket_ownership("plain", LOG_ARCHIVE, None, CLOUDTRAIL_BUCKET_PATTERNS)
        assert decided.skip_type == "not_looked_up"


class TestTheRunReadsItOnce:
    """The runner reads the list before the fan-out, and every pass sees the same reading."""

    def test_every_pass_judges_against_the_one_listing(self, monkeypatch, tmp_path):

        reads = []
        listing = LogArchiveBuckets(account_id=LOG_ARCHIVE, names=frozenset({"central"}))

        def read(log_archive_account_id, caller_id, region):
            reads.append((log_archive_account_id, caller_id, current_target_account()))
            return listing

        seen = []

        def predicate(bundle):
            seen.append(bundle.log_archive_buckets)
            return passed("SRA-CONFIG-06", REGION, "e")

        run_scope = AssessmentScope(
            caller_id=CALLER,
            caller_name="Mgmt",
            regions=[REGION],
            management_account_id=CALLER,
            log_archive_account_id=LOG_ARCHIVE,
        )
        monkeypatch.setattr(_runner, "list_log_archive_buckets", read)
        monkeypatch.setattr(_runner, "resolve_scope", lambda region, working: (run_scope, None))
        monkeypatch.setattr(
            _runner,
            "SERVICE_MODULES",
            (
                ServiceModule(
                    service="Config",
                    predicates=(PredicateEntry("SRA-CONFIG-06", predicate),),
                    gather=lambda resolved: {r: resolved for r in resolved.regions},
                ),
            ),
        )
        monkeypatch.setattr(
            "sra_agent_core.assess._writing.record_assessment_findings",
            lambda **kwargs: {
                "status": "success",
                "data": {"recorded": 1, "updated": 0, "resolved": 0, "unassessed": 0, "total": 1},
            },
        )
        _runner.run_assessment(region=REGION, working_directory=str(tmp_path))

        # Once, outside any pass's routing, for the whole run.
        assert reads == [(LOG_ARCHIVE, CALLER, "")]
        assert seen and all(value is listing for value in seen)

    def test_a_run_without_config_or_cloudtrail_does_not_read_it(self):
        assert _runner._BUCKET_OWNERSHIP_SERVICES == frozenset({"Config", "CloudTrail"})
