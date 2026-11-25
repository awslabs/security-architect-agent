# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the export filter dimensions (_apply_filters in tools/findings/_tools.py).

The filters decide what a customer receives, so a mismatch is silent: the export succeeds and
reports a count that simply omits rows. These drive the helper directly rather than through
export_findings so a filter bug is not masked by the surrounding read/write path.

Rows are stated as plain dicts holding only the filtered dimensions, which is what the helper
contracts for: it reads rows back off disk, where a customer may have hand-edited them, and
defaults every field it looks at. Whole rows are exercised end to end in test_export_findings.py.
"""

import pytest

from sra_agent_core.tools.findings._tools import _apply_filters


def row(service="AWS Config", region="us-east-1", severity="HIGH", account_id=""):
    """Build a stored findings row carrying the four filterable dimensions."""
    return {
        "service": service,
        "region": region,
        "severity": severity,
        "account_id": account_id,
    }


def services(result):
    return [f["service"] for f in result]


class TestNoFilters:
    def test_empty_arguments_return_everything(self):
        rows = [row(), row("GuardDuty", severity="LOW")]

        assert _apply_filters(rows, "", "", "", "") == rows


class TestServiceFilter:
    """Substring and case-insensitive: the registry writes display names, customers write
    shorthand."""

    def test_matches_a_substring_of_the_display_name(self):
        rows = [row("AWS Config"), row("GuardDuty")]

        assert services(_apply_filters(rows, "", "config", "", "")) == ["AWS Config"]

    def test_matches_regardless_of_case(self):
        rows = [row("AWS Config")]

        assert len(_apply_filters(rows, "", "CONFIG", "", "")) == 1

    def test_non_matching_service_returns_nothing(self):
        rows = [row("AWS Config")]

        assert _apply_filters(rows, "", "guardduty", "", "") == []

    def test_a_row_with_no_service_is_excluded_rather_than_raising(self):
        assert _apply_filters([{"region": "us-east-1"}], "", "config", "", "") == []


class TestRegionFilter:
    """Exact match on the dimension, but insensitive to how the region was spelled.

    A recorded row's region is canonicalized on the way in, so a filter that compared raw
    strings would miss those rows whenever the customer or the model used different casing.
    """

    def test_matches_the_stored_region(self):
        rows = [row(region="us-east-1"), row("GuardDuty", region="eu-west-1")]

        assert services(_apply_filters(rows, "", "", "us-east-1", "")) == ["AWS Config"]

    def test_matches_a_differently_cased_stored_value(self):
        """Defensive: a hand-edited file may hold a region the record path would have folded."""
        rows = [row(region="US-EAST-1")]

        assert len(_apply_filters(rows, "", "", "us-east-1", "")) == 1

    def test_a_different_region_is_excluded(self):
        rows = [row(region="eu-west-1")]

        assert _apply_filters(rows, "", "", "us-east-1", "") == []

    def test_region_filter_is_not_a_substring_match(self):
        """us-east-1 must not match us-east-10 or us-east-2."""
        rows = [row(region="us-east-10")]

        assert _apply_filters(rows, "", "", "us-east-1", "") == []

    def test_global_reaches_the_account_level_findings(self):
        """The sentinel region is filterable like any other, which is how a customer asks for
        the organization-wide gaps alone."""
        rows = [row("Organizations", region="global"), row(region="us-east-1")]

        assert services(_apply_filters(rows, "", "", "global", "")) == ["Organizations"]


class TestSeverityFilter:
    """The stored severity is the registry's, so the filter compares against a real tier."""

    def test_matches_the_registry_tier(self):
        rows = [row(severity="HIGH"), row("GuardDuty", severity="LOW")]

        assert services(_apply_filters(rows, "", "", "", "HIGH")) == ["AWS Config"]

    def test_matches_regardless_of_the_stored_case(self):
        """A hand-edited row is still reachable by the tier the export filter validates."""
        rows = [row(severity="high")]

        assert len(_apply_filters(rows, "", "", "", "HIGH")) == 1

    def test_an_off_taxonomy_stored_value_matches_nothing_in_the_taxonomy(self):
        rows = [row(severity="urgent")]

        for tier in ("HIGH", "MEDIUM", "LOW"):
            assert _apply_filters(rows, "", "", "", tier) == []


class TestAccountFilter:
    def test_matches_exactly(self):
        rows = [row(account_id="111122223333"), row("GuardDuty", account_id="444455556666")]

        assert services(_apply_filters(rows, "111122223333", "", "", "")) == ["AWS Config"]

    def test_a_row_with_no_account_is_excluded(self):
        """Every recorded row carries an account, so a blank one is a hand-edited row and is
        not attributable to the account being asked about."""
        rows = [row(), row("GuardDuty")]

        assert _apply_filters(rows, "111122223333", "", "", "") == []


class TestCombinedFilters:
    def test_every_supplied_filter_must_match(self):
        rows = [
            row("AWS Config", "us-east-1", "HIGH"),
            row("AWS Config", "eu-west-1", "HIGH"),
            row("GuardDuty", "us-east-1", "HIGH"),
            row("AWS Config", "us-east-1", "LOW"),
        ]

        result = _apply_filters(rows, "", "config", "us-east-1", "HIGH")

        assert len(result) == 1
        assert result[0]["service"] == "AWS Config"
        assert result[0]["region"] == "us-east-1"
        assert result[0]["severity"] == "HIGH"

    @pytest.mark.parametrize("filters", [("", "config", "us-east-1", "HIGH"), ("1", "", "", "")])
    def test_no_row_matching_all_dimensions_returns_empty(self, filters):
        rows = [row("AWS Config", "us-east-1", "LOW")]

        assert _apply_filters(rows, *filters) == []
