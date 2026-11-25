# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared AWS identifier shape checks."""

import pytest

from sra_agent_core.helpers import is_account_id, is_region_code


class TestIsRegionCode:
    """Tests the region shape check."""

    @pytest.mark.parametrize(
        "region",
        [
            "us-east-1",
            "eu-west-2",
            "ap-southeast-1",
            "ap-southeast-4",
            "me-south-1",
            "us-gov-west-1",
            "us-gov-east-1",
            "cn-north-1",
            "us-isob-east-1",
            "eu-central-2",
            "il-central-1",
        ],
    )
    def test_accepts_every_partition(self, region):
        """A shape check, not a list of the regions that existed the day it shipped.

        An allowlist rejects a real assessment the week AWS adds a region, so the only
        acceptable failure mode is being slightly too permissive.
        """
        assert is_region_code(region) is True

    @pytest.mark.parametrize("region", ["mex-central-1", "usa-east-1"])
    def test_accepts_a_prefix_longer_than_two_letters(self, region):
        """The divergence that made this module necessary.

        Nothing guarantees a partition prefix is two letters, and the two copies of this
        pattern disagreed about it: an analysis could run in a region whose findings could
        then not be recorded.
        """
        assert is_region_code(region) is True

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "useast1",
            "us-east",
            "us_east_1",
            "1-east-1",
            "US-EAST-1",
            "not a region",
            '"; DROP", 1',
            "us-east-1 ",
            "us-east-1a",
        ],
    )
    def test_rejects_what_is_not_a_region_code(self, bad):
        """Including the uppercase form: callers lowercase before checking, deliberately.

        Case folding is left to the caller because most of them must record the normalized
        value, not merely test it, and accepting mixed case here would let two spellings of
        one region key two findings.
        """
        assert is_region_code(bad) is False


class TestIsAccountId:
    """Tests the account id shape check."""

    def test_accepts_twelve_digits(self):
        assert is_account_id("111111111111") is True

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "11111111111",
            "1111111111111",
            "1111-1111-1111",
            "11111111111a",
            " 111111111111",
        ],
    )
    def test_rejects_anything_else(self, bad):
        """An id short a digit, or carrying console dashes, joins to nothing."""
        assert is_account_id(bad) is False
