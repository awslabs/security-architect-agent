# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for proposing approved regions from Control Tower and billing, and for region drift.

The two sources are stubbed at the boto3 client, through the real safe_call, so the requests they
make are checked as well as how their answers are combined.
"""

import datetime
import logging
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from sra_agent_core.tools import _approved_regions
from sra_agent_core.tools._approved_regions import (
    SECURITY_SERVICES,
    SOURCE_BILLING,
    SOURCE_CONTROL_TOWER,
    USAGE_RECORD_TYPES,
    RegionsProposal,
    billed_regions,
    billing_window,
    combine,
    forget_billing_cache,
    governed_regions,
    propose_approved_regions,
    region_drift,
)
from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH, MAX_APPROVED_REGIONS
from sra_agent_core.tools._deadline import within_deadline
from sra_agent_core.tools._designated_accounts import AccountProposal
from sra_agent_core.tools._proposals import proposal_for

MODULE = "sra_agent_core.tools._approved_regions"
MGMT = "111111111111"
MEMBER = "222222222222"
REGION = "us-east-1"
HOME = "us-west-2"
ZONE_ARN = f"arn:aws:controltower:{HOME}:{MGMT}:landingzone/1A2B3C4D5E6F7G8H"
TODAY = datetime.date(2026, 10, 13)


@pytest.fixture(autouse=True)
def fresh_cache():
    """Start every test with no cached billing."""
    forget_billing_cache()
    yield
    forget_billing_cache()


def landing_zone(*regions, arn=ZONE_ARN):
    """Build a Control Tower client answering for one landing zone.

    Args:
        *regions: The manifest's governedRegions.
        arn: The landing zone ARN, or "" for no landing zone.

    Returns:
        The mock client.
    """
    client = MagicMock()
    client.list_landing_zones.return_value = {"landingZones": [{"arn": arn}] if arn else []}
    client.get_landing_zone.return_value = {
        "landingZone": {"manifest": {"governedRegions": list(regions)}}
    }
    return client


def cost_explorer(**spend):
    """Build a Cost Explorer client reporting spend per region key, whatever the request asks.

    It never reads the request, so it cannot show what the filter or the metric does; tests of
    those use ``line_items``.

    Args:
        **spend: Region key, with underscores for hyphens, to the amount, already filtered. Use
            ``groups`` instead for keys that are not identifiers.

    Returns:
        The mock client.
    """
    return cost_explorer_groups({key.replace("_", "-"): amount for key, amount in spend.items()})


def _matches(expression, item):
    """Evaluate the Cost Explorer filter grammar the billing read sends against one line item.

    Args:
        expression: A ``Filter`` expression: ``And``, ``Not`` or ``Dimensions``.
        item: The line item, with ``SERVICE`` and ``RECORD_TYPE`` keys.

    Returns:
        Whether the item passes the filter.

    Raises:
        AssertionError: On any clause this fake does not understand, so a new one fails the test
            rather than being ignored.
    """
    (operator,) = expression
    if operator == "And":
        return all(_matches(part, item) for part in expression["And"])
    if operator == "Not":
        return not _matches(expression["Not"], item)
    if operator == "Dimensions":
        dimension = expression["Dimensions"]
        assert set(dimension) == {"Key", "Values"}, dimension
        assert dimension["Key"] in ("SERVICE", "RECORD_TYPE"), dimension
        return item[dimension["Key"]] in dimension["Values"]
    raise AssertionError(f"filter clause this fake does not evaluate: {operator}")


def line_items(*items):
    """Build a Cost Explorer client that applies the request to line items, as the service does.

    Args:
        *items: ``(region, service, record_type, amounts)``, amounts being metric name to amount.

    Returns:
        The mock client. Its answer groups the items the request's filter keeps by region and sums
        the requested metric, so the filter and the metric decide what comes back.
    """

    def answer(**request):
        (metric,) = request["Metrics"]
        assert request["GroupBy"] == [{"Type": "DIMENSION", "Key": "REGION"}]
        totals = {}
        for region, service, record_type, amounts in items:
            item = {"SERVICE": service, "RECORD_TYPE": record_type}
            if _matches(request["Filter"], item):
                totals[region] = totals.get(region, 0.0) + amounts.get(metric, 0.0)
        groups = [
            {"Keys": [region], "Metrics": {metric: {"Amount": str(total)}}}
            for region, total in totals.items()
        ]
        return {"ResultsByTime": [{"Groups": groups}]}

    client = MagicMock()
    client.get_cost_and_usage.side_effect = answer
    return client


def cost_explorer_groups(spend):
    """Build a Cost Explorer client reporting spend per region key, keys given as they are.

    Args:
        spend: Region key to amount.

    Returns:
        The mock client.
    """
    client = MagicMock()
    groups = [
        {"Keys": [key], "Metrics": {"AmortizedCost": {"Amount": str(amount)}}}
        for key, amount in spend.items()
    ]
    client.get_cost_and_usage.return_value = {"ResultsByTime": [{"Groups": groups}]}
    return client


def clients(controltower=None, ce=None):
    """Route boto3 client construction to the given mocks.

    Args:
        controltower: The Control Tower mock, or None to refuse.
        ce: The Cost Explorer mock, or None to refuse.

    Returns:
        A patch of boto3.client.
    """

    def denied():
        """Build a client whose every call is refused.

        Returns:
            The mock.
        """
        client = MagicMock()
        refusal = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "Op")
        client.list_landing_zones.side_effect = refusal
        client.get_cost_and_usage.side_effect = refusal
        return client

    def build(service, region_name=None, **kwargs):
        """Return the mock for a service.

        Args:
            service: The service name.
            region_name: The region, unused.
            **kwargs: Unused.

        Returns:
            The mock.
        """
        if service == "controltower":
            return controltower or denied()
        if service == "ce":
            return ce or denied()
        raise AssertionError(f"unexpected client {service}")

    return patch("sra_agent_core.helpers.client.boto3.client", side_effect=build)


def as_management(caller=MGMT):
    """Make the caller the management account, or another account.

    Args:
        caller: The caller's account id.

    Returns:
        A context manager patching the caller and organization reads.
    """
    return patch.multiple(
        MODULE,
        caller_account_id=lambda region: (caller, None),
        describe_organization=lambda region="": {
            "status": "success",
            "data": {"master_account_id": MGMT},
        },
    )


class TestControlTower:
    """Source A: the landing zone's governed regions."""

    def test_governed_regions_are_read_from_the_manifest(self):
        client = landing_zone("us-east-1", "eu-west-1", "US-EAST-1")
        with clients(controltower=client):
            assert governed_regions(REGION) == (HOME, ("eu-west-1", "us-east-1", HOME))
        client.get_landing_zone.assert_called_once_with(landingZoneIdentifier=ZONE_ARN)

    def test_the_landing_zone_is_described_in_its_home_region(self):
        regions_built = []

        def build(service, region_name=None, **kwargs):
            """Record the region each Control Tower client is built for.

            Args:
                service: The service name.
                region_name: The region.
                **kwargs: Unused.

            Returns:
                The landing zone mock.
            """
            regions_built.append(region_name)
            return landing_zone("us-east-1")

        with patch("sra_agent_core.helpers.client.boto3.client", side_effect=build):
            governed_regions(REGION)
        assert regions_built == [REGION, HOME]

    def test_no_landing_zone_is_not_an_error(self):
        with clients(controltower=landing_zone(arn="")):
            assert governed_regions(REGION) is None

    def test_a_malformed_arn_is_treated_as_no_landing_zone(self):
        with clients(controltower=landing_zone("us-east-1", arn="not-an-arn")):
            assert governed_regions(REGION) is None

    def test_a_refused_read_contributes_nothing(self):
        with clients():
            assert governed_regions(REGION) is None

    def test_a_refused_describe_contributes_nothing(self):
        client = landing_zone("us-east-1")
        client.get_landing_zone.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetLandingZone"
        )
        with clients(controltower=client):
            assert governed_regions(REGION) is None

    def test_a_manifest_that_is_not_a_mapping_contributes_nothing(self):
        client = landing_zone()
        client.get_landing_zone.return_value = {"landingZone": {"manifest": "not-a-mapping"}}
        with clients(controltower=client):
            assert governed_regions(REGION) is None

    def test_a_manifest_without_governed_regions_governs_the_home_region(self):
        # governedRegions is optional in every published manifest schema (3.1 to 4.0).
        client = landing_zone()
        client.get_landing_zone.return_value = {"landingZone": {"manifest": {}}}
        with clients(controltower=client):
            assert governed_regions(REGION) == (HOME, (HOME,))

    def test_an_empty_governed_regions_governs_the_home_region(self):
        with clients(controltower=landing_zone()):
            assert governed_regions(REGION) == (HOME, (HOME,))

    def test_the_home_region_is_governed_when_the_manifest_leaves_it_out(self):
        with clients(controltower=landing_zone("eu-west-1")):
            assert governed_regions(REGION) == (HOME, ("eu-west-1", HOME))

    def test_governed_regions_that_is_not_a_list_contributes_nothing(self):
        client = landing_zone()
        client.get_landing_zone.return_value = {
            "landingZone": {"manifest": {"governedRegions": "us-east-1"}}
        }
        with clients(controltower=client):
            assert governed_regions(REGION) is None

    def test_the_whole_manifest_is_read_for_the_log_archive_proposal_too(self):
        client = landing_zone("eu-west-1")
        client.get_landing_zone.return_value["landingZone"]["manifest"]["centralizedLogging"] = {
            "accountId": MEMBER,
            "enabled": True,
        }
        with clients(controltower=client):
            home, manifest = _approved_regions.landing_zone_manifest(REGION)
        assert home == HOME
        assert manifest["centralizedLogging"] == {"accountId": MEMBER, "enabled": True}
        assert manifest["governedRegions"] == ["eu-west-1"]

    def test_no_landing_zone_has_no_manifest(self):
        with clients(controltower=landing_zone(arn="")):
            assert _approved_regions.landing_zone_manifest(REGION) is None

    def test_no_landing_zone_is_a_read(self):
        with clients(controltower=landing_zone(arn="")):
            assert _approved_regions.read_landing_zone_manifest(REGION) == (
                _approved_regions.LANDING_ZONE_READ,
                None,
            )

    def test_a_read_manifest_is_a_read(self):
        with clients(controltower=landing_zone("eu-west-1")):
            state, (home, manifest) = _approved_regions.read_landing_zone_manifest(REGION)
        assert state == _approved_regions.LANDING_ZONE_READ
        assert (home, manifest["governedRegions"]) == (HOME, ["eu-west-1"])

    def test_a_refused_list_is_refused(self):
        with clients():
            assert _approved_regions.read_landing_zone_manifest(REGION) == (
                _approved_regions.LANDING_ZONE_REFUSED,
                None,
            )

    def test_a_refused_describe_is_refused(self):
        client = landing_zone("us-east-1")
        client.get_landing_zone.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "GetLandingZone"
        )
        with clients(controltower=client):
            assert _approved_regions.read_landing_zone_manifest(REGION) == (
                _approved_regions.LANDING_ZONE_REFUSED,
                None,
            )

    @pytest.mark.parametrize(
        "code", ["ThrottlingException", "ExpiredTokenException"], ids=["throttled", "expired"]
    )
    def test_a_list_that_fails_without_a_missing_grant_is_unreadable(self, code):
        # Expired credentials classify as access_denied too, but no grant would fix them.
        client = MagicMock()
        client.list_landing_zones.side_effect = ClientError(
            {"Error": {"Code": code, "Message": "no"}}, "ListLandingZones"
        )
        with clients(controltower=client):
            assert _approved_regions.read_landing_zone_manifest(REGION) == (
                _approved_regions.LANDING_ZONE_UNREADABLE,
                None,
            )

    @pytest.mark.parametrize("arn, manifest", [("not-an-arn", {}), (ZONE_ARN, "not-a-mapping")])
    def test_a_landing_zone_of_the_wrong_shape_is_unreadable(self, arn, manifest):
        client = landing_zone(arn=arn)
        client.get_landing_zone.return_value = {"landingZone": {"manifest": manifest}}
        with clients(controltower=client):
            assert _approved_regions.read_landing_zone_manifest(REGION) == (
                _approved_regions.LANDING_ZONE_UNREADABLE,
                None,
            )

    def test_a_refused_read_still_falls_back_for_the_regions(self):
        with clients():
            assert _approved_regions.landing_zone_manifest(REGION) is None

    def test_a_manifest_without_governed_regions_is_still_the_control_tower_proposal(self):
        # Before, a missing key read as no landing zone, and billing was proposed instead.
        client = landing_zone()
        client.get_landing_zone.return_value = {"landingZone": {"manifest": {}}}
        with clients(controltower=client, ce=cost_explorer(us_east_1=10)), as_management():
            proposal = propose_approved_regions(REGION)
        assert proposal.source == SOURCE_CONTROL_TOWER.format(home=HOME)
        assert proposal.regions == (HOME,)
        assert proposal.also_in_use == ("us-east-1",)


class TestBilling:
    """Source B: regions with spend outside the security and audit services."""

    def test_the_request_excludes_security_services_over_three_full_months(self):
        client = cost_explorer(us_east_1=10)
        with clients(ce=client), as_management():
            billed_regions(REGION, today=TODAY)
        request = client.get_cost_and_usage.call_args.kwargs
        # The whole request, so a changed or added key fails here: DAILY multiplies the pages, and
        # each page is a paid request. Amortized over usage records, because RI-covered usage is
        # zero unblended, and credits, refunds and Savings Plan negation are negative lines that
        # could cancel a region in use.
        assert request == {
            "TimePeriod": {"Start": "2026-07-01", "End": "2026-10-01"},
            "Granularity": "MONTHLY",
            "Metrics": ["AmortizedCost"],
            "GroupBy": [{"Type": "DIMENSION", "Key": "REGION"}],
            "Filter": {
                "And": [
                    {"Not": {"Dimensions": {"Key": "SERVICE", "Values": list(SECURITY_SERVICES)}}},
                    {"Dimensions": {"Key": "RECORD_TYPE", "Values": list(USAGE_RECORD_TYPES)}},
                ]
            },
        }
        assert "Amazon GuardDuty" in SECURITY_SERVICES
        assert USAGE_RECORD_TYPES == ("Usage", "DiscountedUsage", "SavingsPlanCoveredUsage")

    def test_guardduty_everywhere_leaves_only_the_workload_regions(self):
        # GuardDuty bills in every region it runs in, so without the service filter every enabled
        # region reads as in use. The fake applies the request, so this fails without the filter.
        client = line_items(
            *[
                (region, "Amazon GuardDuty", "Usage", {"AmortizedCost": 4.0})
                for region in ("us-east-1", "eu-west-1", "ap-south-1", "sa-east-1")
            ],
            (
                "us-east-1",
                "Amazon Elastic Compute Cloud - Compute",
                "Usage",
                {"AmortizedCost": 120.5},
            ),
            ("eu-west-1", "Amazon Simple Storage Service", "Usage", {"AmortizedCost": 3.0}),
        )
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("eu-west-1", "us-east-1")

    def test_a_region_whose_usage_a_credit_covers_is_still_in_use(self):
        # The credit is a negative line; summed with the usage, the region would read as unused.
        client = line_items(
            (
                "us-east-1",
                "Amazon Elastic Compute Cloud - Compute",
                "Usage",
                {"AmortizedCost": 40.0},
            ),
            (
                "us-east-1",
                "Amazon Elastic Compute Cloud - Compute",
                "Credit",
                {"AmortizedCost": -40.0},
            ),
        )
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("us-east-1",)

    def test_a_region_on_reserved_instances_is_still_in_use(self):
        # RI-covered usage costs zero unblended and its effective rate amortized.
        client = line_items(
            (
                "eu-west-1",
                "Amazon Elastic Compute Cloud - Compute",
                "DiscountedUsage",
                {"AmortizedCost": 30.0, "UnblendedCost": 0.0},
            ),
        )
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("eu-west-1",)

    def test_non_region_keys_and_credits_are_dropped(self):
        client = cost_explorer_groups(
            {"global": 40, "NoRegion": 5, "us-east-1": -2, "us-west-2": 1}
        )
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("us-west-2",)

    def test_every_page_is_read(self):
        client = MagicMock()
        client.get_cost_and_usage.side_effect = [
            {
                "ResultsByTime": [
                    {
                        "Groups": [
                            {"Keys": ["us-east-1"], "Metrics": {"AmortizedCost": {"Amount": "1"}}}
                        ]
                    }
                ],
                "NextPageToken": "t",
            },
            {
                "ResultsByTime": [
                    {
                        "Groups": [
                            {"Keys": ["eu-west-1"], "Metrics": {"AmortizedCost": {"Amount": "2"}}}
                        ]
                    }
                ]
            },
        ]
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("eu-west-1", "us-east-1")
        assert client.get_cost_and_usage.call_args_list[1].kwargs["NextPageToken"] == "t"

    def test_an_unreadable_amount_is_skipped(self):
        client = cost_explorer(us_east_1=1, eu_west_1=1)
        client.get_cost_and_usage.return_value["ResultsByTime"][0]["Groups"][1]["Metrics"][
            "AmortizedCost"
        ]["Amount"] = "n/a"
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) == ("us-east-1",)

    def test_an_unreadable_organization_means_billing_is_not_read(self):
        client = cost_explorer(us_east_1=10)
        with (
            clients(ce=client),
            patch.multiple(
                MODULE,
                caller_account_id=lambda region: (MGMT, None),
                describe_organization=lambda region="": {"status": "error", "message": "denied"},
            ),
        ):
            assert billed_regions(REGION, today=TODAY) is None
        client.get_cost_and_usage.assert_not_called()

    def test_from_a_member_account_billing_is_not_read(self):
        client = cost_explorer(us_east_1=10)
        with clients(ce=client), as_management(caller=MEMBER):
            assert billed_regions(REGION, today=TODAY) is None
        client.get_cost_and_usage.assert_not_called()

    def test_no_data_yet_is_quiet(self, caplog):
        client = MagicMock()
        client.get_cost_and_usage.side_effect = ClientError(
            {"Error": {"Code": "DataUnavailableException", "Message": "Data is not available."}},
            "GetCostAndUsage",
        )
        with caplog.at_level(logging.INFO), clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) is None
        assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []

    def test_the_window_rolls_over_the_year(self):
        assert billing_window(datetime.date(2027, 1, 20)) == ("2026-10-01", "2027-01-01")
        assert billing_window(datetime.date(2027, 3, 1)) == ("2026-12-01", "2027-03-01")


class TestBillingCache:
    """One Cost Explorer request per account per window, for the life of the process."""

    def test_a_second_read_in_the_same_month_is_served_from_the_cache(self):
        client = cost_explorer(us_east_1=10)
        with clients(ce=client), as_management():
            first = billed_regions(REGION, today=TODAY)
            second = billed_regions(REGION, today=TODAY.replace(day=28))
        assert first == second == ("us-east-1",)
        assert client.get_cost_and_usage.call_count == 1

    def test_a_new_month_reads_again(self):
        client = cost_explorer(us_east_1=10)
        with clients(ce=client), as_management():
            billed_regions(REGION, today=TODAY)
            billed_regions(REGION, today=datetime.date(2026, 11, 2))
        assert client.get_cost_and_usage.call_count == 2

    def test_a_cache_hit_makes_no_organization_read(self):
        org_reads = []

        def describe(region=""):
            """Record an organization read.

            Args:
                region: Unused.

            Returns:
                An organization managed by MGMT.
            """
            org_reads.append(region)
            return {"status": "success", "data": {"master_account_id": MGMT}}

        client = cost_explorer(us_east_1=10)
        with (
            clients(ce=client),
            patch.multiple(
                MODULE,
                caller_account_id=lambda region: (MGMT, None),
                describe_organization=describe,
            ),
        ):
            billed_regions(REGION, today=TODAY)
            forget_management = dict(_approved_regions._management_cache)
            _approved_regions._management_cache.clear()
            billed_regions(REGION, today=TODAY)
        assert forget_management == {MGMT: True}
        assert len(org_reads) == 1
        assert client.get_cost_and_usage.call_count == 1

    def test_a_member_account_is_checked_once_per_process(self):
        org_reads = []

        def describe(region=""):
            """Record an organization read.

            Args:
                region: Unused.

            Returns:
                An organization managed by MGMT.
            """
            org_reads.append(region)
            return {"status": "success", "data": {"master_account_id": MGMT}}

        with (
            clients(ce=cost_explorer(us_east_1=10)),
            patch.multiple(
                MODULE,
                caller_account_id=lambda region: (MEMBER, None),
                describe_organization=describe,
            ),
        ):
            assert billed_regions(REGION, today=TODAY) is None
            assert billed_regions(REGION, today=TODAY) is None
        assert len(org_reads) == 1

    def test_an_unreadable_organization_is_asked_again(self):
        org_reads = []

        def describe(region=""):
            """Fail an organization read.

            Args:
                region: Unused.

            Returns:
                A refusal.
            """
            org_reads.append(region)
            return {"status": "error", "message": "denied"}

        with (
            clients(ce=cost_explorer(us_east_1=10)),
            patch.multiple(
                MODULE,
                caller_account_id=lambda region: (MGMT, None),
                describe_organization=describe,
            ),
        ):
            billed_regions(REGION, today=TODAY)
            billed_regions(REGION, today=TODAY)
        assert len(org_reads) == 2

    def test_a_failure_is_not_cached(self):
        client = MagicMock()
        client.get_cost_and_usage.side_effect = [
            ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "Op"),
            {"ResultsByTime": [{"Groups": []}]},
        ]
        with clients(ce=client), as_management():
            assert billed_regions(REGION, today=TODAY) is None
            assert billed_regions(REGION, today=TODAY) == ()
        assert client.get_cost_and_usage.call_count == 2


class TestCombining:
    """Control Tower first, billing as the fallback and the cross-check."""

    def test_control_tower_alone_is_the_proposal(self):
        proposal = combine((HOME, ("eu-west-1", "us-east-1")), None)
        assert proposal.regions == ("eu-west-1", "us-east-1")
        assert "Control Tower" in proposal.source and HOME in proposal.source
        assert proposal.governed
        assert proposal.also_in_use == ()

    def test_billing_alone_is_the_proposal(self):
        proposal = combine(None, ("us-east-1",))
        assert proposal.regions == ("us-east-1",)
        assert proposal.source == SOURCE_BILLING
        assert not proposal.governed

    def test_billed_regions_outside_the_governed_set_are_also_in_use_not_proposed(self):
        proposal = combine((HOME, ("us-east-1",)), ("ap-south-1", "us-east-1"))
        assert proposal.regions == ("us-east-1",)
        assert proposal.also_in_use == ("ap-south-1",)

    def test_neither_source_answering_proposes_nothing(self):
        assert combine(None, None) == RegionsProposal()
        assert combine(None, ()) == RegionsProposal()

    def test_a_proposal_over_the_cap_says_so(self):
        many = tuple(f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 2))
        proposal = combine((HOME, many), None)
        assert str(MAX_APPROVED_REGIONS + 1) in proposal.over_cap
        assert str(MAX_APPROVED_REGIONS) in proposal.over_cap
        assert combine((HOME, many[:MAX_APPROVED_REGIONS]), None).over_cap == ""


class TestDeadline:
    """Both sources run concurrently under the proposal deadline."""

    def test_a_slow_source_does_not_cost_the_other(self):
        release = threading.Event()

        def stalled(region):
            """Hang until released.

            Args:
                region: Unused.

            Returns:
                A billing answer that must not be waited for.
            """
            release.wait(30)
            return ("ap-south-1",)

        try:
            with (
                as_management(),
                patch("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 0.3),
                patch.multiple(
                    MODULE,
                    governed_regions=lambda region: (HOME, ("us-east-1",)),
                    billed_regions=stalled,
                ),
            ):
                began = time.monotonic()
                proposal = propose_approved_regions(REGION)
                elapsed = time.monotonic() - began
        finally:
            release.set()
        assert proposal.regions == ("us-east-1",)
        assert proposal.also_in_use == ()
        assert elapsed < 0.3 * 3

    def test_run_inside_another_deadline_it_stops_waiting_before_that_one_does(self):
        # Lookups nested in a lookup, as the sources are inside a load's derivation. The inner set
        # starts late, after its caller's own reads.
        release = threading.Event()

        def inner():
            """Wait for a quick answer and a hanging one, after taking time of its own first.

            Returns:
                The inner set's results.
            """
            time.sleep(0.6)
            return within_deadline(
                [("quick", lambda: "answered"), ("hung", lambda: release.wait(30))], "inner"
            )

        try:
            with (
                patch("sra_agent_core.tools._deadline.PROPOSAL_DEADLINE_SECONDS", 1.0),
                patch("sra_agent_core.tools._deadline._HANDOFF_SECONDS", 0.5),
            ):
                began = time.monotonic()
                (outcome,) = within_deadline([("outer", inner)], "outer", grace_seconds=0.5)
                took = time.monotonic() - began
        finally:
            release.set()
        assert outcome == ["answered", None]
        assert took < 1.0 + 0.5 + 0.4

    def test_a_source_that_raises_contributes_nothing(self):
        def boom(region):
            """Fail.

            Args:
                region: Unused.

            Raises:
                RuntimeError: Always.
            """
            raise RuntimeError("bad response")

        with (
            as_management(),
            patch.multiple(
                MODULE, governed_regions=boom, billed_regions=lambda region: ("us-east-1",)
            ),
        ):
            assert propose_approved_regions(REGION).regions == ("us-east-1",)


class TestTheManagementGate:
    """Neither source is called outside the management account, where the role lacks both."""

    def test_from_a_member_account_neither_source_is_called(self):
        controltower, ce = landing_zone("us-east-1"), cost_explorer(us_east_1=10)
        with clients(controltower=controltower, ce=ce), as_management(caller=MEMBER):
            assert propose_approved_regions(REGION) == RegionsProposal()
        controltower.list_landing_zones.assert_not_called()
        ce.get_cost_and_usage.assert_not_called()

    def test_an_unreadable_organization_calls_neither_source(self):
        controltower, ce = landing_zone("us-east-1"), cost_explorer(us_east_1=10)
        with (
            clients(controltower=controltower, ce=ce),
            patch.multiple(
                MODULE,
                caller_account_id=lambda region: (MGMT, None),
                describe_organization=lambda region="": {"status": "error"},
            ),
        ):
            assert propose_approved_regions(REGION) == RegionsProposal()
        controltower.list_landing_zones.assert_not_called()
        ce.get_cost_and_usage.assert_not_called()

    def test_an_unknown_caller_calls_neither_source(self):
        controltower = landing_zone("us-east-1")
        with (
            clients(controltower=controltower),
            patch.multiple(MODULE, caller_account_id=lambda region: ("", {"status": "error"})),
        ):
            assert propose_approved_regions(REGION) == RegionsProposal()
        controltower.list_landing_zones.assert_not_called()

    def test_each_way_of_proposing_nothing_says_why(self):
        # The reason reaches the interview entry's "proposal_unavailable".
        with as_management(caller=MEMBER):
            assert (
                propose_approved_regions(REGION).reason == _approved_regions.NOT_MANAGEMENT_REASON
            )
        with patch.multiple(MODULE, caller_account_id=lambda region: ("", {"status": "error"})):
            assert propose_approved_regions(REGION).reason == _approved_regions.NO_CALLER_REASON
        _approved_regions.forget_billing_cache()
        with (
            as_management(),
            patch.multiple(
                MODULE, governed_regions=lambda region: None, billed_regions=lambda region: ()
            ),
        ):
            assert propose_approved_regions(REGION).reason == _approved_regions.NOTHING_FOUND_REASON
        with (
            as_management(),
            patch.multiple(
                MODULE,
                governed_regions=lambda region: (HOME, (HOME,)),
                billed_regions=lambda region: (),
            ),
        ):
            assert propose_approved_regions(REGION).reason == ""

    def test_from_the_management_account_both_sources_are_read(self):
        controltower = landing_zone("eu-west-1")
        with clients(controltower=controltower, ce=cost_explorer(us_east_1=10)), as_management():
            proposal = propose_approved_regions(REGION)
        assert proposal.regions == ("eu-west-1", HOME)
        assert proposal.also_in_use == ("us-east-1",)
        controltower.list_landing_zones.assert_called_once()


class TestRunsInManagementAccount:
    """The management-account check the log archive proposal reads Control Tower behind."""

    def test_the_management_account_is_recognised(self):
        with as_management():
            assert _approved_regions.runs_in_management_account(REGION) is True

    def test_a_member_account_is_not(self):
        with as_management(caller=MEMBER):
            assert _approved_regions.runs_in_management_account(REGION) is False

    def test_no_organization_is_not(self):
        no_organization = {
            "status": "error",
            "error_type": "not_enabled",
            "message": (
                "organizations.describe_organization [us-east-1]: "
                "[AWSOrganizationsNotInUseException] Your account is not a member of an "
                "organization."
            ),
            "operation": "organizations.describe_organization",
            "code": "AWSOrganizationsNotInUseException",
        }
        with (
            as_management(),
            patch.multiple(MODULE, describe_organization=lambda region="": no_organization),
        ):
            assert _approved_regions.runs_in_management_account(REGION) is False

    def test_the_code_decides_no_organization_not_the_message(self):
        # Another error whose text names the exception says nothing about whether there is an
        # organization, so the account's status is unknown.
        denied = {
            "status": "error",
            "error_type": "access_denied",
            "message": (
                "organizations.describe_organization [us-east-1]: [AccessDeniedException] "
                "not authorized while checking for AWSOrganizationsNotInUseException"
            ),
            "operation": "organizations.describe_organization",
            "code": "AccessDeniedException",
        }
        with (
            as_management(),
            patch.multiple(MODULE, describe_organization=lambda region="": denied),
        ):
            assert _approved_regions.runs_in_management_account(REGION) is None

    def test_a_failed_caller_read_is_unknown(self):
        with patch.multiple(MODULE, caller_account_id=lambda region: ("", {"status": "error"})):
            assert _approved_regions.runs_in_management_account(REGION) is None

    def test_a_failed_caller_read_is_unknown_even_with_an_id(self):
        with (
            as_management(),
            patch.multiple(MODULE, caller_account_id=lambda region: (MGMT, {"status": "error"})),
        ):
            assert _approved_regions.runs_in_management_account(REGION) is None

    def test_an_empty_caller_id_is_unknown_and_reads_nothing(self):
        # An empty id with no error is not what caller_account_id returns, but a stub or proxy can.
        # It must not be looked up as an account.
        describe = MagicMock()
        with patch.multiple(
            MODULE, caller_account_id=lambda region: ("", None), describe_organization=describe
        ):
            assert _approved_regions.runs_in_management_account(REGION) is None
        describe.assert_not_called()

    def test_a_failed_organization_read_is_unknown_and_read_again(self):
        describe = MagicMock(
            side_effect=[
                {
                    "status": "error",
                    "error_type": "throttled",
                    "message": (
                        "organizations.describe_organization [us-east-1]: "
                        "[TooManyRequestsException] Rate exceeded"
                    ),
                },
                {"status": "success", "data": {"master_account_id": MGMT}},
            ]
        )
        with patch.multiple(
            MODULE, caller_account_id=lambda region: (MGMT, None), describe_organization=describe
        ):
            assert _approved_regions.runs_in_management_account(REGION) is None
            assert _approved_regions.runs_in_management_account(REGION) is True
        assert describe.call_count == 2

    def test_a_caller_read_in_progress_does_not_turn_it_away(self, monkeypatch):
        # The regions derivation marks its own caller read as in progress; this runs beside it in
        # the same load, so taking that gate would turn one of the two away.
        monkeypatch.setattr(_approved_regions, "ambient_credential_key", lambda: ("AKIA-SAME", ""))
        _approved_regions._reading_caller.add((REGION, "AKIA-SAME"))
        try:
            with as_management():
                assert _approved_regions.runs_in_management_account(REGION) is True
        finally:
            _approved_regions._reading_caller.discard((REGION, "AKIA-SAME"))


class TestAnUnreachableCaller:
    """With no route to AWS, only the first load waits the deadline."""

    _REFUSED = ("", {"status": "error", "error_type": "unexpected", "message": "no route"})
    _EXPIRED = ("", {"status": "error", "error_type": "access_denied", "message": "ExpiredToken"})

    @pytest.fixture(autouse=True)
    def _credentials(self, monkeypatch):
        """The ambient credential key, which a test changes to stand for refreshed credentials."""
        key = ["AKIA-FIRST"]
        monkeypatch.setattr(_approved_regions, "ambient_credential_key", lambda: (key[0], ""))
        return key

    def test_a_refusal_is_retried_on_the_next_load(self, monkeypatch):
        """An expired token fails at once, so nothing is saved by not asking again."""
        calls = []
        monkeypatch.setattr(
            _approved_regions,
            "caller_account_id",
            lambda region: calls.append(region) or self._EXPIRED,
        )
        propose_approved_regions(REGION)
        propose_approved_regions(REGION)
        assert calls == [REGION, REGION]

    def test_new_credentials_are_tried_within_the_window(self, monkeypatch, _credentials):
        calls = []
        monkeypatch.setattr(
            _approved_regions,
            "caller_account_id",
            lambda region: calls.append(region) or self._REFUSED,
        )
        propose_approved_regions(REGION)
        _credentials[0] = "AKIA-REFRESHED"
        propose_approved_regions(REGION)
        assert calls == [REGION, REGION]

    def test_a_failed_caller_read_is_not_retried_within_the_window(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            _approved_regions,
            "caller_account_id",
            lambda region: calls.append(region) or self._REFUSED,
        )
        assert propose_approved_regions(REGION) == RegionsProposal()
        skipped = propose_approved_regions(REGION)
        assert skipped == RegionsProposal()
        assert skipped.reason == _approved_regions.NO_CALLER_REASON
        assert calls == [REGION]

    def test_it_is_retried_once_the_window_has_passed(self, monkeypatch):
        calls = []
        now = [1000.0]
        monkeypatch.setattr(_approved_regions.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(
            _approved_regions,
            "caller_account_id",
            lambda region: calls.append(region) or self._REFUSED,
        )
        propose_approved_regions(REGION)
        now[0] += _approved_regions._UNREACHABLE_SECONDS
        propose_approved_regions(REGION)
        assert calls == [REGION, REGION]

    def test_an_expired_window_is_dropped_when_another_failure_is_recorded(
        self, monkeypatch, _credentials
    ):
        # The key includes the credentials, so without the sweep every rotation strands an entry.
        now = [1000.0]
        monkeypatch.setattr(_approved_regions.time, "monotonic", lambda: now[0])
        monkeypatch.setattr(_approved_regions, "caller_account_id", lambda region: self._REFUSED)
        propose_approved_regions(REGION)
        _credentials[0] = "AKIA-ROTATED"
        now[0] += _approved_regions._UNREACHABLE_SECONDS
        propose_approved_regions(REGION)
        assert list(_approved_regions._unreachable_until) == [(REGION, "AKIA-ROTATED")]

    def test_another_region_is_still_tried(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            _approved_regions,
            "caller_account_id",
            lambda region: calls.append(region) or self._REFUSED,
        )
        propose_approved_regions(REGION)
        propose_approved_regions("eu-west-1")
        assert calls == [REGION, "eu-west-1"]

    def test_a_read_still_running_is_not_started_again_behind_it(self, monkeypatch):
        import threading

        started, release = threading.Event(), threading.Event()
        calls = []

        def hanging(region):
            calls.append(region)
            started.set()
            release.wait(2)
            return self._REFUSED

        monkeypatch.setattr(_approved_regions, "caller_account_id", hanging)
        first = threading.Thread(target=propose_approved_regions, args=(REGION,), daemon=True)
        first.start()
        assert started.wait(2)
        try:
            skipped = propose_approved_regions(REGION)
            assert skipped == RegionsProposal()
            # The read has not failed, so the customer is not told the account could not be read.
            assert skipped.reason == _approved_regions.CALLER_IN_PROGRESS_REASON
            assert calls == [REGION]
        finally:
            release.set()
            first.join(2)

    def test_new_credentials_are_tried_while_a_read_still_runs(self, monkeypatch, _credentials):
        import threading

        started, release = threading.Event(), threading.Event()
        calls = []

        def hanging(region):
            calls.append(region)
            if len(calls) == 1:
                started.set()
                release.wait(2)
            return self._REFUSED

        monkeypatch.setattr(_approved_regions, "caller_account_id", hanging)
        first = threading.Thread(target=propose_approved_regions, args=(REGION,), daemon=True)
        first.start()
        assert started.wait(2)
        try:
            _credentials[0] = "AKIA-REFRESHED"
            propose_approved_regions(REGION)
            assert calls == [REGION, REGION]
        finally:
            release.set()
            first.join(2)

    def test_a_successful_read_leaves_nothing_behind(self):
        # Control Tower is read on every load, so a success must not stop the next one.
        client = landing_zone("us-east-1")
        with clients(controltower=client), as_management():
            propose_approved_regions(REGION)
            propose_approved_regions(REGION)
        assert client.list_landing_zones.call_count == 2


class TestTheEntryPoint:
    """proposal_for routes approved_regions here and leaves the audit account where it was."""

    def test_approved_regions_is_derived_as_a_list(self):
        with patch(f"{MODULE}.propose_approved_regions", lambda region: combine(None, ("x",))):
            proposal = proposal_for(APPROVED_REGIONS_PATH, REGION)
        assert isinstance(proposal, RegionsProposal)

    def test_the_audit_account_is_still_an_account_proposal(self):
        with patch(
            "sra_agent_core.tools._designated_accounts.propose_audit_account",
            lambda region: AccountProposal(account_id=MGMT, source="GuardDuty"),
        ):
            proposal = proposal_for("organization.security_tooling_account_id", REGION)
        assert isinstance(proposal, AccountProposal)
        assert proposal.account_id == MGMT

    def test_a_derivation_that_raises_proposes_nothing(self):
        def boom(region):
            """Fail.

            Args:
                region: Unused.

            Raises:
                RuntimeError: Always.
            """
            raise RuntimeError("broken")

        with patch(f"{MODULE}.propose_approved_regions", boom):
            assert proposal_for(APPROVED_REGIONS_PATH, REGION) == RegionsProposal()

    def test_a_field_nothing_derives_is_still_none(self):
        assert proposal_for("interview_answers.iac_methodology", REGION) is None


class TestRememberingWhatWasReported:
    """What the last load reported in a project, for the save that answers it."""

    def test_the_derivation_records_nothing(self):
        # It runs on a worker thread that can outlive the load's deadline; the load records what
        # it returned instead.
        proposal = RegionsProposal(regions=("us-east-1",), source="s", governed=True)
        with patch(f"{MODULE}.propose_approved_regions", return_value=proposal):
            assert proposal_for(APPROVED_REGIONS_PATH, REGION, "/projects/a") == proposal
        assert _approved_regions.reported_for("/projects/a") is None

    def test_a_record_is_per_project(self):
        proposal = RegionsProposal(regions=("us-east-1",), source="s", governed=True)
        _approved_regions.remember_reported("/projects/a", proposal)
        assert _approved_regions.reported_for("/projects/a") == proposal
        assert _approved_regions.reported_for("/projects/b") is None

    @pytest.mark.parametrize("shown", [None, RegionsProposal()], ids=["nothing", "no-region"])
    def test_a_load_that_shows_no_region_keeps_the_earlier_record(self, shown):
        earlier = RegionsProposal(regions=("us-east-1",), source="s", governed=True)
        _approved_regions.remember_reported("/projects/a", earlier)
        _approved_regions.remember_reported("/projects/a", shown)
        assert _approved_regions.reported_for("/projects/a") == earlier

    def test_forgetting_one_project_keeps_the_others(self):
        shown = RegionsProposal(regions=("us-east-1",), source="s", governed=True)
        _approved_regions.remember_reported("/projects/a", shown)
        _approved_regions.remember_reported("/projects/b", shown)
        _approved_regions.forget_report("/projects/a")
        _approved_regions.forget_report("/projects/never-loaded")
        assert _approved_regions.reported_for("/projects/a") is None
        assert _approved_regions.reported_for("/projects/b") == shown

    def test_the_review_record_is_json_safe(self):
        proposal = RegionsProposal(
            regions=("us-east-1",), source="s", governed=True, also_in_use=("ap-south-1",)
        )
        record = _approved_regions.review_record(proposal, "2026-10-19T00:00:00+00:00")
        assert record == {
            "regions": ["us-east-1"],
            "governed": True,
            "also_in_use": ["ap-south-1"],
            "reviewed_at": "2026-10-19T00:00:00+00:00",
        }


class TestDrift:
    """An answered approved_regions compared with what AWS reports now."""

    def test_an_addition_is_proposed_with_the_full_list_to_save(self):
        proposal = combine((HOME, ("eu-west-1", "us-east-1", "us-west-2")), None)
        report = region_drift(["us-east-1", "eu-west-1"], proposal)
        assert report["proposed_additions"]["regions"] == ["us-west-2"]
        # The save replaces the list, so the agent is handed the merged list, never the delta.
        assert report["proposed_additions"]["save_as"] == ["us-east-1", "eu-west-1", "us-west-2"]
        assert "Control Tower" in report["proposed_additions"]["source"]
        assert "no_longer_governed" not in report
        assert "save_as_options" not in report
        assert "save_as" in report["guidance"]

    def test_a_region_no_longer_governed_is_proposed_for_removal_separately(self):
        proposal = combine((HOME, ("us-east-1",)), None)
        report = region_drift(["us-east-1", "eu-west-1"], proposal)
        assert report["no_longer_governed"]["regions"] == ["eu-west-1"]
        assert report["no_longer_governed"]["save_as"] == ["us-east-1"]
        assert "proposed_additions" not in report

    def test_confirming_an_addition_and_a_removal_keeps_both_changes(self):
        # Each entry's own save_as is against the stored list alone, so saving both one after
        # the other would undo whichever came first. The combined list is what both confirmed
        # means.
        report = region_drift(
            ["a-east-1", "b-east-1"], combine((HOME, ("a-east-1", "c-east-1")), None)
        )
        assert report["proposed_additions"]["save_as"] == ["a-east-1", "b-east-1", "c-east-1"]
        assert report["no_longer_governed"]["save_as"] == ["a-east-1"]
        assert report["save_as_options"] == {
            "proposed_additions+no_longer_governed": ["a-east-1", "c-east-1"]
        }

    def test_billed_regions_outside_the_governed_set_are_reported_with_billing_as_source(self):
        proposal = combine((HOME, ("us-east-1",)), ("ap-south-1", "us-east-1"))
        report = region_drift(["us-east-1"], proposal)
        assert report["also_in_use"]["regions"] == ["ap-south-1"]
        assert report["also_in_use"]["source"] == SOURCE_BILLING
        assert report["also_in_use"]["save_as"] == ["us-east-1", "ap-south-1"]
        assert "proposed_additions" not in report

    def test_an_also_in_use_region_already_stored_is_not_reported(self):
        proposal = combine((HOME, ("us-east-1",)), ("ap-south-1",))
        report = region_drift(["us-east-1", "ap-south-1"], proposal)
        # Already on record, so nothing to add; Control Tower not governing it is the removal.
        assert "also_in_use" not in report
        assert report["no_longer_governed"]["regions"] == ["ap-south-1"]

    def test_every_combination_of_three_entries_has_its_list(self):
        proposal = combine((HOME, ("a-east-1", "c-east-1")), ("d-east-1",))
        report = region_drift(["a-east-1", "b-east-1"], proposal)
        assert set(report["save_as_options"]) == {
            "proposed_additions+no_longer_governed",
            "proposed_additions+also_in_use",
            "no_longer_governed+also_in_use",
            "proposed_additions+no_longer_governed+also_in_use",
        }
        assert report["save_as_options"]["proposed_additions+no_longer_governed+also_in_use"] == [
            "a-east-1",
            "c-east-1",
            "d-east-1",
        ]
        assert report["save_as_options"]["no_longer_governed+also_in_use"] == [
            "a-east-1",
            "d-east-1",
        ]

    def test_billing_alone_never_proposes_a_removal(self):
        report = region_drift(["us-east-1", "eu-west-1"], combine(None, ("us-east-1",)))
        assert report is None

    def test_no_difference_reports_nothing(self):
        assert region_drift(["us-east-1"], combine((HOME, ("us-east-1",)), None)) is None

    def test_nothing_derived_reports_nothing(self):
        assert region_drift(["us-east-1"], RegionsProposal()) is None

    def test_an_addition_past_the_cap_says_so(self):
        stored = [f"us-west-{n}" for n in range(1, MAX_APPROVED_REGIONS + 1)]
        report = region_drift(stored, combine(None, ("eu-west-1",)))
        assert str(MAX_APPROVED_REGIONS + 1) in report["over_cap"]

    def test_a_declined_addition_is_not_reported_again(self):
        review = {"regions": ["eu-west-1", "us-east-1"], "governed": True, "also_in_use": []}
        proposal = combine((HOME, ("eu-west-1", "us-east-1")), None)
        assert region_drift(["us-east-1"], proposal, review) is None

    def test_a_region_governed_after_the_review_is_reported_alone(self):
        review = {"regions": ["eu-west-1", "us-east-1"], "governed": True, "also_in_use": []}
        proposal = combine((HOME, ("ap-south-1", "eu-west-1", "us-east-1")), None)
        report = region_drift(["us-east-1"], proposal, review)
        assert report["proposed_additions"]["regions"] == ["ap-south-1"]
        assert report["proposed_additions"]["save_as"] == ["us-east-1", "ap-south-1"]

    def test_a_stored_region_ungoverned_at_the_review_is_not_reported_for_removal(self):
        review = {"regions": ["us-east-1"], "governed": True, "also_in_use": []}
        proposal = combine((HOME, ("us-east-1",)), None)
        assert region_drift(["us-east-1", "ap-south-1"], proposal, review) is None

    def test_a_region_that_stops_being_governed_after_the_review_is_reported(self):
        review = {"regions": ["eu-west-1", "us-east-1"], "governed": True, "also_in_use": []}
        proposal = combine((HOME, ("us-east-1",)), None)
        report = region_drift(["us-east-1", "eu-west-1"], proposal, review)
        assert report["no_longer_governed"]["regions"] == ["eu-west-1"]

    def test_a_region_in_use_at_the_review_is_not_reported_again(self):
        review = {"regions": ["us-east-1"], "governed": True, "also_in_use": ["ap-south-1"]}
        proposal = combine((HOME, ("us-east-1",)), ("ap-south-1", "us-east-1"))
        assert region_drift(["us-east-1"], proposal, review) is None

    def test_a_region_in_use_at_the_review_and_governed_now_is_proposed(self):
        review = {"regions": ["us-east-1"], "governed": True, "also_in_use": ["ap-south-1"]}
        proposal = combine((HOME, ("ap-south-1", "us-east-1")), None)
        report = region_drift(["us-east-1"], proposal, review)
        assert report["proposed_additions"]["regions"] == ["ap-south-1"]
        assert "Control Tower" in report["proposed_additions"]["source"]

    def test_a_region_billed_at_a_billing_review_and_governed_now_is_proposed(self):
        # Nothing at the review said which regions were governed.
        review = {"regions": ["ap-south-1", "us-east-1"], "governed": False, "also_in_use": []}
        proposal = combine((HOME, ("ap-south-1", "us-east-1")), None)
        report = region_drift(["us-east-1"], proposal, review)
        assert report["proposed_additions"]["regions"] == ["ap-south-1"]

    def test_a_billed_addition_declined_at_a_billing_review_is_not_reported_again(self):
        review = {"regions": ["ap-south-1", "us-east-1"], "governed": False, "also_in_use": []}
        proposal = combine(None, ("ap-south-1", "us-east-1"))
        assert region_drift(["us-east-1"], proposal, review) is None

    def test_a_billing_report_keeps_a_governed_review_and_adds_its_regions_as_in_use(self):
        previous = {
            "regions": ["eu-west-1", "us-east-1"],
            "governed": True,
            "also_in_use": ["ap-south-1"],
        }
        billing = combine(None, ("sa-east-1", "us-east-1"))
        record = _approved_regions.review_record(billing, "t", previous)
        assert record == {
            "regions": ["eu-west-1", "us-east-1"],
            "governed": True,
            "also_in_use": ["ap-south-1", "sa-east-1"],
            "reviewed_at": "t",
        }

    @pytest.mark.parametrize(
        "previous",
        [None, {"regions": ["eu-west-1"], "governed": False, "also_in_use": []}],
        ids=["no-review", "billing-review"],
    )
    def test_a_billing_report_replaces_anything_but_a_governed_review(self, previous):
        billing = combine(None, ("sa-east-1",))
        record = _approved_regions.review_record(billing, "t", previous)
        assert record["regions"] == ["sa-east-1"] and record["governed"] is False

    def test_a_governed_report_replaces_a_governed_review(self):
        previous = {"regions": ["eu-west-1"], "governed": True, "also_in_use": ["sa-east-1"]}
        governed = combine((HOME, ("us-east-1",)), None)
        record = _approved_regions.review_record(governed, "t", previous)
        assert record["regions"] == ["us-east-1"] and record["also_in_use"] == []

    def test_a_billing_review_still_lets_control_tower_report_a_removal(self):
        # Reviewed against billing, so nothing then said which stored regions were governed.
        review = {"regions": ["us-east-1"], "governed": False, "also_in_use": []}
        proposal = combine((HOME, ("us-east-1",)), None)
        report = region_drift(["us-east-1", "eu-west-1"], proposal, review)
        assert report["no_longer_governed"]["regions"] == ["eu-west-1"]

    @pytest.mark.parametrize(
        "review",
        [
            None,
            "not-a-mapping",
            {"regions": "eu-west-1", "governed": True},
            {"regions": ["eu-west-1"], "governed": "yes"},
            {"regions": ["eu-west-1"], "governed": True, "also_in_use": "ap-south-1"},
        ],
        ids=["absent", "not-a-mapping", "regions-not-a-list", "governed-not-a-bool", "in-use-bad"],
    )
    def test_an_unreadable_review_reports_every_difference(self, review):
        proposal = combine((HOME, ("eu-west-1", "us-east-1")), None)
        report = region_drift(["us-east-1"], proposal, review)
        assert report["proposed_additions"]["regions"] == ["eu-west-1"]

    def test_declining_saves_the_stored_list_so_the_review_is_recorded(self):
        report = region_drift(["us-east-1"], combine((HOME, ("eu-west-1", "us-east-1")), None))
        assert "save the 'stored' list unchanged" in report["guidance"]
        assert "save nothing" not in report["guidance"]

    def test_within_the_cap_says_nothing(self):
        report = region_drift(["us-east-1"], combine(None, ("eu-west-1",)))
        assert "over_cap" not in report
