# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/cloudtrail - AWS CloudTrail @tool functions.

Happy paths use moto (@mock_aws) for describe_trails / get_trail_status, which moto
implements (create_trail needs a real mocked S3 bucket, so @mock_aws covers both). @patch
is used for the response shapes moto does not model faithfully (KMS/CloudWatch Logs fields,
delivery errors) and for error injection. Shared helpers live in conftest.py.
"""

import json
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError
from conftest import (
    assert_configured,
    assert_error,
    assert_not_configured,
    make_error_method_client,
)
from moto import mock_aws

from sra_agent_core.tools.cloudtrail import (
    check_cloudtrail_logging_status,
    get_cloudtrail_event_selectors,
    get_cloudtrail_insight_selectors,
    get_cloudtrail_status,
    get_cloudtrail_trail_configuration,
)

_REGION = "us-east-1"


def _create_trail(name: str = "sra-trail", *, multi_region: bool = True) -> str:
    """Create a logging trail (with its S3 bucket) under moto.

    Args:
        name: The trail name (also used to derive the bucket name).
        multi_region: Whether the trail is multi-region.

    Returns:
        The created trail's name.
    """
    s3 = boto3.client("s3", region_name=_REGION)
    bucket = f"{name}-bucket"
    s3.create_bucket(Bucket=bucket)
    ct_service = {"Service": "cloudtrail.amazonaws.com"}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AWSCloudTrailWrite",
                "Effect": "Allow",
                "Principal": ct_service,
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/*",
            },
            {
                "Sid": "AWSCloudTrailAclCheck",
                "Effect": "Allow",
                "Principal": ct_service,
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
            },
        ],
    }
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
    ct = boto3.client("cloudtrail", region_name=_REGION)
    ct.create_trail(Name=name, S3BucketName=bucket, IsMultiRegionTrail=multi_region)
    return name


class TestGetCloudTrailStatus:
    """Tests for get_cloudtrail_status tool."""

    @mock_aws
    def test_configured(self):
        """Test a region with a trail reports CloudTrail configured."""
        _create_trail()

        data = assert_configured(get_cloudtrail_status(region=_REGION))

        assert data["trail_count"] == 1
        assert data["trails"][0]["is_multi_region_trail"] is True
        # A plain (non-org) trail counts toward non_organization_trail_count.
        assert data["organization_trail_count"] == 0
        assert data["non_organization_trail_count"] == 1

    @mock_aws
    def test_not_configured(self):
        """Test a region with no trail reports a gap."""
        data = assert_not_configured(get_cloudtrail_status(region=_REGION), "not configured")

        assert data["trail_count"] == 0
        assert data["trails"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_org_and_non_org_trail_counts(self, mock_boto3_client):
        """Test org and non-org trails are counted separately (conflict-detection signal)."""
        client = MagicMock()
        client.describe_trails.return_value = {
            "trailList": [
                {"Name": "org", "TrailARN": "arn:...:trail/org", "IsOrganizationTrail": True},
                {"Name": "local", "TrailARN": "arn:...:trail/local", "IsOrganizationTrail": False},
            ]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_status(region=_REGION))

        assert data["trail_count"] == 2
        assert data["organization_trail_count"] == 1
        assert data["non_organization_trail_count"] == 1

    @mock_aws
    def test_multi_region_trail_detected_from_non_home_region(self):
        """Test a multi-region trail homed elsewhere is still detected as covering this region.

        Uses real shadow-trail behavior: the trail is created in us-east-1 but queried from
        us-west-2, where it appears only as a shadow copy.
        """
        _create_trail("mr-trail", multi_region=True)  # homed in us-east-1

        data = assert_configured(get_cloudtrail_status(region="us-west-2"))

        assert data["trail_count"] == 1
        assert data["trails"][0]["name"] == "mr-trail"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_shadow_copies_deduped_by_arn(self, mock_boto3_client):
        """Test the same trail returned as shadow copies across regions is counted once."""
        client = MagicMock()
        client.describe_trails.return_value = {
            "trailList": [
                {"Name": "mr", "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/mr"},
                {"Name": "mr", "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/mr"},
            ]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_status(region=_REGION))

        assert data["trail_count"] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_trails_with_empty_arn_not_collapsed(self, mock_boto3_client):
        """Test distinct trails missing a TrailARN are not deduped into one via the empty key."""
        client = MagicMock()
        client.describe_trails.return_value = {
            "trailList": [{"Name": "a", "TrailARN": ""}, {"Name": "b", "TrailARN": ""}]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_status(region=_REGION))

        assert data["trail_count"] == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on describe_trails (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_trails", "AccessDeniedException", "DescribeTrails"
        )
        assert_error(get_cloudtrail_status(region=_REGION), "access_denied")


class TestGetCloudTrailTrailConfiguration:
    """Tests for get_cloudtrail_trail_configuration tool."""

    @mock_aws
    def test_found(self):
        """Test an existing trail returns its configuration with the gap-signal fields null."""
        name = _create_trail()

        data = assert_configured(
            get_cloudtrail_trail_configuration(trail_name=name, region=_REGION)
        )

        assert data["name"] == name
        assert data["is_multi_region_trail"] is True
        # A plain trail has no KMS key, CloudWatch Logs integration, or SNS topic — the gaps.
        assert data["kms_key_id"] is None
        assert data["cloudwatch_logs_log_group_arn"] is None
        assert data["cloudwatch_logs_role_arn"] is None
        assert data["sns_topic_arn"] is None

    @mock_aws
    def test_not_found(self):
        """Test a missing trail reports configured=False."""
        assert_not_configured(
            get_cloudtrail_trail_configuration(trail_name="nope", region=_REGION), "not found"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_protections_surface(self, mock_boto3_client):
        """Test KMS, CloudWatch Logs, and SNS fields are surfaced when present."""
        client = MagicMock()
        client.describe_trails.return_value = {
            "trailList": [
                {
                    "Name": "secure",
                    "S3BucketName": "b",
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:1:trail/secure",
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "IsOrganizationTrail": True,
                    "IncludeGlobalServiceEvents": True,
                    "LogFileValidationEnabled": True,
                    "KmsKeyId": "arn:aws:kms:us-east-1:1:key/abc",
                    "CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:1:log-group:ct",
                    "CloudWatchLogsRoleArn": "arn:aws:iam::1:role/ct",
                    "SnsTopicARN": "arn:aws:sns:us-east-1:1:ct-topic",
                }
            ]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(
            get_cloudtrail_trail_configuration(trail_name="secure", region=_REGION)
        )

        assert data["kms_key_id"] == "arn:aws:kms:us-east-1:1:key/abc"
        assert data["cloudwatch_logs_role_arn"] == "arn:aws:iam::1:role/ct"
        assert data["sns_topic_arn"] == "arn:aws:sns:us-east-1:1:ct-topic"
        assert data["log_file_validation_enabled"] is True
        assert data["is_organization_trail"] is True

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on describe_trails is surfaced (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_trails", "AccessDeniedException", "DescribeTrails"
        )
        assert_error(
            get_cloudtrail_trail_configuration(trail_name="t", region=_REGION), "access_denied"
        )


class TestCheckCloudTrailLoggingStatus:
    """Tests for check_cloudtrail_logging_status tool."""

    @mock_aws
    def test_logging(self):
        """Test a started trail reports logging and configured."""
        name = _create_trail()
        boto3.client("cloudtrail", region_name=_REGION).start_logging(Name=name)

        data = assert_configured(check_cloudtrail_logging_status(trail_name=name, region=_REGION))

        assert data["is_logging"] is True

    @mock_aws
    def test_not_logging(self):
        """Test an unstarted trail reports a gap (moto starts trails stopped)."""
        name = _create_trail()

        data = assert_not_configured(
            check_cloudtrail_logging_status(trail_name=name, region=_REGION), "not logging"
        )

        assert data["is_logging"] is False

    @pytest.mark.parametrize(
        "error_field",
        [
            "LatestDeliveryError",
            "LatestCloudWatchLogsDeliveryError",
            "LatestDigestDeliveryError",
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_any_delivery_error_is_gap(self, mock_boto3_client, error_field):
        """Test a logging trail with any of the three delivery errors reports a gap."""
        client = MagicMock()
        client.get_trail_status.return_value = {"IsLogging": True, error_field: "delivery failed"}
        mock_boto3_client.return_value = client

        data = assert_not_configured(
            check_cloudtrail_logging_status(trail_name="t", region=_REGION),
            "recent delivery failed",
        )

        assert data["is_logging"] is True

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_start_stop_logging_times_surfaced(self, mock_boto3_client):
        """Test start/stop logging times are surfaced so the agent can judge gap duration."""
        from datetime import datetime, timezone

        client = MagicMock()
        client.get_trail_status.return_value = {
            "IsLogging": False,
            "StartLoggingTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
            "StopLoggingTime": datetime(2026, 6, 1, tzinfo=timezone.utc),
        }
        mock_boto3_client.return_value = client

        data = assert_not_configured(
            check_cloudtrail_logging_status(trail_name="t", region=_REGION), "not logging"
        )

        assert data["start_logging_time"] == "2026-01-01T00:00:00+00:00"
        assert data["stop_logging_time"] == "2026-06-01T00:00:00+00:00"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on get_trail_status is surfaced (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "get_trail_status", "AccessDeniedException", "GetTrailStatus"
        )
        assert_error(
            check_cloudtrail_logging_status(trail_name="t", region=_REGION), "access_denied"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_trail_not_found_is_not_found(self, mock_boto3_client):
        """Test TrailNotFoundException classifies as not_found, not an opaque error."""
        mock_boto3_client.return_value = make_error_method_client(
            "get_trail_status", "TrailNotFoundException", "GetTrailStatus"
        )
        assert_error(
            check_cloudtrail_logging_status(trail_name="missing", region=_REGION), "not_found"
        )


class TestGetCloudTrailEventSelectors:
    """Tests for get_cloudtrail_event_selectors tool."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_classic_management_and_data_events(self, mock_boto3_client):
        """Test classic selectors surface management read/write scope and data resource types."""
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "EventSelectors": [
                {
                    "ReadWriteType": "All",
                    "IncludeManagementEvents": True,
                    "DataResources": [{"Type": "AWS::S3::Object", "Values": []}],
                    "ExcludeManagementEventSources": ["kms.amazonaws.com"],
                }
            ],
            "AdvancedEventSelectors": [],
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_event_selectors(trail_name="t", region=_REGION))

        assert data["management_events_enabled"] is True
        assert data["management_read_write_type"] == "All"
        assert data["data_event_resource_types"] == ["AWS::S3::Object"]
        assert data["excluded_management_event_sources"] == ["kms.amazonaws.com"]
        assert data["network_activity_events_enabled"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_advanced_management_and_network_activity(self, mock_boto3_client):
        """Test advanced selectors are parsed by eventCategory (management + network activity)."""
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "EventSelectors": [],
            "AdvancedEventSelectors": [
                {
                    "Name": "mgmt",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Management"]},
                        {"Field": "readOnly", "Equals": ["false"]},
                    ],
                },
                {
                    "Name": "net",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["NetworkActivity"]},
                        {"Field": "resources.type", "Equals": ["AWS::EC2::VPCEndpoint"]},
                    ],
                },
            ],
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_event_selectors(trail_name="t", region=_REGION))

        assert data["management_events_enabled"] is True
        assert data["network_activity_events_enabled"] is True
        assert data["advanced_event_selectors_used"] is True
        # Advanced-only management coverage has no single read/write scope.
        assert data["management_read_write_type"] is None
        # A NetworkActivity selector's resources.type must NOT leak into data-event coverage.
        assert data["data_event_resource_types"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_data_only_advanced_selector_is_gap(self, mock_boto3_client):
        """Test a data-only advanced selector is not management, and its resource type is real."""
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "EventSelectors": [],
            "AdvancedEventSelectors": [
                {
                    "Name": "data",
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                    ],
                }
            ],
        }
        mock_boto3_client.return_value = client

        data = assert_not_configured(
            get_cloudtrail_event_selectors(trail_name="t", region=_REGION),
            "does not capture management events",
        )

        assert data["management_events_enabled"] is False
        # Real resource type from the advanced selector, not the generic "Data" marker.
        assert data["data_event_resource_types"] == ["AWS::S3::Object"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_selectors_is_gap(self, mock_boto3_client):
        """Test empty classic and advanced selectors report no management coverage (gap)."""
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "EventSelectors": [],
            "AdvancedEventSelectors": [],
        }
        mock_boto3_client.return_value = client

        data = assert_not_configured(
            get_cloudtrail_event_selectors(trail_name="t", region=_REGION),
            "does not capture management events",
        )

        assert data["management_events_enabled"] is False
        assert data["data_event_resource_types"] == []
        assert data["advanced_event_selectors_used"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on get_event_selectors is surfaced (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "get_event_selectors", "AccessDeniedException", "GetEventSelectors"
        )
        assert_error(
            get_cloudtrail_event_selectors(trail_name="t", region=_REGION), "access_denied"
        )

    @pytest.mark.parametrize(
        "narrowing, expected",
        [
            (
                {"Field": "resources.ARN", "StartsWith": ["arn:aws:bedrock:us-east-1:1:model/one"]},
                ["resources.ARN"],
            ),
            ({"Field": "eventName", "Equals": ["InvokeModel"]}, ["eventName"]),
            ({"Field": "readOnly", "Equals": ["true"]}, ["readOnly"]),
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_narrowed_selector_reports_its_types_as_narrowed(
        self, mock_boto3_client, narrowing, expected
    ):
        # eventCategory and resources.type Equals select every event of a type; anything else
        # selects only some, so the type is captured in part.
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "AdvancedEventSelectors": [
                {
                    "FieldSelectors": [
                        {"Field": "eventCategory", "Equals": ["Data"]},
                        {"Field": "resources.type", "Equals": ["AWS::Bedrock::Model"]},
                        narrowing,
                    ]
                }
            ],
        }
        mock_boto3_client.return_value = client
        data = get_cloudtrail_event_selectors(trail_name="t", region=_REGION)["data"]
        assert data["data_event_resource_types"] == ["AWS::Bedrock::Model"]
        assert data["narrowed_data_event_resource_types"] == {"AWS::Bedrock::Model": expected}

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_type_one_selector_captures_in_full_is_not_narrowed(self, mock_boto3_client):
        whole = [
            {"Field": "eventCategory", "Equals": ["Data"]},
            {"Field": "resources.type", "Equals": ["AWS::Bedrock::Model"]},
        ]
        client = MagicMock()
        client.get_event_selectors.return_value = {
            "AdvancedEventSelectors": [
                {"FieldSelectors": whole + [{"Field": "readOnly", "Equals": ["true"]}]},
                {"FieldSelectors": whole},
            ],
        }
        mock_boto3_client.return_value = client
        data = get_cloudtrail_event_selectors(trail_name="t", region=_REGION)["data"]
        assert data["narrowed_data_event_resource_types"] == {}


class TestGetCloudTrailInsightSelectors:
    """Tests for get_cloudtrail_insight_selectors tool."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_insights_enabled(self, mock_boto3_client):
        """Test a trail with insight selectors reports configured."""
        client = MagicMock()
        client.get_insight_selectors.return_value = {
            "InsightSelectors": [{"InsightType": "ApiCallRateInsight"}]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(get_cloudtrail_insight_selectors(trail_name="t", region=_REGION))

        assert data["insight_type_count"] == 1
        assert data["insight_types"] == ["ApiCallRateInsight"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_insights_not_enabled_exception_is_gap(self, mock_boto3_client):
        """Test InsightNotEnabledException is reported as a gap, not an error."""
        client = MagicMock()
        client.get_insight_selectors.side_effect = ClientError(
            {"Error": {"Code": "InsightNotEnabledException", "Message": "off"}},
            "GetInsightSelectors",
        )
        mock_boto3_client.return_value = client

        data = assert_not_configured(
            get_cloudtrail_insight_selectors(trail_name="t", region=_REGION), "not enabled"
        )

        assert data["insight_type_count"] == 0

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied_still_surfaces(self, mock_boto3_client):
        """Test a non-not-enabled error is surfaced rather than reported as a gap."""
        mock_boto3_client.return_value = make_error_method_client(
            "get_insight_selectors", "AccessDeniedException", "GetInsightSelectors"
        )
        assert_error(
            get_cloudtrail_insight_selectors(trail_name="t", region=_REGION), "access_denied"
        )


class TestRequiredArgumentValidation:
    """Every tool rejects a blank required argument before making any AWS call.

    All five tools share the same require_non_empty preamble, so one parametrized case per
    tool proves each rejects a blank value without repeating the same two assertions inside
    every per-tool class. Matches the form used in test_securityhub.py and
    test_config_service.py.
    """

    # The four tools that take a trail_name; get_cloudtrail_status takes only a region.
    _TRAIL_NAME_TOOLS = [
        check_cloudtrail_logging_status,
        get_cloudtrail_event_selectors,
        get_cloudtrail_insight_selectors,
        get_cloudtrail_trail_configuration,
    ]

    _ALL_TOOLS = _TRAIL_NAME_TOOLS + [get_cloudtrail_status]

    @pytest.mark.parametrize("tool", _TRAIL_NAME_TOOLS, ids=lambda t: t.tool_name)
    def test_blank_trail_name_is_validation_error(self, tool):
        """A blank trail_name is a validation error before any AWS call."""
        assert_error(tool(trail_name="", region=_REGION), "validation")

    @pytest.mark.parametrize("tool", _ALL_TOOLS, ids=lambda t: t.tool_name)
    @patch.dict("os.environ", {}, clear=True)
    def test_blank_region_is_validation_error(self, tool):
        """A blank region with no AWS_REGION fallback is a validation error.

        get_cloudtrail_status has no trail_name parameter, so trail_name is passed only to
        the tools that accept it.
        """
        kwargs = {"trail_name": "t"} if tool in self._TRAIL_NAME_TOOLS else {}
        assert_error(tool(region="", **kwargs), "validation")
