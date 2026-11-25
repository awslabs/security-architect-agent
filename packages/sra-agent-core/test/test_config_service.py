# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/config_service.py - AWS Config @tool functions.

Happy paths use moto (@mock_aws) so they validate against real Config API shapes.
@patch is reserved for error injection and for the APIs moto 5.x does not implement
(describe_delivery_channel_status, get_compliance_summary_by_config_rule).
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest
from botocore.exceptions import ClientError
from conftest import (
    LEAKED_ARN,
    assert_configured,
    assert_error,
    assert_not_configured,
    assert_success,
    assert_truncated,
    make_error_method_client,
    make_error_paginator_client,
    paginated,
    sanitized_grant,
)
from moto import mock_aws

from sra_agent_core.helpers import error_summary
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools.config_service import (
    check_config_aggregator,
    check_config_aggregator_sources_status,
    check_config_conformance_packs,
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_organization_conformance_packs,
    check_config_organization_rules,
    check_config_recorder_status,
    check_config_rules_compliance,
    check_config_status,
)
from sra_agent_core.tools.config_service._checks import not_configured_response

TEST_ROLE_ARN = "arn:aws:iam::123456789012:role/config-role"

# Org rule/pack ARN prefixes. The tools copy these through to the response without parsing
# them, and no test asserts on the value, so the per-fixture suffix only needs to be unique.
_ORG_RULE_ARN = "arn:aws:config:us-east-1:1:organization-config-rule/"
_ORG_PACK_ARN = "arn:aws:config:us-east-1:1:organization-conformance-pack/"


def _seed_recorder(client, name="sra-config-recorder", all_supported=True):
    """Create a Config recorder in a moto account.

    When all_supported is False, a non-empty resourceTypes list is required by the API.

    Returns:
        The recorder name created.
    """
    recording_group = (
        {"allSupported": True}
        if all_supported
        else {"allSupported": False, "resourceTypes": ["AWS::EC2::Instance"]}
    )
    client.put_configuration_recorder(
        ConfigurationRecorder={
            "name": name,
            "roleARN": TEST_ROLE_ARN,
            "recordingGroup": recording_group,
        }
    )
    return name


def _seed_delivery_channel(client, name="sra-delivery-channel", bucket="config-bucket"):
    """Create a Config delivery channel in a moto account (requires a recorder first).

    Returns:
        The delivery channel name created.
    """
    client.put_delivery_channel(DeliveryChannel={"name": name, "s3BucketName": bucket})
    return name


def _source(source_id="o-abc123", source_type="ORGANIZATION", status="SUCCEEDED", **extra):
    """Build one raw AggregatedSourceStatus entry.

    Args:
        source_id: The account id or organization id the source is.
        source_type: ACCOUNT or ORGANIZATION.
        status: The source's LastUpdateStatus.
        **extra: Further raw fields, e.g. LastErrorCode.

    Returns:
        The raw entry.
    """
    entry = {
        "SourceId": source_id,
        "SourceType": source_type,
        "AwsRegion": "us-east-1",
        "LastUpdateStatus": status,
    }
    entry.update(extra)
    return entry


class TestNotConfiguredResponse:
    """Tests for the shared not_configured_response helper."""

    def test_shape(self):
        """Test the helper builds the standard not-configured response."""
        resp = not_configured_response("us-east-1", "Config recorder")

        assert resp["status"] == "success"
        assert resp["data"]["configured"] is False
        assert resp["data"]["region"] == "us-east-1"
        assert resp["data"]["message"] == "No Config recorder configured in this region"


class TestCheckConfigRecorderStatus:
    """Tests for check_config_recorder_status tool."""

    @mock_aws
    def test_recorder_configured_and_recording(self):
        """Test a configured, actively recording recorder against moto."""
        client = boto3.client("config", region_name="us-east-1")
        _seed_recorder(client)
        # A delivery channel must exist before the recorder can be started.
        _seed_delivery_channel(client)
        client.start_configuration_recorder(ConfigurationRecorderName="sra-config-recorder")

        data = assert_configured(check_config_recorder_status(region="us-east-1"))

        assert data["name"] == "sra-config-recorder"
        assert data["all_supported"] is True
        status = data["recording_status"]
        assert status["available"] is True
        assert status["recording"] is True

    @mock_aws
    def test_the_recording_strategy_is_reported_for_the_recorder(self):
        """Test the fields SRA-CONFIG-10 reads: the recorder's strategy and its type lists."""
        client = boto3.client("config", region_name="us-east-1")
        _seed_recorder(client)

        data = assert_configured(check_config_recorder_status(region="us-east-1"))

        assert data["recording_strategy"] == "ALL_SUPPORTED_RESOURCE_TYPES"
        assert data["excluded_resource_types"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_exclusion_list_is_read_from_the_recording_group(self, mock_boto3_client):
        """Test a recorder whose strategy excludes types, as botocore reports it."""
        client = mock_boto3_client.return_value
        client.describe_configuration_recorders.return_value = {
            "ConfigurationRecorders": [
                {
                    "name": "default",
                    "recordingGroup": {
                        "allSupported": False,
                        "exclusionByResourceTypes": {"resourceTypes": ["AWS::S3::Bucket"]},
                        "recordingStrategy": {"useOnly": "EXCLUSION_BY_RESOURCE_TYPES"},
                    },
                },
            ]
        }
        client.describe_configuration_recorder_status.return_value = {
            "ConfigurationRecordersStatus": []
        }

        data = assert_configured(check_config_recorder_status(region="us-east-1"))

        assert data["recording_strategy"] == "EXCLUSION_BY_RESOURCE_TYPES"
        assert data["excluded_resource_types"] == ["AWS::S3::Bucket"]
        # Called with no arguments, so a service-linked recorder is never asked for.
        client.describe_configuration_recorders.assert_called_once_with()

    @mock_aws
    def test_no_recorder_configured(self):
        """Test graceful handling when no recorder exists."""
        assert_not_configured(check_config_recorder_status(), "No Config recorder")

    @mock_aws
    def test_recorder_exists_but_not_recording(self):
        """Test a recorder that exists but has not been started."""
        client = boto3.client("config", region_name="us-east-1")
        _seed_recorder(client, name="default", all_supported=False)

        data = assert_configured(check_config_recorder_status())

        assert data["all_supported"] is False
        assert data["recording_status"]["available"] is True
        assert data["recording_status"]["recording"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on describe_configuration_recorders (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_configuration_recorders",
            "AccessDeniedException",
            "DescribeConfigurationRecorders",
        )

        assert_error(check_config_recorder_status(), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_status_lookup_failure_scoped_to_subobject(self, mock_boto3_client):
        """Test that a recording-status lookup failure stays scoped to recording_status."""
        mock_client = MagicMock()
        mock_client.describe_configuration_recorders.return_value = {
            "ConfigurationRecorders": [
                {
                    "name": "default",
                    "roleARN": TEST_ROLE_ARN,
                    "recordingGroup": {"allSupported": True},
                }
            ]
        }
        mock_client.describe_configuration_recorder_status.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "No access"}},
            "DescribeConfigurationRecorderStatus",
        )
        mock_boto3_client.return_value = mock_client

        # Overall call still succeeds; the failure is contained in the sub-object.
        data = assert_configured(check_config_recorder_status())

        assert data["recording_status"]["available"] is False
        assert data["recording_status"]["error"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_status_empty_list_marks_unavailable(self, mock_boto3_client):
        """Test recorder present but status list empty marks recording_status unavailable."""
        mock_client = MagicMock()
        mock_client.describe_configuration_recorders.return_value = {
            "ConfigurationRecorders": [
                {"name": "default", "roleARN": TEST_ROLE_ARN, "recordingGroup": {}}
            ]
        }
        mock_client.describe_configuration_recorder_status.return_value = {
            "ConfigurationRecordersStatus": []
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(check_config_recorder_status())

        status = data["recording_status"]
        assert status["available"] is False
        assert status["recording"] is None
        assert status["last_status"] is None
        assert status["error"] == "No recording status reported for the recorder"


class TestCheckConfigDeliveryChannel:
    """Tests for check_config_delivery_channel tool."""

    @mock_aws
    def test_channel_configured(self):
        """Test a configured delivery channel against moto."""
        client = boto3.client("config", region_name="us-east-1")
        _seed_recorder(client)
        _seed_delivery_channel(client, bucket="config-bucket-111")

        data = assert_configured(check_config_delivery_channel(region="us-east-1"))

        assert data["s3_bucket_name"] == "config-bucket-111"

    @mock_aws
    def test_no_channel_configured(self):
        """Test graceful handling when no delivery channel exists."""
        assert_not_configured(check_config_delivery_channel(), "No Config delivery channel")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied error (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_delivery_channels", "AccessDeniedException", "DescribeDeliveryChannels"
        )

        assert_error(check_config_delivery_channel(), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_channel_optional_fields_default(self, mock_boto3_client):
        """Test a channel with only required fields gets empty-string defaults."""
        mock_client = MagicMock()
        mock_client.describe_delivery_channels.return_value = {
            "DeliveryChannels": [{"name": "default", "s3BucketName": "my-bucket"}]
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(check_config_delivery_channel())

        assert data["s3_key_prefix"] == ""
        assert data["s3_kms_key_arn"] == ""
        assert data["sns_topic_arn"] == ""
        assert data["snapshot_delivery_frequency"] == ""


class TestCheckConfigDeliveryStatus:
    """Tests for check_config_delivery_status tool (patched: API unimplemented in moto).

    lastStatus values below use the real mixed-case DeliveryStatus enum
    ('Success', 'Failure', 'Not_Applicable') rather than an uppercased variant.
    The tool passes the value through verbatim, so a mock that uppercases it and
    an assertion that expects uppercase agree with each other while both
    disagreeing with AWS, and the mismatch stays invisible.
    """

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_delivery_healthy(self, mock_boto3_client):
        """Test delivery status when all streams succeed."""
        mock_client = MagicMock()
        mock_client.describe_delivery_channel_status.return_value = {
            "DeliveryChannelsStatus": [
                {
                    "name": "default",
                    "configSnapshotDeliveryInfo": {
                        "lastStatus": "Success",
                        "lastSuccessfulTime": datetime(2024, 6, 1, tzinfo=timezone.utc),
                    },
                    "configHistoryDeliveryInfo": {"lastStatus": "Success"},
                    # A stream with no SNS topic configured reports Not_Applicable
                    # rather than a failure; it is a healthy state.
                    "configStreamDeliveryInfo": {"lastStatus": "Not_Applicable"},
                }
            ]
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(check_config_delivery_status(region="us-east-1"))

        assert data["config_snapshot"]["last_status"] == "Success"
        # Present timestamps serialize as ISO 8601; absent ones as null.
        assert data["config_snapshot"]["last_successful_time"] == "2024-06-01T00:00:00+00:00"
        assert data["config_history"]["last_status"] == "Success"
        assert data["config_history"]["last_successful_time"] is None
        assert data["config_stream"]["last_status"] == "Not_Applicable"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_delivery_failing(self, mock_boto3_client):
        """Test delivery status when a stream reports a failure."""
        mock_client = MagicMock()
        mock_client.describe_delivery_channel_status.return_value = {
            "DeliveryChannelsStatus": [
                {
                    "name": "default",
                    "configSnapshotDeliveryInfo": {
                        "lastStatus": "Failure",
                        "lastErrorCode": "NoSuchBucket",
                        "lastErrorMessage": "The S3 bucket does not exist",
                    },
                    "configHistoryDeliveryInfo": {},
                    "configStreamDeliveryInfo": {},
                }
            ]
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(check_config_delivery_status())

        assert data["config_snapshot"]["last_status"] == "Failure"
        assert data["config_snapshot"]["last_error_code"] == "NoSuchBucket"
        assert data["config_history"]["last_status"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_channel_configured(self, mock_boto3_client):
        """Test graceful handling when no delivery channel exists."""
        mock_client = MagicMock()
        mock_client.describe_delivery_channel_status.return_value = {"DeliveryChannelsStatus": []}
        mock_boto3_client.return_value = mock_client

        assert_not_configured(check_config_delivery_status(), "No Config delivery channel")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied error (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_delivery_channel_status",
            "AccessDeniedException",
            "DescribeDeliveryChannelStatus",
        )

        assert_error(check_config_delivery_status(), "access_denied")


class TestCheckConfigAggregator:
    """Tests for check_config_aggregator tool."""

    @mock_aws
    def test_organization_aggregator(self):
        """Test an organization-scoped aggregator against moto."""
        client = boto3.client("config", region_name="us-east-1")
        client.put_configuration_aggregator(
            ConfigurationAggregatorName="sra-config-aggregator",
            OrganizationAggregationSource={"RoleArn": TEST_ROLE_ARN, "AllAwsRegions": True},
        )

        data = assert_configured(check_config_aggregator(region="us-east-1"))

        assert data["count"] == 1
        agg = data["aggregators"][0]
        assert agg["name"] == "sra-config-aggregator"
        assert agg["scope"] == "organization"
        assert agg["all_aws_regions"] is True
        assert agg["organization_role_arn"] == TEST_ROLE_ARN
        # Timestamps serialize as ISO 8601 (with the 'T' separator), like every other shape.
        assert "T" in agg["creation_time"]

    @mock_aws
    def test_account_level_aggregator(self):
        """Test an account-scoped aggregator (not organization) against moto."""
        client = boto3.client("config", region_name="us-east-1")
        client.put_configuration_aggregator(
            ConfigurationAggregatorName="my-aggregator",
            # AllAwsRegions False requires an explicit AwsRegions list.
            AccountAggregationSources=[
                {
                    "AccountIds": ["222222222222"],
                    "AllAwsRegions": False,
                    "AwsRegions": ["us-east-1"],
                }
            ],
        )

        data = assert_success(check_config_aggregator())

        agg = data["aggregators"][0]
        assert agg["scope"] == "account"
        assert agg["all_aws_regions"] is False
        assert agg["organization_role_arn"] == ""

    @mock_aws
    def test_no_aggregator_configured(self):
        """Test graceful handling when no aggregator exists."""
        assert_not_configured(check_config_aggregator(), "No Config aggregator")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied error (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "DescribeConfigurationAggregators"
        )

        assert_error(check_config_aggregator(), "access_denied")

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_truncated_flag_surfaced(self, mock_paginate_all):
        """Test the truncated flag surfaces when the result set is capped."""
        mock_paginate_all.return_value = {
            "status": "success",
            "data": [
                {
                    "ConfigurationAggregatorName": "agg-0",
                    "OrganizationAggregationSource": {"RoleArn": "arn", "AllAwsRegions": True},
                }
            ],
            "truncated": True,
        }

        assert_truncated(check_config_aggregator())


class TestCheckConfigAggregatorSourcesStatus:
    """Tests for check_config_aggregator_sources_status tool.

    Patched throughout: moto 5.x does not implement
    describe_configuration_aggregator_sources_status.
    """

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_every_source_succeeded(self, mock_paginate_all):
        """Every source reporting SUCCEEDED is configured, with nothing listed as failing."""
        mock_paginate_all.return_value = paginated(
            [_source(), _source(source_id="222222222222", source_type="ACCOUNT")]
        )

        data = assert_configured(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1")
        )

        assert data["source_count"] == 2
        assert data["succeeded_count"] == 2
        assert data["failing_sources"] == []
        assert data["aggregator_name"] == "org-aggregator"

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_the_aggregator_name_is_passed_to_the_api(self, mock_paginate_all):
        """The name reaches the paginator, since the API answers per aggregator."""
        mock_paginate_all.return_value = paginated([_source()])

        check_config_aggregator_sources_status("org-aggregator", region="us-east-1")

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["ConfigurationAggregatorName"] == "org-aggregator"

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_a_failed_source_is_a_gap_naming_the_source(self, mock_paginate_all):
        """A FAILED source reports a gap and is named, so the finding is actionable."""
        mock_paginate_all.return_value = paginated(
            [
                _source(),
                _source(
                    source_id="222222222222",
                    source_type="ACCOUNT",
                    status="FAILED",
                    LastErrorCode="AccessDenied",
                ),
            ]
        )

        data = assert_not_configured(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1"),
            "1 of 2 source(s)",
        )

        assert data["succeeded_count"] == 1
        assert data["failing_sources"] == ["ACCOUNT:222222222222 in us-east-1 (FAILED)"]
        assert data["sources"][1]["last_error_code"] == "AccessDenied"

    @pytest.mark.parametrize(
        "status,rendered",
        [
            ("OUTDATED", "OUTDATED"),
            ("", "no status reported"),
        ],
    )
    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_any_status_other_than_succeeded_is_a_gap(self, mock_paginate_all, status, rendered):
        """OUTDATED is stale data and a missing status is not an assumed success.

        FAILED has its own case above, for the error-code and label assertions; these two are the
        remaining values of the single ``!= SUCCEEDED`` comparison.
        """
        mock_paginate_all.return_value = paginated([_source(status=status)])

        data = assert_not_configured(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1")
        )

        assert data["failing_sources"] == [f"ORGANIZATION:o-abc123 in us-east-1 ({rendered})"]

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_an_aggregator_with_no_sources_is_a_gap(self, mock_paginate_all):
        """An aggregator reporting no sources aggregates nothing, so it is not configured."""
        mock_paginate_all.return_value = paginated([])

        data = assert_not_configured(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1"),
            "reports no sources",
        )

        assert data["source_count"] == 0

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_truncated_flag_surfaced(self, mock_paginate_all):
        """A capped list is flagged, since it cannot show that no source is failing."""
        mock_paginate_all.return_value = paginated([_source()], truncated=True)

        assert_truncated(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1")
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Access denied on the paginated call propagates as a structured error."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "DescribeConfigurationAggregatorSourcesStatus"
        )

        assert_error(
            check_config_aggregator_sources_status("org-aggregator", region="us-east-1"),
            "access_denied",
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_unknown_aggregator_name_surfaces_as_not_found(self, mock_boto3_client):
        """A name no aggregator has is not_found, not an aggregator with no sources.

        Classified rather than left unexpected: a stale aggregator name is a fact about the
        environment the agent can act on, where an unexpected error reads as a bug in this package.
        """
        mock_boto3_client.return_value = make_error_paginator_client(
            "NoSuchConfigurationAggregatorException",
            "DescribeConfigurationAggregatorSourcesStatus",
        )

        assert_error(
            check_config_aggregator_sources_status("nope", region="us-east-1"), "not_found"
        )

    @pytest.mark.parametrize("name", ["", "   ", None])
    def test_a_missing_aggregator_name_is_a_validation_error(self, name):
        """A blank or null name is rejected before any AWS call, naming the parameter."""
        result = check_config_aggregator_sources_status(name, region="us-east-1")

        assert_error(result, "validation")
        assert "aggregator_name" in result["message"]

    @patch.dict("os.environ", {}, clear=True)
    def test_requires_region(self):
        """A blank region with no AWS_REGION is a validation error.

        Asserted here rather than in TestRegionValidation below: this is the one Config tool that
        takes a required argument before its region, so it does not fit that parametrized sweep.
        """
        assert_error(
            check_config_aggregator_sources_status("org-aggregator", region=""), "validation"
        )


class TestCheckConfigRulesCompliance:
    """Tests for check_config_rules_compliance tool."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_rules_with_compliance_summary(self, mock_boto3_client):
        """Test rule list plus compliance summary (compliance API unimplemented in moto)."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {
                "ConfigRules": [
                    {
                        "ConfigRuleName": "s3-bucket-public-read-prohibited",
                        "Source": {"Owner": "AWS"},
                        "ConfigRuleState": "ACTIVE",
                    },
                    {
                        "ConfigRuleName": "custom-rule",
                        "Source": {"Owner": "CUSTOM_LAMBDA"},
                        "ConfigRuleState": "ACTIVE",
                    },
                ]
            }
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_client.get_compliance_summary_by_config_rule.return_value = {
            "ComplianceSummary": {
                "CompliantResourceCount": {"CappedCount": 1, "CapExceeded": False},
                "NonCompliantResourceCount": {"CappedCount": 1, "CapExceeded": False},
            }
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(check_config_rules_compliance(region="us-east-1"))

        assert data["rule_count"] == 2
        assert data["rules"][0]["owner"] == "AWS"
        compliance = data["compliance"]
        assert compliance["available"] is True
        assert compliance["compliant_rule_count"] == 1
        assert compliance["non_compliant_rule_count"] == 1
        assert compliance["cap_exceeded"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_rules_configured(self, mock_boto3_client):
        """Test graceful handling when no rules exist."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"ConfigRules": []}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_client.get_compliance_summary_by_config_rule.return_value = {
            "ComplianceSummary": {
                "CompliantResourceCount": {"CappedCount": 0, "CapExceeded": False},
                "NonCompliantResourceCount": {"CappedCount": 0, "CapExceeded": False},
            }
        }
        mock_boto3_client.return_value = mock_client

        data = assert_not_configured(check_config_rules_compliance(), "No Config rules")

        assert data["rule_count"] == 0

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_compliance_summary_failure_scoped_to_subobject(self, mock_boto3_client):
        """Test a compliance summary failure stays scoped to the compliance sub-object."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"ConfigRules": [{"ConfigRuleName": "r1", "Source": {"Owner": "AWS"}}]}
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_client.get_compliance_summary_by_config_rule.side_effect = ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}},
            "GetComplianceSummaryByConfigRule",
        )
        mock_boto3_client.return_value = mock_client

        data = assert_success(check_config_rules_compliance())

        assert data["rule_count"] == 1
        compliance = data["compliance"]
        assert compliance["available"] is False
        assert compliance["compliant_rule_count"] == 0
        assert compliance["non_compliant_rule_count"] == 0
        assert compliance["cap_exceeded"] is False
        assert compliance["error"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on the rule list call (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "DescribeConfigRules"
        )

        assert_error(check_config_rules_compliance(), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_cap_exceeded_flag(self, mock_boto3_client):
        """Test cap_exceeded is true when either count caps out."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"ConfigRules": [{"ConfigRuleName": "r1", "Source": {"Owner": "AWS"}}]}
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_client.get_compliance_summary_by_config_rule.return_value = {
            "ComplianceSummary": {
                "CompliantResourceCount": {"CappedCount": 25, "CapExceeded": True},
                "NonCompliantResourceCount": {"CappedCount": 0, "CapExceeded": False},
            }
        }
        mock_boto3_client.return_value = mock_client

        data = assert_success(check_config_rules_compliance())

        assert data["compliance"]["cap_exceeded"] is True
        assert data["compliance"]["compliant_rule_count"] == 25

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_truncated_flag_surfaced(self, mock_paginate_all):
        """Test the truncated flag surfaces when the rule list is capped."""
        mock_paginate_all.return_value = {
            "status": "success",
            "data": [{"ConfigRuleName": "r1", "Source": {"Owner": "AWS"}}],
            "truncated": True,
        }

        # The compliance sub-call still goes through safe_call -> boto3; patch it too.
        with patch("sra_agent_core.helpers.client.boto3.client") as mock_boto3_client:
            mock_client = MagicMock()
            mock_client.get_compliance_summary_by_config_rule.return_value = {
                "ComplianceSummary": {
                    "CompliantResourceCount": {"CappedCount": 1, "CapExceeded": False},
                    "NonCompliantResourceCount": {"CappedCount": 0, "CapExceeded": False},
                }
            }
            mock_boto3_client.return_value = mock_client

            result = check_config_rules_compliance()

        assert_truncated(result)


class TestCheckConfigStatus:
    """Tests for the combined check_config_status tool."""

    @mock_aws
    def test_combined_sections_present(self):
        """Test the combined tool returns all three sections from a seeded account."""
        client = boto3.client("config", region_name="us-east-1")
        _seed_recorder(client)

        data = assert_success(check_config_status(region="us-east-1"))

        assert set(data.keys()) == {
            "region",
            "recorder",
            "delivery_channel",
            "delivery_status",
        }
        assert data["recorder"]["configured"] is True

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_combined_section_failure_is_isolated(self, mock_boto3_client):
        """Test that a failure in one section does not break the others."""
        mock_client = MagicMock()
        # Recorder + channel succeed (empty), delivery_status raises.
        mock_client.describe_configuration_recorders.return_value = {"ConfigurationRecorders": []}
        mock_client.describe_delivery_channels.return_value = {"DeliveryChannels": []}
        mock_client.describe_delivery_channel_status.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "No access"}},
            "DescribeDeliveryChannelStatus",
        )
        mock_boto3_client.return_value = mock_client

        data = assert_success(check_config_status())

        assert data["recorder"]["configured"] is False
        assert data["delivery_status"]["error_type"] == "access_denied"


class TestCheckConfigConformancePacks:
    """Tests for check_config_conformance_packs tool.

    moto 5.x does not implement describe_conformance_packs, so paginate_all is patched.
    """

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_packs_configured(self, mock_paginate_all):
        """Test conformance packs are listed and flattened."""
        mock_paginate_all.return_value = paginated(
            [
                {
                    "ConformancePackName": "sra-operational-best-practices",
                    "ConformancePackArn": "arn:aws:config:us-east-1:1:conformance-pack/x",
                    "DeliveryS3Bucket": "my-bucket",
                }
            ]
        )

        data = assert_configured(check_config_conformance_packs(region="us-east-1"))

        assert data["count"] == 1
        assert data["conformance_packs"][0]["name"] == "sra-operational-best-practices"
        assert data["conformance_packs"][0]["delivery_s3_bucket"] == "my-bucket"

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_no_packs_is_gap(self, mock_paginate_all):
        """Test no conformance packs reports configured=false."""
        mock_paginate_all.return_value = paginated([])

        assert_not_configured(
            check_config_conformance_packs(region="us-east-1"), "No Config conformance pack"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied propagates as a structured error."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "DescribeConformancePacks"
        )

        assert_error(check_config_conformance_packs(region="us-east-1"), "access_denied")


class TestCheckConfigOrganizationConformancePacks:
    """Tests for check_config_organization_conformance_packs tool."""

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_org_packs_configured(self, mock_paginate_all):
        """Test organization conformance packs are listed with excluded-account counts."""
        mock_paginate_all.return_value = paginated(
            [
                {
                    "OrganizationConformancePackName": "org-pack",
                    "OrganizationConformancePackArn": _ORG_PACK_ARN + "x",
                    "DeliveryS3Bucket": "org-bucket",
                    "ExcludedAccounts": ["111111111111", "222222222222"],
                }
            ]
        )

        data = assert_configured(check_config_organization_conformance_packs(region="us-east-1"))

        assert data["count"] == 1
        assert data["organization_conformance_packs"][0]["excluded_account_count"] == 2

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_no_org_packs_is_gap(self, mock_paginate_all):
        """Test no organization conformance packs reports configured=false."""
        mock_paginate_all.return_value = paginated([])

        assert_not_configured(
            check_config_organization_conformance_packs(region="us-east-1"),
            "No Config organization conformance pack",
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_org_access_denied_classifies(self, mock_boto3_client):
        """A non-admin caller hits OrganizationAccessDeniedException, classified access_denied.

        Uses the real client path (not a hand-built paginate_all result): Config returns
        OrganizationAccessDeniedException for this API, which must classify as access_denied
        rather than falling through to unexpected.
        """
        mock_boto3_client.return_value = make_error_paginator_client(
            "OrganizationAccessDeniedException", "DescribeOrganizationConformancePacks"
        )

        assert_error(
            check_config_organization_conformance_packs(region="us-east-1"), "access_denied"
        )


class TestCheckConfigOrganizationRules:
    """Tests for check_config_organization_rules tool."""

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_org_rules_configured(self, mock_paginate_all):
        """Test organization rules are listed and the rule type is derived from metadata."""
        mock_paginate_all.return_value = paginated(
            [
                {
                    "OrganizationConfigRuleName": "managed-rule",
                    "OrganizationConfigRuleArn": _ORG_RULE_ARN + "m",
                    "OrganizationManagedRuleMetadata": {"RuleIdentifier": "S3_BUCKET"},
                },
                {
                    "OrganizationConfigRuleName": "policy-rule",
                    "OrganizationConfigRuleArn": _ORG_RULE_ARN + "p",
                    "OrganizationCustomPolicyRuleMetadata": {"PolicyText": "..."},
                    "ExcludedAccounts": ["333333333333"],
                },
                {
                    "OrganizationConfigRuleName": "lambda-rule",
                    "OrganizationConfigRuleArn": _ORG_RULE_ARN + "l",
                    "OrganizationCustomRuleMetadata": {"LambdaFunctionArn": "arn:aws:lambda:..."},
                },
                {
                    "OrganizationConfigRuleName": "unknown-rule",
                    "OrganizationConfigRuleArn": _ORG_RULE_ARN + "u",
                },
            ]
        )

        data = assert_configured(check_config_organization_rules(region="us-east-1"))

        assert data["count"] == 4
        assert data["organization_config_rules"][0]["rule_type"] == "managed"
        assert data["organization_config_rules"][1]["rule_type"] == "custom_policy"
        assert data["organization_config_rules"][1]["excluded_account_count"] == 1
        assert data["organization_config_rules"][2]["rule_type"] == "custom_lambda"
        assert data["organization_config_rules"][3]["rule_type"] == "unknown"

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_empty_metadata_block_still_classifies(self, mock_paginate_all):
        """An empty metadata block (degraded response) classifies by key presence, not value."""
        mock_paginate_all.return_value = paginated(
            [
                {
                    "OrganizationConfigRuleName": "degraded-managed",
                    "OrganizationConfigRuleArn": _ORG_RULE_ARN + "d",
                    "OrganizationManagedRuleMetadata": {},
                }
            ]
        )

        data = assert_configured(check_config_organization_rules(region="us-east-1"))

        assert data["organization_config_rules"][0]["rule_type"] == "managed"

    @patch("sra_agent_core.tools.config_service._checks.paginate_all")
    def test_no_org_rules_is_gap(self, mock_paginate_all):
        """Test no organization rules reports configured=false."""
        mock_paginate_all.return_value = paginated([])

        assert_not_configured(
            check_config_organization_rules(region="us-east-1"), "No Config organization rule"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_org_access_denied_classifies(self, mock_boto3_client):
        """A non-admin caller hits OrganizationAccessDeniedException, classified access_denied.

        Real client path: Config returns OrganizationAccessDeniedException for this API, which
        must classify as access_denied rather than unexpected.
        """
        mock_boto3_client.return_value = make_error_paginator_client(
            "OrganizationAccessDeniedException", "DescribeOrganizationConfigRules"
        )

        assert_error(check_config_organization_rules(region="us-east-1"), "access_denied")


class TestRegionValidation:
    """Every Config tool returns a validation error when no region can be resolved."""

    @pytest.mark.parametrize(
        "tool_fn",
        [
            check_config_recorder_status,
            check_config_delivery_channel,
            check_config_delivery_status,
            check_config_aggregator,
            check_config_rules_compliance,
            check_config_status,
            check_config_conformance_packs,
            check_config_organization_conformance_packs,
            check_config_organization_rules,
        ],
    )
    @patch.dict("os.environ", {}, clear=True)
    def test_requires_region(self, tool_fn):
        """A blank region with no AWS_REGION env var is a validation error."""
        result = tool_fn(region="")
        assert result["status"] == "error"
        assert result["error_type"] == "validation"


class TestPartialFailuresAreSanitized:
    """A sub-object or section that failed names the operation and code, not the AWS message."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_recording_status(self, mock_boto3_client):
        client = make_error_method_client(
            "describe_configuration_recorder_status",
            "AccessDeniedException",
            "DescribeConfigurationRecorderStatus",
            message=LEAKED_ARN,
        )
        client.describe_configuration_recorders.return_value = {
            "ConfigurationRecorders": [
                {"name": "default", "roleARN": TEST_ROLE_ARN, "recordingGroup": {}}
            ]
        }
        mock_boto3_client.return_value = client

        data = assert_success(check_config_recorder_status())

        assert data["recording_status"]["error"] == sanitized_grant(
            "config.describe_configuration_recorder_status",
            "config:DescribeConfigurationRecorderStatus",
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_compliance_summary(self, mock_boto3_client):
        client = make_error_method_client(
            "get_compliance_summary_by_config_rule",
            "AccessDeniedException",
            "GetComplianceSummaryByConfigRule",
            message=LEAKED_ARN,
        )
        client.get_paginator.return_value.paginate.return_value = [{"ConfigRules": []}]
        mock_boto3_client.return_value = client

        data = assert_success(check_config_rules_compliance())

        assert data["compliance"]["error"] == sanitized_grant(
            "config.get_compliance_summary_by_config_rule",
            "config:GetComplianceSummaryByConfigRule",
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_check_config_status_section(self, mock_boto3_client):
        client = make_error_method_client(
            "describe_configuration_recorders",
            "AccessDeniedException",
            "DescribeConfigurationRecorders",
            message=LEAKED_ARN,
        )
        client.describe_delivery_channels.side_effect = ValueError(LEAKED_ARN)
        client.describe_delivery_channel_status.return_value = {"DeliveryChannelsStatus": []}
        mock_boto3_client.return_value = client

        data = assert_success(check_config_status(region="us-east-1"))

        assert data["recorder"] == {
            "error_type": "access_denied",
            "message": sanitized_grant(
                "config.describe_configuration_recorders", "config:DescribeConfigurationRecorders"
            ),
        }
        assert data["delivery_channel"] == {
            "error_type": "unexpected",
            "message": (
                f"config.describe_delivery_channels: {quote_untrusted('ValueError')}: "
                f"{error_summary('unexpected')}"
            ),
        }

    def test_a_check_config_status_section_built_by_the_tool_keeps_its_message(self):
        invalid = {"status": "error", "error_type": "validation", "message": "region is required"}
        with patch(
            "sra_agent_core.tools.config_service._status.check_config_recorder_status",
            return_value=invalid,
        ):
            data = assert_success(check_config_status(region="us-east-1"))

        assert data["recorder"] == {"error_type": "validation", "message": "region is required"}
