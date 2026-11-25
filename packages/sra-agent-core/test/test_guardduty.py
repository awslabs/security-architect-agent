# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/guardduty - Amazon GuardDuty @tool functions.

Happy paths for detector enablement/config use moto (@mock_aws) since moto implements
list_detectors / get_detector / list_organization_admin_accounts. @patch is used for the
APIs moto does not implement (describe_organization_configuration,
list_publishing_destinations, describe_publishing_destination) and for error injection.
"""

from unittest.mock import MagicMock, patch

import boto3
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

from sra_agent_core.tools.guardduty import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    check_guardduty_delegated_admin,
    check_guardduty_organization_configuration,
    get_guardduty_detector_configuration,
    get_guardduty_findings,
    get_guardduty_member_detectors,
    get_guardduty_members,
    get_guardduty_publishing_destination,
    get_guardduty_status,
)


def _member(account_id="222222222222", status="Enabled", **extra):
    """Build one raw list_members Members entry.

    Args:
        account_id: The member's account id.
        status: Its RelationshipStatus.
        **extra: Further raw fields, e.g. DetectorId or MasterId.

    Returns:
        The raw entry.
    """
    entry = {"AccountId": account_id, "RelationshipStatus": status}
    entry.update(extra)
    return entry


class TestGetGuardDutyStatus:
    """Tests for get_guardduty_status tool."""

    @mock_aws
    def test_enabled(self):
        """Test a region with a detector reports GuardDuty enabled."""
        client = boto3.client("guardduty", region_name="us-east-1")
        client.create_detector(Enable=True)

        data = assert_configured(get_guardduty_status(region="us-east-1"))

        assert data["detector_count"] == 1
        assert len(data["detector_ids"]) == 1

    @mock_aws
    def test_not_enabled(self):
        """Test a region with no detector reports GuardDuty not enabled (gap)."""
        data = assert_not_configured(get_guardduty_status(region="us-east-1"), "not enabled")

        assert data["detector_count"] == 0
        assert data["detector_ids"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on list_detectors (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "list_detectors", "AccessDeniedException", "ListDetectors"
        )

        assert_error(get_guardduty_status(region="us-east-1"), "access_denied")


class TestGetGuardDutyDetectorConfiguration:
    """Tests for get_guardduty_detector_configuration tool."""

    @mock_aws
    def test_enabled_detector(self):
        """Test an ENABLED detector reports configured with normalized features."""
        client = boto3.client("guardduty", region_name="us-east-1")
        detector_id = client.create_detector(Enable=True)["DetectorId"]

        data = assert_configured(
            get_guardduty_detector_configuration(detector_id=detector_id, region="us-east-1")
        )

        assert data["detector_id"] == detector_id
        assert data["status"] == "ENABLED"
        # features is a normalized flat list of {name, status}, not raw boto3 shapes.
        assert isinstance(data["features"], list)
        assert all({"name", "status"} <= set(f) for f in data["features"])

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_disabled_detector_is_gap(self, mock_boto3_client):
        """Test a detector whose status is not ENABLED reports a gap (patched shape)."""
        mock_client = MagicMock()
        mock_client.get_detector.return_value = {"Status": "DISABLED", "Features": []}
        mock_boto3_client.return_value = mock_client

        data = assert_not_configured(
            get_guardduty_detector_configuration(detector_id="d-1", region="us-east-1"),
            "not enabled",
        )

        assert data["status"] == "DISABLED"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_features_normalized_to_flat_list(self, mock_boto3_client):
        """Test raw boto3 Features ({Name, Status}) normalize to flat {name, status}."""
        mock_client = MagicMock()
        mock_client.get_detector.return_value = {
            "Status": "ENABLED",
            "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            get_guardduty_detector_configuration(detector_id="d-1", region="us-east-1")
        )

        assert data["features"] == [
            {"name": "S3_DATA_EVENTS", "status": "ENABLED", "additional_configuration": []}
        ]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_feature_sub_components_are_preserved(self, mock_boto3_client):
        """A feature's AdditionalConfiguration survives normalization as its own list."""
        mock_client = MagicMock()
        mock_client.get_detector.return_value = {
            "Status": "ENABLED",
            "Features": [
                {
                    "Name": "RUNTIME_MONITORING",
                    "Status": "ENABLED",
                    # Each sub-component is a separate SRA check, so the parent feature's
                    # status cannot stand in for them.
                    "AdditionalConfiguration": [
                        {"Name": "EKS_ADDON_MANAGEMENT", "Status": "ENABLED"},
                        {"Name": "EC2_AGENT_MANAGEMENT", "Status": "DISABLED"},
                    ],
                }
            ],
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            get_guardduty_detector_configuration(detector_id="d-1", region="us-east-1")
        )

        assert data["features"][0]["additional_configuration"] == [
            {"name": "EKS_ADDON_MANAGEMENT", "status": "ENABLED"},
            {"name": "EC2_AGENT_MANAGEMENT", "status": "DISABLED"},
        ]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_absent_timestamps_passthrough(self, mock_boto3_client):
        """Absent CreatedAt/UpdatedAt serialize as null (GuardDuty returns str, not datetime)."""
        mock_client = MagicMock()
        mock_client.get_detector.return_value = {"Status": "ENABLED", "Features": []}
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            get_guardduty_detector_configuration(detector_id="d-1", region="us-east-1")
        )

        assert data["created_at"] is None
        assert data["updated_at"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on get_detector (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "get_detector", "AccessDeniedException", "GetDetector"
        )

        assert_error(
            get_guardduty_detector_configuration(detector_id="d-1", region="us-east-1"),
            "access_denied",
        )

    def test_empty_detector_id_is_validation_error(self):
        """Test a blank detector_id returns a validation error before any AWS call.

        Covers the guard on every tool that takes a detector_id.
        """
        region = "us-east-1"
        assert_error(
            get_guardduty_detector_configuration(detector_id="  ", region=region), "validation"
        )
        assert_error(
            check_guardduty_organization_configuration(detector_id="", region=region), "validation"
        )
        assert_error(
            get_guardduty_publishing_destination(detector_id="  ", region=region), "validation"
        )
        assert_error(get_guardduty_members(detector_id="", region=region), "validation")
        assert_error(
            get_guardduty_member_detectors(
                detector_id="", account_ids="222222222222", region=region
            ),
            "validation",
        )

    def test_empty_region_is_validation_error(self):
        """Test a blank/missing region returns a validation error before any AWS call."""
        assert_error(get_guardduty_status(region=""), "validation")
        assert_error(check_guardduty_delegated_admin(region="  "), "validation")
        assert_error(
            get_guardduty_detector_configuration(detector_id="d-1", region="   "), "validation"
        )
        assert_error(get_guardduty_members(detector_id="d-1", region=" "), "validation")
        assert_error(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region=" "
            ),
            "validation",
        )

    def test_none_params_are_validation_error(self):
        """Test None params (an agent may pass null) return a validation error, not a crash."""
        assert_error(get_guardduty_status(region=None), "validation")
        assert_error(
            get_guardduty_detector_configuration(detector_id=None, region="us-east-1"), "validation"
        )
        assert_error(get_guardduty_members(detector_id=None, region="us-east-1"), "validation")
        assert_error(
            get_guardduty_member_detectors(detector_id="d-1", account_ids=None, region="us-east-1"),
            "validation",
        )


class TestGetGuardDutyMembers:
    """Tests for get_guardduty_members tool (moto's list_members needs real member accounts)."""

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_all_members_enabled(self, mock_paginate_all):
        """Every member Enabled is configured, with the counts the agent keys off."""
        mock_paginate_all.return_value = paginated([_member(), _member(account_id="333333333333")])

        data = assert_configured(get_guardduty_members(detector_id="d-1", region="us-east-1"))

        assert data["member_count"] == 2
        assert data["enabled_count"] == 2

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_a_member_not_enabled_is_a_gap(self, mock_paginate_all):
        """An invited-but-not-enabled member is an account the administrator does not cover."""
        mock_paginate_all.return_value = paginated(
            [_member(), _member(account_id="333333333333", status="Invited")]
        )

        data = assert_not_configured(
            get_guardduty_members(detector_id="d-1", region="us-east-1"), "1 of 2"
        )

        assert data["enabled_count"] == 1

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_no_members_is_a_gap(self, mock_paginate_all):
        """An administrator with no members administers nothing."""
        mock_paginate_all.return_value = paginated([])

        data = assert_not_configured(
            get_guardduty_members(detector_id="d-1", region="us-east-1"), "No GuardDuty member"
        )

        assert data["member_count"] == 0

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_every_member_is_requested_not_only_the_associated_ones(self, mock_paginate_all):
        """OnlyAssociated=false, so an account that resigned still counts against coverage."""
        mock_paginate_all.return_value = paginated([_member()])

        get_guardduty_members(detector_id="d-1", region="us-east-1")

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["DetectorId"] == "d-1"
        assert kwargs["OnlyAssociated"] == "false"

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_max_members_is_clamped_to_the_assessment_ceiling(self, mock_paginate_all):
        """A request above the ceiling is reduced rather than passed through."""
        mock_paginate_all.return_value = paginated([_member()])

        get_guardduty_members(
            detector_id="d-1", region="us-east-1", max_members=MAX_MEMBERS_FOR_ASSESSMENT * 10
        )

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == MAX_MEMBERS_FOR_ASSESSMENT

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_the_administrator_id_falls_back_to_the_pre_rename_field(self, mock_paginate_all):
        """An older member record carries MasterId where a current one carries AdministratorId."""
        mock_paginate_all.return_value = paginated(
            [_member(MasterId="111111111111", DetectorId="d-2")]
        )

        data = assert_configured(get_guardduty_members(detector_id="d-1", region="us-east-1"))

        assert data["members"][0]["administrator_id"] == "111111111111"
        assert data["members"][0]["detector_id"] == "d-2"

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_the_member_email_is_not_carried(self, mock_paginate_all):
        """Email is personal data no check reads, so it does not enter the response."""
        mock_paginate_all.return_value = paginated([_member(Email="security@example.com")])

        data = assert_configured(get_guardduty_members(detector_id="d-1", region="us-east-1"))

        assert "email" not in data["members"][0]

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_truncated_flag_surfaced(self, mock_paginate_all):
        """A capped member list is flagged so a prefix is not read as the whole organization."""
        mock_paginate_all.return_value = paginated([_member()], truncated=True)

        assert_truncated(get_guardduty_members(detector_id="d-1", region="us-east-1"))

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """A caller that is not the delegated administrator gets a structured error."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListMembers"
        )

        assert_error(get_guardduty_members(detector_id="d-1", region="us-east-1"), "access_denied")


class TestGetGuardDutyMemberDetectors:
    """Tests for get_guardduty_member_detectors tool (API unimplemented in moto)."""

    @staticmethod
    def _client(*responses):
        """Build a mock client returning one get_member_detectors response per call.

        Args:
            *responses: The responses, in call order.

        Returns:
            The MagicMock client.
        """
        client = MagicMock()
        client.get_member_detectors.side_effect = list(responses)
        return client

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_member_features_are_normalized_like_a_detectors_own(self, mock_boto3_client):
        """A member's Features list arrives in the same shape get_detector's does."""
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {
                        "AccountId": "222222222222",
                        "Features": [
                            {
                                "Name": "RUNTIME_MONITORING",
                                "Status": "ENABLED",
                                "AdditionalConfiguration": [
                                    {"Name": "EKS_ADDON_MANAGEMENT", "Status": "ENABLED"}
                                ],
                            }
                        ],
                    }
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        assert data["members"] == [
            {
                "account_id": "222222222222",
                "features": [
                    {
                        "name": "RUNTIME_MONITORING",
                        "status": "ENABLED",
                        "additional_configuration": [
                            {"name": "EKS_ADDON_MANAGEMENT", "status": "ENABLED"}
                        ],
                    }
                ],
            }
        ]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_legacy_data_sources_supply_the_three_features_absent_from_the_list(
        self, mock_boto3_client
    ):
        """DNS, flow log and CloudTrail monitoring are reported for a member only there.

        A member's Features list is typed OrgFeature, which has no entry for those three, so a
        reader restricted to it would report SRA-GUARDDUTY-04, -05 and -08 as features AWS never
        mentioned.
        """
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {
                        "AccountId": "222222222222",
                        "DataSources": {
                            "CloudTrail": {"Status": "ENABLED"},
                            "DNSLogs": {"Status": "ENABLED"},
                            "FlowLogs": {"Status": "DISABLED"},
                            "Kubernetes": {"AuditLogs": {"Status": "ENABLED"}},
                            "MalwareProtection": {
                                "ScanEc2InstanceWithFindings": {"EbsVolumes": {"Status": "ENABLED"}}
                            },
                        },
                        "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
                    }
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        states = {f["name"]: f["status"] for f in data["members"][0]["features"]}
        assert states == {
            "S3_DATA_EVENTS": "ENABLED",
            "CLOUD_TRAIL": "ENABLED",
            "DNS_LOGS": "ENABLED",
            "FLOW_LOGS": "DISABLED",
            "EKS_AUDIT_LOGS": "ENABLED",
            "EBS_MALWARE_PROTECTION": "ENABLED",
        }

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_features_list_wins_where_both_report_a_data_source(self, mock_boto3_client):
        """Features is the modern surface, so the deprecated block only fills in what it omits."""
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {
                        "AccountId": "222222222222",
                        "DataSources": {"S3Logs": {"Status": "DISABLED"}},
                        "Features": [{"Name": "S3_DATA_EVENTS", "Status": "ENABLED"}],
                    }
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        assert data["members"][0]["features"] == [
            {"name": "S3_DATA_EVENTS", "status": "ENABLED", "additional_configuration": []}
        ]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_features_list_that_omits_s3_data_events_still_reads_it_from_the_legacy_block(
        self, mock_boto3_client
    ):
        """S3_DATA_EVENTS is in OrgFeature, so this rarely happens, and rarely is not never.

        A member whose Features list does not mention a data source is a member the checks cannot
        read it for, since an unmentioned feature is absent rather than DISABLED. S3Logs is a
        required member of DataSourceConfigurationsResult, so the legacy block can always answer.
        This is what makes the S3_DATA_EVENTS row of _DATA_SOURCE_FEATURES load-bearing rather than
        dead: delete it and this member reports nothing about S3 data events.
        """
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {
                        "AccountId": "222222222222",
                        "DataSources": {"S3Logs": {"Status": "ENABLED"}},
                        "Features": [{"Name": "RUNTIME_MONITORING", "Status": "ENABLED"}],
                    }
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        states = {f["name"]: f["status"] for f in data["members"][0]["features"]}
        assert states == {"RUNTIME_MONITORING": "ENABLED", "S3_DATA_EVENTS": "ENABLED"}

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_data_source_aws_did_not_report_is_absent_rather_than_disabled(
        self, mock_boto3_client
    ):
        """An unmentioned data source is a different observation from a disabled one."""
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {"AccountId": "222222222222", "DataSources": {"DNSLogs": {}}}
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        assert data["members"][0]["features"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_accounts_are_requested_in_batches_of_fifty(self, mock_boto3_client):
        """The API takes 50 ids per call, so a larger request is split rather than failing."""
        client = MagicMock()
        client.get_member_detectors.return_value = {"MemberDataSourceConfigurations": []}
        mock_boto3_client.return_value = client
        account_ids = ",".join(f"{i:012d}" for i in range(1, 76))

        get_guardduty_member_detectors(
            detector_id="d-1", account_ids=account_ids, region="us-east-1"
        )

        batches = [call.kwargs["AccountIds"] for call in client.get_member_detectors.call_args_list]
        assert [len(batch) for batch in batches] == [50, 25]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_repeated_and_blank_account_ids_are_dropped(self, mock_boto3_client):
        """A repeat would be counted twice against the accounts reported on."""
        client = MagicMock()
        client.get_member_detectors.return_value = {
            "MemberDataSourceConfigurations": [{"AccountId": "222222222222"}]
        }
        mock_boto3_client.return_value = client

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1",
                account_ids=" 222222222222 , 222222222222 ,, ",
                region="us-east-1",
            )
        )

        assert data["requested_count"] == 1
        assert client.get_member_detectors.call_args.kwargs["AccountIds"] == ["222222222222"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_account_the_administrator_cannot_report_on_is_a_gap(self, mock_boto3_client):
        """Fewer members read than requested is a coverage gap, not a member with nothing on."""
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [{"AccountId": "222222222222"}],
                "UnprocessedAccounts": [
                    {"AccountId": "333333333333", "Result": "not a member account"}
                ],
            }
        )

        data = assert_not_configured(
            get_guardduty_member_detectors(
                detector_id="d-1",
                account_ids="222222222222,333333333333",
                region="us-east-1",
            ),
            "1 of 2",
        )

        assert data["member_count"] == 1
        assert "333333333333" in data["error_detail"]
        assert [m["account_id"] for m in data["members"]] == ["222222222222"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_one_failing_batch_degrades_the_answer_without_losing_the_other(
        self, mock_boto3_client
    ):
        """A batch that failed is reported in error_detail; the batch that succeeded is kept."""
        client = MagicMock()
        client.get_member_detectors.side_effect = [
            {"MemberDataSourceConfigurations": [{"AccountId": f"{i:012d}"} for i in range(1, 51)]},
            ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "no access"}},
                "GetMemberDetectors",
            ),
        ]
        mock_boto3_client.return_value = client
        account_ids = ",".join(f"{i:012d}" for i in range(1, 61))

        data = assert_not_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids=account_ids, region="us-east-1"
            )
        )

        assert data["member_count"] == 50
        assert data["requested_count"] == 60
        assert "access_denied" in data["error_detail"]
        assert "000000000051-000000000060" in data["error_detail"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_account_nobody_asked_about_does_not_offset_a_dropped_one(self, mock_boto3_client):
        """Counts would balance here; the accounts asked about are what configured is about."""
        mock_boto3_client.return_value = self._client(
            {"MemberDataSourceConfigurations": [{"AccountId": "999999999999"}]}
        )

        data = assert_not_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        assert data["member_count"] == 1
        assert data["requested_count"] == 1
        # The counts balance, so a message derived from len(members) would say "1 of 1" and read as
        # complete beside configured=false. It counts the requested accounts answered, which is 0.
        assert data["message"] == (
            "Read the GuardDuty configuration of 0 of 1 requested member account(s)"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_extra_account_does_not_inflate_the_count_that_was_answered(self, mock_boto3_client):
        """The other direction: everything asked about was read, plus one nobody asked about."""
        mock_boto3_client.return_value = self._client(
            {
                "MemberDataSourceConfigurations": [
                    {"AccountId": "222222222222"},
                    {"AccountId": "999999999999"},
                ]
            }
        )

        data = assert_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            )
        )

        # One account was asked about and answered; member_count still reports both records read,
        # so the unrequested account is visible without being counted as an answer.
        assert data["message"] == (
            "Read the GuardDuty configuration of all 1 requested member account(s)"
        )
        assert data["member_count"] == 2
        assert data["requested_count"] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_every_failing_batch_is_named_not_only_the_first(self, mock_boto3_client):
        """Two batches failing are both reported, so no account silently goes unaccounted for."""
        client = MagicMock()
        denied = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no access"}},
            "GetMemberDetectors",
        )
        client.get_member_detectors.side_effect = [
            denied,
            denied,
            {"MemberDataSourceConfigurations": [{"AccountId": "000000000101"}]},
        ]
        mock_boto3_client.return_value = client
        account_ids = ",".join(f"{i:012d}" for i in range(1, 102))

        data = assert_not_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids=account_ids, region="us-east-1"
            )
        )

        assert data["member_count"] == 1
        assert "000000000001-000000000050" in data["error_detail"]
        assert "000000000051-000000000100" in data["error_detail"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_nothing_read_at_all_propagates_the_aws_error(self, mock_boto3_client):
        """Every batch failing is an error, not an organization whose members enable nothing.

        The distinction the evidence layer turns into a SKIP rather than a wall of false gaps.
        """
        mock_boto3_client.return_value = make_error_method_client(
            "get_member_detectors", "AccessDeniedException", "GetMemberDetectors"
        )

        assert_error(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids="222222222222", region="us-east-1"
            ),
            "access_denied",
        )

    def test_a_blank_account_ids_is_a_validation_error(self):
        """Blank is rejected by the shared guard; the region and detector cases live with it."""
        assert_error(
            get_guardduty_member_detectors(detector_id="d-1", account_ids="", region="us-east-1"),
            "validation",
        )

    def test_account_ids_that_are_all_separators_name_the_parameter(self):
        """A non-blank value holding no id is a validation error saying which parameter."""
        result = get_guardduty_member_detectors(
            detector_id="d-1", account_ids=" , , ", region="us-east-1"
        )

        assert_error(result, "validation")
        assert "account_ids" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_malformed_account_id_is_rejected_before_any_call(self, mock_boto3_client):
        """One bad id would fail its whole batch of fifty, so it is caught as caller input.

        GuardDuty validates AccountIds for the request rather than per account, so passing it
        through would cost the good accounts sharing the batch.
        """
        result = get_guardduty_member_detectors(
            detector_id="d-1",
            account_ids="222222222222,not-an-account,333333333333",
            region="us-east-1",
        )

        assert_error(result, "validation")
        assert "not-an-account" in result["message"]
        mock_boto3_client.assert_not_called()

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_more_accounts_than_the_ceiling_is_rejected_before_any_call(self, mock_boto3_client):
        """Refused rather than shortened, and refused before spending the first of 200+ batches.

        Clamping would decide configured against the shortened list, so the tool would report a
        complete answer to a narrower question than the one it was asked, with the accounts it
        never read absent from members exactly as an unreadable account is.
        """
        too_many = ",".join(f"{n:012d}" for n in range(1, MAX_MEMBERS_FOR_ASSESSMENT + 2))

        result = get_guardduty_member_detectors(
            detector_id="d-1", account_ids=too_many, region="us-east-1"
        )

        assert_error(result, "validation")
        assert str(MAX_MEMBERS_FOR_ASSESSMENT) in result["message"]
        mock_boto3_client.assert_not_called()

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_exactly_the_ceiling_is_read_rather_than_rejected(self, mock_boto3_client):
        """The ceiling is what get_guardduty_members can return, so it has to be a legal request."""
        mock_client = MagicMock()
        mock_client.get_member_detectors.return_value = {
            "MemberDataSourceConfigurations": [],
            "UnprocessedAccounts": [],
        }
        mock_boto3_client.return_value = mock_client
        at_ceiling = ",".join(f"{n:012d}" for n in range(1, MAX_MEMBERS_FOR_ASSESSMENT + 1))

        result = get_guardduty_member_detectors(
            detector_id="d-1", account_ids=at_ceiling, region="us-east-1"
        )

        assert result["status"] == "success"
        assert result["data"]["requested_count"] == MAX_MEMBERS_FOR_ASSESSMENT

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_long_list_of_repeats_is_measured_after_deduplication(self, mock_boto3_client):
        """One account named 20,000 times is one account and one batch, not a request to refuse.

        The ceiling is on the accounts to be read and not on the length of the string, which is
        why it is counted after _requested_accounts deduplicates.
        """
        mock_client = MagicMock()
        mock_client.get_member_detectors.return_value = {
            "MemberDataSourceConfigurations": [],
            "UnprocessedAccounts": [],
        }
        mock_boto3_client.return_value = mock_client
        repeated = ",".join(["222222222222"] * (MAX_MEMBERS_FOR_ASSESSMENT * 2))

        result = get_guardduty_member_detectors(
            detector_id="d-1", account_ids=repeated, region="us-east-1"
        )

        assert result["status"] == "success"
        assert result["data"]["requested_count"] == 1
        assert mock_client.get_member_detectors.call_count == 1


class TestCheckGuardDutyOrganizationConfiguration:
    """Tests for check_guardduty_organization_configuration tool (API unimplemented in moto)."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_auto_enable_configured(self, mock_boto3_client):
        """Test auto-enable ALL reports configured."""
        mock_client = MagicMock()
        mock_client.describe_organization_configuration.return_value = {
            "AutoEnableOrganizationMembers": "ALL",
            "MemberAccountLimitReached": False,
            "Features": [{"Name": "S3_DATA_EVENTS", "AutoEnable": "NONE"}],
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            check_guardduty_organization_configuration(detector_id="d-1", region="us-east-1")
        )

        assert data["auto_enable_organization_members"] == "ALL"
        assert data["member_account_limit_reached"] is False
        # Per-feature auto-enable is surfaced so the agent can spot a feature left off.
        assert data["features"] == [
            {"name": "S3_DATA_EVENTS", "auto_enable": "NONE", "additional_configuration": []}
        ]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_auto_enable_new_is_configured(self, mock_boto3_client):
        """Test auto-enable NEW (new accounts only) is treated as configured, not a gap."""
        mock_client = MagicMock()
        mock_client.describe_organization_configuration.return_value = {
            "AutoEnableOrganizationMembers": "NEW",
            "MemberAccountLimitReached": False,
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            check_guardduty_organization_configuration(detector_id="d-1", region="us-east-1")
        )

        assert data["auto_enable_organization_members"] == "NEW"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_auto_enable_none_is_gap(self, mock_boto3_client):
        """Test auto-enable NONE reports a gap (new accounts not auto-protected)."""
        mock_client = MagicMock()
        mock_client.describe_organization_configuration.return_value = {
            "AutoEnableOrganizationMembers": "NONE",
            "MemberAccountLimitReached": False,
        }
        mock_boto3_client.return_value = mock_client

        data = assert_not_configured(
            check_guardduty_organization_configuration(detector_id="d-1", region="us-east-1"),
            "auto-enable",
        )

        assert data["auto_enable_organization_members"] == "NONE"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on describe_organization_configuration (error path)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_organization_configuration",
            "AccessDeniedException",
            "DescribeOrganizationConfiguration",
        )

        assert_error(
            check_guardduty_organization_configuration(detector_id="d-1", region="us-east-1"),
            "access_denied",
        )


class TestCheckGuardDutyDelegatedAdmin:
    """Tests for check_guardduty_delegated_admin tool.

    moto covers only the empty case; populated/error cases patch paginate_all.
    """

    @mock_aws
    def test_no_delegated_admin(self):
        """Test the empty case reports a gap (moto returns no admin accounts)."""
        data = assert_not_configured(
            check_guardduty_delegated_admin(region="us-east-1"), "No GuardDuty"
        )

        assert data["admin_account_id"] is None
        assert data["admin_count"] == 0
        assert data["admin_accounts"] == []

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_delegated_admin_configured(self, mock_paginate_all):
        """Test a configured delegated admin reports configured with the account id."""
        mock_paginate_all.return_value = paginated(
            [{"AdminAccountId": "111111111111", "AdminStatus": "ENABLED"}]
        )

        data = assert_configured(check_guardduty_delegated_admin(region="us-east-1"))

        assert data["admin_account_id"] == "111111111111"
        assert data["admin_count"] == 1
        assert data["admin_accounts"] == [{"account_id": "111111111111", "status": "ENABLED"}]

    @patch("sra_agent_core.tools.guardduty._checks.paginate_all")
    def test_multiple_delegated_admins_surfaced(self, mock_paginate_all):
        """Test multiple admins are all surfaced so the agent can flag a misconfiguration."""
        mock_paginate_all.return_value = paginated(
            [
                {"AdminAccountId": "111111111111", "AdminStatus": "ENABLED"},
                {"AdminAccountId": "222222222222", "AdminStatus": "ENABLED"},
            ]
        )

        data = assert_configured(check_guardduty_delegated_admin(region="us-east-1"))

        assert data["admin_count"] == 2
        assert {a["account_id"] for a in data["admin_accounts"]} == {
            "111111111111",
            "222222222222",
        }

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on list_organization_admin_accounts (error path)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListOrganizationAdminAccounts"
        )

        assert_error(check_guardduty_delegated_admin(region="us-east-1"), "access_denied")


class TestGetGuardDutyPublishingDestination:
    """Tests for get_guardduty_publishing_destination tool (API unimplemented in moto)."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_destination_configured(self, mock_boto3_client):
        """Test a single PUBLISHING S3 destination reports configured."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {
            "Destinations": [{"DestinationId": "dest-1", "DestinationType": "S3"}]
        }
        mock_client.describe_publishing_destination.return_value = {
            "DestinationId": "dest-1",
            "DestinationType": "S3",
            "Status": "PUBLISHING",
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1")
        )

        assert data["destination_count"] == 1
        assert data["destinations"][0]["destination_type"] == "S3"
        assert data["destinations"][0]["status"] == "PUBLISHING"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_all_destinations_inspected(self, mock_boto3_client):
        """Test every destination is inspected, not just the first (one active, one stopped)."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {
            "Destinations": [
                {"DestinationId": "dest-1", "DestinationType": "S3"},
                {"DestinationId": "dest-2", "DestinationType": "S3"},
            ]
        }
        mock_client.describe_publishing_destination.side_effect = [
            {"DestinationId": "dest-1", "DestinationType": "S3", "Status": "PUBLISHING"},
            {"DestinationId": "dest-2", "DestinationType": "S3", "Status": "STOPPED"},
        ]
        mock_boto3_client.return_value = mock_client

        # configured stays True (at least one is PUBLISHING) but both are visible to the agent.
        data = assert_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1")
        )

        assert data["destination_count"] == 2
        statuses = {d["status"] for d in data["destinations"]}
        assert statuses == {"PUBLISHING", "STOPPED"}

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_all_destinations_stopped_is_gap(self, mock_boto3_client):
        """Test that destinations existing but none PUBLISHING reports a gap."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {
            "Destinations": [{"DestinationId": "dest-1", "DestinationType": "S3"}]
        }
        mock_client.describe_publishing_destination.return_value = {
            "DestinationId": "dest-1",
            "DestinationType": "S3",
            "Status": "STOPPED",
        }
        mock_boto3_client.return_value = mock_client

        data = assert_not_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1"), "is active"
        )

        assert data["destination_count"] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_describe_failure_returns_partial_with_error_detail(self, mock_boto3_client):
        """Test one failed describe doesn't discard the others; partial data + error_detail."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {
            "Destinations": [
                {"DestinationId": "dest-1", "DestinationType": "S3"},
                {"DestinationId": "dest-2", "DestinationType": "S3"},
            ]
        }
        mock_client.describe_publishing_destination.side_effect = [
            {"DestinationId": "dest-1", "DestinationType": "S3", "Status": "PUBLISHING"},
            ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": "No access"}},
                "DescribePublishingDestination",
            ),
        ]
        mock_boto3_client.return_value = mock_client

        # The successful destination is still returned; the failure is surfaced in error_detail.
        data = assert_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1")
        )

        assert data["destination_count"] == 1
        assert data["destinations"][0]["destination_id"] == "dest-1"
        assert "dest-2" in data["error_detail"]
        # The wire value, as every other error the agent reads carries it. safe_call stores the
        # ErrorType member, and formatting that renders "ErrorType.ACCESS_DENIED" instead.
        assert "[access_denied]" in data["error_detail"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_all_describes_fail_reports_undetermined(self, mock_boto3_client):
        """Test that when every describe fails, the message says status is undetermined."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {
            "Destinations": [{"DestinationId": "dest-1", "DestinationType": "S3"}]
        }
        mock_client.describe_publishing_destination.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "No access"}},
            "DescribePublishingDestination",
        )
        mock_boto3_client.return_value = mock_client

        data = assert_not_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1"),
            "Unable to determine",
        )

        assert data["destination_count"] == 0
        assert "dest-1" in data["error_detail"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_destination_is_gap(self, mock_boto3_client):
        """Test no destination reports a gap (findings not exported)."""
        mock_client = MagicMock()
        mock_client.list_publishing_destinations.return_value = {"Destinations": []}
        mock_boto3_client.return_value = mock_client

        assert_not_configured(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1"),
            "No GuardDuty",
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied on list_publishing_destinations (error path)."""
        mock_boto3_client.return_value = make_error_method_client(
            "list_publishing_destinations",
            "AccessDeniedException",
            "ListPublishingDestinations",
        )

        assert_error(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1"),
            "access_denied",
        )


class TestGetGuardDutyFindings:
    """Tests for get_guardduty_findings tool (APIs unimplemented in moto)."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_findings_returned_with_normalized_fields(self, mock_boto3_client):
        """Test active findings are returned with their flattened triage fields."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": ["f-1", "f-2"]}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {"8": 1, "5": 1}}
        }
        mock_client.get_findings.return_value = {
            "Findings": [
                {
                    "Id": "f-1",
                    "Type": "Recon:EC2",
                    "Severity": 8.0,
                    "Title": "t1",
                    "Resource": {"ResourceType": "Instance"},
                    "Service": {"Action": {"ActionType": "NETWORK_CONNECTION"}, "Count": 3},
                    "CreatedAt": "2024-06-01T00:00:00.000Z",
                    "UpdatedAt": "2024-06-02T00:00:00.000Z",
                    "Region": "us-east-1",
                    "AccountId": "111111111111",
                },
                # Present-but-None Service/Resource (common for action-less finding types)
                # must degrade gracefully, not crash.
                {
                    "Id": "f-2",
                    "Type": "Policy:IAMUser",
                    "Severity": 5.0,
                    "Title": "t2",
                    "Resource": None,
                    "Service": {"Action": None},
                },
            ]
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(get_guardduty_findings(detector_id="d-1", region="us-east-1"))

        assert data["finding_count"] == 2
        assert data["total_finding_count"] == 2
        first = data["findings"][0]
        assert first["finding_id"] == "f-1"
        assert first["severity"] == 8.0
        assert first["resource_type"] == "Instance"
        assert first["action_type"] == "NETWORK_CONNECTION"
        assert first["count"] == 3
        assert first["created_at"] == "2024-06-01T00:00:00.000Z"
        assert first["updated_at"] == "2024-06-02T00:00:00.000Z"
        # Present-but-None Resource/Service degrade to empty/zero, not a crash.
        assert data["findings"][1]["resource_type"] == ""
        assert data["findings"][1]["action_type"] == ""
        assert data["findings"][1]["count"] == 0
        # list_findings must receive DetectorId, the API-capped MaxResults, severity-desc sort,
        # and the service.archived=false filter (only current, worst-first findings).
        list_kwargs = mock_client.list_findings.call_args.kwargs
        assert list_kwargs["DetectorId"] == "d-1"
        assert list_kwargs["MaxResults"] == 20
        assert list_kwargs["SortCriteria"] == {"AttributeName": "severity", "OrderBy": "DESC"}
        assert list_kwargs["FindingCriteria"]["Criterion"]["service.archived"]["Eq"] == ["false"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_findings(self, mock_boto3_client):
        """Test the empty case (no active findings) reports a zero count."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": []}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {}}
        }
        mock_boto3_client.return_value = mock_client

        data = assert_configured(get_guardduty_findings(detector_id="d-1", region="us-east-1"))

        assert data["finding_count"] == 0
        assert data["total_finding_count"] == 0
        assert data["findings"] == []
        assert "No active findings" in data["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_max_findings_capped_at_api_limit(self, mock_boto3_client):
        """Test max_findings above the GetFindings 50-ID limit is clamped to 50."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": []}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {}}
        }
        mock_boto3_client.return_value = mock_client

        get_guardduty_findings(detector_id="d-1", region="us-east-1", max_findings=500)

        assert mock_client.list_findings.call_args.kwargs["MaxResults"] == 50

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_max_findings_clamped_to_at_least_one(self, mock_boto3_client):
        """Test max_findings of 0 or negative is clamped up to 1 (an agent may pass either)."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": []}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {}}
        }
        mock_boto3_client.return_value = mock_client

        for bad in (0, -1):
            get_guardduty_findings(detector_id="d-1", region="us-east-1", max_findings=bad)
            assert mock_client.list_findings.call_args.kwargs["MaxResults"] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_truncated_when_total_exceeds_returned(self, mock_boto3_client):
        """truncated=True and total_finding_count when more active findings exist than shown."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": ["f-1"]}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {"5": 10}}
        }
        mock_client.get_findings.return_value = {
            "Findings": [{"Id": "f-1", "Type": "T", "Severity": 5.0, "Title": "t"}]
        }
        mock_boto3_client.return_value = mock_client

        data = assert_truncated(get_guardduty_findings(detector_id="d-1", region="us-east-1"))

        assert data["finding_count"] == 1
        assert data["total_finding_count"] == 10

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_list_error_passes_through(self, mock_boto3_client):
        """Test a list_findings failure surfaces as an error."""
        mock_boto3_client.return_value = make_error_method_client(
            "list_findings", "AccessDeniedException", "ListFindings"
        )

        assert_error(get_guardduty_findings(detector_id="d-1", region="us-east-1"), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_get_findings_error_passes_through(self, mock_boto3_client):
        """Test a get_findings failure (after a successful list) surfaces as an error."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": ["f-1"]}
        mock_client.get_findings_statistics.return_value = {
            "FindingStatistics": {"CountBySeverity": {"5": 1}}
        }
        mock_client.get_findings.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "No access"}}, "GetFindings"
        )
        mock_boto3_client.return_value = mock_client

        assert_error(get_guardduty_findings(detector_id="d-1", region="us-east-1"), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_statistics_error_passes_through(self, mock_boto3_client):
        """Test a get_findings_statistics failure (after a successful list) surfaces as an error."""
        mock_client = MagicMock()
        mock_client.list_findings.return_value = {"FindingIds": ["f-1"]}
        mock_client.get_findings_statistics.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "No access"}},
            "GetFindingsStatistics",
        )
        mock_boto3_client.return_value = mock_client

        assert_error(get_guardduty_findings(detector_id="d-1", region="us-east-1"), "access_denied")

    def test_empty_params_are_validation_error(self):
        """Test blank region or detector_id returns a validation error before any AWS call."""
        assert_error(get_guardduty_findings(detector_id="d-1", region=""), "validation")
        assert_error(get_guardduty_findings(detector_id="  ", region="us-east-1"), "validation")


class TestPartialFailuresAreSanitized:
    """error_detail names the failed operation and AWS code, never the raw AWS message."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_failed_member_batch(self, mock_boto3_client):
        client = MagicMock()
        client.get_member_detectors.side_effect = [
            {"MemberDataSourceConfigurations": [{"AccountId": f"{i:012d}"} for i in range(1, 51)]},
            ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": LEAKED_ARN}},
                "GetMemberDetectors",
            ),
        ]
        mock_boto3_client.return_value = client
        account_ids = ",".join(f"{i:012d}" for i in range(1, 61))

        data = assert_not_configured(
            get_guardduty_member_detectors(
                detector_id="d-1", account_ids=account_ids, region="us-east-1"
            )
        )

        assert data["error_detail"] == (
            "accounts 000000000051-000000000060: [access_denied] "
            + sanitized_grant("guardduty.get_member_detectors", "guardduty:GetMemberDetectors")
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_failed_publishing_destination(self, mock_boto3_client):
        client = make_error_method_client(
            "describe_publishing_destination",
            "AccessDeniedException",
            "DescribePublishingDestination",
            message=LEAKED_ARN,
        )
        client.list_publishing_destinations.return_value = {
            "Destinations": [{"DestinationId": "dest-2", "DestinationType": "S3"}]
        }
        mock_boto3_client.return_value = client

        data = assert_success(
            get_guardduty_publishing_destination(detector_id="d-1", region="us-east-1")
        )

        assert data["error_detail"] == "destination dest-2: [access_denied] " + sanitized_grant(
            "guardduty.describe_publishing_destination", "guardduty:DescribePublishingDestination"
        )
