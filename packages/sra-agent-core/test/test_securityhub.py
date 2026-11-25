# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/securityhub - AWS Security Hub @tool functions.

moto does not implement Security Hub (describe_hub, get_enabled_standards,
describe_organization_configuration, list_organization_admin_accounts, and list_members all
404 under @mock_aws), so both happy paths and error paths use @patch over
sra_agent_core.helpers.client.boto3.client with MagicMock clients. Direct-call tools mock
the client method; paginated tools mock the paginator.
"""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from conftest import (
    assert_configured,
    assert_error,
    assert_not_configured,
    assert_truncated,
    make_error_method_client,
    make_error_paginator_client,
)

from sra_agent_core.tools.securityhub import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    SELF_MANAGED_POLICY_ID,
    check_securityhub_status,
    get_securityhub_administrator_account,
    get_securityhub_configuration_policies,
    get_securityhub_configuration_policy,
    get_securityhub_configuration_policy_associations,
    get_securityhub_finding_aggregators,
    get_securityhub_findings_summary,
    get_securityhub_members,
    get_securityhub_org_configuration,
    get_securityhub_product_integrations,
    get_securityhub_standards,
    get_securityhub_v2_status,
)
from sra_agent_core.tools.securityhub._checks import (
    _ACTIVE_FINDINGS_FILTER,
    _DEFAULT_MAX_MEMBERS,
    _FINDINGS_RANK_LIMIT,
    _MAX_ASSOCIATIONS,
    _MAX_FINDINGS_LIMIT,
)

_CLIENT_PATCH = "sra_agent_core.helpers.client.boto3.client"

# ARN prefixes. The tool copies both through without parsing, and no test asserts on either
# value, so the per-fixture suffix only needs to be unique. Kept as the real ARN shapes rather
# than shortened placeholders so the fixtures still resemble a genuine API response.
_SUB_ARN = "arn:aws:securityhub:us-east-1:1:subscription/"
_STD_ARN = "arn:aws:securityhub:::standard/"

# One configuration policy, by the two identifiers an association and a read refer to it by. The
# UUID is what ListConfigurationPolicyAssociations reports; the ARN is the other form
# GetConfigurationPolicy accepts, and neither is parsed by the tools.
_POLICY_ID = "a1b2c3d4-1111-2222-3333-444455556666"
_POLICY_ARN = f"arn:aws:securityhub:us-east-1:1:configuration-policy/{_POLICY_ID}"


def _method_client(method: str, response: dict) -> MagicMock:
    """Build a mock boto3 client whose direct method returns the given response."""
    client = MagicMock()
    getattr(client, method).return_value = response
    return client


def _paginator_client(pages: list) -> MagicMock:
    """Build a mock boto3 client whose paginator yields the given pages."""
    client = MagicMock()
    paginator = MagicMock()
    paginator.paginate.return_value = iter(pages)
    client.get_paginator.return_value = paginator
    return client


def _association(target_id="222222222222", status="SUCCESS", policy_id=_POLICY_ID, **extra):
    """Build one raw ConfigurationPolicyAssociationSummary entry.

    Args:
        target_id: The account, organizational unit or root the policy covers.
        status: The AssociationStatus.
        policy_id: The policy's UUID, or SELF_MANAGED_SECURITY_HUB.
        **extra: Further raw fields, e.g. TargetType.

    Returns:
        The raw entry.
    """
    entry = {
        "ConfigurationPolicyId": policy_id,
        "TargetId": target_id,
        "TargetType": "ACCOUNT",
        "AssociationType": "INHERITED",
        "AssociationStatus": status,
    }
    entry.update(extra)
    return entry


class TestCheckSecurityHubStatus:
    """Tests for check_securityhub_status tool."""

    @patch(_CLIENT_PATCH)
    def test_enabled(self, mock_client):
        """A region with a hub reports Security Hub enabled with its config fields."""
        mock_client.return_value = _method_client(
            "describe_hub",
            {
                "HubArn": "arn:aws:securityhub:us-east-1:111122223333:hub/default",
                "SubscribedAt": "2026-01-01T00:00:00.000Z",
                "AutoEnableControls": True,
                "ControlFindingGenerator": "SECURITY_CONTROL",
            },
        )
        data = assert_configured(check_securityhub_status(region="us-east-1"))
        assert data["auto_enable_controls"] is True
        assert data["control_finding_generator"] == "SECURITY_CONTROL"

    @patch(_CLIENT_PATCH)
    def test_not_enabled_is_gap_not_error(self, mock_client):
        """Hub-off (InvalidAccessException) is reported as configured=false, not an error."""
        mock_client.return_value = make_error_method_client(
            "describe_hub", "InvalidAccessException", "DescribeHub", message="not subscribed"
        )
        data = assert_not_configured(check_securityhub_status(region="us-east-1"), "not enabled")
        assert data["configured"] is False

    @patch(_CLIENT_PATCH)
    def test_access_denied_propagates(self, mock_client):
        """A non-not-enabled error (access denied) propagates as a structured error."""
        client = MagicMock()
        client.describe_hub.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "DescribeHub"
        )
        mock_client.return_value = client
        assert_error(check_securityhub_status(region="us-east-1"), "access_denied")


class TestGetSecurityHubStandards:
    """Tests for get_securityhub_standards tool."""

    @patch(_CLIENT_PATCH)
    def test_standards_enabled(self, mock_client):
        """Enabled standards are returned with ready_count derived from status."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "StandardsSubscriptions": [
                        {
                            "StandardsArn": _STD_ARN + "aws-foundational/v/1.0.0",
                            "StandardsSubscriptionArn": _SUB_ARN + "x",
                            "StandardsStatus": "READY",
                        },
                        {
                            "StandardsArn": _STD_ARN + "cis-aws/v/1.4.0",
                            "StandardsSubscriptionArn": _SUB_ARN + "y",
                            "StandardsStatus": "PENDING",
                            "StandardsStatusReason": {"StatusReasonCode": "INTERNAL_ERROR"},
                        },
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_standards(region="us-east-1"))
        assert data["standard_count"] == 2
        assert data["ready_count"] == 1
        assert data["standards"][1]["status_reason"] == "INTERNAL_ERROR"

    @patch(_CLIENT_PATCH)
    def test_no_standards_is_gap(self, mock_client):
        """No enabled standards reports configured=false."""
        mock_client.return_value = _paginator_client([{"StandardsSubscriptions": []}])
        data = assert_not_configured(get_securityhub_standards(region="us-east-1"), "No security")
        assert data["standard_count"] == 0

    @patch(_CLIENT_PATCH)
    def test_standards_present_but_none_ready_is_gap(self, mock_client):
        """A standard stuck in PENDING (not yet evaluating) is a gap despite existing."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "StandardsSubscriptions": [
                        {
                            "StandardsArn": _STD_ARN + "cis-aws/v/1.4.0",
                            "StandardsSubscriptionArn": _SUB_ARN + "y",
                            "StandardsStatus": "PENDING",
                        }
                    ]
                }
            ]
        )
        data = assert_not_configured(
            get_securityhub_standards(region="us-east-1"), "none are ready"
        )
        assert data["standard_count"] == 1
        assert data["ready_count"] == 0

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """A throttling error on the paginated call propagates."""
        client = MagicMock()
        paginator = MagicMock()
        paginator.paginate.side_effect = ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "slow down"}},
            "GetEnabledStandards",
        )
        client.get_paginator.return_value = paginator
        mock_client.return_value = client
        assert_error(get_securityhub_standards(region="us-east-1"), "throttled")


class TestGetSecurityHubOrgConfiguration:
    """Tests for get_securityhub_org_configuration tool."""

    @patch(_CLIENT_PATCH)
    def test_local_auto_enable_on(self, mock_client):
        """LOCAL config with AutoEnable true reports configured via the AutoEnable path."""
        mock_client.return_value = _method_client(
            "describe_organization_configuration",
            {
                "AutoEnable": True,
                "MemberAccountLimitReached": False,
                "AutoEnableStandards": "DEFAULT",
                "OrganizationConfiguration": {
                    "ConfigurationType": "LOCAL",
                    "Status": "ENABLED",
                },
            },
        )
        data = assert_configured(get_securityhub_org_configuration(region="us-east-1"))
        assert data["auto_enable_standards"] == "DEFAULT"
        assert data["configuration_type"] == "LOCAL"

    @patch(_CLIENT_PATCH)
    def test_central_config_is_configured_despite_auto_enable_false(self, mock_client):
        """CENTRAL config reports configured even though AWS forces AutoEnable=false.

        Under central configuration, accounts are onboarded via configuration policy and
        AWS always returns AutoEnable=false. Keying only off AutoEnable would falsely report
        the SRA-recommended setup as a gap.
        """
        mock_client.return_value = _method_client(
            "describe_organization_configuration",
            {
                "AutoEnable": False,
                "AutoEnableStandards": "NONE",
                "OrganizationConfiguration": {"ConfigurationType": "CENTRAL", "Status": "ENABLED"},
            },
        )
        data = assert_configured(get_securityhub_org_configuration(region="us-east-1"))
        assert data["configuration_type"] == "CENTRAL"
        assert data["auto_enable"] is False

    @patch(_CLIENT_PATCH)
    def test_central_config_not_yet_applied_is_gap(self, mock_client):
        """CENTRAL config with a non-ENABLED status is a gap (accounts not yet onboarded)."""
        mock_client.return_value = _method_client(
            "describe_organization_configuration",
            {
                "AutoEnable": False,
                "AutoEnableStandards": "NONE",
                "OrganizationConfiguration": {"ConfigurationType": "CENTRAL", "Status": "FAILED"},
            },
        )
        assert_not_configured(
            get_securityhub_org_configuration(region="us-east-1"),
            "central configuration is not active",
        )

    @patch(_CLIENT_PATCH)
    def test_local_auto_enable_off_is_gap(self, mock_client):
        """LOCAL config with AutoEnable false reports configured=false (accounts not onboarded)."""
        mock_client.return_value = _method_client(
            "describe_organization_configuration",
            {
                "AutoEnable": False,
                "AutoEnableStandards": "NONE",
                "OrganizationConfiguration": {"ConfigurationType": "LOCAL", "Status": "ENABLED"},
            },
        )
        assert_not_configured(
            get_securityhub_org_configuration(region="us-east-1"), "does not auto-enable"
        )

    @patch(_CLIENT_PATCH)
    def test_member_limit_reached_is_gap(self, mock_client):
        """Member limit reached with auto-enable on is a gap (new accounts can't onboard)."""
        mock_client.return_value = _method_client(
            "describe_organization_configuration",
            {
                "AutoEnable": True,
                "MemberAccountLimitReached": True,
                "OrganizationConfiguration": {"ConfigurationType": "LOCAL", "Status": "ENABLED"},
            },
        )
        assert_not_configured(
            get_securityhub_org_configuration(region="us-east-1"), "member account limit reached"
        )

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """An error on describe_organization_configuration propagates."""
        mock_client.return_value = make_error_method_client(
            "describe_organization_configuration",
            "AccessDeniedException",
            "DescribeOrganizationConfiguration",
        )
        assert_error(get_securityhub_org_configuration(region="us-east-1"), "access_denied")


class TestGetSecurityHubConfigurationPolicyAssociations:
    """Tests for get_securityhub_configuration_policy_associations tool."""

    @patch(_CLIENT_PATCH)
    def test_every_association_applied(self, mock_client):
        """Every association reporting SUCCESS is configured, with the counts."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "ConfigurationPolicyAssociationSummaries": [
                        _association(),
                        _association(target_id="ou-1234", TargetType="ORGANIZATIONAL_UNIT"),
                    ]
                }
            ]
        )

        data = assert_configured(
            get_securityhub_configuration_policy_associations(region="us-east-1")
        )

        assert data["association_count"] == 2
        assert data["succeeded_count"] == 2
        assert data["self_managed_count"] == 0
        assert data["associations"][1]["target_type"] == "ORGANIZATIONAL_UNIT"

    @patch(_CLIENT_PATCH)
    def test_a_failed_association_is_a_gap(self, mock_client):
        """A FAILED association means the intended configuration is not in force on that target."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "ConfigurationPolicyAssociationSummaries": [
                        _association(),
                        _association(
                            target_id="333333333333",
                            status="FAILED",
                            AssociationStatusMessage="policy could not be applied",
                        ),
                    ]
                }
            ]
        )

        data = assert_not_configured(
            get_securityhub_configuration_policy_associations(region="us-east-1"), "1 of 2"
        )

        assert data["succeeded_count"] == 1
        assert (
            data["associations"][1]["association_status_message"] == "policy could not be applied"
        )

    @patch(_CLIENT_PATCH)
    def test_a_pending_association_is_not_yet_in_force(self, mock_client):
        """PENDING is not SUCCESS: the target does not have the policy's configuration yet."""
        mock_client.return_value = _paginator_client(
            [{"ConfigurationPolicyAssociationSummaries": [_association(status="PENDING")]}]
        )

        assert_not_configured(get_securityhub_configuration_policy_associations(region="us-east-1"))

    @patch(_CLIENT_PATCH)
    def test_a_self_managed_target_is_counted_separately(self, mock_client):
        """A self-managed account configures itself, so it is counted rather than judged here."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "ConfigurationPolicyAssociationSummaries": [
                        _association(policy_id=SELF_MANAGED_POLICY_ID)
                    ]
                }
            ]
        )

        data = assert_configured(
            get_securityhub_configuration_policy_associations(region="us-east-1")
        )

        assert data["self_managed_count"] == 1

    @patch(_CLIENT_PATCH)
    def test_no_associations_is_a_gap(self, mock_client):
        """No associations at all means central configuration covers nothing."""
        mock_client.return_value = _paginator_client(
            [{"ConfigurationPolicyAssociationSummaries": []}]
        )

        data = assert_not_configured(
            get_securityhub_configuration_policy_associations(region="us-east-1"),
            "No Security Hub configuration policy associations",
        )

        assert data["association_count"] == 0

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_the_association_cap_is_passed_to_the_paginator(self, mock_paginate_all):
        """Sized for one row per account, organizational unit and root."""
        mock_paginate_all.return_value = {"status": "success", "data": [], "truncated": False}

        get_securityhub_configuration_policy_associations(region="us-east-1")

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == _MAX_ASSOCIATIONS

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_truncated_flag_surfaced(self, mock_paginate_all):
        """A capped list cannot show that every target is associated, so it is flagged."""
        mock_paginate_all.return_value = {
            "status": "success",
            "data": [_association()],
            "truncated": True,
        }

        assert_truncated(get_securityhub_configuration_policy_associations(region="us-east-1"))

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """A caller outside the delegated administrator gets a structured error."""
        mock_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListConfigurationPolicyAssociations"
        )

        assert_error(
            get_securityhub_configuration_policy_associations(region="us-east-1"), "access_denied"
        )

    @patch(_CLIENT_PATCH)
    def test_an_organization_not_using_central_configuration_surfaces_the_service_error(
        self, mock_client
    ):
        """Security Hub refuses the call under local configuration, which is not "none exist"."""
        mock_client.return_value = make_error_paginator_client(
            "InvalidAccessException", "ListConfigurationPolicyAssociations"
        )

        assert_error(
            get_securityhub_configuration_policy_associations(region="us-east-1"), "not_enabled"
        )


class TestGetSecurityHubConfigurationPolicy:
    """Tests for get_securityhub_configuration_policy tool."""

    @staticmethod
    def _policy(service_enabled=True, standards=("standards/aws-foundational-security",), **extra):
        """Build a raw get_configuration_policy response.

        Args:
            service_enabled: Whether the policy enables Security Hub.
            standards: The standard identifiers it enables.
            **extra: Further SecurityHub policy fields, e.g. SecurityControlsConfiguration.

        Returns:
            The raw response.
        """
        security_hub = {
            "ServiceEnabled": service_enabled,
            "EnabledStandardIdentifiers": list(standards),
        }
        security_hub.update(extra)
        return {
            "Id": _POLICY_ID,
            "Arn": _POLICY_ARN,
            "Name": "sra-baseline",
            "ConfigurationPolicy": {"SecurityHub": security_hub},
        }

    @patch(_CLIENT_PATCH)
    def test_a_policy_enabling_standards_is_configured(self, mock_client):
        """Security Hub on with at least one standard is what the covered accounts have."""
        mock_client.return_value = _method_client(
            "get_configuration_policy", self._policy(standards=("s1", "s2"))
        )

        data = assert_configured(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region="us-east-1")
        )

        assert data["standard_count"] == 2
        assert data["enabled_standard_identifiers"] == ("s1", "s2")
        assert data["policy_id"] == _POLICY_ID
        assert data["name"] == "sra-baseline"

    @patch(_CLIENT_PATCH)
    def test_a_policy_that_disables_the_service_is_a_gap(self, mock_client):
        """Every account the policy covers has Security Hub off."""
        mock_client.return_value = _method_client(
            "get_configuration_policy", self._policy(service_enabled=False, standards=())
        )

        assert_not_configured(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region="us-east-1"),
            "leaves Security Hub disabled",
        )

    @patch(_CLIENT_PATCH)
    def test_a_policy_enabling_no_standard_is_a_gap(self, mock_client):
        """Security Hub on with no standard evaluates nothing, the gap SECURITYHUB-01 reports."""
        mock_client.return_value = _method_client(
            "get_configuration_policy", self._policy(standards=())
        )

        assert_not_configured(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region="us-east-1"),
            "no standards",
        )

    @patch(_CLIENT_PATCH)
    def test_the_control_configuration_is_carried(self, mock_client):
        """Which controls a policy turns on or off is part of what the covered accounts have."""
        mock_client.return_value = _method_client(
            "get_configuration_policy",
            self._policy(
                SecurityControlsConfiguration={
                    "EnabledSecurityControlIdentifiers": ["IAM.1"],
                    "DisabledSecurityControlIdentifiers": ["S3.1", "S3.2"],
                }
            ),
        )

        data = assert_configured(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region="us-east-1")
        )

        assert data["enabled_control_identifiers"] == ("IAM.1",)
        assert data["disabled_control_identifiers"] == ("S3.1", "S3.2")

    @patch(_CLIENT_PATCH)
    def test_a_policy_naming_no_controls_carries_empty_lists(self, mock_client):
        """No control configuration means every control of the standards, not a missing field."""
        mock_client.return_value = _method_client("get_configuration_policy", self._policy())

        data = assert_configured(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region="us-east-1")
        )

        assert data["enabled_control_identifiers"] == ()
        assert data["disabled_control_identifiers"] == ()

    @patch(_CLIENT_PATCH)
    def test_an_unknown_policy_surfaces_as_an_error(self, mock_client):
        """A policy id that does not resolve is an error, not a policy enabling nothing."""
        mock_client.return_value = make_error_method_client(
            "get_configuration_policy", "ResourceNotFoundException", "GetConfigurationPolicy"
        )

        assert_error(
            get_securityhub_configuration_policy(policy_id="nope", region="us-east-1"), "not_found"
        )

    @patch(_CLIENT_PATCH)
    def test_the_self_managed_id_is_refused_rather_than_sent_to_aws(self, mock_client):
        """It names an account that configures itself, so there is no policy to read.

        Refused here because the call would fail on a malformed identifier, and a caller would read
        that as the policy being unreadable rather than as there being none.
        """
        result = get_securityhub_configuration_policy(
            policy_id=SELF_MANAGED_POLICY_ID, region="us-east-1"
        )

        assert_error(result, "validation")
        assert "get_securityhub_standards" in result["message"]
        mock_client.assert_not_called()

    @pytest.mark.parametrize("policy_id", ["", "   ", None])
    def test_a_missing_policy_id_is_a_validation_error(self, policy_id):
        """A blank or null id is rejected before any AWS call, naming the parameter."""
        result = get_securityhub_configuration_policy(policy_id=policy_id, region="us-east-1")

        assert_error(result, "validation")
        assert "policy_id" in result["message"]


class TestGetSecurityHubAdministratorAccount:
    """Tests for get_securityhub_administrator_account tool."""

    @patch(_CLIENT_PATCH)
    def test_admin_configured(self, mock_client):
        """A delegated admin reports configured with the admin account id."""
        mock_client.return_value = _paginator_client(
            [{"AdminAccounts": [{"AccountId": "444455556666", "Status": "ENABLED"}]}]
        )
        data = assert_configured(get_securityhub_administrator_account(region="us-east-1"))
        assert data["admin_account_id"] == "444455556666"
        assert data["admin_count"] == 1

    @patch(_CLIENT_PATCH)
    def test_no_admin_is_gap(self, mock_client):
        """No delegated admin reports configured=false."""
        mock_client.return_value = _paginator_client([{"AdminAccounts": []}])
        data = assert_not_configured(
            get_securityhub_administrator_account(region="us-east-1"), "No Security Hub delegated"
        )
        assert data["admin_account_id"] is None

    @patch(_CLIENT_PATCH)
    def test_multiple_admins_listed_in_message(self, mock_client):
        """More than one delegated admin lists all ids in the message, not just the first."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "AdminAccounts": [
                        {"AccountId": "111122223333", "Status": "ENABLED"},
                        {"AccountId": "444455556666", "Status": "ENABLED"},
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_administrator_account(region="us-east-1"))
        assert data["admin_count"] == 2
        assert "2 delegated admins" in data["message"]
        assert "111122223333" in data["message"] and "444455556666" in data["message"]

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """An error on the paginated list_organization_admin_accounts call propagates."""
        mock_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListOrganizationAdminAccounts"
        )
        assert_error(get_securityhub_administrator_account(region="us-east-1"), "access_denied")


class TestGetSecurityHubProductIntegrations:
    """Tests for get_securityhub_product_integrations tool."""

    _PREFIX = "arn:aws:securityhub:us-east-1:111122223333:product-subscription/"
    _GUARDDUTY = _PREFIX + "amazon/guardduty"
    _DNS = _PREFIX + "amazon/route-53-resolver-dns"

    @patch(_CLIENT_PATCH)
    def test_enabled_integrations_are_configured_and_labelled(self, mock_client):
        """Each subscription is reported by its company/product label, across pages."""
        mock_client.return_value = _paginator_client(
            [{"ProductSubscriptions": [self._GUARDDUTY]}, {"ProductSubscriptions": [self._DNS]}]
        )
        data = assert_configured(get_securityhub_product_integrations(region="us-east-1"))
        assert data["products"] == ["amazon/guardduty", "amazon/route-53-resolver-dns"]
        assert data["product_count"] == 2
        assert data["product_subscription_arns"] == [self._GUARDDUTY, self._DNS]

    @patch(_CLIENT_PATCH)
    def test_no_integration_is_a_gap(self, mock_client):
        """A hub subscribed to nothing reports configured=false."""
        mock_client.return_value = _paginator_client([{"ProductSubscriptions": []}])
        data = assert_not_configured(
            get_securityhub_product_integrations(region="us-east-1"), "No product integration"
        )
        assert data["product_count"] == 0

    @patch(_CLIENT_PATCH)
    def test_an_unexpected_arn_shape_is_shown_whole_rather_than_dropped(self, mock_client):
        """An ARN without the product-subscription marker is reported as is."""
        mock_client.return_value = _paginator_client([{"ProductSubscriptions": ["odd-value"]}])
        data = assert_configured(get_securityhub_product_integrations(region="us-east-1"))
        assert data["products"] == ["odd-value"]

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """An error on the paginated list_enabled_products_for_import call propagates."""
        mock_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListEnabledProductsForImport"
        )
        assert_error(get_securityhub_product_integrations(region="us-east-1"), "access_denied")


class TestGetSecurityHubMembers:
    """Tests for get_securityhub_members tool."""

    @patch(_CLIENT_PATCH)
    def test_all_members_enabled(self, mock_client):
        """All members Enabled reports configured=true, with administrator_id surfaced."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Members": [
                        {
                            "AccountId": "111",
                            "MemberStatus": "Enabled",
                            "AdministratorId": "777788889999",
                        },
                        {"AccountId": "222", "MemberStatus": "Enabled"},
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_members(region="us-east-1"))
        assert data["member_count"] == 2
        assert data["enabled_count"] == 2
        # The docstring advertises administrator_id; assert it is mapped through.
        assert data["members"][0]["administrator_id"] == "777788889999"

    @patch(_CLIENT_PATCH)
    def test_some_members_not_enabled_is_gap(self, mock_client):
        """A member not in Enabled status makes the result configured=false."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Members": [
                        {"AccountId": "111", "MemberStatus": "Enabled"},
                        {"AccountId": "222", "MemberStatus": "Created"},
                    ]
                }
            ]
        )
        data = assert_not_configured(get_securityhub_members(region="us-east-1"))
        assert data["enabled_count"] == 1
        assert data["member_count"] == 2

    @patch(_CLIENT_PATCH)
    def test_no_members_is_gap(self, mock_client):
        """No members reports configured=false."""
        mock_client.return_value = _paginator_client([{"Members": []}])
        assert_not_configured(get_securityhub_members(region="us-east-1"), "No Security Hub member")

    @patch(_CLIENT_PATCH)
    def test_omitted_timestamps_are_none(self, mock_client):
        """A member without InvitedAt/UpdatedAt yields null timestamps (Optional contract)."""
        mock_client.return_value = _paginator_client(
            [{"Members": [{"AccountId": "111", "MemberStatus": "Enabled"}]}]
        )
        data = assert_configured(get_securityhub_members(region="us-east-1"))
        assert data["members"][0]["invited_at"] is None
        assert data["members"][0]["updated_at"] is None

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """An error on the paginated list_members call propagates."""
        mock_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListMembers"
        )
        assert_error(get_securityhub_members(region="us-east-1"), "access_denied")

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_the_default_bounds_the_response_an_agent_reads(self, mock_paginate_all):
        """An MCP caller gets a bounded list; member_count and enabled_count answer its question."""
        mock_paginate_all.return_value = {"status": "success", "data": [], "truncated": False}
        get_securityhub_members(region="us-east-1")
        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == _DEFAULT_MAX_MEMBERS

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_a_caller_needing_every_member_can_raise_the_cap(self, mock_paginate_all):
        """The ceiling reaches paginate_all, which is what assess passes.

        SRA-SECURITYHUB-08/-09 quantify over every member, so at the default an organization above
        1000 accounts would skip in every region rather than report org-wide enrollment.
        """
        mock_paginate_all.return_value = {"status": "success", "data": [], "truncated": False}
        get_securityhub_members(region="us-east-1", max_members=MAX_MEMBERS_FOR_ASSESSMENT)
        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == MAX_MEMBERS_FOR_ASSESSMENT

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_a_capped_fetch_is_reported_as_truncated(self, mock_paginate_all):
        """The flag reaches data, which is what the two assess predicates skip on.

        Without it a prefix of the member list is indistinguishable from the whole list, and both
        checks quantify over every member.
        """
        mock_paginate_all.return_value = {
            "status": "success",
            "data": [{"AccountId": "111", "MemberStatus": "Enabled"}],
            "truncated": True,
        }
        data = assert_truncated(get_securityhub_members(region="us-east-1"))
        assert data["member_count"] == 1


class TestGetSecurityHubFindingsSummary:
    """Tests for get_securityhub_findings_summary tool."""

    @patch(_CLIENT_PATCH)
    def test_findings_returned(self, mock_client):
        """Active findings are flattened; configured is always true (inspection tool)."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {
                            "Id": "finding-1",
                            "Title": "S3 bucket is public",
                            "Severity": {"Label": "CRITICAL"},
                            "Workflow": {"Status": "NEW"},
                            "Compliance": {"Status": "FAILED"},
                            "ProductName": "Security Hub",
                            "AwsAccountId": "111122223333",
                        }
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_findings_summary(region="us-east-1"))
        assert data["finding_count"] == 1
        assert data["findings"][0]["severity_label"] == "CRITICAL"
        assert data["findings"][0]["compliance_status"] == "FAILED"

    @patch(_CLIENT_PATCH)
    def test_ranked_by_severity_label_desc(self, mock_client):
        """Findings rank by severity label (most severe first), regardless of API order."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {"Id": "low", "Severity": {"Label": "LOW"}},
                        {"Id": "crit", "Severity": {"Label": "CRITICAL"}},
                        {"Id": "med", "Severity": {"Label": "MEDIUM"}},
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_findings_summary(region="us-east-1"))
        assert [f["finding_id"] for f in data["findings"]] == ["crit", "med", "low"]
        assert data["findings"][0]["severity_label"] == "CRITICAL"

    @patch(_CLIENT_PATCH)
    def test_label_only_critical_outranks_lower_finding(self, mock_client):
        """A CRITICAL with no Normalized still outranks a lower finding.

        Ranking on the SeverityLabel (not the deprecated, sometimes-absent Normalized) ensures
        a label-only CRITICAL is not defaulted to 0 and trimmed below a MEDIUM under the cap.
        """
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {"Id": "med", "Severity": {"Label": "MEDIUM", "Normalized": 40}},
                        {"Id": "crit", "Severity": {"Label": "CRITICAL"}},  # no Normalized
                    ]
                }
            ]
        )
        data = assert_truncated(
            get_securityhub_findings_summary(region="us-east-1", max_findings=1)
        )
        assert data["finding_count"] == 1
        assert data["findings"][0]["finding_id"] == "crit"

    @patch(_CLIENT_PATCH)
    def test_unknown_label_sorts_last(self, mock_client):
        """A finding with an unknown/absent label ranks below every recognized severity."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {"Id": "unknown", "Severity": {"Label": "WEIRD"}},
                        {"Id": "info", "Severity": {"Label": "INFORMATIONAL"}},
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_findings_summary(region="us-east-1"))
        assert [f["finding_id"] for f in data["findings"]] == ["info", "unknown"]

    @patch(_CLIENT_PATCH)
    def test_equal_severity_orders_by_finding_id(self, mock_client):
        """Findings of equal severity order deterministically by finding_id (stable tiebreak)."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {"Id": "aaa", "Severity": {"Label": "CRITICAL"}},
                        {"Id": "zzz", "Severity": {"Label": "CRITICAL"}},
                        {"Id": "mmm", "Severity": {"Label": "CRITICAL"}},
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_findings_summary(region="us-east-1"))
        assert [f["finding_id"] for f in data["findings"]] == ["zzz", "mmm", "aaa"]

    @patch(_CLIENT_PATCH)
    def test_top_n_are_the_most_severe(self, mock_client):
        """max_findings trims to the highest-severity subset and flags truncated."""
        mock_client.return_value = _paginator_client(
            [
                {
                    "Findings": [
                        {"Id": "low", "Severity": {"Label": "LOW"}},
                        {"Id": "crit", "Severity": {"Label": "CRITICAL"}},
                        {"Id": "med", "Severity": {"Label": "MEDIUM"}},
                    ]
                }
            ]
        )
        data = assert_truncated(
            get_securityhub_findings_summary(region="us-east-1", max_findings=1)
        )
        assert data["finding_count"] == 1
        assert data["findings"][0]["finding_id"] == "crit"

    @patch(_CLIENT_PATCH)
    def test_ranks_across_pages(self, mock_client):
        """A high-severity finding on a later page is ranked, not missed.

        The tool paginates a bounded set before ranking, so a CRITICAL on page 2 still lands
        in the top-N rather than being dropped with the rest of page 2.
        """
        mock_client.return_value = _paginator_client(
            [
                {"Findings": [{"Id": "p1-low", "Severity": {"Label": "LOW"}}]},
                {"Findings": [{"Id": "p2-crit", "Severity": {"Label": "CRITICAL"}}]},
            ]
        )
        data = assert_truncated(
            get_securityhub_findings_summary(region="us-east-1", max_findings=1)
        )
        assert data["findings"][0]["finding_id"] == "p2-crit"

    @patch(_CLIENT_PATCH)
    def test_no_findings(self, mock_client):
        """No active findings still reports configured=true with a zero count."""
        mock_client.return_value = _paginator_client([{"Findings": []}])
        data = assert_configured(get_securityhub_findings_summary(region="us-east-1"))
        assert data["finding_count"] == 0

    @patch(_CLIENT_PATCH)
    def test_get_findings_paginated_with_active_filter_no_server_sort(self, mock_client):
        """The active-only filter is passed to the paginator; no server-side SortCriteria.

        The tool's correctness lives in the filter constant and client-side ranking; asserting
        the paginate call args guards against a wrong filter and against reintroducing a
        server-side sort on the undocumented SortCriterion.Field.
        """
        client = _paginator_client([{"Findings": []}])
        mock_client.return_value = client
        get_securityhub_findings_summary(region="us-east-1", max_findings=5)
        client.get_paginator.assert_called_once_with("get_findings")
        _, kwargs = client.get_paginator.return_value.paginate.call_args
        assert kwargs["Filters"] == _ACTIVE_FINDINGS_FILTER
        assert "SortCriteria" not in kwargs

    @patch("sra_agent_core.tools.securityhub._checks.paginate_all")
    def test_fetch_bounded_to_rank_limit(self, mock_paginate_all):
        """The fetch is bounded to _FINDINGS_RANK_LIMIT so ranking covers a defined set.

        max_items is consumed by paginate_all (not forwarded to the paginator), so this
        guards against the bound silently regressing to the default and re-opening the
        'CRITICAL dropped beyond the fetched set' gap.
        """
        mock_paginate_all.return_value = {"status": "success", "data": [], "truncated": False}
        get_securityhub_findings_summary(region="us-east-1")
        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == _FINDINGS_RANK_LIMIT

    @patch(_CLIENT_PATCH)
    def test_max_findings_clamped(self, mock_client):
        """A request above the ceiling returns at most _MAX_FINDINGS_LIMIT findings."""
        page = [
            {"Id": f"f{i}", "Severity": {"Label": "HIGH"}} for i in range(_MAX_FINDINGS_LIMIT + 5)
        ]
        mock_client.return_value = _paginator_client([{"Findings": page}])
        data = assert_configured(
            get_securityhub_findings_summary(region="us-east-1", max_findings=500)
        )
        assert data["finding_count"] == _MAX_FINDINGS_LIMIT

    @patch(_CLIENT_PATCH)
    def test_error_propagates(self, mock_client):
        """An error on the paginated get_findings call propagates as a structured error."""
        mock_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "GetFindings"
        )
        assert_error(get_securityhub_findings_summary(region="us-east-1"), "access_denied")


class TestRegionValidation:
    """Every tool returns validation_error on a blank region with no AWS_REGION fallback.

    Every tool taking region alone shares the same region-resolve preamble (via _fetch, or inline
    for the status tool), so one parametrized case per tool proves each rejects a blank region
    without duplicating the assertion. get_securityhub_configuration_policy is asserted separately
    below, since it takes a required policy_id first.
    """

    @pytest.mark.parametrize(
        "tool",
        [
            check_securityhub_status,
            get_securityhub_standards,
            get_securityhub_org_configuration,
            get_securityhub_configuration_policy_associations,
            get_securityhub_administrator_account,
            get_securityhub_members,
            get_securityhub_findings_summary,
        ],
    )
    @patch.dict("os.environ", {}, clear=True)
    def test_blank_region_is_validation_error(self, tool):
        """A blank region (and no AWS_REGION) is a validation error for every tool."""
        assert_error(tool(region=""), "validation")

    @patch.dict("os.environ", {}, clear=True)
    def test_the_policy_tool_rejects_a_blank_region_too(self):
        """The policy read resolves its region the same way, after validating the policy id."""
        assert_error(
            get_securityhub_configuration_policy(policy_id=_POLICY_ID, region=""), "validation"
        )


class TestGetSecurityHubFindingAggregators:
    """Tests for get_securityhub_finding_aggregators tool."""

    _ARN = "arn:aws:securityhub:eu-west-1:111122223333:finding-aggregator/abc"

    @patch(_CLIENT_PATCH)
    def test_the_home_region_is_the_aggregator_s_region(self, mock_client):
        mock_client.return_value = _paginator_client(
            [{"FindingAggregators": [{"FindingAggregatorArn": self._ARN}]}]
        )
        data = assert_configured(get_securityhub_finding_aggregators(region="us-east-1"))
        assert data["home_region"] == "eu-west-1"
        assert data["aggregator_arns"] == [self._ARN]

    @patch(_CLIENT_PATCH)
    def test_no_aggregator_is_a_gap(self, mock_client):
        mock_client.return_value = _paginator_client([{"FindingAggregators": []}])
        data = assert_not_configured(get_securityhub_finding_aggregators(region="us-east-1"))
        assert data["home_region"] == ""

    @patch(_CLIENT_PATCH)
    def test_a_hub_that_is_not_enabled_is_passed_through_classified(self, mock_client):
        mock_client.return_value = make_error_paginator_client(
            "InvalidAccessException", "ListFindingAggregators"
        )
        assert_error(get_securityhub_finding_aggregators(region="us-east-1"), "not_enabled")


class TestGetSecurityHubConfigurationPolicies:
    """Tests for get_securityhub_configuration_policies tool."""

    @patch(_CLIENT_PATCH)
    def test_every_policy_is_summarized(self, mock_client):
        mock_client.return_value = _paginator_client(
            [
                {
                    "ConfigurationPolicySummaries": [
                        {"Id": "p-1", "Arn": "arn:1", "Name": "one", "ServiceEnabled": True}
                    ]
                }
            ]
        )
        data = assert_configured(get_securityhub_configuration_policies(region="us-east-1"))
        assert data["policies"] == [
            {"id": "p-1", "arn": "arn:1", "name": "one", "service_enabled": True}
        ]

    @patch(_CLIENT_PATCH)
    def test_no_policy_is_a_gap(self, mock_client):
        mock_client.return_value = _paginator_client([{"ConfigurationPolicySummaries": []}])
        assert_not_configured(get_securityhub_configuration_policies(region="us-east-1"))


class TestGetSecurityHubV2Status:
    """Tests for get_securityhub_v2_status tool."""

    @patch(_CLIENT_PATCH)
    def test_an_enabled_hub_reports_its_arn(self, mock_client):
        mock_client.return_value.describe_security_hub_v2.return_value = {
            "HubV2Arn": "arn:aws:securityhub:us-east-1:1:hubv2/x",
            "SubscribedAt": "2026-01-01T00:00:00Z",
        }
        data = assert_configured(get_securityhub_v2_status(region="us-east-1"))
        assert data["hub_v2_arn"].endswith("hubv2/x")

    @patch(_CLIENT_PATCH)
    def test_not_subscribed_is_a_gap_rather_than_an_error(self, mock_client):
        mock_client.return_value = make_error_method_client(
            "describe_security_hub_v2",
            "ResourceNotFoundException",
            "DescribeSecurityHubV2",
            "You are not subscribed to HubV2",
        )
        assert_not_configured(get_securityhub_v2_status(region="us-east-1"), "not enabled")

    @patch(_CLIENT_PATCH)
    def test_a_refusal_is_passed_through(self, mock_client):
        mock_client.return_value = make_error_method_client(
            "describe_security_hub_v2", "AccessDeniedException", "DescribeSecurityHubV2"
        )
        assert_error(get_securityhub_v2_status(region="us-east-1"), "access_denied")
