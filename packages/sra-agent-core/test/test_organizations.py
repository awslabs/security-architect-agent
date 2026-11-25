# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for tools/organizations.py - Organizations @tool functions.

Happy paths use moto (@mock_aws) so they validate against real Organizations API
shapes. @patch is reserved for error injection and for forcing the pagination cap,
which would otherwise require seeding 1000+ accounts. Shared mock/assertion helpers
live in conftest.py.
"""

import json
from unittest.mock import MagicMock, patch

import boto3
import pytest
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

from sra_agent_core.tools.organizations import (
    BEDROCK_POLICY,
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    OuAccount,
    check_aws_service_access,
    describe_organization,
    get_effective_policy,
    get_organization_structure,
    guardrail_identifiers,
    list_delegated_administrators,
    list_organization_accounts,
    list_organization_policies,
)
from sra_agent_core.tools.organizations._flat import _DEFAULT_MAX_ACCOUNTS


def _seed_org(feature_set="ALL"):
    """Create a moto organization and return its client.

    Returns:
        A boto3 organizations client with an organization created.
    """
    client = boto3.client("organizations", region_name="us-east-1")
    client.create_organization(FeatureSet=feature_set)
    return client


class TestDescribeOrganization:
    """Tests for describe_organization tool."""

    @mock_aws
    def test_success(self):
        """Test successful describe_organization call against a real org."""
        _seed_org(feature_set="ALL")

        response = describe_organization(region="us-east-1")
        data = assert_configured(response)

        assert data["id"].startswith("o-")
        assert data["feature_set"] == "ALL"
        assert data["master_account_id"]
        assert data["arn"]
        # enabled_policy_types is a normalized flat list of type-name strings.
        assert isinstance(data["enabled_policy_types"], list)
        assert all(isinstance(t, str) for t in data["enabled_policy_types"])
        # The message surfaces SCP status so an agent reading only the summary sees it.
        scp_enabled = "SERVICE_CONTROL_POLICY" in data["enabled_policy_types"]
        assert ("SCPs enabled" if scp_enabled else "SCPs disabled") in data["message"]

    @mock_aws
    def test_the_management_account_email_is_not_carried(self):
        """Email is personal data no check reads, so it does not enter the response."""
        _seed_org(feature_set="ALL")
        raw = boto3.client("organizations", region_name="us-east-1").describe_organization()
        assert raw["Organization"]["MasterAccountEmail"], "the read this test relies on has one"

        data = assert_configured(describe_organization(region="us-east-1"))

        assert "master_account_email" not in data
        assert raw["Organization"]["MasterAccountEmail"] not in str(data)

    @mock_aws
    def test_billing_only_still_configured(self):
        """A CONSOLIDATED_BILLING org still reports configured=True (gap is the feature_set)."""
        _seed_org(feature_set="CONSOLIDATED_BILLING")

        data = assert_configured(describe_organization())

        # configured stays True (an org exists); the agent judges the gap from feature_set.
        assert data["feature_set"] == "CONSOLIDATED_BILLING"

    @mock_aws
    def test_no_organization(self):
        """Test the error when no organization exists for the account."""
        result = describe_organization()

        # AWSOrganizationsNotInUseException is classified as not_enabled (the org feature
        # isn't in use), so the agent gets an actionable error rather than 'unexpected'.
        assert_error(result, "not_enabled")
        assert "not a member of an organization" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test access denied returns an error response (error path - patched)."""
        mock_boto3_client.return_value = make_error_method_client(
            "describe_organization", "AccessDeniedException", "DescribeOrganization"
        )

        assert_error(describe_organization(), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_expired_credentials_surface_through_tool(self, mock_boto3_client):
        """Test that an expired-credentials error surfaces as access_denied through a tool.

        safe_call clears the cache and retries once; persistent expiry returns
        access_denied. This verifies that retry path reaches the tool's response contract.
        """
        mock_boto3_client.return_value = make_error_method_client(
            "describe_organization", "ExpiredTokenException", "DescribeOrganization"
        )

        assert_error(describe_organization(), "access_denied")


class TestListOrganizationAccounts:
    """Tests for list_organization_accounts tool."""

    @mock_aws
    def test_success_with_accounts(self):
        """Test paginated list_accounts against a seeded org."""
        client = _seed_org()
        client.create_account(Email="sec@example.com", AccountName="Security")

        data = assert_configured(list_organization_accounts())

        # Management account is auto-created, plus the one we added.
        assert data["count"] == 2
        assert data["active_count"] == 2
        names = {a["name"] for a in data["accounts"]}
        assert "Security" in names
        assert "sec@example.com" not in str(data)
        assert all(a["status"] == "ACTIVE" for a in data["accounts"])
        assert "truncated" not in data

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_truncated_flag_propagated(self, mock_paginate_all):
        """Test the truncated flag surfaces (paginate_all patched; cap unreachable in moto)."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "111111111111", "Name": "Mgmt"}], truncated=True
        )

        assert_truncated(list_organization_accounts())

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_the_default_bounds_the_response_an_agent_reads(self, mock_paginate_all):
        """Test an MCP caller gets a bounded list, since 10000 account rows is a 2MB tool result."""
        mock_paginate_all.return_value = paginated([{"Id": "111111111111", "Name": "Mgmt"}])

        list_organization_accounts()

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == _DEFAULT_MAX_ACCOUNTS

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_a_caller_needing_the_whole_list_can_raise_the_cap(self, mock_paginate_all):
        """Test the ceiling reaches paginate_all, which is what assess passes.

        SRA-SECURITYHUB-08 cross-references this list rather than sampling it, so at the default
        an organization above 1000 accounts would skip instead of naming the unenrolled ones.
        """
        mock_paginate_all.return_value = paginated([{"Id": "111111111111", "Name": "Mgmt"}])

        list_organization_accounts(max_accounts=MAX_ACCOUNTS_FOR_ASSESSMENT)

        _, kwargs = mock_paginate_all.call_args
        assert kwargs["max_items"] == MAX_ACCOUNTS_FOR_ASSESSMENT

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_the_account_email_is_not_carried(self, mock_paginate_all):
        """Email is personal data no check reads, so it does not enter the response."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "111111111111", "Name": "Mgmt", "Email": "m@example.com", "State": "ACTIVE"}]
        )

        data = assert_configured(list_organization_accounts())

        assert "email" not in data["accounts"][0]
        assert "m@example.com" not in str(data)

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_absent_timestamp_serializes_as_null(self, mock_paginate_all):
        """Test an account with no JoinedTimestamp emits null, not "", so the agent sees missing."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "111111111111", "Name": "Mgmt", "Email": "m@example.com", "Status": "ACTIVE"}]
        )

        data = assert_configured(list_organization_accounts())

        assert data["accounts"][0]["joined_timestamp"] is None

    @pytest.mark.parametrize(
        "entry, expected",
        [
            # Status was retired on September 9, 2026; ListAccounts may return State alone.
            ({"State": "ACTIVE"}, "ACTIVE"),
            ({"State": "SUSPENDED", "Status": "ACTIVE"}, "SUSPENDED"),
            ({"Status": "ACTIVE"}, "ACTIVE"),
            ({}, ""),
        ],
    )
    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_status_is_read_from_state_first(self, mock_paginate_all, entry, expected):
        mock_paginate_all.return_value = paginated([{"Id": "111111111111", **entry}])
        data = list_organization_accounts()["data"]
        assert data["accounts"][0]["status"] == expected
        assert data["active_count"] == (1 if expected == "ACTIVE" else 0)

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied(self, mock_boto3_client):
        """Test error passthrough on pagination failure (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListAccounts"
        )
        assert_error(list_organization_accounts(), "access_denied")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_organization(self, mock_boto3_client):
        """Test the no-org exception classifies as not_enabled (same as describe)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AWSOrganizationsNotInUseException", "ListAccounts"
        )

        assert_error(list_organization_accounts(), "not_enabled")


class TestListDelegatedAdministrators:
    """Tests for list_delegated_administrators tool."""

    @mock_aws
    def test_success_with_admins(self):
        """Test list_delegated_administrators against a registered admin."""
        client = _seed_org()
        acc_id = client.create_account(Email="sec@example.com", AccountName="Security")[
            "CreateAccountStatus"
        ]["AccountId"]
        # moto only accepts an approved set of service principals here.
        client.register_delegated_administrator(
            AccountId=acc_id, ServicePrincipal="guardduty.amazonaws.com"
        )

        data = assert_configured(
            list_delegated_administrators(service_principal="guardduty.amazonaws.com")
        )

        assert data["service_principal"] == "guardduty.amazonaws.com"
        assert data["count"] == 1
        assert data["delegated_administrators"][0]["account_id"] == acc_id

    @mock_aws
    def test_no_admins(self):
        """Test the empty case when no delegated admin is registered for a service."""
        _seed_org()

        data = assert_not_configured(
            list_delegated_administrators(service_principal="guardduty.amazonaws.com"),
            "No delegated administrator",
        )

        assert data["count"] == 0
        assert data["delegated_administrators"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_error_passthrough(self, mock_boto3_client):
        """Test error passthrough on pagination failure (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "ThrottlingException", "ListDelegatedAdministrators"
        )

        assert_error(
            list_delegated_administrators(service_principal="config.amazonaws.com"), "throttled"
        )

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_truncated_flag_propagated(self, mock_paginate_all):
        """Test the truncated flag surfaces (paginate_all patched; cap unreachable in moto)."""
        mock_paginate_all.return_value = paginated([{"Id": "222222222222"}], truncated=True)

        assert_truncated(list_delegated_administrators(service_principal="guardduty.amazonaws.com"))

    def test_empty_service_principal_is_validation_error(self):
        """Test an empty/blank service_principal returns a validation error (no AWS call)."""
        assert_error(list_delegated_administrators(service_principal=""), "validation")
        assert_error(list_delegated_administrators(service_principal="   "), "validation")

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_absent_timestamps_serialize_as_null(self, mock_paginate_all):
        """Test absent admin timestamps emit null, not "", so the agent sees missing."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "222222222222", "Name": "Sec", "Email": "s@example.com", "Status": "ACTIVE"}]
        )

        data = assert_configured(
            list_delegated_administrators(service_principal="guardduty.amazonaws.com")
        )

        admin = data["delegated_administrators"][0]
        assert admin["joined_timestamp"] is None
        assert admin["delegation_enabled_date"] is None

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_the_administrators_email_is_not_carried(self, mock_paginate_all):
        """Email is personal data no check reads, so it does not enter the response."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "222222222222", "Name": "Sec", "Email": "s@example.com", "State": "ACTIVE"}]
        )

        data = assert_configured(
            list_delegated_administrators(service_principal="guardduty.amazonaws.com")
        )

        assert "email" not in data["delegated_administrators"][0]
        assert "s@example.com" not in str(data)

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_an_administrators_status_is_read_from_state(self, mock_paginate_all):
        mock_paginate_all.return_value = paginated([{"Id": "222222222222", "State": "ACTIVE"}])
        data = list_delegated_administrators(service_principal="guardduty.amazonaws.com")["data"]
        assert data["delegated_administrators"][0]["status"] == "ACTIVE"


class TestAccountState:
    """Organizations retired the account Status field on September 9, 2026 in favour of State."""

    def test_an_ou_tree_account_reads_state(self):
        assert OuAccount.from_boto3({"Id": "111111111111", "State": "ACTIVE"}).status == "ACTIVE"


class TestCheckAwsServiceAccess:
    """Tests for check_aws_service_access tool."""

    @mock_aws
    def test_success(self):
        """Test list_aws_service_access_for_organization against enabled services."""
        client = _seed_org()
        client.enable_aws_service_access(ServicePrincipal="securityhub.amazonaws.com")
        client.enable_aws_service_access(ServicePrincipal="guardduty.amazonaws.com")

        data = assert_configured(check_aws_service_access())

        principals = {s["service_principal"] for s in data["enabled_services"]}
        assert "securityhub.amazonaws.com" in principals
        assert "guardduty.amazonaws.com" in principals

    @mock_aws
    def test_no_services_enabled(self):
        """Test the empty case when no service has trusted access enabled."""
        _seed_org()

        data = assert_not_configured(check_aws_service_access(), "No services")

        assert data["count"] == 0
        assert data["enabled_services"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_error_passthrough(self, mock_boto3_client):
        """Test error passthrough on pagination failure (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListAWSServiceAccessForOrganization"
        )

        assert_error(check_aws_service_access(), "access_denied")

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_truncated_flag_propagated(self, mock_paginate_all):
        """Test the truncated flag surfaces (paginate_all patched; cap unreachable in moto)."""
        mock_paginate_all.return_value = paginated(
            [{"ServicePrincipal": "guardduty.amazonaws.com"}], truncated=True
        )

        assert_truncated(check_aws_service_access())

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_absent_date_enabled_serializes_as_null(self, mock_paginate_all):
        """Test an absent date_enabled emits null, not "", so the agent sees missing."""
        mock_paginate_all.return_value = paginated(
            [{"ServicePrincipal": "guardduty.amazonaws.com"}]
        )

        data = assert_configured(check_aws_service_access())

        assert data["enabled_services"][0]["date_enabled"] is None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_organization(self, mock_boto3_client):
        """Test the no-org exception classifies as not_enabled (same as describe)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AWSOrganizationsNotInUseException", "ListAWSServiceAccessForOrganization"
        )

        assert_error(check_aws_service_access(), "not_enabled")


class TestListOrganizationPolicies:
    """Tests for list_organization_policies tool."""

    @mock_aws
    def test_a_custom_policy_is_reported_as_configured(self):
        """Test that a customer-written policy is what makes the organization configured."""
        client = _seed_org()
        client.create_policy(
            Content='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:*",'
            '"Resource":"*"}]}',
            Description="No IAM",
            Name="DenyIam",
            Type="SERVICE_CONTROL_POLICY",
        )

        data = assert_configured(list_organization_policies("SERVICE_CONTROL_POLICY"))

        assert data["custom_count"] == 1
        assert data["policy_type"] == "SERVICE_CONTROL_POLICY"
        assert "DenyIam" in {policy["name"] for policy in data["policies"]}

    @mock_aws
    def test_only_the_aws_managed_default_is_not_configured(self):
        """Test that AWS's own undetachable policy does not count as a guardrail.

        The case a count cannot see. Enabling SCPs makes AWS attach FullAWSAccess, so an
        organization that has written nothing still has one policy.
        """
        _seed_org()

        data = assert_not_configured(
            list_organization_policies("SERVICE_CONTROL_POLICY"), "No custom"
        )

        assert data["custom_count"] == 0
        assert data["count"] >= 1
        assert all(policy["aws_managed"] for policy in data["policies"])

    @mock_aws
    def test_the_filter_is_passed_to_the_api(self):
        """Test that the policy type asked for is the one listed."""
        client = _seed_org()
        client.create_policy(
            Content='{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"iam:*",'
            '"Resource":"*"}]}',
            Description="No IAM",
            Name="DenyIam",
            Type="SERVICE_CONTROL_POLICY",
        )

        listed = list_organization_policies("SERVICE_CONTROL_POLICY")["data"]["policies"]

        assert all(policy["id"] for policy in listed)
        assert "DenyIam" in {policy["name"] for policy in listed}

    def test_an_empty_policy_type_is_a_validation_error(self):
        """Test that the agent is told to supply a policy type rather than the API refusing."""
        assert_error(list_organization_policies("", region="us-east-1"), "validation")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_error_passthrough(self, mock_boto3_client):
        """Test error passthrough on pagination failure (error path - patched)."""
        mock_boto3_client.return_value = make_error_paginator_client(
            "AccessDeniedException", "ListPolicies"
        )

        assert_error(
            list_organization_policies("SERVICE_CONTROL_POLICY", region="us-east-1"),
            "access_denied",
        )

    @patch("sra_agent_core.tools.organizations._flat.paginate_all")
    def test_truncated_flag_propagated(self, mock_paginate_all):
        """Test the truncated flag surfaces (paginate_all patched; cap unreachable in moto)."""
        mock_paginate_all.return_value = paginated(
            [{"Id": "p-1", "Name": "DenyIam", "AwsManaged": False}], truncated=True
        )

        assert_truncated(list_organization_policies("SERVICE_CONTROL_POLICY", region="us-east-1"))


_BEDROCK_CONTENT = json.dumps(
    {
        "bedrock": {
            "guardrail_inference": {
                "us-east-1": {
                    "default": {"identifier": "arn:aws:bedrock:us-east-1:1:guardrail/b"},
                    "other": {"identifier": "arn:aws:bedrock:us-east-1:1:guardrail/a"},
                },
                "eu-west-1": {"x": {"identifier": "arn:aws:bedrock:us-east-1:1:guardrail/a"}},
            }
        }
    }
)


class TestGuardrailIdentifiers:
    """Reading the Guardrails out of an effective Bedrock policy's content."""

    def test_every_identifier_is_collected_sorted_and_once(self):
        assert guardrail_identifiers(_BEDROCK_CONTENT) == (
            "arn:aws:bedrock:us-east-1:1:guardrail/a",
            "arn:aws:bedrock:us-east-1:1:guardrail/b",
        )

    @pytest.mark.parametrize(
        "content",
        [None, "", "not json", "[]", '{"bedrock": []}', '{"bedrock": {"guardrail_inference": 1}}'],
    )
    def test_content_naming_no_guardrail_reads_as_none(self, content):
        assert guardrail_identifiers(content) == ()


class TestGetEffectivePolicy:
    """Tests for get_effective_policy tool."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_policy_in_effect_reports_its_guardrails(self, mock_boto3_client):
        mock_boto3_client.return_value.describe_effective_policy.return_value = {
            "EffectivePolicy": {"PolicyContent": _BEDROCK_CONTENT, "PolicyType": BEDROCK_POLICY}
        }
        data = assert_configured(
            get_effective_policy(BEDROCK_POLICY, "111111111111", region="us-east-1")
        )
        assert len(data["guardrail_identifiers"]) == 2
        mock_boto3_client.return_value.describe_effective_policy.assert_called_once_with(
            PolicyType=BEDROCK_POLICY, TargetId="111111111111"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_no_policy_in_effect_is_an_answer_rather_than_an_error(self, mock_boto3_client):
        mock_boto3_client.return_value = make_error_method_client(
            "describe_effective_policy",
            "EffectivePolicyNotFoundException",
            "DescribeEffectivePolicy",
        )
        data = assert_not_configured(
            get_effective_policy(BEDROCK_POLICY, "111111111111", region="us-east-1"),
            "No BEDROCK_POLICY",
        )
        assert data["guardrail_identifiers"] == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_refusal_is_passed_through(self, mock_boto3_client):
        mock_boto3_client.return_value = make_error_method_client(
            "describe_effective_policy", "AccessDeniedException", "DescribeEffectivePolicy"
        )
        assert_error(
            get_effective_policy(BEDROCK_POLICY, "111111111111", region="us-east-1"),
            "access_denied",
        )

    @pytest.mark.parametrize("missing", ["policy_type", "account_id"])
    def test_a_missing_argument_is_a_validation_error(self, missing):
        args = {"policy_type": BEDROCK_POLICY, "account_id": "111111111111", missing: ""}
        assert_error(get_effective_policy(region="us-east-1", **args), "validation")


class TestGetOrganizationStructure:
    """Tests for get_organization_structure tool."""

    @mock_aws
    def test_nested_ou_tree(self):
        """Test the root, nested OUs, and account placement are mapped."""
        client = _seed_org()
        root_id = client.list_roots()["Roots"][0]["Id"]
        sec_ou = client.create_organizational_unit(ParentId=root_id, Name="Security")[
            "OrganizationalUnit"
        ]["Id"]
        client.create_organizational_unit(ParentId=sec_ou, Name="SecuritySub")
        acc_id = client.create_account(Email="log@example.com", AccountName="LogArchive")[
            "CreateAccountStatus"
        ]["AccountId"]
        client.move_account(AccountId=acc_id, SourceParentId=root_id, DestinationParentId=sec_ou)

        data = assert_configured(get_organization_structure(region="us-east-1"))

        root = data["roots"][0]
        assert root["id"] == root_id
        security = next(ou for ou in root["organizational_units"] if ou["name"] == "Security")
        assert security["accounts"][0]["name"] == "LogArchive"
        # Nested child OU uses the same key at every depth.
        assert security["organizational_units"][0]["name"] == "SecuritySub"

    @mock_aws
    def test_the_account_budget_truncates_at_the_default_and_not_past_a_raised_one(self):
        """The default keeps an agent's response small; the assessment raises it to read it all.

        The assessment used to get the default too, so in any organization past it the
        OU checks could not prove an absence and skipped.
        """
        client = _seed_org()
        for index in range(3):
            client.create_account(Email=f"a{index}@example.com", AccountName=f"Account{index}")

        capped = get_organization_structure(region="us-east-1", max_accounts=2)
        assert_truncated(capped)
        whole = get_organization_structure(region="us-east-1", max_accounts=10000)
        assert "truncated" not in whole["data"]
        placed = [a for root in whole["data"]["roots"] for a in root["accounts"]]
        assert len(placed) == 4

    @mock_aws
    def test_the_roots_enabled_policy_types_are_reported(self):
        """Test that ListRoots' PolicyTypes are kept, since this is their only accurate source.

        DescribeOrganization reports an AvailablePolicyTypes that AWS documents as deprecated and
        incomplete, so the two checks about policies read enablement from here instead.
        """
        client = _seed_org()
        root_id = client.list_roots()["Roots"][0]["Id"]
        client.enable_policy_type(RootId=root_id, PolicyType="SERVICE_CONTROL_POLICY")

        # assert_success rather than assert_configured: configured means "has OUs", and this
        # organization deliberately has none.
        data = assert_success(get_organization_structure(region="us-east-1"))

        assert "SERVICE_CONTROL_POLICY" in data["roots"][0]["policy_types"]

    @mock_aws
    def test_an_ou_reports_no_policy_types_of_its_own(self):
        """Test that policy types stay a property of the root, which is where they are enabled."""
        client = _seed_org()
        root_id = client.list_roots()["Roots"][0]["Id"]
        client.create_organizational_unit(ParentId=root_id, Name="Security")

        data = assert_configured(get_organization_structure(region="us-east-1"))

        assert data["roots"][0]["organizational_units"][0]["policy_types"] == []
        assert "truncated" not in data

    @mock_aws
    def test_empty_org_just_root(self):
        """Test an org with no OUs returns the root and its accounts only."""
        _seed_org()

        data = assert_success(get_organization_structure())

        # No OUs is a gap: configured must be False.
        assert data["configured"] is False
        root = data["roots"][0]
        assert root["organizational_units"] == []
        # The management account sits directly under the root.
        assert len(root["accounts"]) == 1

    @mock_aws
    def test_no_organization(self):
        """Test the no-org case classifies as not_enabled (same exception as describe)."""
        assert_error(get_organization_structure(), "not_enabled")

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_roots_error_passthrough(self, mock_paginate_all):
        """Test that a list_roots failure returns the error (error path - patched)."""
        mock_paginate_all.return_value = {
            "status": "error",
            "error_type": "access_denied",
            "message": "Denied",
        }

        assert_error(get_organization_structure(), "access_denied")

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_partial_failure_surfaces_error_detail(self, mock_paginate_all):
        """Test a mid-walk sub-call failure still returns a partial tree with error_detail."""

        def _responses(service, region, method, result_key, **kwargs):
            if method == "list_roots":
                return {
                    "status": "success",
                    "data": [{"Id": "r-1", "Name": "Root"}],
                    "truncated": False,
                }
            if method == "list_accounts_for_parent":
                return {"status": "success", "data": [], "truncated": False}
            # OU listing fails partway through the walk.
            return {"status": "error", "error_type": "throttled", "message": "Throttled"}

        mock_paginate_all.side_effect = _responses

        data = assert_success(get_organization_structure())

        assert data["roots"][0]["id"] == "r-1"
        assert "error_detail" in data

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_account_listing_failure_sets_error_detail(self, mock_paginate_all):
        """Test that a list_accounts_for_parent failure records error_detail (partial tree)."""

        def _responses(service, region, method, result_key, **kwargs):
            if method == "list_roots":
                return {
                    "status": "success",
                    "data": [{"Id": "r-1", "Name": "Root"}],
                    "truncated": False,
                }
            if method == "list_organizational_units_for_parent":
                return {"status": "success", "data": [], "truncated": False}
            # Account listing under the root fails.
            return {"status": "error", "error_type": "access_denied", "message": "Denied"}

        mock_paginate_all.side_effect = _responses

        data = assert_success(get_organization_structure())

        assert "error_detail" in data

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_sub_call_truncation_sets_truncated(self, mock_paginate_all):
        """Test that a truncated account/OU sub-listing surfaces truncated=true."""

        def _responses(service, region, method, result_key, **kwargs):
            if method == "list_roots":
                return {
                    "status": "success",
                    "data": [{"Id": "r-1", "Name": "Root"}],
                    "truncated": False,
                }
            if method == "list_organizational_units_for_parent":
                # One OU, and the OU listing itself reports truncation.
                return {
                    "status": "success",
                    "data": [{"Id": "ou-1", "Name": "Security"}],
                    "truncated": True,
                }
            # Account listings report truncation too.
            return {"status": "success", "data": [], "truncated": True}

        mock_paginate_all.side_effect = _responses

        assert_truncated(get_organization_structure())

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_depth_cap_sets_truncated(self, mock_paginate_all):
        """Test the depth cap sets truncated when OUs nest beyond _MAX_OU_DEPTH."""
        # Every OU listing returns one child OU, so the walk would recurse forever
        # without the depth cap; the cap must stop it and flag truncated.

        def _responses(service, region, method, result_key, **kwargs):
            if method == "list_roots":
                return {
                    "status": "success",
                    "data": [{"Id": "r-1", "Name": "Root"}],
                    "truncated": False,
                }
            if method == "list_accounts_for_parent":
                return {"status": "success", "data": [], "truncated": False}
            return {
                "status": "success",
                "data": [{"Id": "ou-deep", "Name": "Deep"}],
                "truncated": False,
            }

        mock_paginate_all.side_effect = _responses

        assert_truncated(get_organization_structure())

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_horizontal_fan_out_cap_sets_truncated(self, mock_paginate_all):
        """Test that more than _MAX_OUS_PER_PARENT child OUs caps the walk and truncates."""
        many_ous = [{"Id": f"ou-{i}", "Name": f"OU{i}"} for i in range(150)]

        def _responses(service, region, method, result_key, **kwargs):
            if method == "list_roots":
                return {
                    "status": "success",
                    "data": [{"Id": "r-1", "Name": "Root"}],
                    "truncated": False,
                }
            if method == "list_organizational_units_for_parent" and kwargs.get("ParentId") == "r-1":
                return {"status": "success", "data": many_ous, "truncated": False}
            # Child OUs and all account listings are empty.
            return {"status": "success", "data": [], "truncated": False}

        mock_paginate_all.side_effect = _responses

        data = assert_truncated(get_organization_structure())
        # Only the first _MAX_OUS_PER_PARENT child OUs are walked.
        assert len(data["roots"][0]["organizational_units"]) == 100

    @patch("sra_agent_core.tools.organizations._structure.paginate_all")
    def test_account_budget_caps_and_truncates(self, mock_paginate_all):
        """Test the budget caps serialized accounts and skips further account calls."""
        many_accounts = [{"Id": str(i), "Name": f"a{i}", "Status": "ACTIVE"} for i in range(150)]
        account_call_parents = []
        responses = {
            ("list_roots", None): paginated([{"Id": "r-1", "Name": "Root"}]),
            ("list_organizational_units_for_parent", "r-1"): paginated(
                [{"Id": "ou-1", "Name": "OU1"}]
            ),
            ("list_accounts_for_parent", "r-1"): paginated(many_accounts),
        }

        def _responses(service, region, method, result_key, **kwargs):
            parent = kwargs.get("ParentId")
            if method == "list_accounts_for_parent":
                account_call_parents.append(parent)
            return responses.get((method, parent), paginated([]))

        mock_paginate_all.side_effect = _responses

        data = assert_truncated(get_organization_structure())
        assert len(data["roots"][0]["accounts"]) == 100
        assert data["roots"][0]["organizational_units"][0]["accounts"] == []
        # Budget exhausted by the root: the child OU's account listing is never called.
        assert account_call_parents == ["r-1"]


class TestOrganizationsRegionValidation:
    """Tests that empty region returns validation_error for organizations tools."""

    @pytest.mark.parametrize(
        "tool",
        [
            check_aws_service_access,
            describe_organization,
            get_organization_structure,
            list_delegated_administrators,
            list_organization_accounts,
        ],
        ids=lambda t: t.tool_name,
    )
    @patch.dict("os.environ", {}, clear=True)
    def test_requires_region(self, tool):
        """A blank region with no AWS_REGION fallback is a validation error for every tool.

        Parametrized over the tools rather than written out per tool so a newly added
        Organizations tool is covered by adding one line, matching test_securityhub.py and
        test_config_service.py.
        """
        assert_error(tool(region=""), "validation")


class TestStructurePartialFailuresAreSanitized:
    """error_detail of a partial tree names the operation and code, not the AWS message."""

    def _client(self, failing_method):
        pages = {
            "list_roots": [{"Roots": [{"Id": "r-1", "Name": "Root"}]}],
            "list_organizational_units_for_parent": [{"OrganizationalUnits": []}],
            "list_accounts_for_parent": [{"Accounts": []}],
        }

        def paginator_for(method):
            if method == failing_method:
                return make_error_paginator_client(
                    "AccessDeniedException", method, message=LEAKED_ARN
                ).get_paginator(method)
            paginator = MagicMock()
            paginator.paginate.return_value = pages[method]
            return paginator

        client = MagicMock()
        client.get_paginator.side_effect = paginator_for
        return client

    @pytest.mark.parametrize(
        "method, action, prefix",
        [
            ("list_accounts_for_parent", "ListAccountsForParent", "accounts under r-1"),
            (
                "list_organizational_units_for_parent",
                "ListOrganizationalUnitsForParent",
                "OUs under r-1",
            ),
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_failed_sub_listing(self, mock_boto3_client, method, action, prefix):
        mock_boto3_client.return_value = self._client(method)

        data = assert_success(get_organization_structure())

        assert data["error_detail"] == f"{prefix}: " + sanitized_grant(
            f"organizations.{method}", f"organizations:{action}"
        )
