# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._role_rollout -- earning the right to say the role is missing.

Driven through the real ``safe_call``/``paginate_all`` with only the boto3 client mocked, rather
than by stubbing the read wholesale. That matters because the two worst defects this module has
had were both in the seam between it and botocore: a hand-rolled NextToken loop that never
terminated on a legal empty-page-with-token response, and the false belief that
``ListStackInstances`` had no paginator (it does, and using it is what removed the loop). A test
that stubs the read cannot see either.

The other thing every test here is about is the asymmetry. Answering "the role is not deployed in
this account" when it is sends the customer to redeploy something already in place and discredits
the rest of the report; answering "access was denied" when the role is genuinely absent is just
the behaviour that predates this module. So the bias runs one way, and most of these tests pin
the *refusal* to claim.
"""

import logging
import os
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from sra_agent_core.assess import _role_rollout
from sra_agent_core.assess._role_rollout import (
    DEFAULT_ROLE_STACK_SET,
    ROLE_STACK_SET_ENV,
    resolve_role_deployments,
)
from sra_agent_core.helpers.safe_call import GRANT_CLAUSE_MARKER
from sra_agent_core.helpers.untrusted import unquote

CLIENT_MODULE = "sra_agent_core.helpers.client"
REGION = "us-east-1"
MGMT = "111111111111"
MEMBER = "222222222222"
OTHER_MEMBER = "333333333333"
ORG_ROOT = "r-abc1"


def summary(account_id, detailed_status="SUCCEEDED", stack_id="arn:aws:cloudformation:stack/x"):
    """Build one ListStackInstances summary.

    Args:
        account_id: The account the instance is in.
        detailed_status: The StackInstanceStatus.DetailedStatus value.
        stack_id: The StackId, or "" for an instance that never created a stack.

    Returns:
        The summary mapping, shaped as CloudFormation returns it.
    """
    body = {
        "Account": account_id,
        "Region": REGION,
        "StackInstanceStatus": {"DetailedStatus": detailed_status},
    }
    if stack_id:
        body["StackId"] = stack_id
    return body


def client_for(*pages, org_units=(ORG_ROOT,), permission_model="SERVICE_MANAGED"):
    """Build a mock CloudFormation client that answers both calls this module makes.

    Args:
        *pages: One dict per ``ListStackInstances`` page, as the API returns them.
        org_units: The StackSet's OrganizationalUnitIds.
        permission_model: The StackSet's PermissionModel.

    Returns:
        The mock client. ``get_paginator`` is wired because ``paginate_all`` goes through botocore's
        paginator rather than calling the operation directly -- mocking the operation alone would
        make every test pass against a module that never paginates.
    """
    client = MagicMock()
    client.describe_stack_set.return_value = {
        "StackSet": {
            "PermissionModel": permission_model,
            "OrganizationalUnitIds": list(org_units),
        }
    }
    client.get_paginator.return_value.paginate.return_value = list(pages)
    return client


def page(*summaries):
    """Build one ListStackInstances page.

    Args:
        *summaries: The summaries on this page.

    Returns:
        The page mapping.
    """
    return {"Summaries": list(summaries)}


def read(client, region=REGION, management_account_id="", caller_id="", **kwargs):
    """Read deployments against a mock client, through the real safe_call and paginate_all.

    Args:
        client: The mock CloudFormation client.
        region: The region to resolve in.
        management_account_id: The management account to seed, if any.
        caller_id: The caller's account, if any.
        **kwargs: Further resolve_role_deployments arguments.

    Returns:
        The whole read, map and note.
    """
    with patch(f"{CLIENT_MODULE}.boto3.client", return_value=client):
        return resolve_role_deployments(region, management_account_id, caller_id, **kwargs)


def resolve(client, region=REGION, management_account_id="", caller_id="", **kwargs):
    """Resolve deployments against a mock client and keep only the map.

    Args:
        client: The mock CloudFormation client.
        region: The region to resolve in.
        management_account_id: The management account to seed, if any.
        caller_id: The caller's account, if any.
        **kwargs: Further resolve_role_deployments arguments.

    Returns:
        The resolved map, or None.
    """
    return read(client, region, management_account_id, caller_id, **kwargs).deployments


class TestWhatBecomesAuthority:
    """The shapes of answer that produce a usable map, and what they say."""

    def test_an_instance_with_a_stack_means_the_role_is_there(self):
        assert resolve(client_for(page(summary(MEMBER)))) == {MEMBER: True}

    def test_every_page_is_walked(self):
        # Two pages, with an account named only on the second. Read as one page, that account would
        # be absent from the map -- and absence is what this module reads as "the role was never
        # deployed there", so a pagination bug does not lose information, it invents a false claim.
        client = client_for(page(summary(MEMBER)), page(summary(OTHER_MEMBER)))
        assert resolve(client) == {MEMBER: True, OTHER_MEMBER: True}

    def test_an_instance_that_never_created_a_stack_is_the_one_claim_made(self):
        # No StackId and a terminal create failure. This is the only shape this module asserts a
        # missing role from, and it is the state of an account a rollout tried and could not reach.
        client = client_for(page(summary(MEMBER, "FAILED", stack_id="")))
        assert resolve(client) == {MEMBER: False}

    def test_the_management_account_is_added_rather_than_looked_for(self):
        # A service-managed StackSet targeting the organization root deploys to member accounts
        # only, so the management account has no stack instance however healthy its role is -- the
        # org template creates it as a direct resource. Without this it would be the one account the
        # run confidently reported as missing the role it certainly has.
        client = client_for(page(summary(MEMBER)))
        assert resolve(client, management_account_id=MGMT) == {MEMBER: True, MGMT: True}

    def test_a_second_regions_failed_instance_does_not_override_a_succeeded_one(self):
        # IAM is global and the template deploys to one region, so this should not arise; combined
        # with ``or`` rather than last-value-wins anyway, because the cost of being wrong is
        # claiming a deployed role is absent.
        client = client_for(page(summary(MEMBER), summary(MEMBER, "FAILED", stack_id="")))
        assert resolve(client) == {MEMBER: True}


class TestAnOperationStatusIsNotTheRolesExistence:
    """The distinction the first version of this module got backwards, one test per way.

    ``DetailedStatus`` describes the last *operation* on a stack instance, not whether a role
    exists in the account now. Reading anything other than SUCCEEDED as "no role" told customers
    to deploy roles they already had. ``StackId`` is the direct signal: it is populated only once
    CloudFormation has created a stack, and the org template's stack contains exactly one resource.
    """

    def test_a_failed_update_leaves_the_role_the_create_put_there(self):
        client = client_for(page(summary(MEMBER, "FAILED")))
        assert resolve(client) == {MEMBER: True}

    def test_inoperable_comes_from_a_failed_delete_so_the_stack_is_still_there(self):
        client = client_for(page(summary(MEMBER, "INOPERABLE")))
        assert resolve(client) == {MEMBER: True}

    def test_an_instance_mid_operation_is_not_an_absent_role(self):
        for status in ("PENDING", "RUNNING"):
            client = client_for(page(summary(MEMBER, status)))
            assert resolve(client) == {MEMBER: True}, status

    def test_a_suspended_account_is_not_an_absent_role(self):
        client = client_for(page(summary(MEMBER, "SKIPPED_SUSPENDED_ACCOUNT")))
        assert resolve(client) == {MEMBER: True}

    def test_a_summary_with_no_status_at_all_is_not_an_absent_role(self):
        # StackInstanceStatus declares no required members, so this shape is legal.
        client = client_for(page({"Account": MEMBER, "Region": REGION, "Status": "CURRENT"}))
        assert resolve(client) == {MEMBER: True}


class TestWhatIsDiscarded:
    """Every shape that must produce no authority, and therefore no change in behaviour."""

    def test_a_refused_read_is_not_authority(self):
        # The commonest cause is a customer who deployed the per-account template and has no
        # StackSet at all. That is a documented deployment option, not an error, so it degrades to
        # the behaviour this module did not exist for.
        client = MagicMock()
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "DescribeStackSet"
        )
        assert resolve(client, management_account_id=MGMT) is None

    def test_a_missing_stackset_is_not_authority(self):
        client = MagicMock()
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "StackSetNotFoundException", "Message": "not found"}},
            "DescribeStackSet",
        )
        assert resolve(client, management_account_id=MGMT) is None

    def test_a_refused_instance_list_is_not_authority(self):
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "ListStackInstances"
        )
        assert resolve(client, management_account_id=MGMT) is None

    def test_a_truncated_list_is_discarded_rather_than_used(self):
        # The branch that would be actively wrong rather than merely incomplete: accounts past the
        # cap are indistinguishable from accounts with no instance, so a prefix would report the
        # role missing from accounts it is deployed to. Same rule as Lookup.require_complete.
        client = client_for(page(summary(MEMBER), summary(OTHER_MEMBER)))
        with patch.object(_role_rollout, "_MAX_INSTANCES", 1):
            assert resolve(client, management_account_id=MGMT) is None

    def test_a_stackset_with_no_instances_is_not_authority(self):
        # Far likelier the wrong StackSet, or one whose first deployment has not started, than a
        # real claim that no account in the organization has the role.
        assert resolve(client_for(page()), management_account_id=MGMT) is None

    def test_an_unreadable_summary_voids_the_whole_answer(self):
        # Not "skip that one": absence from this map is a claim, so dropping an account we could not
        # parse would assert the strongest thing about the account we understood least.
        assert resolve(client_for(page(summary(MEMBER), "not-a-mapping"))) is None

    def test_a_summary_naming_no_account_voids_the_whole_answer(self):
        assert resolve(client_for(page(summary(MEMBER), {"Region": REGION}))) is None


class TestAbsenceOnlyMeansSomethingIfTheStackSetAimedThere:
    """Why ``DescribeStackSet`` is called at all, having once been argued away as redundant.

    A successful instance list does prove the StackSet exists, which was the reason given for
    dropping this call. What it cannot say is whether the StackSet was ever *aimed* at an account
    missing from it -- and absence is the case this whole feature reports on. Aimed at two OUs out
    of five it says nothing about the other three.
    """

    def test_a_root_targeted_stackset_gives_absence_its_meaning(self):
        assert resolve(client_for(page(summary(MEMBER)), org_units=(ORG_ROOT,))) == {MEMBER: True}

    def test_an_ou_scoped_stackset_yields_no_authority_at_all(self):
        client = client_for(page(summary(MEMBER)), org_units=("ou-abc1-11111111",))
        assert resolve(client) is None

    def test_an_ou_scoped_stackset_is_not_even_listed(self):
        # Asked first because it is the cheaper call and nothing the list could say would be usable.
        client = client_for(page(summary(MEMBER)), org_units=("ou-abc1-11111111",))
        resolve(client)
        assert client.get_paginator.called is False

    def test_a_mixture_of_root_and_ou_targets_is_not_trusted(self):
        client = client_for(page(summary(MEMBER)), org_units=(ORG_ROOT, "ou-abc1-11111111"))
        assert resolve(client) is None

    def test_a_self_managed_stackset_yields_no_authority(self):
        # It has no organizational targeting at all, so there is no set of accounts it was supposed
        # to reach and nothing absence can be measured against.
        client = client_for(page(summary(MEMBER)), permission_model="SELF_MANAGED")
        assert resolve(client) is None

    def test_a_stackset_naming_no_units_yields_no_authority(self):
        client = client_for(page(summary(MEMBER)), org_units=())
        assert resolve(client) is None


class TestHowTheStackSetIsAddressed:
    """The one setting, and how the StackSet is addressed from wherever the run is."""

    def test_the_default_stackset_is_the_one_the_shipped_template_creates(self):
        client = client_for(page(summary(MEMBER)))
        resolve(client)
        assert client.describe_stack_set.call_args.kwargs["StackSetName"] == DEFAULT_ROLE_STACK_SET
        paginate = client.get_paginator.return_value.paginate
        assert paginate.call_args.kwargs["StackSetName"] == DEFAULT_ROLE_STACK_SET

    def test_the_operation_the_action_manifest_declares_is_the_one_paginated(self):
        client = client_for(page(summary(MEMBER)))
        resolve(client)
        assert client.get_paginator.call_args.args == ("list_stack_instances",)

    def test_a_renamed_stackset_is_read(self):
        client = client_for(page(summary(MEMBER)))
        with patch.dict(os.environ, {ROLE_STACK_SET_ENV: "TheirOwnName"}):
            resolve(client)
        assert client.describe_stack_set.call_args.kwargs["StackSetName"] == "TheirOwnName"

    def test_from_the_management_account_neither_call_passes_call_as(self):
        # The call a management-account run always made, unchanged: SELF is the default, so it is
        # not spelled.
        client = client_for(page(summary(MEMBER)))
        resolve(client, management_account_id=MGMT, caller_id=MGMT)
        assert "CallAs" not in client.describe_stack_set.call_args.kwargs
        assert "CallAs" not in client.get_paginator.return_value.paginate.call_args.kwargs

    def test_without_a_management_account_neither_call_passes_call_as(self):
        # Nothing to be a delegated administrator of, so there is no other way to ask.
        client = client_for(page(summary(MEMBER)))
        resolve(client, management_account_id="", caller_id=MEMBER)
        assert "CallAs" not in client.describe_stack_set.call_args.kwargs
        assert "CallAs" not in client.get_paginator.return_value.paginate.call_args.kwargs

    def test_from_any_other_account_both_calls_ask_as_a_delegated_administrator(self):
        # A service-managed StackSet lives in the management account even when a delegated
        # administrator created it, so from the audit account it can only be read this way.
        client = client_for(page(summary(MEMBER)))
        assert resolve(client, management_account_id=MGMT, caller_id=OTHER_MEMBER) == {
            MEMBER: True,
            MGMT: True,
        }
        assert client.describe_stack_set.call_args.kwargs["CallAs"] == "DELEGATED_ADMIN"
        paginate = client.get_paginator.return_value.paginate
        assert paginate.call_args.kwargs["CallAs"] == "DELEGATED_ADMIN"

    def test_an_unregistered_describe_is_logged_not_reported(self, caplog):
        # The registration is optional, so its absence is a deployment choice: no report line, and
        # the log offers the registration as optional, with what it grants.
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "ValidationError", "Message": "not a delegated administrator"}},
            "DescribeStackSet",
        )
        with caplog.at_level(logging.INFO):
            outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert outcome.deployments is None
        assert outcome.note == ""
        logged = " ".join(
            r.getMessage() for r in caplog.records if r.name == _role_rollout.__name__
        )
        assert "member.org.stacksets.cloudformation.amazonaws.com" in logged
        assert "optional" in logged
        assert "deploy StackSets into every member account" in logged
        # Nothing above info from any logger, safe_call's included: the registration is a
        # deployment choice, not a defect.
        assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []

    def test_an_unregistered_instance_list_is_logged_not_reported(self, caplog):
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {
                "Error": {
                    "Code": "ValidationError",
                    "Message": "Account used is not a delegated administrator",
                }
            },
            "ListStackInstances",
        )
        with caplog.at_level(logging.INFO):
            outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert outcome.deployments is None
        assert outcome.note == ""
        logged = " ".join(
            r.getMessage() for r in caplog.records if r.name == _role_rollout.__name__
        )
        assert "member.org.stacksets.cloudformation.amazonaws.com" in logged
        # Nothing above info from any logger, safe_call's included: the registration is a
        # deployment choice, not a defect.
        assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []

    def test_an_iam_refused_instance_list_names_the_grant_not_the_registration(self):
        # An IAM refusal names the grant and pManagementAccountId, not the registration.
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "ListStackInstances"
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert outcome.deployments is None
        assert "ReadRoleDeploymentCoverage" in outcome.note
        assert "pManagementAccountId" in outcome.note
        assert "member.org.stacksets.cloudformation.amazonaws.com" not in outcome.note
        assert "access_denied rather than role_not_deployed" in outcome.note
        # The remedy after the note is the only one: the parenthesis names the operation and code.
        assert "(cloudformation.list_stack_instances: AccessDenied)" in outcome.note
        assert "IAM permissions" not in outcome.note
        assert GRANT_CLAUSE_MARKER not in outcome.note

    def test_an_explicit_deny_keeps_the_policy_type_in_the_note(self):
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": (
                        "User: arn:aws:sts::123456789012:assumed-role/r/s is not authorized to "
                        "perform: cloudformation:ListStackInstances with an explicit deny in a "
                        "service control policy"
                    ),
                }
            },
            "ListStackInstances",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        # The refused action is the call's own, so the parenthesis does not repeat it.
        assert (
            "(cloudformation.list_stack_instances: AccessDenied; an explicit deny in a service "
            "control policy refused it)"
        ) in unquote(outcome.note)
        assert "arn:aws" not in outcome.note
        # One remedy: the SCP named in the parenthesis. A role grant would not lift the deny.
        assert "the agent's role needs" not in outcome.note
        assert "pManagementAccountId" not in outcome.note

    def test_a_refused_ambient_assume_role_gets_one_remedy_in_the_note(self):
        # The agent's own credentials could not make their AssumeRole: safe_call's clause says to
        # fix those credentials, and a StackSet grant on the role would not help.
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": (
                        "User: arn:aws:sts::123456789012:assumed-role/r/s is not authorized to "
                        "perform: sts:AssumeRole on resource: arn:aws:iam::123456789012:role/x"
                    ),
                }
            },
            "ListStackInstances",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert "so fix the credentials the agent runs as" in outcome.note
        assert "the agent's role needs" not in outcome.note
        assert "pManagementAccountId" not in outcome.note
        assert "arn:aws" not in outcome.note

    def test_an_scp_that_allows_nothing_gets_no_role_grant_in_the_note(self):
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": (
                        "User: arn:aws:sts::123456789012:assumed-role/r/s is not authorized to "
                        "perform: cloudformation:ListStackInstances because no service control "
                        "policy allows the cloudformation:ListStackInstances action"
                    ),
                }
            },
            "ListStackInstances",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert "no service control policy allows it" in outcome.note
        assert "the agent's role needs" not in outcome.note
        assert GRANT_CLAUSE_MARKER not in outcome.note

    def test_an_iam_refused_describe_names_the_grant_not_the_registration(self):
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "DescribeStackSet"
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert "ReadRoleDeploymentCoverage" in outcome.note
        assert "member.org.stacksets.cloudformation.amazonaws.com" not in outcome.note
        assert "(cloudformation.describe_stack_set: AccessDeniedException)" in outcome.note
        assert GRANT_CLAUSE_MARKER not in outcome.note

    def test_a_stackset_read_the_role_lacks_keeps_the_grant_remedy(self):
        # IAM names one of the two reads and says the identity-based policy allows nothing: the
        # grant is the fix, so the remedy stays, naming both reads.
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": (
                        "User: arn:aws:sts::123456789012:assumed-role/r/s is not authorized to "
                        "perform: cloudformation:ListStackInstances because no identity-based "
                        "policy allows the cloudformation:ListStackInstances action"
                    ),
                }
            },
            "ListStackInstances",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert (
            "(cloudformation.list_stack_instances: AccessDenied; no identity-based policy allows "
            "it)"
        ) in unquote(outcome.note)
        assert (
            "the agent's role needs cloudformation:DescribeStackSet and "
            "cloudformation:ListStackInstances on the StackSet in the management account"
        ) in outcome.note
        assert GRANT_CLAUSE_MARKER not in outcome.note
        assert "arn:aws" not in outcome.note

    def test_a_throttled_read_is_reported_without_a_remedy(self):
        # Reported, with no remedy.
        client = client_for()
        client.get_paginator.return_value.paginate.side_effect = ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}},
            "ListStackInstances",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert "access_denied rather than role_not_deployed" in outcome.note
        assert (
            "(cloudformation.list_stack_instances: ThrottlingException; the service throttled this "
            "read" in unquote(outcome.note)
        )
        assert "Rate exceeded" not in outcome.note
        assert "member.org.stacksets.cloudformation.amazonaws.com" not in outcome.note
        assert "ReadRoleDeploymentCoverage" not in outcome.note

    def test_an_unrelated_validation_error_is_not_read_as_a_missing_registration(self):
        # A ValidationError without the not-registered phrase gets no remedy.
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "ValidationError", "Message": "1 validation error detected"}},
            "DescribeStackSet",
        )
        outcome = read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        assert "access_denied rather than role_not_deployed" in outcome.note
        assert "member.org.stacksets.cloudformation.amazonaws.com" not in outcome.note
        assert "ReadRoleDeploymentCoverage" not in outcome.note

    def test_the_describe_log_suggests_the_same_remedy_as_the_report(self, caplog):
        # The log gives the same remedy as the report.
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeStackSet"
        )
        with caplog.at_level(logging.INFO, logger=_role_rollout.__name__):
            read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER)
        logged = " ".join(
            r.getMessage() for r in caplog.records if r.name == _role_rollout.__name__
        )
        assert "ReadRoleDeploymentCoverage" in logged
        assert "member.org.stacksets.cloudformation.amazonaws.com" not in logged

    def test_a_missing_stackset_is_not_reported_from_a_delegated_administrator(self, caplog):
        # The registration worked; the StackSet simply does not exist.
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "StackSetNotFoundException", "Message": "no such StackSet"}},
            "DescribeStackSet",
        )
        with caplog.at_level(logging.INFO):
            assert read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER).note == ""
        assert [r for r in caplog.records if r.levelno >= logging.WARNING] == []

    def test_a_refused_read_from_the_management_account_is_not_reported(self):
        # Nothing to register there; it stays in the log as it always did.
        client = client_for(page(summary(MEMBER)))
        client.describe_stack_set.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "denied"}}, "DescribeStackSet"
        )
        assert read(client, management_account_id=MGMT, caller_id=MGMT).note == ""

    def test_a_successful_read_says_nothing(self):
        client = client_for(page(summary(MEMBER)))
        assert read(client, management_account_id=MGMT, caller_id=OTHER_MEMBER).note == ""


class TestNoRoleInTheManagementAccount:
    """``SRA_AGENT_MANAGEMENT_ROLE=none`` and the management account's entry in the map."""

    def test_the_management_account_is_not_marked_as_holding_a_role(self):
        # The customer said there is none, so the map must not say otherwise.
        client = client_for(page(summary(MEMBER)))
        assert resolve(
            client, management_account_id=MGMT, caller_id=OTHER_MEMBER, management_role_absent=True
        ) == {MEMBER: True}

    def test_without_the_setting_it_still_is(self):
        client = client_for(page(summary(MEMBER)))
        assert resolve(client, management_account_id=MGMT, caller_id=OTHER_MEMBER) == {
            MEMBER: True,
            MGMT: True,
        }
