# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.role_deployment -- the registry behind one report sentence.

Every test here is about the same asymmetry. Answering "the role is not deployed in this account"
when it is sends the customer to redeploy something already deployed and discredits the rest of the
report; answering "access was denied" when the role is genuinely absent is what the package did
before this module existed. So the whole design is a bias toward the second, and these tests pin the
bias rather than the mechanism: every uncertain state has to answer False.
"""

import logging

import pytest

from sra_agent_core.helpers.role_deployment import (
    MANAGEMENT_ROLE_ENV,
    clear_role_deployments,
    is_management_account,
    management_role_declared_absent,
    record_role_deployments,
    role_deployments,
    role_is_deployed,
    role_is_undeployed,
)

DEPLOYED = "111111111111"
MISSING = "222222222222"
UNKNOWN = "333333333333"


class TestWithoutAuthority:
    """Nothing resolved, so nothing may be claimed.

    This is the state of every customer who deployed the role per-account, every run whose agent
    lacks cloudformation:ListStackInstances, and every process before its first assessment. It is
    therefore the common case, not an edge, and its answer has to be the pre-existing behaviour.
    """

    def test_an_unresolved_run_claims_nothing(self):
        assert role_is_undeployed(MISSING) is False

    def test_a_withdrawn_map_claims_nothing(self):
        # The reason record_role_deployments accepts None rather than letting the caller skip the
        # call: the MCP server process outlives many assessments, so a map from a run whose rollout
        # has since moved on must be actively withdrawn rather than left in place.
        record_role_deployments({MISSING: False})
        assert role_is_undeployed(MISSING) is True

        record_role_deployments(None)
        assert role_is_undeployed(MISSING) is False

    def test_an_empty_map_is_not_authority(self):
        # A StackSet that reports no instances at all is far likelier to be the wrong StackSet, or
        # one whose first deployment has not started, than a genuine claim that no account in the
        # organization has the role. Believing it would reclassify every refusal in the run.
        record_role_deployments({})
        assert role_is_undeployed(MISSING) is False

    def test_clearing_is_withdrawing(self):
        record_role_deployments({MISSING: False})
        clear_role_deployments()
        assert role_is_undeployed(MISSING) is False


class TestWithAuthority:
    """A resolved map, and the three answers it gives."""

    def test_an_account_the_stackset_reached_is_not_undeployed(self):
        record_role_deployments({DEPLOYED: True})
        assert role_is_undeployed(DEPLOYED) is False

    def test_an_account_absent_from_the_map_is_undeployed(self):
        record_role_deployments({DEPLOYED: True, MISSING: False})
        assert role_is_undeployed(UNKNOWN) is True

    @pytest.mark.parametrize(
        "deployments, account, deployed",
        [
            (None, DEPLOYED, False),
            ({}, DEPLOYED, False),
            ({DEPLOYED: True}, DEPLOYED, True),
            ({DEPLOYED: True}, UNKNOWN, False),
            ({MISSING: False}, MISSING, False),
            ({DEPLOYED: True}, "", False),
        ],
        ids=["no-record", "empty-record", "deployed", "absent", "failed-instance", "ambient"],
    )
    def test_only_a_record_listing_the_account_says_the_role_is_deployed(
        self, deployments, account, deployed
    ):
        record_role_deployments(deployments)
        assert role_is_deployed(account) is deployed

    def test_an_instance_that_exists_but_failed_is_undeployed(self):
        # The state most of an in-progress rollout is in. A stack instance that is PENDING, FAILED
        # or INOPERABLE is an account whose role cannot be assumed just as much as one with no
        # instance, so the value in the map is consulted rather than mere membership.
        record_role_deployments({MISSING: False})
        assert role_is_undeployed(MISSING) is True

    def test_the_ambient_account_is_never_the_subject(self):
        # "" is what current_target_account returns outside any routing block, and it means the call
        # used the agent's own credentials and assumed nothing. There is no customer role in the
        # question at all, so a map that happens not to mention the agent's account must not turn
        # its own refusals into a claim about a role that was never involved.
        record_role_deployments({DEPLOYED: True})
        assert role_is_undeployed("") is False


class TestHoldingAuthorityForOneRun:
    """The context manager, and the contract it leans on.

    ``role_deployments`` restores what it displaced rather than clearing. For that to be safe with
    two runs in one process, what it displaced has to be read by the same lock acquisition that
    publishes the new value -- otherwise a publish landing between the read and the write is
    captured as "previous" and put back over that thread's own value when the block ends. The atomic
    swap is ``record_role_deployments`` returning the value it replaced, so that is what is pinned.
    """

    def setup_method(self):
        clear_role_deployments()

    def test_publishing_returns_what_it_replaced(self):
        assert record_role_deployments({DEPLOYED: True}) is None
        previous = record_role_deployments({MISSING: False})
        assert previous is not None and dict(previous) == {DEPLOYED: True}
        # Withdrawing returns the map it withdrew, so a restore can put it back.
        assert dict(record_role_deployments(None) or {}) == {MISSING: False}

    def test_the_block_holds_its_map_and_then_restores_the_outer_one(self):
        record_role_deployments({DEPLOYED: True, MISSING: False})
        with role_deployments({UNKNOWN: False}):
            # Inside, only this run's map speaks: MISSING is not in it, so it is undeployed;
            # DEPLOYED is not in it either, and this map has no opinion in its favour.
            assert role_is_undeployed(UNKNOWN) is True
            assert role_is_undeployed(DEPLOYED) is True
        # Outside, the outer map is back, not an empty registry.
        assert role_is_undeployed(DEPLOYED) is False
        assert role_is_undeployed(MISSING) is True
        assert role_is_undeployed(UNKNOWN) is True

    def test_a_block_with_no_authority_withdraws_and_then_restores(self):
        record_role_deployments({MISSING: False})
        with role_deployments(None):
            assert role_is_undeployed(MISSING) is False
        assert role_is_undeployed(MISSING) is True

    def test_restores_even_when_the_run_raises(self):
        record_role_deployments({DEPLOYED: True, MISSING: False})
        try:
            with role_deployments({DEPLOYED: False}):
                assert role_is_undeployed(DEPLOYED) is True
                raise RuntimeError("the run failed")
        except RuntimeError:
            pass
        assert role_is_undeployed(DEPLOYED) is False
        assert role_is_undeployed(MISSING) is True


class TestTheManagementAccount:
    """The run's management account, held beside the map for the one refusal with two remedies."""

    def test_the_published_account_is_recognised(self):
        record_role_deployments(None, management_account_id=MISSING)
        assert is_management_account(MISSING) is True
        assert is_management_account(DEPLOYED) is False

    def test_the_ambient_account_is_never_it(self):
        record_role_deployments(None, management_account_id="")
        assert is_management_account("") is False

    def test_clearing_forgets_it(self):
        record_role_deployments(None, management_account_id=MISSING)
        clear_role_deployments()
        assert is_management_account(MISSING) is False

    def test_a_run_holds_it_and_restores_what_was_there_before(self):
        # The same lifetime as the map, for the same reason: the MCP server outlives many runs.
        record_role_deployments(None, management_account_id=DEPLOYED)
        with role_deployments(None, management_account_id=MISSING):
            assert is_management_account(MISSING) is True
        assert is_management_account(DEPLOYED) is True
        assert is_management_account(MISSING) is False


class TestTheManagementRoleSetting:
    """``SRA_AGENT_MANAGEMENT_ROLE``: only ``none`` means anything."""

    def test_unset_means_the_role_is_expected(self, monkeypatch):
        monkeypatch.delenv(MANAGEMENT_ROLE_ENV, raising=False)
        assert management_role_declared_absent() is False

    @pytest.mark.parametrize("value", ["none", "NONE", " None "])
    def test_none_in_any_case_means_there_is_no_role(self, monkeypatch, value):
        monkeypatch.setenv(MANAGEMENT_ROLE_ENV, value)
        assert management_role_declared_absent() is True

    @pytest.mark.parametrize("value", ["off", "false", "0", "no"])
    def test_anything_else_is_ignored_with_a_warning(self, monkeypatch, caplog, value):
        # Ignored rather than read as "none": a typo then costs a refused AssumeRole whose advice
        # names the setting, not a silently unassessed management account.
        monkeypatch.setenv(MANAGEMENT_ROLE_ENV, value)
        with caplog.at_level(logging.WARNING):
            assert management_role_declared_absent() is False
        assert MANAGEMENT_ROLE_ENV in caplog.text
