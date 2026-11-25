# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._sources choosing which credential set answers a check.

Two failures are worth different amounts here. Selecting the expensive source when a cheap one
exists produces correct verdicts slowly, and is invisible in the output, it shows up only as a run
that could not reach past 20 accounts. Selecting a source nothing can read produces no verdict at
all, and a check absent from a batch has its previously recorded findings resolved, reported as
fixed on the strength of a run that never looked. So the gates below are asymmetric on purpose: an
unreadable source is rejected at import, and a suboptimal one is asserted against the named set.
"""

import dataclasses
import importlib

import pytest

from sra_agent_core.assess._sources import (
    _assert_routable,
    account_local_checks,
    is_org_level,
    select_source,
)
from sra_agent_core.checks import (
    EVIDENCE_SOURCE_ACCOUNT_LOCAL,
    EVIDENCE_SOURCE_AGGREGATOR,
    EVIDENCE_SOURCE_ORG_ADMIN,
    CheckDefinition,
    all_checks,
    get_check,
)

SOURCES_MODULE = "sra_agent_core.assess._sources"


def hand_built(**overrides):
    """Build a CheckDefinition without going through the registry.

    Args:
        **overrides: Fields to set, over a minimal valid row.

    Returns:
        The definition.
    """
    row = {
        "check_id": "SRA-TEST-01",
        "title": "t",
        "service": "Test",
        "account_type": "application",
        "scope": "regional",
        "origin": "docs",
    }
    return dataclasses.replace(CheckDefinition.from_json(row), **overrides)


class TestSelectSource:
    """Which of a check's declared sources this run actually reads it from."""

    def test_the_cheapest_routed_source_wins(self):
        check = hand_built(
            evidence_sources=(EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL)
        )
        assert select_source(check) == EVIDENCE_SOURCE_ORG_ADMIN

    def test_an_unrouted_source_is_skipped_for_the_next_one(self, monkeypatch):
        # The whole point of keeping the two tables apart: the declaration says the
        # organization-level path exists, this run says it cannot read it yet, and the check is
        # still graded rather than falling through to nothing.
        monkeypatch.setattr(
            SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES",
            {"SRA-TEST-01": frozenset({EVIDENCE_SOURCE_ORG_ADMIN})},
        )
        check = hand_built(
            evidence_sources=(EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL)
        )
        assert select_source(check) == EVIDENCE_SOURCE_ACCOUNT_LOCAL

    def test_a_definition_that_declares_nothing_is_refused(self):
        # Rather than defaulting. A definition with no declaration did not come from the registry,
        # and guessing account_local for it would route a check by accident and look deliberate.
        with pytest.raises(ValueError, match="declares no evidence sources"):
            select_source(hand_built())

    def test_a_check_with_every_source_unrouted_is_refused(self, monkeypatch):
        # Unreachable through the real table, which ``_assert_routable`` guards at import. Reached
        # here by patching the table, because that is exactly the edit the guard exists for: falling
        # through would return None, which reads downstream as "not organization-level" and fans the
        # run out into every account rather than failing.
        monkeypatch.setattr(
            SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES",
            {"SRA-TEST-01": frozenset({EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL})},
        )
        check = hand_built(
            evidence_sources=(EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL)
        )
        with pytest.raises(ValueError, match="no routable evidence source"):
            select_source(check)

    @pytest.mark.parametrize(
        "check_id",
        ["SRA-CLOUDTRAIL-01", "SRA-ORGANIZATIONS-01", "SRA-SECURITYHUB-04", "SRA-CONFIG-04"],
    )
    def test_a_designated_account_check_reads_organization_wide(self, check_id):
        assert select_source(get_check(check_id)) == EVIDENCE_SOURCE_ORG_ADMIN

    # No test that every shipped check selects something readable: ``select_source`` iterates the
    # check's own declaration and either returns a member of it or raises, so asserting the result
    # is in ``evidence_sources`` is a tautology. The only content left is "does not raise", and
    # neither raise path can be reached by a shipped check, ``assert_declarations`` refuses an
    # empty declaration when the registry loads, and ``_assert_routable`` refuses a check with every
    # source unrouted when this module imports. That guarantee is what the gates below are for.


class TestUnroutedSourcesToday:
    """What this package can and cannot read yet, asserted as the state it is actually in.

    These tests are the ones that change when a gatherer lands. They exist so that landing one is a
    visible edit here rather than a silent change in how many accounts a run costs.
    """

    def test_the_config_recorder_checks_still_read_per_account(self):
        # The organization aggregator reports per source, not per member account, so these three
        # stay on each account's recorder read (see _sources.UNROUTED_EVIDENCE_SOURCES).
        for check_id in ("SRA-CONFIG-01", "SRA-CONFIG-02", "SRA-CONFIG-03"):
            assert select_source(get_check(check_id)) == EVIDENCE_SOURCE_ACCOUNT_LOCAL, check_id

    def test_exactly_the_account_local_residue_still_needs_credentials_in_the_account(self):
        # This used to assert that no application-typed check read organization-wide, which was the
        # inertness claim while every organization-level path was unrouted. GuardDuty's are routed
        # now, so the claim becomes the specific one: these eight rows are what a per-account role
        # is still needed for, and they are the reason MAX_ACCOUNTS_PER_RUN still bounds anything.
        #
        # Pinned by name rather than counted, because each one is here for its own reason and adding
        # a ninth should have to be argued for:
        # * CONFIG-01/02/03: an organization aggregator's source is the organization, not a member.
        # * CONFIG-06: Config does not record its own delivery channel as a resource type.
        # * CONFIG-10: no aggregator API reports a recorder's recordingGroup.
        # * SECURITYHUB-01 and -12: the central-configuration path needs the organization to use
        #   central configuration at all.
        # * SECURITYHUB-14: DescribeSecurityHubV2 answers only for the account that calls it.
        # GUARDDUTY-02 left this set because enrolled members use the administrator's finding
        # publishing frequency, so the administrator answers for them.
        local = {check.check_id for check in all_checks() if not is_org_level(select_source(check))}
        assert local == {
            "SRA-CONFIG-01",
            "SRA-CONFIG-02",
            "SRA-CONFIG-03",
            "SRA-CONFIG-06",
            "SRA-CONFIG-10",
            "SRA-SECURITYHUB-01",
            "SRA-SECURITYHUB-12",
            "SRA-SECURITYHUB-14",
        }

    def test_every_guardduty_member_check_now_reads_organization_wide(self):
        # The other side: fourteen rows that needed a role deployed in every member account are now
        # answered from the delegated administrator, which is what stops coverage scaling with role
        # deployments.
        for check_id in (
            "SRA-GUARDDUTY-01",
            "SRA-GUARDDUTY-03",
            *(f"SRA-GUARDDUTY-{n:02d}" for n in range(4, 13)),
            "SRA-GUARDDUTY-17",
            "SRA-GUARDDUTY-18",
            "SRA-GUARDDUTY-19",
        ):
            assert is_org_level(select_source(get_check(check_id))), check_id

    def test_deleting_an_entry_is_what_changes_the_routing(self, monkeypatch):
        # Paired with the test above so "nothing reads organization-wide" cannot pass because the
        # selection is broken. Removing the entry, and nothing else, moves CONFIG-01 to the
        # aggregator.
        assert select_source(get_check("SRA-CONFIG-01")) == EVIDENCE_SOURCE_ACCOUNT_LOCAL
        monkeypatch.setattr(SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES", {})
        assert select_source(get_check("SRA-CONFIG-01")) == EVIDENCE_SOURCE_AGGREGATOR

    # No test that every entry names a source its check declares: that is the stale-entry half of
    # ``_assert_routable``, which runs on this table at import, so the assertion could only fail in
    # a module that failed to import. It is exercised on a synthetic table in TestRoutableGate.


class TestRoutableGate:
    """What _assert_routable refuses at import."""

    def test_the_gate_is_called_at_import_and_not_merely_defined(self, monkeypatch):
        """Deleting the module-level ``_assert_routable()`` call is what this catches.

        Every other test here calls the gate directly, so all of them would still pass with that one
        line gone and what ships then is a table nothing checks. Both halves matter: a stale
        entry suppresses a path that works, and a check with every source listed unrouted is graded
        from nowhere, which resolves its recorded findings as fixed on a run that never looked.

        Driven by reimporting the module with an inconsistent declaration table rather than by
        calling the gate, because "the gate runs" is the one claim here that calling it cannot make.
        """
        monkeypatch.setattr(
            "sra_agent_core.checks._evidence_sources.EVIDENCE_SOURCES",
            {"SRA-CONFIG-01": (EVIDENCE_SOURCE_AGGREGATOR, EVIDENCE_SOURCE_ACCOUNT_LOCAL)},
        )
        try:
            with pytest.raises(ValueError, match="no evidence declaration"):
                importlib.reload(importlib.import_module(SOURCES_MODULE))
        finally:
            # Restored here rather than at teardown: the failed reload leaves the module holding the
            # patched table, and every later test in the run selects sources through it.
            monkeypatch.undo()
            importlib.reload(importlib.import_module(SOURCES_MODULE))

    def test_an_entry_for_a_check_that_does_not_exist_is_rejected(self, monkeypatch):
        monkeypatch.setattr(
            SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES",
            {"SRA-GONE-01": frozenset({EVIDENCE_SOURCE_ORG_ADMIN})},
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _assert_routable()

    def test_an_entry_naming_a_source_the_check_no_longer_declares_is_rejected(self, monkeypatch):
        # SRA-CONFIG-01 declares aggregator, not org_admin. The realistic cause is the declaration
        # being changed while this table was not, in which case the path it now names is unrouted
        # with nothing recording that.
        monkeypatch.setattr(
            SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES",
            {"SRA-CONFIG-01": frozenset({EVIDENCE_SOURCE_ORG_ADMIN})},
        )
        with pytest.raises(ValueError, match="no longer matches the declaration"):
            _assert_routable()

    def test_a_check_with_every_source_unrouted_is_rejected(self, monkeypatch):
        # The one outcome no amount of cost saving is worth: the check would be graded from nowhere,
        # and its previously recorded findings resolved as fixed by a run that never looked.
        monkeypatch.setattr(
            SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES",
            {
                "SRA-CONFIG-01": frozenset(
                    {EVIDENCE_SOURCE_AGGREGATOR, EVIDENCE_SOURCE_ACCOUNT_LOCAL}
                )
            },
        )
        with pytest.raises(ValueError, match="nothing"):
            _assert_routable()


class TestIsOrgLevel:
    """The only comparison callers should make between two sources."""

    @pytest.mark.parametrize(
        "source, expected",
        [
            (EVIDENCE_SOURCE_ORG_ADMIN, True),
            (EVIDENCE_SOURCE_AGGREGATOR, True),
            (EVIDENCE_SOURCE_ACCOUNT_LOCAL, False),
        ],
    )
    def test_the_two_organization_level_sources_cost_the_same(self, source, expected):
        # org_admin and aggregator differ in what a verdict grounded in them can claim, which is a
        # reporting question. They do not differ in cost, and this is the cost question.
        assert is_org_level(source) is expected

    def test_an_unknown_source_raises_rather_than_reading_as_per_account(self):
        # Returning False for an unrecognized string would fan a run out over it, quietly, which is
        # the expensive answer arrived at by not knowing.
        with pytest.raises(KeyError):
            is_org_level("cheap")


class TestWhatTheAccountCapCosts:
    """The residue the per-account fan-out is still needed for, derived rather than listed.

    ``MAX_ACCOUNTS_PER_RUN`` used to bound how much of an organization a run could see at all. Now
    it bounds how many accounts a run assumes a role in, and every check readable from a delegated
    administrator answers for the rest regardless so what the cap costs is exactly this set, and
    the run says so by name when it drops an account.
    """

    def test_it_is_the_eight_rows_that_still_need_a_principal_in_the_account(self):
        # Pinned by name rather than recomputed from select_source, which is what this function is
        # implemented as: comparing it against its own body cannot fail, and the thing worth
        # protecting is the decision. An account a run cannot assume into loses only these eight
        # of seventy-six, so a ninth row appearing here should have to be argued for.
        assert account_local_checks() == {
            "SRA-CONFIG-01",
            "SRA-CONFIG-02",
            "SRA-CONFIG-03",
            "SRA-CONFIG-06",
            "SRA-CONFIG-10",
            "SRA-SECURITYHUB-01",
            "SRA-SECURITYHUB-12",
            "SRA-SECURITYHUB-14",
        }

    def test_promoting_a_source_shrinks_it_without_touching_this_module(self, monkeypatch):
        # Derived from the routing on purpose. A list would have to be edited in step with every
        # promotion, and the failure mode of forgetting is a run that overstates what the cap cost.
        before = account_local_checks()
        monkeypatch.setattr(SOURCES_MODULE + ".UNROUTED_EVIDENCE_SOURCES", {})
        assert account_local_checks() < before
