# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._verdict the vocabulary every predicate returns.

Two things are worth guarding here. First, the constructor's own rules: a FAIL with no gap or a
SKIP with no reason is a predicate bug, and catching it at construction is what makes it fail the
predicate's unit test rather than record_findings' per-item rejection twenty calls later. Second,
the PASS/SKIP distinction both write no finding, and confusing them is how a gap nobody looked
at gets reported as fixed.
"""

import dataclasses
from dataclasses import fields

import pytest

from sra_agent_core.assess._verdict import (
    SKIP_INCOMPLETE,
    SKIP_NOT_LOOKED_UP,
    VALID_SKIP_TYPES,
    VALID_VERDICTS,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SKIP,
    PredicateEntry,
    Unassessable,
    Verdict,
    failed,
    passed,
    skipped,
)
from sra_agent_core.helpers.contracts import ErrorType

CHECK = "SRA-CONFIG-01"
ACCOUNT = "111111111111"
REGION = "us-east-1"


class TestVocabulary:
    """The three verdicts and their set."""

    def test_valid_verdicts_holds_exactly_the_three(self):
        assert VALID_VERDICTS == {VERDICT_PASS, VERDICT_FAIL, VERDICT_SKIP}

    def test_verdicts_are_plain_strings(self):
        # Every value that reaches a ToolResponse or findings.json is a JSON scalar; an Enum
        # here would need unwrapping at each boundary.
        for verdict in VALID_VERDICTS:
            assert isinstance(verdict, str)


class TestConstructorRules:
    """__post_init__ rejects a verdict that could not be recorded."""

    def test_unknown_verdict_is_rejected(self):
        with pytest.raises(ValueError, match="verdict must be one of"):
            Verdict(check_id=CHECK, verdict="MAYBE", region=REGION, evidence="x")

    def test_a_check_id_the_registry_does_not_carry_is_rejected(self):
        # It has nowhere to draw a title, a severity or remediation from, so the writer would
        # reject it several tool calls later naming a check with no way back to the predicate.
        # Not made redundant by the engine's id match either: that compares the verdict's id to
        # the registered one, and a table registering an id that no longer exists upstream is
        # wrong in both places at once and passes the comparison.
        with pytest.raises(ValueError, match="not a check id in the registry"):
            passed("SRA-CONFIG-99", REGION, "fine")

    def test_every_registered_check_id_constructs(self):
        for check_id in ("SRA-CONFIG-01", "SRA-GUARDDUTY-01", "SRA-ORGANIZATIONS-01"):
            assert passed(check_id, REGION, "fine").check_id == check_id

    def test_fail_without_evidence_is_rejected(self):
        with pytest.raises(ValueError, match="must carry the evidence"):
            Verdict(check_id=CHECK, verdict=VERDICT_FAIL, region=REGION, evidence="  ", gap="g")

    def test_fail_without_gap_is_rejected(self):
        with pytest.raises(ValueError, match="must say why the observation is a gap"):
            Verdict(check_id=CHECK, verdict=VERDICT_FAIL, region=REGION, evidence="x", gap=" ")

    def test_skip_without_reason_is_rejected(self):
        with pytest.raises(ValueError, match="must say why the check was not evaluated"):
            Verdict(check_id=CHECK, verdict=VERDICT_SKIP, region=REGION, evidence="", reason="")

    def test_pass_needs_neither_gap_nor_reason(self):
        verdict = Verdict(check_id=CHECK, verdict=VERDICT_PASS, region=REGION, evidence="fine")
        assert verdict.gap == ""
        assert verdict.reason == ""

    def test_a_verdict_cannot_be_edited_after_construction(self):
        # Frozen so no stage downstream of the predicate can rewrite what it observed.
        verdict = passed(CHECK, REGION, "fine")
        with pytest.raises(Exception):
            verdict.evidence = "something else"


class TestBuilders:
    """The three factory functions."""

    def test_passed_reports_a_pass_carrying_its_evidence(self):
        verdict = passed(CHECK, REGION, "recorder is recording")
        assert verdict.verdict == VERDICT_PASS
        assert verdict.evidence == "recorder is recording"
        assert not verdict.is_fail
        assert not verdict.is_skip

    def test_failed_reports_a_fail_with_variant_and_context(self):
        verdict = failed(
            CHECK,
            REGION,
            "no recorder",
            "nothing is recorded",
            variant=1,
            remediation_context={"recorder_name": "default"},
        )
        assert verdict.is_fail
        assert verdict.variant == 1
        assert verdict.remediation_context["recorder_name"] == "default"

    def test_failed_context_is_copied_so_the_predicate_cannot_change_it_later(self):
        supplied = {"recorder_name": "default"}
        verdict = failed(CHECK, REGION, "no recorder", "gap", remediation_context=supplied)
        supplied["recorder_name"] = "mutated"
        assert verdict.remediation_context["recorder_name"] == "default"

    def test_failed_context_is_not_writable(self):
        verdict = failed(CHECK, REGION, "no recorder", "gap", remediation_context={"a": "b"})
        with pytest.raises(TypeError):
            verdict.remediation_context["a"] = "c"

    def test_failed_without_context_shares_the_empty_mapping(self):
        first = failed(CHECK, REGION, "e", "g")
        second = failed("SRA-CONFIG-02", REGION, "e", "g")
        assert first.remediation_context == {}
        assert first.remediation_context is second.remediation_context

    def test_skipped_reports_a_skip_carrying_its_reason_and_no_evidence(self):
        verdict = skipped(CHECK, REGION, "AccessDenied")
        assert verdict.is_skip
        assert verdict.reason == "AccessDenied"
        # A skipped check observed nothing, so any evidence text would be an invention.
        assert verdict.evidence == ""

    def test_a_skip_is_not_a_pass(self):
        # The distinction the whole module exists for: both write no finding, and only one of
        # them means the environment is fine.
        assert skipped(CHECK, REGION, "r").verdict != passed(CHECK, REGION, "e").verdict


class TestAsFinding:
    """Rendering a FAIL as a record_findings item."""

    def test_only_the_caller_owned_keys_are_emitted(self):
        item = failed(CHECK, REGION, "no recorder", "nothing recorded").as_finding(ACCOUNT)
        assert item == {
            "check_id": CHECK,
            "account_id": ACCOUNT,
            "region": REGION,
            "existing_value": "no recorder",
            "gap_description": "nothing recorded",
        }

    def test_no_registry_owned_field_is_authored_here(self):
        # A hollow finding is impossible rather than merely unlikely: the writer attaches the
        # title, severity and remediation from the registry, and nothing here can supply them.
        item = failed(CHECK, REGION, "e", "g", variant=0).as_finding(ACCOUNT)
        for owned in ("title", "severity", "base_severity", "remediation_steps", "service"):
            assert owned not in item

    def test_variant_is_included_only_when_the_predicate_chose_one(self):
        assert "remediation_variant" not in failed(CHECK, REGION, "e", "g").as_finding(ACCOUNT)
        assert (
            failed(CHECK, REGION, "e", "g", variant=2).as_finding(ACCOUNT)["remediation_variant"]
            == 2
        )

    def test_variant_zero_is_included(self):
        # Guards the truthiness mistake: variant 0 is the first branch, not "no variant".
        assert (
            failed(CHECK, REGION, "e", "g", variant=0).as_finding(ACCOUNT)["remediation_variant"]
            == 0
        )

    def test_remediation_context_is_a_plain_dict_the_writer_can_read(self):
        item = failed(CHECK, REGION, "e", "g", remediation_context={"region": REGION}).as_finding(
            ACCOUNT
        )
        assert item["remediation_context"] == {"region": REGION}
        assert type(item["remediation_context"]) is dict

    def test_empty_context_is_omitted_rather_than_sent_empty(self):
        assert "remediation_context" not in failed(CHECK, REGION, "e", "g").as_finding(ACCOUNT)

    @pytest.mark.parametrize(
        "verdict", [passed(CHECK, REGION, "e"), skipped(CHECK, REGION, "r")], ids=["pass", "skip"]
    )
    def test_only_a_fail_becomes_a_finding(self, verdict):
        with pytest.raises(ValueError, match="only a FAIL becomes a finding"):
            verdict.as_finding(ACCOUNT)


class TestAsUnassessed:
    """Rendering a SKIP as a record_findings exemption."""

    def test_the_identity_triple_only(self):
        item = skipped(CHECK, REGION, "AccessDenied").as_unassessed(ACCOUNT)
        assert item == {"check_id": CHECK, "account_id": ACCOUNT, "region": REGION}

    def test_the_reason_does_not_travel_to_disk(self):
        # A check that was not looked at has nothing to record about the account; the reason is
        # reported in the run's response instead.
        assert "reason" not in skipped(CHECK, REGION, "AccessDenied").as_unassessed(ACCOUNT)

    @pytest.mark.parametrize(
        "verdict",
        [passed(CHECK, REGION, "e"), failed(CHECK, REGION, "e", "g")],
        ids=["pass", "fail"],
    )
    def test_only_a_skip_is_unassessed(self, verdict):
        with pytest.raises(ValueError, match="only a SKIP is unassessed"):
            verdict.as_unassessed(ACCOUNT)


class TestAboutAnotherAccount:
    """Naming the account a verdict is about, for the reads that answer for somebody else.

    Almost every verdict leaves this unset: a read made inside an account is about that account, so
    the runner's attribution is already right. It exists for a delegated administrator answering for
    a hundred members, where filing every answer under the administrator would record a member's gap
    as the audit account's -- which is a finding on the wrong customer's console.
    """

    OTHER = "999999999999"

    def test_a_verdict_is_about_the_pass_until_it_says_otherwise(self):
        # The default is what keeps the other sixty-one checks' verdicts unable to name anybody.
        verdict = passed(CHECK, REGION, "fine")
        assert verdict.subject_account == ""
        assert verdict.account(ACCOUNT) == ACCOUNT

    def test_naming_an_account_overrides_the_pass_for_every_reader(self):
        verdict = passed(CHECK, REGION, "fine").about(self.OTHER)
        assert verdict.subject_account == self.OTHER
        assert verdict.account(ACCOUNT) == self.OTHER

    def test_the_original_is_untouched_so_one_verdict_can_serve_many_members(self):
        # A predicate builds one verdict and hands out a copy per member, so mutating in place would
        # make every member's answer the last member's.
        verdict = passed(CHECK, REGION, "fine")
        first = verdict.about(ACCOUNT)
        second = verdict.about(self.OTHER)
        assert verdict.subject_account == ""
        assert (first.subject_account, second.subject_account) == (ACCOUNT, self.OTHER)

    def test_the_finding_is_filed_against_the_named_account(self):
        # The line that decides whose console a customer is sent to.
        item = failed(CHECK, REGION, "e", "g").about(self.OTHER).as_finding(ACCOUNT)
        assert item["account_id"] == self.OTHER

    def test_the_exemption_is_filed_against_the_named_account(self):
        # And the line that decides whose findings stay open rather than being resolved by absence.
        item = skipped(CHECK, REGION, "r").about(self.OTHER).as_unassessed(ACCOUNT)
        assert item["account_id"] == self.OTHER

    def test_naming_nobody_means_the_pass_again_rather_than_an_error(self):
        # "" is the unset value, so this is a no-op here rather than a malformed id. It is still
        # wrong for a member-answering predicate, which has lost the account it was reading about --
        # and that is the engine's guard, because only the registration knows the predicate answers
        # for others.
        assert passed(CHECK, REGION, "fine").about("").account(ACCOUNT) == ACCOUNT

    @pytest.mark.parametrize(
        "account_id",
        ["12345", "not-an-account", "1234567890123", "11111111111a"],
        ids=["short", "words", "long", "letter"],
    )
    def test_an_id_that_is_not_an_account_is_refused_on_construction(self, account_id):
        # Refused here rather than at the writer, which would reject the item several calls later --
        # and until then the verdict reads as an answer about a real account. A malformed id is
        # worse than none, because none at least attributes to the pass.
        with pytest.raises(ValueError, match="12-digit AWS account id"):
            passed(CHECK, REGION, "fine").about(account_id)

    def test_the_refusal_says_what_to_do_instead(self):
        with pytest.raises(ValueError, match="leave it unset"):
            passed(CHECK, REGION, "fine").about("nope")


class TestUnassessable:
    """The exception a predicate raises when it has no evidence."""

    def test_it_is_an_exception_carrying_the_missing_thing(self):
        with pytest.raises(Unassessable, match="no audit account"):
            raise Unassessable("no audit account is recorded")

    def test_it_is_not_swallowed_by_a_bare_valueerror_handler(self):
        # The engine handles it separately from a predicate bug, so it must not be a ValueError.
        assert not issubclass(Unassessable, ValueError)

    def test_it_carries_the_kind_of_absence_beside_the_message(self):
        # The message is for a person and this is for everything else. It rides on the exception
        # because the engine cannot recover it: it sees the exception and not the lookup, so it
        # cannot tell which of a bundle's dozen reads the predicate required.
        raised = Unassessable("the recorder could not be read", skip_type=ErrorType.ACCESS_DENIED)
        assert raised.skip_type == "access_denied"
        assert str(raised) == "the recorder could not be read"

    def test_a_raiser_with_nothing_to_classify_says_so(self):
        assert Unassessable("no tool retrieves this yet").skip_type == ""


class TestSkipTypeVocabulary:
    """What kinds of absence a skip may claim, and why the set is wider than AWS's."""

    def test_every_aws_error_type_is_a_kind_of_skip(self):
        # Reused rather than renamed: one vocabulary means a caller comparing a skip against a
        # tool's own error_type is comparing the same strings, where a parallel set would need a
        # translation table that could disagree with itself.
        assert {member.value for member in ErrorType} <= VALID_SKIP_TYPES

    def test_the_two_absences_aws_has_no_word_for_are_in_it(self):
        # A truncated list is not a failed call and a call nobody made is not a failure at all,
        # and both send a reader somewhere different from any AWS error would.
        assert SKIP_INCOMPLETE in VALID_SKIP_TYPES
        assert SKIP_NOT_LOOKED_UP in VALID_SKIP_TYPES

    def test_a_skip_may_carry_no_classification_at_all(self):
        # The engine authors skips of its own, a predicate that raised, a verdict against the
        # wrong region and those are defects here rather than facts about an environment.
        assert skipped(CHECK, REGION, "the predicate raised").skip_type == ""

    def test_a_classification_nothing_recognises_is_refused(self):
        # Rejected for the same reason a verdict string is: a value nothing recognises groups as
        # its own row and reads as a kind of absence the reader has never seen, which is worse
        # than the "" that means unclassified.
        with pytest.raises(ValueError, match="skip_type must be one of"):
            skipped(CHECK, REGION, "AccessDenied", "denied_probably")

    def test_the_verdict_refuses_it_even_when_neither_factory_was_used(self):
        """The floor, asserted against a Verdict built directly rather than through ``skipped``.

        Both entry points check now, which is what makes this worth its own test: with the factories
        validating, every other test here is satisfied by their checks alone and the verdict's own
        could be deleted with the suite still green. It is the invariant that holds however a
        verdict was built, and the entry points only move *where* the same refusal happens.
        """
        with pytest.raises(ValueError, match="skip_type must be one of"):
            Verdict(
                check_id=CHECK,
                verdict=VERDICT_SKIP,
                region=REGION,
                evidence="",
                reason="AccessDenied",
                skip_type="denied_probably",
            )

    def test_the_raiser_is_refused_too_rather_than_the_engine_finding_out(self):
        """Where the refusal happens decides what it costs, so it happens at the raise site.

        A value that only fails when the verdict is built fails inside the engine's
        ``except Unassessable`` handler, and a raise there is not caught by the sibling
        ``except Exception`` of the same ``try``: it escapes ``run_service`` and takes the service's
        whole pass for that account with it. Raised from the constructor, the ValueError leaves the
        predicate body before the ``raise`` completes, so the engine's ``except Exception`` sees it
        and the cost is the one check that was refused -- and it surfaces in the raiser's own test
        rather than two layers down with the cause buried.
        """
        with pytest.raises(ValueError, match="skip_type must be one of"):
            Unassessable("the recorder could not be read", skip_type="denied_probably")

    def test_a_classification_is_stored_as_its_wire_value_not_as_the_enum_member(self):
        """``ErrorType`` is a ``(str, Enum)``, which is what makes this slip past every check.

        A member hashes and compares as its own value, so ``member in VALID_SKIP_TYPES`` is true and
        a raiser passing ``ErrorType.ACCESS_DENIED`` rather than ``.value`` is accepted -- then
        stores an enum member in a field declared ``str``. It survives comparison, grouping and JSON
        and fails only under ``str()``, which yields "ErrorType.ACCESS_DENIED". That is not a
        hypothetical confusion in this module: reading this classification with ``str()`` instead of
        the wire value is what left the throttle marker dead in production while its tests passed on
        hand-built strings, so both entry points reduce a member to its value.
        """
        assert Unassessable("no", skip_type=ErrorType.ACCESS_DENIED).skip_type == "access_denied"

        stored = skipped(CHECK, REGION, "no", ErrorType.ACCESS_DENIED).skip_type
        # Not an equality assertion: a member *is* equal to its value, so `== "access_denied"` holds
        # either way and would pass on the bug. The type is the only thing that tells them apart.
        assert type(stored) is str, type(stored)
        assert str(stored) == "access_denied"


class TestPredicateEntry:
    """The registration record."""

    def test_an_entry_registers_a_check_and_nothing_about_how_often_it_runs(self):
        # How often follows from the registry's scope, which the engine reads. A flag here would
        # have changed only the engine, leaving the writer and the finding's identity disagreeing
        # with it so a row the extractor mis-scoped is corrected in checks._registry instead.
        entry = PredicateEntry(CHECK, lambda ev: passed(CHECK, REGION, "e"))
        assert [f.name for f in fields(entry)] == ["check_id", "evaluate"]

    def test_an_entry_is_frozen(self):
        entry = PredicateEntry(CHECK, lambda ev: passed(CHECK, REGION, "e"))
        with pytest.raises(Exception):
            entry.check_id = "SRA-CONFIG-02"


class TestEvidenceSource:
    """Where a verdict says it was read from, and who is allowed to say it."""

    def test_a_verdict_carries_no_source_until_the_engine_stamps_one(self):
        # Not a default of "account_local": guessing the cheapest-to-be-wrong value would make an
        # unstamped verdict indistinguishable from one read inside the account it names.
        assert passed(CHECK, REGION, "fine").evidence_source == ""
        assert skipped(CHECK, REGION, "why").evidence_source == ""

    def test_a_source_outside_the_vocabulary_is_refused(self):
        # The factories cannot set this, so the only way in is a replace written by hand -- which
        # re-runs __post_init__, which is why guarding here catches it at all. Refused rather than
        # carried because nothing downstream rejects it the way the writer rejects a bad check id:
        # evidence_source is reported and not recorded, so a typo would reach a reader as the
        # provenance of a verdict and be believed.
        with pytest.raises(ValueError, match="evidence_source must be one of"):
            dataclasses.replace(passed(CHECK, REGION, "fine"), evidence_source="org-admin")

    def test_the_refused_source_says_what_to_do_instead(self):
        with pytest.raises(ValueError, match="leave it unset"):
            dataclasses.replace(passed(CHECK, REGION, "fine"), evidence_source="whatever")

    def test_no_factory_lets_a_predicate_set_its_own_source(self):
        # The whole point of stamping in the engine. A predicate that could name its own source
        # could name one it never read, and a verdict claiming to answer for an organization is
        # believed -- so the parameter does not exist rather than being documented as unused.
        for factory in (passed, skipped):
            with pytest.raises(TypeError):
                factory(CHECK, REGION, "x", evidence_source="org_admin")
        with pytest.raises(TypeError):
            failed(CHECK, REGION, "observed", "gap", evidence_source="org_admin")

    def test_stamping_leaves_the_verdict_it_was_given_untouched(self):
        # Verdict is frozen and the engine stamps with dataclasses.replace, so the copy is the only
        # thing that changes. Asserted because the runner holds the verdicts a predicate returned
        # and counts them; a stamp that mutated in place would be invisible here and wrong there.
        original = failed(CHECK, REGION, "observed", "gap", variant=0)
        stamped = dataclasses.replace(original, evidence_source="aggregator")
        assert original.evidence_source == ""
        assert stamped.evidence_source == "aggregator"

    def test_the_source_does_not_travel_into_a_finding(self):
        # findings.json is persisted state whose rows outlive the run that wrote them, and where a
        # gap was read from can change between runs, promoting a routing entry would rewrite
        # every stored row without the environment having changed. It travels in the report
        # instead, beside the reason, which is the same call the SKIP reason makes.
        verdict = dataclasses.replace(
            failed(CHECK, REGION, "observed", "gap"), evidence_source="org_admin"
        )
        assert "evidence_source" not in verdict.as_finding(ACCOUNT)
        assert "evidence_source" not in dataclasses.replace(
            skipped(CHECK, REGION, "why"), evidence_source="org_admin"
        ).as_unassessed(ACCOUNT)
