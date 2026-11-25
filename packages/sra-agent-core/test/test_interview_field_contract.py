# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The interview contract: every question can be answered, and every answer can be stored.

Table-driven over REQUIRED_INTERVIEW_FIELDS rather than field by field, so a field added or
retyped later is covered without editing this file.

What it guards is a class of defect that unit tests on either side of the boundary missed
entirely, because each half was correct on its own terms. load_sra_context asked "Are there
compliance frameworks your organization must adhere to? (PCI DSS, SOC 2, HIPAA, FedRAMP, none)"
and save_sra_context then rejected "none" for not being a list. It asked which identity
provider the organization uses, in the singular, and rejected the answer "Okta" for the same
reason. And it asked which account is designated for log archive with no way to record that
there is not one, so the question came back every session. An agent given such a rejection
can retry the identical call, or write the file itself with its client's own file tool,
bypassing these tools altogether.

So the property under test is a round trip: ask the question the registry declares, answer it
the way the payload says to, and the answer must persist and the field must stop being asked.
"""

import json
import re

import pytest
from conftest import confirmed

from sra_agent_core.tools._context_io import REQUIRED_INTERVIEW_FIELDS
from sra_agent_core.tools.load_sra_context import load_sra_context
from sra_agent_core.tools.save_sra_context import save_sra_context

FIELDS = list(REQUIRED_INTERVIEW_FIELDS.values())
FIELD_IDS = [field.name for field in FIELDS]


def _subset(predicate):
    """Select the fields a case applies to, as a parametrize argument and its ids.

    Several rules below hold for one kind of field only: "list all that apply" belongs on a list
    field, and a yes/no question has to be declinable. Selecting those fields here rather than
    calling ``pytest.skip`` inside the test body keeps the run's skip count meaningful -- eleven
    skips that only meant "this rule is about the other type" made an environment-conditional
    skip, which is a real gap in what ran, impossible to notice.

    Args:
        predicate: Called with one InterviewField; True to include it.

    Returns:
        ``(fields, ids)`` for ``@pytest.mark.parametrize``.
    """
    selected = [field for field in FIELDS if predicate(field)]
    return selected, [field.name for field in selected]


LIST_FIELDS, LIST_FIELD_IDS = _subset(lambda f: f.expected_type is list)
STR_FIELDS, STR_FIELD_IDS = _subset(lambda f: f.expected_type is str)
YES_NO_FIELDS, YES_NO_FIELD_IDS = _subset(lambda f: f.description.lower().startswith("does "))
DECLINABLE_FIELDS, DECLINABLE_FIELD_IDS = _subset(lambda f: f.declinable)
NON_DECLINABLE_FIELDS, NON_DECLINABLE_FIELD_IDS = _subset(lambda f: not f.declinable)

# One plausible answer per field, as a customer would say it and an agent would transcribe it:
# the shape a model actually sends, not the canonical shape. Every one of these must be
# storable, because every one is a correct answer to the question as asked.
PLAUSIBLE_ANSWERS = {
    "iac_methodology": "Terraform",
    "compliance_frameworks": ["PCI DSS", "SOC 2"],
    "deployment_process": "CI/CD pipeline",
    "identity_provider": "Okta",
    "approved_regions": ["us-east-1", "eu-west-1"],
    "security_tooling_account_id": "111111111111",
    "log_archive_account_id": "222222222222",
    "naming_conventions": "All resources are prefixed with the environment name",
    "sdlc_policies": "Security review before any production merge",
}


def _save(working_dir, field, value):
    """Persist one field's value through the tool, as the interview would.

    Args:
        working_dir: The directory holding .sra.
        field: The InterviewField being answered.
        value: The value to send.

    Returns:
        The tool response.
    """
    parent, subkey = field.persisted_path.split(".", 1)
    # Confirmed, because the round trip under test starts after the customer has approved the
    # save. The gate that customer_confirmed drives is tested in test_gating.py.
    return confirmed(save_sra_context)(
        updates={parent: {subkey: value}}, working_directory=str(working_dir)
    )


def _missing_names(working_dir, workflow=""):
    """Return the field names load_sra_context reports as still outstanding.

    Args:
        working_dir: The directory holding .sra.
        workflow: Optional workflow filter.

    Returns:
        A set of field names.
    """
    result = load_sra_context(working_directory=str(working_dir), workflow=workflow)
    assert result["status"] == "success", result
    return {entry["field"] for entry in result["data"]["missing_fields"]}


class TestEveryFieldCanBeAnswered:
    """The round trip, once per field: the declared answer stores, and the asking stops."""

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_answering_with_the_example_stops_the_question(self, tmp_path, field):
        """The example is the shape the agent is told to send, so it must store and satisfy.

        An example the writer would reject is worse than no example: it is a wrong answer in
        the one channel the agent is told to trust. Storing it is not enough either — the field
        must also stop appearing in missing_fields, which is a separate judgement made by a
        separate module, and how a value that saved successfully could still be re-asked.
        """
        result = _save(tmp_path, field, field.example)
        assert result["status"] == "success", result
        assert field.name not in _missing_names(tmp_path)

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_a_plausible_answer_to_the_question_as_asked_is_storable(self, tmp_path, field):
        """Answers as a model transcribes them, not as the schema would prefer them.

        A bare string for a list field is the case that broke: it is the customer's whole
        answer, correctly captured, and it must not be a rejection.
        """
        answer = PLAUSIBLE_ANSWERS[field.name]
        result = _save(tmp_path, field, answer)
        assert result["status"] == "success", result
        assert field.name not in _missing_names(tmp_path)

    def test_every_field_has_a_plausible_answer_in_the_table(self):
        """A field added without a case here would be silently untested by the three above."""
        assert set(PLAUSIBLE_ANSWERS) == set(REQUIRED_INTERVIEW_FIELDS)

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_a_single_answer_wearing_the_other_shape_is_storable(self, tmp_path, field):
        """One answer, sent as the shape it is not: storable in either direction.

        The gap this closes was directional. A bare string for a list field was absorbed and
        ["Terraform"] for a str field was rejected with "must be a str" -- the same correct
        answer in the wrong shape, and this test covers both directions across all fields.

        Asserting the field stops being asked is what pins the shape end to end: the reader
        type-checks what is on disk, so a value stored in the wrong shape comes back in
        missing_fields even though the save reported success.
        """
        one_answer = [field.example] if field.expected_type is str else field.example[0]
        result = _save(tmp_path, field, one_answer)
        assert result["status"] == "success", result
        assert field.name not in _missing_names(tmp_path)

    @pytest.mark.parametrize("field", STR_FIELDS, ids=STR_FIELD_IDS)
    def test_several_answers_to_a_single_value_field_are_refused_recoverably(self, tmp_path, field):
        """Unwrapping would drop an element, so this is refused -- but answerably.

        Rejecting is right; rejecting with only the type name is what made the agent retry the
        identical call. The message has to name the value that would work.
        """
        result = _save(tmp_path, field, [field.example, field.example])
        assert result["status"] == "error", result
        assert "takes a single value" in result["message"]
        assert json.dumps(field.example) in result["message"]


class TestDeclining:
    """Having no answer is itself an answer, and must be storable to count as one."""

    @pytest.mark.parametrize("field", DECLINABLE_FIELDS, ids=DECLINABLE_FIELD_IDS)
    def test_a_declinable_field_accepts_null_and_is_not_asked_again(self, tmp_path, field):
        result = _save(tmp_path, field, None)
        assert result["status"] == "success", result
        assert field.name not in _missing_names(tmp_path)

    @pytest.mark.parametrize("field", NON_DECLINABLE_FIELDS, ids=NON_DECLINABLE_FIELD_IDS)
    def test_a_required_field_refuses_null(self, tmp_path, field):
        """Otherwise declining becomes a way past a field the workflow cannot proceed without."""
        result = _save(tmp_path, field, None)
        assert result["status"] == "error"
        assert result["error_type"] == "validation"

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_no_field_accepts_an_empty_or_blank_value(self, tmp_path, field):
        """Empty is how an unanswered field looks on disk, so it cannot mean anything else.

        Accepting [] would make the save report success and the next load ask the question
        again — the loop, with an extra write in the middle. Blank counts as empty for the same
        reason: [""] type-checks and reads as answered on both sides, and approved_regions
        holding it silently scoped an assessment to one region.
        """
        blanks = [[], [""], ["  "]] if field.expected_type is list else ["", "   "]
        for blank in blanks:
            result = _save(tmp_path, field, blank)
            assert result["status"] == "error", (field.name, blank)
            assert "cannot be empty" in result["message"]


class TestTheQuestionMatchesTheAnswerItAccepts:
    """Drift guards on phrasing. A question can only be answered as asked.

    The rejections of "Okta" for identity_provider and "none" for compliance_frameworks each follow
    from a declaration: a singular question on a list field, and "none" offered as an option on a
    field where null is not storable.
    """

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_the_example_is_an_instance_of_the_declared_type(self, field):
        assert isinstance(field.example, field.expected_type)
        assert field.example, "an empty example shows the agent nothing"

    @pytest.mark.parametrize("field", LIST_FIELDS, ids=LIST_FIELD_IDS)
    def test_a_list_field_asks_for_more_than_one_thing(self, field):
        """Asked in the singular, a list field gets a singular answer and used to reject it."""
        assert "list all that apply" in field.description.lower(), field.description

    @pytest.mark.parametrize("field", YES_NO_FIELDS, ids=YES_NO_FIELD_IDS)
    def test_a_yes_or_no_question_can_be_answered_no(self, field):
        """A question opening with "Does your..." has "no" as a real answer.

        If the field is not declinable there is nowhere to put that answer, and the customer
        who says no is asked again next session.
        """
        assert field.declinable, f"{field.name} asks a yes/no question but refuses null"

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_no_question_offers_none_as_a_value(self, field):
        """Offering "none" among the options invited the answer ["none"].

        Having no compliance obligations is a declination, recorded as null. Offered as an
        option it becomes a framework named none, which nothing downstream can read.
        """
        assert not re.search(r"\bnone\b", field.description, re.IGNORECASE), field.description

    @pytest.mark.parametrize("field", FIELDS, ids=FIELD_IDS)
    def test_the_declared_type_is_one_the_payload_can_name(self, field):
        assert field.expected_type in (str, list)
        assert field.type_name == ("list" if field.expected_type is list else "str")


class TestTheSubsetsCoverTheTable:
    """The type-specific cases above run on a derived subset, so an empty subset runs nothing.

    pytest reports an empty parameter set as one skip and a green suite. These assertions are
    what turn "every str field lost its rule" into a failure instead.
    """

    def test_no_subset_is_empty(self):
        assert LIST_FIELDS, "no list fields: the list-phrasing rule now covers nothing"
        assert STR_FIELDS, "no str fields: the single-value rules now cover nothing"
        assert YES_NO_FIELDS, "no yes/no questions: the declinable rule now covers nothing"
        assert DECLINABLE_FIELDS, "no declinable fields: the null-accepting rule covers nothing"
        assert NON_DECLINABLE_FIELDS, "no required fields: the null-refusing rule covers nothing"

    def test_the_type_subsets_account_for_every_field(self):
        """A third expected_type would sit in neither subset and be governed by neither rule."""
        assert len(LIST_FIELDS) + len(STR_FIELDS) == len(FIELDS)


class TestKnownRejectedShapes:
    """Answer shapes that must be stored: a bare string for a list field, null for a declinable
    field, and both in one save."""

    def test_identity_provider_accepts_okta(self, tmp_path):
        """A bare string for identity_provider is stored as a one-item list."""
        result = confirmed(save_sra_context)(
            updates={"interview_answers": {"identity_provider": "Okta"}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success", result
        ctx = json.loads((tmp_path / ".sra" / "context.json").read_text())
        assert ctx["interview_answers"]["identity_provider"] == ["Okta"]

    def test_log_archive_account_accepts_null(self, tmp_path):
        """{"status": "error", ... "Field 'organization.log_archive_account_id' must be a str,
        got NoneType."} — the agent's only way to say the customer has no log archive account."""
        result = confirmed(save_sra_context)(
            updates={"organization": {"log_archive_account_id": None}},
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success", result
        assert "log_archive_account_id" not in _missing_names(tmp_path, workflow="assessment")

    def test_a_whole_interview_can_be_persisted_in_one_call(self, tmp_path):
        """The interview persists every answer in a single save, so one bad field fails all.

        Mixed shapes, and two fields declined: the call the interview actually makes at the
        end of a session where the customer had no compliance obligations and no log archive
        account.
        """
        result = confirmed(save_sra_context)(
            updates={
                "interview_answers": {
                    "iac_methodology": "Terraform",
                    "compliance_frameworks": None,
                    "deployment_process": ["CI/CD pipeline"],
                    "identity_provider": "Okta",
                    "approved_regions": ["us-east-1", "us-west-2"],
                    "naming_conventions": "env prefix, cost-center tag",
                    "sdlc_policies": "security review before production merge",
                },
                "organization": {
                    "security_tooling_account_id": "111111111111",
                    "log_archive_account_id": None,
                },
            },
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success", result
        assert _missing_names(tmp_path, workflow="implementation") == set()


class TestTheDesignatedAccountsCarryTheirAbsentKey:
    """The two designated-account questions say which key records "we don't have one"."""

    @pytest.mark.parametrize(
        "name,absent_key",
        [
            ("security_tooling_account_id", "security_tooling_account_absent"),
            ("log_archive_account_id", "log_archive_account_absent"),
        ],
    )
    def test_the_payload_names_the_absent_key(self, name, absent_key):
        assert REQUIRED_INTERVIEW_FIELDS[name].payload()["absent_key"] == absent_key

    def test_no_other_field_carries_one(self):
        others = [
            field.name
            for field in REQUIRED_INTERVIEW_FIELDS.values()
            if "absent_key" in field.payload()
        ]
        assert sorted(others) == ["log_archive_account_id", "security_tooling_account_id"]
