# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for require_confirmation, the write gate every gated tool shares.

The gate exists because prompts/human_gating.txt reached the model through
FastMCP(instructions=...) and nothing else, and Kiro discards that. These tests assert the
two properties the parameter channel is supposed to buy: that omitting the flag is a hard
error rather than a silent write, and that the refusal carries enough for the agent to put
the question to the customer without guessing what the tool was about to do.
"""

import ast
import contextlib
import contextvars
import inspect
import logging
import threading
from pathlib import Path

import pytest

import sra_agent_core.tools as tools_package
from sra_agent_core.helpers import gating
from sra_agent_core.helpers.contracts import ErrorType
from sra_agent_core.helpers.gating import (
    CUSTOMER_CONFIRMED_DOC,
    DRY_RUN_TTL_SECONDS,
    Approval,
    ApprovalRequest,
    human_approver,
    require_confirmation,
)

SUMMARY = "Would write 7 open findings to ./sra-findings-20260812.csv."
PAYLOAD = {"format": "csv", "findings": ["SRA-GUARDDUTY-01"]}
STATE = {"replacing": 0}


def _dry_run(tool: str = "export_findings", payload=PAYLOAD, state=None, scope="") -> None:
    """Show the dry run a confirmed call of the same tool, payload, state and scope then needs."""
    assert (
        require_confirmation(
            None, tool=tool, summary=SUMMARY, payload=payload, state=state, scope=scope
        )
        is not None
    )


# Every exported tool whose signature takes customer_confirmed, so a new gated tool joins the
# population without anyone adding it here.
GATED_TOOLS = sorted(
    name
    for name in tools_package.__all__
    if name.islower()
    and callable(getattr(tools_package, name))
    and "customer_confirmed" in inspect.signature(getattr(tools_package, name)).parameters
)


class TestConditionallyGated:
    def test_it_names_only_record_findings_and_says_which_calls_ask(self):
        assert dict(gating.CONDITIONALLY_GATED) == {
            "record_findings": "a call that would mark an open finding resolved"
        }

    def test_each_takes_the_gate_parameter(self):
        assert set(gating.CONDITIONALLY_GATED) <= set(GATED_TOOLS)

    def test_it_cannot_be_changed_at_run_time(self):
        with pytest.raises(TypeError):
            gating.CONDITIONALLY_GATED["export_findings"] = "any call"  # type: ignore[index]


class TestConfirmed:
    """Only a literal True proceeds."""

    def test_true_permits_the_write_its_dry_run_showed(self):
        _dry_run()
        assert (
            require_confirmation(
                True, tool="export_findings", summary=SUMMARY, payload=PAYLOAD, scope=""
            )
            is None
        )

    def test_false_refuses(self):
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert error["status"] == "error"
        assert error["error_type"] == ErrorType.CONFIRMATION_REQUIRED

    def test_the_refusal_is_not_classified_as_a_malformed_call(self):
        """Its own error_type, because the two are opposite events and were indistinguishable.

        A validation error says the call was wrong and must change. This says the call was right,
        the tool has reported what it would write, and the customer has not answered yet. Counted
        together, every correct confirm-gated flow logged one error per successful write -- so a
        healthy session read as a session full of mistakes, and a rejected-write count measured the
        confirmation pattern rather than the model's errors.
        """
        error = require_confirmation(
            None,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )

        assert error is not None
        assert error["error_type"] != ErrorType.VALIDATION

    @pytest.mark.parametrize(
        "value", ["true", "True", "false", 1, [1], {"ok": True}, object(), None]
    )
    def test_a_truthy_non_boolean_refuses(self, value):
        """The string "false" is truthy, so a truth test here would pass the call it exists to stop.

        The bool annotation is not enforced at runtime and these arrive from model-generated
        JSON, where quoting a boolean is a routine mistake. Identity against True is the only
        test that cannot be talked past.
        """
        error = require_confirmation(
            value,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None, value

    @pytest.mark.parametrize("value", ["true", 1, [1]])
    def test_a_mistyped_value_is_named_as_mistyped(self, value):
        """Refusing without saying why would read as "the customer said no" and stall the agent."""
        error = require_confirmation(
            value,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "not a boolean" in error["message"]
        assert type(value).__name__ in error["message"]

    @pytest.mark.parametrize("value", ["true", 1, [1]])
    def test_the_correction_offered_is_the_json_literal(self, value):
        """It said "not a string", which is wrong advice for the int and list cases.

        The correction has to be the same for every mistyping, because the agent's mistake is
        not sending a string -- it is sending anything other than an unquoted true.
        """
        error = require_confirmation(
            value,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "the JSON literal true, unquoted" in error["message"]

    @pytest.mark.parametrize("value", [False, None])
    def test_the_ordinary_unconfirmed_call_is_not_reported_as_mistyped(self, value):
        """False is the default, and Strands passes None for a parameter the model omitted.

        Both are "the customer has not approved yet", which is the expected first call to a
        gated tool. Answering it with a complaint about types sends the agent to fix a type
        error it did not make, when what it has to do is ask the customer.
        """
        error = require_confirmation(
            value,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "not a boolean" not in error["message"]


class TestTheRefusalIsUsable:
    """A refusal the agent cannot act on becomes a retry loop or a bypass.

    An agent that cannot persist context can write the file with its client's own filesystem
    tool instead, so a refusal has to leave an obvious next step that goes back through the tool.
    """

    def test_the_refusal_names_what_would_have_been_written(self):
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert SUMMARY in error["message"]

    def test_the_refusal_states_that_nothing_was_written(self):
        """Otherwise the agent cannot tell a refused write from a partial one."""
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "Nothing was written" in error["message"]

    def test_the_refusal_names_the_argument_to_retry_with(self):
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "call this tool again" in error["message"]
        assert "customer_confirmed=True" in error["message"]

    def test_the_refusal_does_not_name_the_tool(self):
        """The same function is export_findings to Strands and sra_export_findings over MCP.

        Whichever name the message picked would be wrong for the other caller, sending an agent
        looking for a tool its client does not list. "This tool" is right for both.
        """
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "export_findings" not in error["message"]

    def test_the_refusal_asks_for_the_customer_and_not_the_agent(self):
        """The obligation is approval, not the agent deciding the values look right.

        Asserted on the prose and not on the word "customer", which the parameter name carries
        into every message on its own -- so the weaker check passed however the sentence read.
        """
        error = require_confirmation(
            False,
            tool="save_sra_context",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )
        assert error is not None
        assert "needs the customer's approval first" in error["message"]
        assert "Present that to the customer" in error["message"]


class TestTheRefusalIsLogged:
    """The one field signal for whether a client delivered steering.

    An agent that received human_gating.txt confirms before calling and never lands here, so
    refusals per session are the measurement. Nothing else in the stack can see it: apart from the
    dry run a confirmed call has to follow, each MCP call is independent, so the tools cannot count
    turns or correlate a load with the save that follows it.
    """

    def test_a_refusal_logs_at_info_with_the_tool_name(self, caplog):
        with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.gating"):
            require_confirmation(
                False,
                tool="export_user_stories",
                summary=SUMMARY,
                payload=PAYLOAD,
                scope="",
            )
        assert "export_user_stories" in caplog.text
        assert [r for r in caplog.records if r.levelno == logging.INFO]

    def test_a_confirmed_write_logs_nothing(self, caplog):
        """The counter measures refusals; logging the ordinary path would drown it."""
        _dry_run("export_user_stories")
        caplog.clear()
        with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.gating"):
            require_confirmation(
                True, tool="export_user_stories", summary=SUMMARY, payload=PAYLOAD, scope=""
            )
        assert caplog.text == ""


class TestTheDocumentedObligation:
    """The sentence every gated tool's Args entry has to carry."""

    def test_the_obligation_names_both_halves_of_it(self):
        """Presenting the values is not enough, and neither is assuming approval."""
        assert "presenting" in CUSTOMER_CONFIRMED_DOC
        assert "approval" in CUSTOMER_CONFIRMED_DOC

    def test_the_obligation_is_one_line_of_prose(self):
        """It is embedded in four docstrings; a paragraph there would be reflowed and drift."""
        assert "\n" not in CUSTOMER_CONFIRMED_DOC


class TestEveryGatedToolDocumentsTheRefusal:
    """A client that drops the steering prompt shows the model only the tool's own description."""

    def test_the_gated_tools_are_found(self):
        assert len(GATED_TOOLS) >= 7, GATED_TOOLS

    @pytest.mark.parametrize("name", GATED_TOOLS)
    def test_the_description_names_confirmation_required(self, name):
        assert ErrorType.CONFIRMATION_REQUIRED.value in (getattr(tools_package, name).__doc__ or "")


class TestAConfirmedCallNeedsItsDryRun:
    """customer_confirmed=True writes only what a dry run of the same call showed, once."""

    def _confirm(self, tool="export_findings", payload=PAYLOAD, state=None, scope=""):
        return require_confirmation(
            True, tool=tool, summary=SUMMARY, payload=payload, state=state, scope=scope
        )

    def test_a_confirmed_call_with_no_dry_run_is_refused(self):
        error = self._confirm()

        assert error is not None
        assert error["error_type"] == ErrorType.CONFIRMATION_REQUIRED
        assert "Nothing was written" in error["message"]
        assert "No dry run of this call has been shown" in error["message"]
        assert "without customer_confirmed" in error["message"]

    def test_the_refusal_of_a_confirmed_call_is_not_itself_a_dry_run(self):
        """Otherwise sending the same confirmed call twice would write unseen."""
        self._confirm()

        assert self._confirm() is not None

    def test_a_dry_run_authorizes_one_write(self):
        _dry_run()

        assert self._confirm() is None
        assert self._confirm() is not None

    def test_repeating_a_dry_run_still_authorizes_one_write(self):
        # The same values shown twice and approved once: one fingerprint, so one write, and a
        # second identical write needs its own dry run.
        _dry_run()
        _dry_run()

        assert self._confirm() is None
        assert self._confirm() is not None

    def test_values_changed_since_the_dry_run_are_refused(self):
        _dry_run()

        error = self._confirm(payload={**PAYLOAD, "format": "json"})

        assert error is not None
        assert "match no dry run of this tool that can still be confirmed" in error["message"]

    def test_values_changed_since_the_dry_run_are_told_to_resend_it_not_to_ask_again(self):
        """A plan re-sent with a word changed is not a new question for the customer."""
        _dry_run()

        message = self._confirm(payload={**PAYLOAD, "format": "json"})["message"]

        assert "A dry run of this tool is still on record" in message
        assert "exactly the values you sent in the dry run they approved" in message
        assert "without asking them again yourself: the server's prompt asks them" in message
        # A change made on purpose has not been shown, so that case still needs its own dry run.
        assert "If you changed something on purpose, they have not seen it" in message

    def test_a_second_drift_is_told_to_make_a_new_dry_run(self):
        """A model that cannot reproduce the values is asked once more, not told to resend again."""
        _dry_run()
        self._confirm(payload={**PAYLOAD, "format": "json"})

        message = self._confirm(payload={**PAYLOAD, "format": "xml"})["message"]

        assert "do not resend it again" in message
        assert "still on record" not in message
        assert "Call this tool again without customer_confirmed" in message

    def test_a_new_dry_run_offers_the_resend_again(self):
        _dry_run()
        self._confirm(payload={**PAYLOAD, "format": "json"})
        self._confirm(payload={**PAYLOAD, "format": "xml"})
        _dry_run(payload={**PAYLOAD, "format": "json"})

        message = self._confirm(payload={**PAYLOAD, "format": "xml"})["message"]

        assert "A dry run of this tool is still on record" in message

    def test_a_confirmed_write_offers_the_resend_again(self):
        """Exports keep several dry runs, so a write can come between two drifts."""
        _dry_run()
        _dry_run(payload={**PAYLOAD, "format": "json"})
        self._confirm(payload={**PAYLOAD, "format": "xml"})
        assert self._confirm() is None

        message = self._confirm(payload={**PAYLOAD, "format": "xml"})["message"]

        assert "A dry run of this tool is still on record" in message

    def test_the_dry_run_still_writes_after_a_confirmed_call_with_other_values(self):
        _dry_run()
        self._confirm(payload={**PAYLOAD, "format": "json"})

        assert self._confirm() is None

    def test_an_expired_dry_run_for_other_values_is_not_offered_to_resend(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(gating.time, "monotonic", lambda: clock[0])
        _dry_run()
        clock[0] += DRY_RUN_TTL_SECONDS + 1

        message = self._confirm(payload={**PAYLOAD, "format": "json"})["message"]

        assert "No dry run of this call has been shown" in message
        assert "still on record" not in message

    def test_no_dry_run_is_still_told_to_make_one_and_wait(self):
        message = self._confirm()["message"]

        assert "still on record" not in message
        assert "Call this tool again without customer_confirmed" in message

    def test_the_state_is_part_of_the_match(self):
        _dry_run(state=STATE)

        assert self._confirm(state={"replacing": 3}) is not None
        assert self._confirm(state=STATE) is None

    def test_state_changed_since_the_dry_run_is_told_to_make_a_new_one(self):
        """Sending the same values again would be refused the same way, for as long as it lasts."""
        _dry_run(state=STATE)

        message = self._confirm(state={"replacing": 3})["message"]

        assert "has changed since its dry run was shown" in message
        assert "still on record" not in message
        assert "Call this tool again without customer_confirmed" in message

    def test_values_and_state_both_changed_are_not_told_to_resend(self):
        _dry_run(state=STATE)

        message = self._confirm(payload={**PAYLOAD, "format": "json"}, state={"replacing": 3})[
            "message"
        ]

        assert "match no dry run of this tool" in message
        assert "still on record" not in message
        assert "Call this tool again without customer_confirmed" in message

    def test_unchanged_values_win_over_another_dry_run_s_unchanged_state(self):
        """A payload match with a changed state is reported as a state change, even when another
        dry run's state matches."""
        _dry_run(state=STATE)
        _dry_run(payload={**PAYLOAD, "format": "json"}, state={"replacing": 3})

        message = self._confirm(state={"replacing": 3})["message"]

        assert "has changed since its dry run was shown" in message

    @pytest.mark.parametrize(
        "tool", ["export_architecture_diagram", "export_findings", "export_user_stories"]
    )
    def test_a_tool_that_can_have_several_approved_keeps_its_earlier_dry_runs(self, tool):
        """Several exports, such as one per format, can be approved together, so a new dry run
        withdraws none of them."""
        _dry_run(tool, payload=PAYLOAD)
        _dry_run(tool, payload={**PAYLOAD, "format": "json"})

        assert self._confirm(tool, payload=PAYLOAD) is None
        assert self._confirm(tool, payload={**PAYLOAD, "format": "json"}) is None

    @pytest.mark.parametrize(
        "tool", ["ingest_custom_context", "save_sra_context", "save_user_stories"]
    )
    def test_a_new_dry_run_of_a_one_write_tool_withdraws_the_earlier_one(self, tool):
        """A correction makes a new dry run of the same write, so the values it replaced cannot
        be confirmed, even by the resend step."""
        _dry_run(tool, payload=PAYLOAD)
        _dry_run(tool, payload={**PAYLOAD, "format": "json"})

        withdrawn = self._confirm(tool, payload=PAYLOAD)
        assert withdrawn is not None
        assert self._confirm(tool, payload=PAYLOAD) is not None
        assert self._confirm(tool, payload={**PAYLOAD, "format": "json"}) is None

    @pytest.mark.parametrize(
        "tool", ["ingest_custom_context", "save_sra_context", "save_user_stories"]
    )
    def test_a_withdrawn_dry_run_is_told_to_resend_the_newer_one_or_merge(self, tool):
        """The newer dry run is still on record: a correction resends its values, two dry runs
        approved together are merged into one call."""
        _dry_run(tool, payload=PAYLOAD)
        _dry_run(tool, payload={**PAYLOAD, "format": "json"})

        message = self._confirm(tool, payload=PAYLOAD)["message"]
        assert "A newer dry run of this tool replaced the one these values match" in message
        assert "If the customer approved only the newer dry run" in message
        assert "exactly the values you sent in it and customer_confirmed=True" in message
        assert "without asking them again yourself: the server's prompt asks them" in message
        assert "If they approved both" in message
        assert "make one new dry run of what they approved" in message
        assert "still on record" not in message
        assert self._confirm(tool, payload={**PAYLOAD, "format": "json"}) is None

    def test_a_correction_writes_through_the_newer_dry_run_s_values(self):
        """Terraform shown, then CDK, the customer approves CDK, and the agent confirms Terraform
        by mistake: resending CDK's values writes without a new approval."""
        terraform, cdk = {**PAYLOAD, "format": "terraform"}, {**PAYLOAD, "format": "cdk"}
        _dry_run("save_sra_context", payload=terraform)
        _dry_run("save_sra_context", payload=cdk)

        message = self._confirm("save_sra_context", payload=terraform)["message"]
        assert "If the customer approved only the newer dry run" in message
        assert self._confirm("save_sra_context", payload=cdk) is None

    def test_a_withdrawn_dry_run_is_only_told_to_merge_once_the_resend_was_given(self):
        """A second miss after the step is not told to resend again."""
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        self._confirm("save_sra_context", payload=PAYLOAD)

        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "A newer dry run of this tool replaced" in message
        assert "approved only the newer dry run" not in message
        assert "make one new dry run of what the customer approved" in message

    def test_a_withdrawn_dry_run_is_only_told_to_merge_after_a_drift_was_told_to_resend(self):
        """Both resend steps point at the newer dry run, the only usable one in the scope, so
        after a drifted call was told to resend it, a call matching the withdrawn one is not."""
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        drift = self._confirm("save_sra_context", payload={**PAYLOAD, "format": "yaml"})
        assert "A dry run of this tool is still on record" in drift["message"]

        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "A newer dry run of this tool replaced the one these values match" in message
        assert "approved only the newer dry run" not in message
        assert "make one new dry run of what the customer approved" in message

    def test_a_withdrawn_dry_run_is_still_replaced_after_the_newer_one_wrote(self):
        """With the newer dry run written there is nothing to resend, so only the merge step."""
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})

        assert self._confirm("save_sra_context", payload={**PAYLOAD, "format": "json"}) is None
        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "A newer dry run of this tool replaced" in message
        assert "approved only the newer dry run" not in message
        assert "make one new dry run of what the customer approved" in message

    def test_a_withdrawn_reset_whose_files_came_back_is_told_the_state_changed(self):
        """A shown with context.json, B with findings.json too, then findings.json removed outside
        the server: the call has A's key, and B's values are A's, so resending them would hit A's
        key again. What the reset reads changed since B, which is what the call is told. Not that
        the customer has not seen what it would write: A showed exactly that."""
        payload = {"sra_dir": "/work/a/.sra"}
        earlier = {"existing": ["context.json"]}
        later = {"existing": ["context.json", "findings.json"]}
        _dry_run("reset_sra_state", payload=payload, state=earlier, scope="/work/a/.sra")
        _dry_run("reset_sra_state", payload=payload, state=later, scope="/work/a/.sra")

        confirm = {"payload": payload, "state": earlier, "scope": "/work/a/.sra"}
        for _ in range(2):
            message = self._confirm("reset_sra_state", **confirm)["message"]
            assert (
                "A newer dry run with these same values replaced the one this call matches, and "
                "what this tool reads has changed since the newer one was shown." in message
            )
            assert "the customer has not seen" not in message
            assert "has changed since its dry run was shown" not in message
            assert "approved only the newer dry run" not in message
            # The step is still a new dry run, as for any state change.
            assert "present the dry run it returns to the customer" in message

    def test_a_withdrawn_reset_after_the_newer_one_wrote_is_told_to_make_one_new_dry_run(self):
        """A reset's dry runs differ only in state, so there is nothing to merge: the step names
        one new dry run of what the customer approved."""
        payload = {"sra_dir": "/work/a/.sra"}
        earlier = {"existing": ["context.json"]}
        later = {"existing": ["context.json", "findings.json"]}
        confirm = {"payload": payload, "scope": "/work/a/.sra"}
        _dry_run("reset_sra_state", state=earlier, **confirm)
        _dry_run("reset_sra_state", state=later, **confirm)
        assert self._confirm("reset_sra_state", state=later, **confirm) is None

        message = self._confirm("reset_sra_state", state=earlier, **confirm)["message"]
        assert "A newer dry run of this tool replaced the one these values match" in message
        assert "make one new dry run of what the customer approved" in message
        assert "call this tool without customer_confirmed" in message

    def test_a_withdrawn_dry_run_is_not_offered_a_newer_one_whose_state_changed(self):
        """Resending B's values in a state other than B's would be refused as a state change, so
        the call is given only the merge step."""
        _dry_run("save_sra_context", payload=PAYLOAD, state=STATE)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"}, state={"replacing": 3})

        message = self._confirm("save_sra_context", payload=PAYLOAD, state=STATE)["message"]
        assert "A newer dry run of this tool replaced the one these values match" in message
        assert "approved only the newer dry run" not in message
        assert "make one new dry run of what the customer approved" in message

    def test_a_dry_run_shown_again_is_no_longer_withdrawn_once_it_writes(self):
        """A, then B, then A again: A's earlier withdrawal no longer applies, so once A writes, a
        repeated A has no dry run rather than one a newer dry run replaced."""
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        _dry_run("save_sra_context", payload=PAYLOAD)

        assert self._confirm("save_sra_context", payload=PAYLOAD) is None
        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "No dry run of this call has been shown" in message
        assert "replaced" not in message

    def test_a_withdrawn_dry_run_shown_again_is_confirmable_and_withdraws_the_other(self):
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        _dry_run("save_sra_context", payload=PAYLOAD)

        assert self._confirm("save_sra_context", payload=PAYLOAD) is None
        message = self._confirm("save_sra_context", payload={**PAYLOAD, "format": "json"})[
            "message"
        ]
        assert "A newer dry run of this tool replaced" in message

    def test_a_withdrawn_dry_run_past_the_ttl_is_not_reported_as_replaced(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(gating.time, "monotonic", lambda: clock[0])
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        clock[0] += DRY_RUN_TTL_SECONDS + 1

        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "replaced" not in message
        assert "Call this tool again without customer_confirmed" in message

    @pytest.mark.parametrize(
        "tool", ["ingest_custom_context", "save_sra_context", "save_user_stories"]
    )
    def test_another_project_s_dry_run_does_not_withdraw_this_one(self, tool):
        project_a = {**PAYLOAD, "directory": "/work/a"}
        project_b = {**PAYLOAD, "directory": "/work/b"}
        _dry_run(tool, payload=project_a, scope="/work/a")
        _dry_run(tool, payload=project_b, scope="/work/b")

        assert self._confirm(tool, payload=project_a, scope="/work/a") is None
        assert self._confirm(tool, payload=project_b, scope="/work/b") is None

    def test_two_projects_dry_runs_of_the_same_values_each_authorize_their_own_write(self):
        """A tool whose payload does not name its directory: the scope keeps the two apart, so
        neither project's write is confirmed on the other's dry run."""
        _dry_run(payload=PAYLOAD, scope="/work/a")
        _dry_run(payload=PAYLOAD, scope="/work/b")

        assert self._confirm(payload=PAYLOAD, scope="/work/a") is None
        assert self._confirm(payload=PAYLOAD, scope="/work/b") is None
        assert self._confirm(payload=PAYLOAD, scope="/work/a") is not None
        assert self._confirm(payload=PAYLOAD, scope="/work/b") is not None

    def test_a_dry_run_in_one_project_does_not_authorize_the_same_call_in_another(self):
        _dry_run(payload=PAYLOAD, scope="/work/b")

        message = self._confirm(payload=PAYLOAD, scope="/work/a")["message"]
        assert "No dry run of this call has been shown" in message
        assert self._confirm(payload=PAYLOAD, scope="/work/b") is None

    def test_a_dry_run_still_withdraws_the_earlier_one_of_its_own_project(self):
        first = {**PAYLOAD, "directory": "/work/a"}
        corrected = {**first, "format": "json"}
        _dry_run("save_sra_context", payload=first, scope="/work/a")
        _dry_run("save_sra_context", payload={**PAYLOAD, "directory": "/work/b"}, scope="/work/b")
        _dry_run("save_sra_context", payload=corrected, scope="/work/a")

        message = self._confirm("save_sra_context", payload=first, scope="/work/a")["message"]
        assert "A newer dry run of this tool replaced" in message
        assert self._confirm("save_sra_context", payload=corrected, scope="/work/a") is None

    def test_a_drifted_call_is_not_offered_another_project_s_dry_run_to_resend(self):
        _dry_run(payload={**PAYLOAD, "directory": "/work/b"}, scope="/work/b")

        message = self._confirm(payload={**PAYLOAD, "directory": "/work/a"}, scope="/work/a")[
            "message"
        ]
        assert "still on record" not in message
        assert "No dry run of this call has been shown" in message

    def test_a_drift_in_one_project_does_not_use_up_another_project_s_resend_step(self):
        """The step is offered per project, so a drift in B after one in A is still offered it."""
        _dry_run(payload={**PAYLOAD, "directory": "/work/a"}, scope="/work/a")
        _dry_run(payload={**PAYLOAD, "directory": "/work/b"}, scope="/work/b")
        drifted_a = {**PAYLOAD, "directory": "/work/a", "format": "json"}
        self._confirm(payload=drifted_a, scope="/work/a")

        message = self._confirm(
            payload={**PAYLOAD, "directory": "/work/b", "format": "json"}, scope="/work/b"
        )["message"]
        assert "A dry run of this tool is still on record" in message
        assert "do not resend it again" not in message

    def test_a_dry_run_in_one_project_does_not_offer_another_the_resend_step_again(self):
        """A new dry run in B says nothing about A, whose second drift is still told not to
        resend."""
        drifted_a = {"payload": {**PAYLOAD, "directory": "/work/a", "format": "json"}}
        _dry_run(payload={**PAYLOAD, "directory": "/work/a"}, scope="/work/a")
        self._confirm(scope="/work/a", **drifted_a)
        _dry_run(payload={**PAYLOAD, "directory": "/work/b"}, scope="/work/b")

        message = self._confirm(scope="/work/a", **drifted_a)["message"]
        assert "do not resend it again" in message

    def test_forgetting_the_dry_runs_forgets_the_withdrawn_ones(self):
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload={**PAYLOAD, "format": "json"})
        gating.forget_dry_runs()

        message = self._confirm("save_sra_context", payload=PAYLOAD)["message"]
        assert "No dry run of this call has been shown" in message

    def test_a_second_reset_dry_run_with_the_same_state_leaves_one_confirmable_entry(self):
        """Its payload is its directory alone, so a second dry run in the same project with the
        same state replaces the first's entry rather than adding a second confirmable one."""
        payload = {"sra_dir": "/work/a/.sra"}
        _dry_run("reset_sra_state", payload=payload, state=STATE, scope="/work/a/.sra")
        _dry_run("reset_sra_state", payload=payload, state=STATE, scope="/work/a/.sra")

        assert [run.tool for run in gating._dry_runs.values()].count("reset_sra_state") == 1
        confirm = {"payload": payload, "state": STATE, "scope": "/work/a/.sra"}
        assert self._confirm("reset_sra_state", **confirm) is None
        assert self._confirm("reset_sra_state", **confirm) is not None

    def test_a_reset_dry_run_withdraws_an_earlier_one_with_other_files(self):
        """A reset can bring its files back to what an earlier dry run showed, so that dry run
        must not stay confirmable once the customer has been shown a later one."""
        payload = {"sra_dir": "/work/a/.sra"}
        earlier = {"existing": ["context.json"]}
        later = {"existing": ["context.json", "findings.json"]}
        _dry_run("reset_sra_state", payload=payload, state=earlier, scope="/work/a/.sra")
        _dry_run("reset_sra_state", payload=payload, state=later, scope="/work/a/.sra")

        assert [run.tool for run in gating._dry_runs.values()].count("reset_sra_state") == 1
        confirm = {"payload": payload, "scope": "/work/a/.sra"}
        assert self._confirm("reset_sra_state", state=later, **confirm) is None
        # After that reset, context.json is created again: the earlier dry run's state holds.
        message = self._confirm("reset_sra_state", state=earlier, **confirm)["message"]
        assert "A newer dry run of this tool replaced the one these values match" in message

    def test_the_latest_dry_run_only_tools_are_exactly_these_gated_tools(self):
        """Keyed on the tool's name, so a renamed tool fails here instead of keeping its earlier
        dry runs."""
        assert gating._LATEST_DRY_RUN_ONLY <= set(GATED_TOOLS)
        assert gating._LATEST_DRY_RUN_ONLY == {
            "ingest_custom_context",
            "reset_sra_state",
            "save_sra_context",
            "save_user_stories",
        }

    def test_another_tool_s_dry_run_does_not_count(self):
        _dry_run("export_user_stories")

        error = self._confirm("export_findings")

        assert error is not None
        assert "No dry run of this call has been shown" in error["message"]

    def test_a_dry_run_older_than_the_window_is_refused_as_expired(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(gating.time, "monotonic", lambda: clock[0])
        _dry_run()
        clock[0] += DRY_RUN_TTL_SECONDS + 1

        error = self._confirm()

        assert error is not None
        assert f"more than {DRY_RUN_TTL_SECONDS // 60} minutes ago" in error["message"]

    def test_a_dry_run_inside_the_window_still_counts(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(gating.time, "monotonic", lambda: clock[0])
        _dry_run()
        clock[0] += DRY_RUN_TTL_SECONDS

        assert self._confirm() is None

    def test_a_mistyped_confirmation_is_a_dry_run_like_any_other_refusal(self):
        """It returned the summary, so the next call can confirm it."""
        require_confirmation(
            "true", tool="export_findings", summary=SUMMARY, payload=PAYLOAD, scope=""
        )

        assert self._confirm() is None

    def test_a_lone_surrogate_in_the_values_still_matches(self):
        # Model output can carry one; the fingerprint must hash it rather than fail to encode it.
        payload = {"updates": {"interview_answers": {"naming_conventions": "env-\ud800"}}}
        _dry_run(payload=payload)

        assert self._confirm(payload=payload) is None

    def test_paths_and_key_order_do_not_change_the_match(self, tmp_path):
        _dry_run(payload={"directory": tmp_path, "format": "csv"})

        assert self._confirm(payload={"format": "csv", "directory": str(tmp_path)}) is None

    def test_a_refused_confirmation_is_logged(self, caplog):
        with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.gating"):
            self._confirm("save_user_stories")

        assert "save_user_stories confirmed without a matching dry run (no_dry_run)." in caplog.text

    def test_each_refusal_logs_its_category(self, caplog, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(gating.time, "monotonic", lambda: clock[0])
        json_, xml = {**PAYLOAD, "format": "json"}, {**PAYLOAD, "format": "xml"}

        def logged(**call):
            caplog.clear()
            with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.gating"):
                self._confirm(**call)
            return caplog.text

        assert "(no_dry_run)" in logged()
        _dry_run(state=STATE)
        assert "(state_changed)" in logged(state={"replacing": 3})
        assert "(values_differ_resend)" in logged(payload=json_, state=STATE)
        assert "(values_differ_resend_used)" in logged(payload=xml, state=STATE)
        assert "(values_differ)" in logged(payload=json_, state={"replacing": 3})
        clock[0] += DRY_RUN_TTL_SECONDS + 1
        assert "(expired)" in logged(state=STATE)
        _dry_run("save_sra_context", payload=PAYLOAD)
        _dry_run("save_sra_context", payload=json_)
        assert "(replaced_resend)" in logged(tool="save_sra_context", payload=PAYLOAD)
        assert "(replaced)" in logged(tool="save_sra_context", payload=PAYLOAD)

    def test_concurrent_dry_runs_each_authorize_their_own_write(self):
        payloads = [{"n": n} for n in range(16)]
        results = []

        def _run(payload):
            _dry_run(payload=payload)
            results.append(self._confirm(payload=payload))

        # Each thread runs in a copy of this context, as an MCP request does, so it has an approver.
        threads = [
            threading.Thread(target=contextvars.copy_context().run, args=(_run, p))
            for p in payloads
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert results == [None] * len(payloads)


def _is_gate_call(node: ast.AST) -> bool:
    """A require_confirmation call, by bare name or as gating.require_confirmation."""
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "require_confirmation"
    return isinstance(func, ast.Attribute) and func.attr == "require_confirmation"


def _gate_calls():
    """Every require_confirmation call in the tools package, by bare name or as an attribute, as
    (module, call node)."""
    root = Path(tools_package.__file__).parent
    for module in sorted(root.rglob("*.py")):
        for node in ast.walk(ast.parse(module.read_text())):
            if _is_gate_call(node):
                yield module.relative_to(root), node


class TestEveryGatedToolSaysWhatItRead:
    """state defaults to None, so a tool that leaves it out is not refused."""

    def test_every_gate_call_passes_state(self):
        calls = list(_gate_calls())

        assert len(calls) >= len(GATED_TOOLS) >= 7
        assert [
            str(module) for module, node in calls if "state" not in {k.arg for k in node.keywords}
        ] == []

    def test_every_gate_call_passes_scope(self):
        """scope is required, so an omission raises when that gate runs; this also catches it on a
        gate path no test reaches, before it can share one scope across every project."""
        calls = list(_gate_calls())
        assert [
            str(module) for module, node in calls if "scope" not in {k.arg for k in node.keywords}
        ] == []

    def test_the_gate_calls_name_exactly_the_gated_tools(self):
        """A gate missing from one tool fails here even if another tool gains a second one."""
        named = {
            keyword.value.value
            for _, node in _gate_calls()
            for keyword in node.keywords
            if keyword.arg == "tool" and isinstance(keyword.value, ast.Constant)
        }

        assert named == set(GATED_TOOLS)
        # Pinned by name: resolving findings is gated, and losing that gate must fail here.
        assert "record_findings" in named

    def test_a_gate_call_through_the_module_is_found(self):
        tree = ast.parse("require_confirmation(x)\ngating.require_confirmation(y)\nother(z)")

        assert sum(_is_gate_call(node) for node in ast.walk(tree)) == 2


class TestTheRefusalSaysToWaitForTheCustomer:
    """Agents ran the dry run and the confirmed call back to back, so both refusals say to wait."""

    def test_the_dry_run_says_to_wait_for_the_reply(self):
        error = require_confirmation(
            False,
            tool="export_findings",
            summary=SUMMARY,
            payload=PAYLOAD,
            scope="",
        )

        assert error is not None
        assert "wait for their reply" in error["message"]
        assert "a call made before they answer, does not count" in error["message"]

    def test_the_refused_confirmation_says_an_earlier_approval_does_not_cover_it(self):
        error = require_confirmation(
            True, tool="export_findings", summary=SUMMARY, payload=PAYLOAD, scope=""
        )

        assert error is not None
        assert "wait for their reply" in error["message"]
        assert "An approval given before this dry run was shown" in error["message"]


class TestAConfirmedCallIsPutToAPerson:
    """customer_confirmed is the model's word, and a write also needs a person's, asked directly.

    An instruction hidden in untrusted tool output can steer the model through the dry run and
    then the confirmed call, because both are arguments the model writes. These tests pin that a
    matching confirmed call writes only when the installed approver, which asks over a channel the
    model does not write, returns APPROVED, and fails
    closed otherwise.
    """

    def _confirm(self, payload=PAYLOAD):
        return require_confirmation(
            True, tool="export_findings", summary=SUMMARY, payload=payload, scope=""
        )

    def test_the_person_is_asked_with_the_summary_the_dry_run_showed(self):
        asked = []
        _dry_run()
        with human_approver(lambda request: asked.append(request) or Approval.APPROVED):
            assert self._confirm() is None
        assert asked == [ApprovalRequest("export_findings", SUMMARY)]

    def test_a_person_who_declines_stops_the_write(self):
        _dry_run()
        with human_approver(lambda request: Approval.DECLINED):
            refused = self._confirm()
        assert refused["error_type"] == ErrorType.CONFIRMATION_REQUIRED.value
        assert "declined" in refused["message"]
        assert refused["message"].startswith("Nothing was written")

    def test_a_declined_dry_run_cannot_be_confirmed_again(self):
        _dry_run()
        with human_approver(lambda request: Approval.DECLINED):
            self._confirm()
        # The model retrying the same confirmed call is not asked again: it has no dry run left.
        refused = self._confirm()
        assert "No dry run of this call has been shown" in refused["message"]

    def test_no_approver_installed_refuses(self):
        """An empty context is a host that never installed one: the write must not happen."""
        _dry_run()
        refused = contextvars.Context().run(self._confirm)
        assert refused["error_type"] == ErrorType.CONFIRMATION_REQUIRED.value
        assert "MCP elicitation" in refused["message"]

    def test_an_approver_that_cannot_ask_refuses_for_the_session(self):
        """A client that cannot show the prompt will not show it on a retry either."""
        _dry_run()
        with human_approver(lambda request: Approval.UNAVAILABLE):
            refused = self._confirm()
        assert "none can be shown:" in refused["message"]
        assert "do not call this tool again with customer_confirmed=True" in refused["message"]

    def test_an_approver_that_raises_refuses_and_allows_a_new_dry_run(self, caplog):
        """A prompt that failed or timed out was shown once, so a new dry run can ask again."""

        def _broken(request):
            raise TimeoutError("no answer in time")

        _dry_run()
        with human_approver(_broken), caplog.at_level(logging.ERROR, logger=gating.__name__):
            refused = self._confirm()
        assert refused["error_type"] == ErrorType.CONFIRMATION_REQUIRED.value
        assert refused["message"].startswith("Nothing was written")
        assert (
            "could not be shown, was dismissed, was not answered in time, or its answer could not "
            "be read" in refused["message"]
        )
        assert "call this tool again without customer_confirmed" in refused["message"]
        assert "in this session" not in refused["message"]
        assert "no answer in time" not in refused["message"]

    def test_an_approver_that_reports_a_failed_prompt_allows_a_new_dry_run(self):
        _dry_run()
        with human_approver(lambda request: Approval.FAILED):
            refused = self._confirm()
        assert (
            "could not be shown, was dismissed, was not answered in time, or its answer could not "
            "be read" in refused["message"]
        )
        assert "in this session" not in refused["message"]

    def test_a_new_dry_run_after_a_failed_prompt_can_be_approved(self):
        _dry_run()
        with human_approver(lambda request: Approval.FAILED):
            self._confirm()
        _dry_run()
        with human_approver(lambda request: Approval.APPROVED):
            assert self._confirm() is None

    @pytest.mark.parametrize("answer", [True, "approved", 1, None, "APPROVED"])
    def test_only_the_approved_member_approves(self, answer):
        _dry_run()
        with human_approver(lambda request: answer):
            assert self._confirm() is not None

    @pytest.mark.parametrize("answer", [True, "approved", 1, None, "APPROVED"])
    def test_an_unexpected_answer_is_a_server_error_not_a_missing_client(self, answer, caplog):
        """The customer can still be asked again, so the model is not told to stop asking."""
        _dry_run()
        with human_approver(lambda request: answer), caplog.at_level("ERROR"):
            refused = self._confirm()
        assert "its answer could not be read" in refused["message"]
        assert "does not support MCP elicitation" not in refused["message"]
        assert "not an Approval" in caplog.text

    def test_a_confirmed_call_without_a_dry_run_never_asks(self):
        asked = []
        with human_approver(lambda request: asked.append(request) or Approval.APPROVED):
            assert self._confirm() is not None
        assert asked == []

    def test_the_dry_run_never_asks(self):
        asked = []
        with human_approver(lambda request: asked.append(request) or Approval.APPROVED):
            _dry_run()
        assert asked == []

    def test_the_dry_run_says_the_person_will_be_asked(self):
        refusal = require_confirmation(
            None, tool="export_findings", summary=SUMMARY, payload=PAYLOAD, scope=""
        )
        assert "asked to approve the write directly" in refusal["message"]

    def test_an_injected_self_approval_does_not_write(self):
        """The finding's attack, end to end at the gate: dry run, then the model confirms it.

        With a person who says no (or none who can be asked), the model's own True is not enough.
        """
        _dry_run()
        for answer in (Approval.DECLINED, Approval.UNAVAILABLE, Approval.FAILED):
            _dry_run()
            with human_approver(lambda request, a=answer: a):
                assert self._confirm() is not None


class TestReleasingTheLockWhileAskingNeedsARecheck:
    """A prompt can last minutes, so a write that let go of its lock must read its state again."""

    @pytest.mark.parametrize("confirmed", [None, True])
    def test_while_asking_without_recheck_is_refused_before_anything_is_recorded(self, confirmed):
        asked = []
        with human_approver(lambda request: asked.append(request) or Approval.APPROVED):
            with pytest.raises(ValueError, match="while_asking needs recheck"):
                require_confirmation(
                    confirmed,
                    tool="export_findings",
                    summary=SUMMARY,
                    payload=PAYLOAD,
                    scope="",
                    while_asking=contextlib.nullcontext,
                )
            # Nothing was recorded as a dry run either, so a confirmed call has none to match.
            refused = require_confirmation(
                True, tool="export_findings", summary=SUMMARY, payload=PAYLOAD, scope=""
            )
        assert asked == []
        assert "No dry run of this call has been shown" in refused["message"]

    def test_both_together_still_work(self):
        _dry_run()
        entered = []

        @contextlib.contextmanager
        def _released():
            entered.append(True)
            yield

        with human_approver(lambda request: Approval.APPROVED):
            assert (
                require_confirmation(
                    True,
                    tool="export_findings",
                    summary=SUMMARY,
                    payload=PAYLOAD,
                    scope="",
                    while_asking=_released,
                    recheck=lambda: None,
                )
                is None
            )
        assert entered == [True]
