# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the activity sink and the shared emit_tool_activity seam.

Covers the sink that builds an audit record per tool call (tool_call/tool_error, redacted inputs,
result summary), the emitter's argument binding, and that both tool-call paths (observe_call for
MCP and assess._evidence.gather for the assessment) drive it once a sink is installed.
"""

import json
import logging

import pytest

import sra_agent_core.tools._activity_sink as sink_mod
from sra_agent_core.assess._evidence import gather
from sra_agent_core.helpers import emit_tool_activity, set_activity_sink, set_session_directory
from sra_agent_core.helpers.observability import (
    _correlation_id,
    observe_call,
    set_correlation_id,
)
from sra_agent_core.tools._activity_sink import (
    _SELF_LOGGING_TOOLS,
    _account_id_of,
    _cap_inputs,
    _summarize_result,
    install_activity_sink,
)

_SCHEMA_KEYS = {
    "timestamp",
    "event_type",
    "session_id",
    "summary",
    "tool_name",
    "tool_inputs",
    "tool_result_summary",
    "workflow",
    "account_id",
    "error",
}


@pytest.fixture(autouse=True)
def _reset():
    """Clear the activity sink and correlation id around each test."""
    token = _correlation_id.set(None)
    set_activity_sink(None)
    yield
    set_activity_sink(None)
    _correlation_id.reset(token)


def _log_path(tmp_path):
    return tmp_path / ".sra" / "activity-log.jsonl"


def _read(tmp_path):
    text = _log_path(tmp_path).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


# Fake tools with real signatures so inspect.signature binds positional args to names.
def get_thing(region="", access_key_id=""):
    return {"status": "success", "data": {"message": "found 3 things", "count": 3}}


def failing_tool(region=""):
    return {"status": "error", "error_type": "access_denied", "message": "no access"}


class TestSinkRecord:
    """The installed sink builds a complete ten-key record per emitted activity."""

    def test_tool_call_record_has_all_keys(self, tmp_path):
        install_activity_sink(str(tmp_path))
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        (rec,) = _read(tmp_path)
        assert set(rec) == _SCHEMA_KEYS
        assert rec["event_type"] == "tool_call"
        assert rec["tool_name"] == "get_thing"
        assert rec["tool_result_summary"] == "found 3 things"
        assert rec["error"] is None

    def test_account_id_lifted_from_inputs(self, tmp_path):
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing,
            (),
            {"region": "us-east-1", "account_id": "123456789012"},
            result={"status": "success", "data": {}},
        )
        assert _read(tmp_path)[0]["account_id"] == "123456789012"

    def test_long_message_summary_is_capped(self, tmp_path):
        # A long data.message flows into the summary, so the cap branch (summary > 300) is
        # genuinely exercised.
        install_activity_sink(str(tmp_path))
        long_message = "x" * 5000
        emit_tool_activity(
            get_thing, (), {}, result={"status": "success", "data": {"message": long_message}}
        )
        summary = _read(tmp_path)[0]["tool_result_summary"]
        assert long_message not in summary
        assert len(summary) == 300

    def test_summary_is_key_names_never_the_payload_values(self, tmp_path):
        # With no data.message, _summarize_result hits the keys branch: the summary is the key
        # names, never the (here huge) values, so a large value cannot leak into the summary.
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing, (), {}, result={"status": "success", "data": {"huge": "y" * 5000}}
        )
        summary = _read(tmp_path)[0]["tool_result_summary"]
        assert summary == "success (huge)"
        assert "y" * 5000 not in summary


class TestInstall:
    """install_activity_sink returns the sink it installs and resolves an empty directory."""

    def test_returns_the_installed_sink(self, tmp_path):
        sink = install_activity_sink(str(tmp_path))
        assert sink is not None
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert len(_read(tmp_path)) == 1
        sink(
            sink_mod.ToolActivity(
                tool_name="get_thing",
                tool_inputs={},
                response=None,
                exception=None,
                correlation_id=None,
                workflow=None,
            )
        )
        assert len(_read(tmp_path)) == 2

    def test_build_returns_a_sink_without_installing_it(self, tmp_path):
        sink = sink_mod.build_activity_sink(str(tmp_path))
        assert sink is not None
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert not (tmp_path / ".sra" / "activity-log.jsonl").exists()
        sink(
            sink_mod.ToolActivity(
                tool_name="get_thing",
                tool_inputs={},
                response=None,
                exception=None,
                correlation_id=None,
                workflow=None,
            )
        )
        assert len(_read(tmp_path)) == 1

    def test_build_returns_none_for_a_rejected_directory(self, tmp_path):
        assert sink_mod.build_activity_sink(str(tmp_path / "missing")) is None

    def test_a_rejected_directory_returns_none_and_keeps_the_installed_sink(self, tmp_path):
        install_activity_sink(str(tmp_path))
        assert install_activity_sink(str(tmp_path / "missing")) is None
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert len(_read(tmp_path)) == 1

    def test_an_empty_directory_resolves_to_the_session_directory(self, tmp_path, monkeypatch):
        workspace = tmp_path / "workspace"
        workspace.mkdir()
        monkeypatch.chdir(tmp_path)
        set_session_directory(str(workspace))
        install_activity_sink()
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert len(_read(workspace)) == 1
        assert not _log_path(tmp_path).exists()


class TestToolError:
    """Exceptions and error responses become tool_error with error populated."""

    def test_exception(self, tmp_path):
        install_activity_sink(str(tmp_path))
        emit_tool_activity(get_thing, ("us-east-1",), {}, exception=ValueError("boom"))
        rec = _read(tmp_path)[0]
        assert rec["event_type"] == "tool_error"
        assert "ValueError" in rec["error"] and "boom" in rec["error"]

    def test_error_response(self, tmp_path):
        install_activity_sink(str(tmp_path))
        emit_tool_activity(failing_tool, ("us-east-1",), {}, result=failing_tool("us-east-1"))
        rec = _read(tmp_path)[0]
        assert rec["event_type"] == "tool_error"
        assert "access_denied" in rec["error"]

    def test_a_safe_call_error_is_summarized_without_the_aws_message(self, tmp_path):
        arn = "arn:aws:iam::111122223333:role/SraAgentCustomerRole"
        install_activity_sink(str(tmp_path))
        raw = {
            "status": "error",
            "error_type": "access_denied",
            "message": f"guardduty.list_detectors [us-east-1]: [AccessDeniedException] {arn}",
            "operation": "guardduty.list_detectors",
            "code": "AccessDeniedException",
        }
        emit_tool_activity(failing_tool, ("us-east-1",), {}, result=raw)
        rec = _read(tmp_path)[0]
        assert rec["error"].startswith(
            "access_denied: guardduty.list_detectors: AccessDeniedException: "
        )
        assert arn not in _log_path(tmp_path).read_text(encoding="utf-8")

    def test_non_success_non_error_status_is_a_tool_error(self, tmp_path):
        """A status that is neither success nor error (here 'unknown') is a tool_error, so its
        error-style summary is not attached to a 'successful' tool_call with a null error."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing, (), {}, result={"status": "unknown", "error_type": "weird", "message": "odd"}
        )
        rec = _read(tmp_path)[0]
        assert rec["event_type"] == "tool_error"
        assert rec["error"] == "weird: odd"
        assert rec["tool_result_summary"] == rec["error"]

    def test_a_quoted_value_is_logged_without_the_quote_sentinels(self, tmp_path):
        """The sentinels are for the labeller on the way to the model, not control bytes on disk."""
        install_activity_sink(str(tmp_path))
        refused = {
            "status": "error",
            "error_type": "validation",
            "message": "got \x02typo\x03, not a format",
        }
        emit_tool_activity(failing_tool, ("us-east-1",), {}, result=refused)
        rec = _read(tmp_path)[0]
        assert rec["tool_result_summary"] == "validation: got typo, not a format"

    def test_the_sentinels_are_removed_only_inside_the_scrub_window(self, monkeypatch, tmp_path):
        """A multi-MB message is cut to the scrub window before any pass runs over it."""
        seen = []

        def spy(text):
            seen.append(len(text))
            return text.replace("\x02", "").replace("\x03", "")

        monkeypatch.setattr(sink_mod, "unquote", spy)
        install_activity_sink(str(tmp_path))
        huge = {"status": "error", "error_type": "validation", "message": "x" * 5_000_000}
        emit_tool_activity(failing_tool, ("us-east-1",), {}, result=huge)
        assert seen and max(seen) <= sink_mod._SCRUB_WINDOW


class TestRedaction:
    """Sensitive inputs are redacted before the line reaches disk."""

    def test_secret_input_redacted_and_never_written_raw(self, tmp_path):
        install_activity_sink(str(tmp_path))
        secret = "AKIAIOSFODNN7EXAMPLE"
        emit_tool_activity(
            get_thing,
            (),
            {"region": "us-east-1", "access_key_id": secret},
            result={"status": "success", "data": {}},
        )
        rec = _read(tmp_path)[0]
        assert rec["tool_inputs"] == {"region": "us-east-1", "access_key_id": "[REDACTED]"}
        assert secret not in _log_path(tmp_path).read_text(encoding="utf-8")

    def test_secret_shaped_result_summary_is_redacted(self, tmp_path):
        """A tool message that echoes a credential shape is scrubbed from tool_result_summary."""
        install_activity_sink(str(tmp_path))
        leaky = {"status": "success", "data": {"message": "using key AKIAIOSFODNN7EXAMPLE"}}
        emit_tool_activity(get_thing, (), {}, result=leaky)
        rec = _read(tmp_path)[0]
        assert rec["tool_result_summary"] == "using key [REDACTED]"
        assert "AKIAIOSFODNN7EXAMPLE" not in _log_path(tmp_path).read_text(encoding="utf-8")


class TestInputBounds:
    """tool_inputs is bounded so one call can't write an unrotated, non-atomic multi-KB line."""

    def test_cap_inputs_keeps_none_as_none(self):
        """redact_tool_inputs returns None for a null input; _cap_inputs must preserve that so the
        record's tool_inputs stays null (the Objects-or-null schema), not a marker."""
        assert _cap_inputs(None) is None

    def test_oversized_tool_inputs_are_truncated(self, tmp_path):
        """A multi-KB tool_inputs is replaced with a marker so the JSONL line stays bounded."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing, (), {"blob": "x" * 5000}, result={"status": "success", "data": {}}
        )
        rec = _read(tmp_path)[0]
        assert "_truncated" in rec["tool_inputs"]
        assert "x" * 5000 not in _log_path(tmp_path).read_text(encoding="utf-8")

    def test_non_serializable_tool_inputs_become_a_marker_not_a_dropped_record(self, tmp_path):
        """A nested non-string key can't be JSON-serialized; the record is still written (with a
        marker) rather than dropped by the writer, so the call stays in the audit trail."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing, (), {"params": {(1, 2): "v"}}, result={"status": "success", "data": {}}
        )
        rec = _read(tmp_path)[0]
        assert "_truncated" in rec["tool_inputs"]


class TestSinkLifecycle:
    """No sink means no writing; an installed sink appends and correlates by session."""

    def test_no_sink_is_a_no_op(self):
        # With no sink installed, the emitter must not call anything (or raise). Install a spy,
        # clear it, then emit: the spy is never called, proving the no-sink branch is a no-op.
        calls = []
        set_activity_sink(lambda activity: calls.append(activity))
        set_activity_sink(None)
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert calls == []

    def test_appends_and_creates_file(self, tmp_path):
        install_activity_sink(str(tmp_path))
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        emit_tool_activity(failing_tool, ("us-west-2",), {}, exception=RuntimeError("x"))
        recs = _read(tmp_path)
        assert [r["tool_name"] for r in recs] == ["get_thing", "failing_tool"]

    def test_session_id_from_correlation_id(self, tmp_path):
        set_correlation_id("sess-7")
        install_activity_sink(str(tmp_path))
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert _read(tmp_path)[0]["session_id"] == "sess-7"


class TestBothSeams:
    """The two tool-call paths both drive the sink through emit_tool_activity."""

    def test_observe_call_path(self, tmp_path):
        install_activity_sink(str(tmp_path))
        observe_call(get_thing, region="us-east-1")
        rec = _read(tmp_path)[0]
        assert rec["tool_name"] == "get_thing" and rec["event_type"] == "tool_call"

    def test_observe_call_redacts_credential_inputs(self, tmp_path):
        """The MCP seam redacts a credential input before the record reaches disk, like gather."""
        install_activity_sink(str(tmp_path))
        observe_call(get_thing, region="us-east-1", access_key_id="AKIAIOSFODNN7EXAMPLE")
        rec = _read(tmp_path)[0]
        assert rec["tool_inputs"] == {"region": "us-east-1", "access_key_id": "[REDACTED]"}
        assert "AKIAIOSFODNN7EXAMPLE" not in _log_path(tmp_path).read_text(encoding="utf-8")

    def test_gather_path(self, tmp_path):
        install_activity_sink(str(tmp_path))
        gather(get_thing, "us-east-1", region="us-east-1")
        rec = _read(tmp_path)[0]
        assert rec["tool_name"] == "get_thing" and rec["event_type"] == "tool_call"
        # gather's region= is its own metadata; only the tool's positional arg is the input.
        assert rec["tool_inputs"] == {"region": "us-east-1"}
        # The assessment seam tags every record with its workflow, so the log is queryable by it.
        assert rec["workflow"] == "assessment"

    def test_gather_binds_real_strands_tool_parameter_names_and_redacts(self, tmp_path):
        """The assessment path passes a real @tool object; binding must follow __wrapped__ to the
        real parameter names (not arg0/arg1) so key-name redaction still fires. Guards against a
        strands upgrade that drops __wrapped__ silently disabling redaction on this path."""
        from strands import tool

        @tool
        def describe_thing(region: str = "", access_key_id: str = "") -> dict:
            return {"status": "success", "data": {"message": "ok"}}

        install_activity_sink(str(tmp_path))
        gather(describe_thing, "us-east-1", "AKIAIOSFODNN7EXAMPLE")
        rec = _read(tmp_path)[0]
        assert rec["tool_name"] == "describe_thing"
        assert rec["tool_inputs"] == {"region": "us-east-1", "access_key_id": "[REDACTED]"}

    def test_both_seams_record_tool_error_for_a_non_toolresponse(self, tmp_path):
        """A tool returning a non-ToolResponse is a contract violation; both seams must record a
        tool_error (not a success), so the audit agrees across the MCP and assessment paths."""

        def broken_tool(region=""):
            return "not a ToolResponse"

        install_activity_sink(str(tmp_path))
        observe_call(broken_tool, region="us-east-1")  # MCP seam
        assert not gather(broken_tool, "us-east-1", region="us-east-1").ok  # assessment seam
        recs = _read(tmp_path)
        assert [r["event_type"] for r in recs] == ["tool_error", "tool_error"]
        assert all(r["error"] == "tool returned no ToolResponse" for r in recs)

    def test_all_seams_agree_on_a_custom_tool_name(self, tmp_path):
        """A @tool(name=...) whose registered name differs from __name__ must record the same
        tool_name through observe_call (MCP) and gather (assessment), so the audit trail and the
        _SELF_LOGGING_TOOLS skip stay consistent across seams."""
        from strands import tool

        @tool(name="sra_custom_name")
        def impl(region: str = "") -> dict:
            return {"status": "success", "data": {}}

        install_activity_sink(str(tmp_path))
        observe_call(impl, "us-east-1")
        gather(impl, "us-east-1", region="us-east-1")
        assert {r["tool_name"] for r in _read(tmp_path)} == {"sra_custom_name"}


class TestHelperEdgeBranches:
    """Pure-helper edge cases: a summary/account-id from unusual shapes returns cleanly."""

    def test_summarize_non_dict_response_is_none(self):
        assert _summarize_result("not-a-response") is None

    def test_summarize_success_with_non_dict_data(self):
        assert _summarize_result({"status": "success", "data": 42}) == "success"

    def test_summarize_list_data_reports_item_count(self):
        assert _summarize_result({"status": "success", "data": [1, 2, 3]}) == "success (3 items)"

    def test_account_id_of_non_dict_is_none(self):
        assert _account_id_of("not-a-dict") is None

    def test_account_id_of_ignores_a_non_account_id_shaped_value(self):
        """Only an AWS-account-id-shaped value is lifted, so a name/alias or an oversized string
        under an accountid key is not written verbatim into the (otherwise size-bounded) record."""
        assert _account_id_of({"account_id": "my-prod-account"}) is None
        assert _account_id_of({"AccountId": "9" * 5000}) is None
        assert _account_id_of({"account_id": "123456789012"}) == "123456789012"


class TestSinkFailsClosed:
    """The sink's error paths never raise into the tool call, and drop the record."""

    def test_append_error_is_swallowed(self, tmp_path, monkeypatch, caplog):
        install_activity_sink(str(tmp_path))
        monkeypatch.setattr(sink_mod, "append_jsonl_line", lambda *a, **k: "disk full")
        # Must not raise; the append error is logged (not propagated) so it stays observable.
        with caplog.at_level(logging.WARNING):
            emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert "could not append" in caplog.text

    def test_record_build_exception_is_swallowed(self, tmp_path, monkeypatch):
        install_activity_sink(str(tmp_path))

        def boom(*args, **kwargs):
            raise RuntimeError("build failed")

        monkeypatch.setattr(sink_mod, "build_activity_record", boom)
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        assert not _log_path(tmp_path).exists()  # nothing written, no crash

    def test_bad_working_dir_leaves_sink_uninstalled(self, monkeypatch):
        monkeypatch.setattr(
            sink_mod, "resolve_working_dir", lambda wd: ("", {"message": "bad dir"})
        )
        installed = []
        monkeypatch.setattr(sink_mod, "set_activity_sink", lambda sink: installed.append(sink))
        install_activity_sink("whatever")
        # A bad working dir returns early: the property is that set_activity_sink was never called.
        assert installed == []


class TestNoDuplicateRecords:
    """An @observe_tool tool invoked through the MCP wrapper's observe_call logs exactly once."""

    def test_nested_observe_call_emits_one_record(self, tmp_path):
        from sra_agent_core.helpers import observe_tool

        @observe_tool
        def inner(region: str = "") -> dict:
            return {"status": "success", "data": {}}

        install_activity_sink(str(tmp_path))
        # Mirror the MCP path: observe_call around an already-@observe_tool tool, which
        # observe_call's again. Only the outermost frame observes.
        observe_call(inner, region="us-east-1")
        recs = _read(tmp_path)
        assert len(recs) == 1
        assert recs[0]["tool_name"] == "inner" and recs[0]["event_type"] == "tool_call"

    def test_self_logging_tools_success_is_skipped(self, tmp_path):
        """The log's own writer tools already emit their intended record on success, so the sink
        skips their tool_call rather than writing a duplicate that nests the whole event."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing, (), {}, result=get_thing("us-east-1"), tool_name="log_activity"
        )
        emit_tool_activity(get_thing, (), {}, result=get_thing("us-east-1"), tool_name="get_thing")
        assert [r["tool_name"] for r in _read(tmp_path)] == ["get_thing"]

    def test_self_logging_tool_error_is_still_recorded(self, tmp_path):
        """A self-logging tool that FAILS may not have written its own record (it appends only on
        the success path), so the sink still records the tool_error rather than dropping the failed
        call from the audit trail; only the success tool_call is skipped."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing,
            (),
            {},
            result={"status": "error", "error_type": "boom", "message": "no"},
            tool_name="log_activity",
        )
        rec = _read(tmp_path)[0]
        assert rec["tool_name"] == "log_activity" and rec["event_type"] == "tool_error"

    def test_self_logging_set_matches_the_real_tool_names(self):
        """The allowlist is string-keyed; a renamed self-logging tool would silently stop being
        skipped. Lock the strings to the real @tool objects. All three seams record the registered
        name (tool_name first, then __name__), so assert on that resolution -- the name the sink
        matches against. Each writes its own canonical record via build_activity_record."""
        from sra_agent_core.tools import export_user_stories, log_activity, reset_sra_state

        for tool in (log_activity, export_user_stories, reset_sra_state):
            recorded_name = getattr(tool, "tool_name", None) or tool.__name__
            assert recorded_name in _SELF_LOGGING_TOOLS

    def test_non_self_logging_export_tool_is_recorded(self, tmp_path):
        """export_architecture_diagram writes no record of its own, so it must NOT be skipped:
        the sink records its call (guards against re-adding it to _SELF_LOGGING_TOOLS)."""
        install_activity_sink(str(tmp_path))
        emit_tool_activity(
            get_thing,
            (),
            {},
            result=get_thing("us-east-1"),
            tool_name="export_architecture_diagram",
        )
        assert [r["tool_name"] for r in _read(tmp_path)] == ["export_architecture_diagram"]


class TestNeverRaises:
    """The safety-critical guarantees: a bad sink or unbindable call never breaks the tool."""

    def test_raising_sink_is_swallowed_and_tool_result_unchanged(self, tmp_path):
        """A sink that raises must not propagate, and observe_call still returns the real result."""

        def raising_sink(activity):
            raise RuntimeError("sink down")

        set_activity_sink(raising_sink)
        # Direct emit must not raise.
        emit_tool_activity(get_thing, ("us-east-1",), {}, result=get_thing("us-east-1"))
        # Through observe_call: the tool's ToolResponse is returned intact despite the raising sink.
        assert observe_call(get_thing, region="us-east-1") == get_thing("us-east-1")

    def test_keyboardinterrupt_from_sink_propagates_so_the_process_stays_interruptible(self):
        """emit_tool_activity catches Exception (so a sink bug never masks the tool result) but NOT
        BaseException: a KeyboardInterrupt landing during the emit must still propagate, or a long
        assessment writing thousands of records would be un-interruptible."""

        def base_raising_sink(activity):
            raise KeyboardInterrupt("stop")

        set_activity_sink(base_raising_sink)
        with pytest.raises(KeyboardInterrupt):
            observe_call(get_thing, region="us-east-1")
        with pytest.raises(KeyboardInterrupt):
            gather(get_thing, "us-east-1", region="us-east-1")
