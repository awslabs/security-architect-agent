# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the session directory of a server started in its plugin root."""

import asyncio
import importlib
import json
import logging
import threading
from pathlib import Path
from unittest.mock import patch

import pytest

import sra_agent_core.helpers.local_io as local_io
import sra_agent_core.helpers.observability as observability
from sra_agent_core.helpers import emit_tool_activity
from sra_agent_core.helpers import session_directory as current_directory
from sra_agent_core.helpers import set_activity_sink
from sra_agent_core.helpers.local_io import append_jsonl_line
from sra_agent_mcp import session_directory
from sra_agent_mcp.server import main, mcp, sra_run_gap_analysis


def get_thing(region=""):
    return {"status": "success", "data": {"message": "found"}}


def _activity_log(directory: Path):
    path = directory / ".sra" / "activity-log.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _call(name, arguments):
    result = asyncio.run(mcp.call_tool(name, arguments))
    content = result[0] if isinstance(result, tuple) else result
    return json.loads(content[0].text)


@pytest.fixture(autouse=True)
def _no_account_proposals(monkeypatch):
    """Keep sra_load_context from reading delegated-administrator registrations from AWS."""
    module = importlib.import_module("sra_agent_core.tools.load_sra_context")
    monkeypatch.setattr(module, "proposal_for", lambda path, region, working_directory="": None)


@pytest.fixture
def plugin_root(tmp_path, monkeypatch):
    """A plugin root that is the working directory and is named in PLUGIN_ROOT."""
    root = tmp_path / "installed" / "security-architect-agent"
    root.mkdir(parents=True)
    monkeypatch.chdir(root)
    monkeypatch.setenv(session_directory.PLUGIN_ROOT_VARIABLE, str(root))
    return root


@pytest.fixture
def workspace(tmp_path):
    folder = tmp_path / "workspace"
    folder.mkdir()
    return folder


@pytest.fixture
def started(plugin_root):
    session_directory.start(str(plugin_root.resolve()))
    yield plugin_root
    set_activity_sink(None)


class TestResolvedPluginRoot:
    def test_none_without_plugin_root(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        assert session_directory.resolved_plugin_root() is None

    def test_none_when_plugin_root_is_blank(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv(session_directory.PLUGIN_ROOT_VARIABLE, "  ")
        assert session_directory.resolved_plugin_root() is None

    def test_none_when_plugin_root_is_not_a_directory(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv(session_directory.PLUGIN_ROOT_VARIABLE, str(tmp_path / "missing"))
        assert session_directory.resolved_plugin_root() is None

    def test_none_when_plugin_root_is_a_symlink_loop(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        loop = tmp_path / "loop"
        loop.symlink_to(loop)
        monkeypatch.setenv(session_directory.PLUGIN_ROOT_VARIABLE, str(loop))
        assert session_directory.resolved_plugin_root() is None

    def test_the_root_when_the_working_directory_is_elsewhere(
        self, plugin_root, monkeypatch, workspace
    ):
        monkeypatch.chdir(workspace)
        assert session_directory.resolved_plugin_root() == str(plugin_root.resolve())

    def test_resolved_root_when_it_is_the_working_directory(self, plugin_root):
        assert session_directory.resolved_plugin_root() == str(plugin_root.resolve())

    def test_a_symlinked_plugin_root_resolves(self, plugin_root, tmp_path, monkeypatch):
        link = tmp_path / "link"
        link.symlink_to(plugin_root, target_is_directory=True)
        monkeypatch.setenv(session_directory.PLUGIN_ROOT_VARIABLE, str(link))
        assert session_directory.resolved_plugin_root() == str(plugin_root.resolve())


class TestAdmit:
    def test_everything_is_admitted_when_not_started(self):
        assert session_directory.admit("", needs_directory=True) is None
        assert current_directory() is None

    def test_a_tool_that_needs_a_directory_is_refused_without_one(self, started):
        refusal = session_directory.admit("  ", needs_directory=True)
        assert refusal["error_type"] == "validation"
        assert refusal["message"] == session_directory.DIRECTORY_REQUIRED_MESSAGE
        assert current_directory() is None

    def test_a_tool_that_needs_no_directory_is_admitted_without_one(self, started):
        assert session_directory.admit("", needs_directory=False) is None
        assert current_directory() is None

    def test_the_first_working_directory_becomes_the_session_directory(self, started, workspace):
        assert session_directory.admit(str(workspace), needs_directory=True) is None
        assert current_directory() == str(workspace.resolve())

    def test_a_later_working_directory_does_not_replace_it(self, started, workspace, tmp_path):
        session_directory.admit(str(workspace), needs_directory=True)
        other = tmp_path / "other"
        other.mkdir()
        assert session_directory.admit(str(other), needs_directory=True) is None
        assert current_directory() == str(workspace.resolve())

    def test_a_directory_inside_the_plugin_root_is_rejected(self, started):
        inside = started / "sub"
        inside.mkdir()
        for candidate in (started, inside):
            refusal = session_directory.admit(str(candidate), needs_directory=True)
            assert refusal["error_type"] == "validation"
            assert "install folder" in refusal["message"]
        assert current_directory() is None

    @pytest.mark.parametrize("candidate", ["~/proj", "proj", "./proj"])
    def test_a_path_that_is_not_absolute_is_rejected(self, started, candidate):
        (started / "proj").mkdir()
        refusal = session_directory.admit(candidate, needs_directory=True)
        assert refusal["error_type"] == "validation"
        assert refusal["message"].startswith("working_directory must be an absolute path")
        assert candidate in refusal["message"]
        assert current_directory() is None

    def test_a_path_that_is_not_absolute_is_rejected_after_the_directory_is_set(
        self, started, workspace
    ):
        session_directory.admit(str(workspace), needs_directory=True)
        refusal = session_directory.admit("proj", needs_directory=True)
        assert refusal["message"].startswith("working_directory must be an absolute path")
        assert current_directory() == str(workspace.resolve())

    def test_a_relative_path_is_admitted_when_not_started(self):
        assert session_directory.admit("proj", needs_directory=True) is None

    def test_a_missing_directory_is_rejected(self, started, tmp_path):
        refusal = session_directory.admit(str(tmp_path / "missing"), needs_directory=False)
        assert refusal["error_type"] == "validation"
        assert current_directory() is None

    def test_a_path_with_a_nul_byte_is_rejected(self, started, workspace):
        refusal = session_directory.admit(f"{workspace}\x00x", needs_directory=True)
        assert refusal["error_type"] == "validation"
        assert current_directory() is None

    def test_a_workspace_reached_through_home_is_accepted(self, started, tmp_path, monkeypatch):
        home, workspace = tmp_path / "home", tmp_path / "workplace" / "project"
        home.mkdir()
        workspace.mkdir(parents=True)
        (home / "workplace").symlink_to(workspace.parent, target_is_directory=True)
        monkeypatch.setattr(Path, "home", lambda: home)
        monkeypatch.setattr(local_io.tempfile, "gettempdir", lambda: str(home))
        assert session_directory.admit(str(home / "workplace" / "project"), True) is None
        assert current_directory() == str(workspace.resolve())

    def test_a_workspace_outside_home_and_temp_is_rejected(self, started, tmp_path, monkeypatch):
        home, workspace = tmp_path / "home", tmp_path / "workplace"
        home.mkdir()
        workspace.mkdir()
        monkeypatch.setattr(Path, "home", lambda: home)
        monkeypatch.setattr(local_io.tempfile, "gettempdir", lambda: str(home))
        refusal = session_directory.admit(str(workspace), needs_directory=True)
        assert "outside the home and temp directories" in refusal["message"]
        assert current_directory() is None

    def test_the_plugin_root_is_rejected_after_the_directory_is_set(self, started, workspace):
        session_directory.admit(str(workspace), needs_directory=True)
        for candidate in (started, f"{started}/."):
            refusal = session_directory.admit(str(candidate), needs_directory=True)
            assert "install folder" in refusal["message"]
        assert current_directory() == str(workspace.resolve())


class TestHeldActivity:
    def test_activity_before_the_directory_is_written_there_after(self, started, workspace):
        emit_tool_activity(get_thing, (), {"region": "us-east-1"}, result=get_thing())
        assert not (started / ".sra").exists()
        session_directory.admit(str(workspace), needs_directory=True)
        emit_tool_activity(get_thing, (), {"region": "eu-west-1"}, result=get_thing())
        regions = [record["tool_inputs"]["region"] for record in _activity_log(workspace)]
        assert regions == ["us-east-1", "eu-west-1"]
        assert not (started / ".sra").exists()

    def test_activity_past_the_limit_is_counted_not_held(self, started, workspace, caplog):
        with patch.object(session_directory, "PENDING_ACTIVITY_LIMIT", 2):
            for region in ("a", "b", "c"):
                emit_tool_activity(get_thing, (), {"region": region}, result=get_thing())
        with caplog.at_level(logging.WARNING, logger=session_directory.__name__):
            session_directory.admit(str(workspace), needs_directory=True)
        assert [r["tool_inputs"]["region"] for r in _activity_log(workspace)] == ["a", "b"]
        assert "1 tool calls made before the session directory was set" in caplog.text

    def test_held_activity_without_a_sink_is_reported_as_lost(self, started, workspace, caplog):
        for region in ("a", "b"):
            emit_tool_activity(get_thing, (), {"region": region}, result=get_thing())
        with (
            patch.object(session_directory, "build_activity_sink", return_value=None),
            caplog.at_level(logging.WARNING, logger=session_directory.__name__),
        ):
            assert session_directory.admit(str(workspace), needs_directory=True) is None
        assert current_directory() == str(workspace.resolve())
        assert "2 tool calls made before the session directory was set" in caplog.text
        assert "(no activity sink available)" in caplog.text

    def test_activity_after_a_bind_without_a_sink_is_dropped(self, started, workspace):
        with patch.object(session_directory, "build_activity_sink", return_value=None):
            session_directory.admit(str(workspace), needs_directory=True)
        emit_tool_activity(get_thing, (), {"region": "late"}, result=get_thing())
        assert session_directory._session._pending == []
        assert not (workspace / ".sra" / "activity-log.jsonl").exists()

    def test_a_bind_without_a_sink_warns_when_nothing_was_held(self, started, workspace, caplog):
        with (
            patch.object(session_directory, "build_activity_sink", return_value=None),
            caplog.at_level(logging.WARNING, logger=session_directory.__name__),
        ):
            session_directory.admit(str(workspace), needs_directory=True)
        assert "Tool calls in this session are not written to the activity log" in caplog.text
        assert "made before the session directory was set" not in caplog.text

    def test_the_holding_sink_stays_installed_and_passes_records_on(self, started, workspace):
        holding_sink = observability._activity_sink
        emit_tool_activity(get_thing, (), {"region": "a"}, result=get_thing())
        emit_tool_activity(get_thing, (), {"region": "b"}, result=get_thing())
        session_directory.admit(str(workspace), needs_directory=True)
        emit_tool_activity(get_thing, (), {"region": "c"}, result=get_thing())
        assert observability._activity_sink is holding_sink
        regions = [record["tool_inputs"]["region"] for record in _activity_log(workspace)]
        assert regions == ["a", "b", "c"]

    def test_records_from_another_thread_during_bind_are_neither_lost_nor_reordered(
        self, started, workspace
    ):
        count = 200
        halfway = threading.Event()

        def emit_in_order():
            for n in range(count):
                emit_tool_activity(get_thing, (), {"region": str(n)}, result=get_thing())
                if n == count // 2:
                    halfway.set()

        emitter = threading.Thread(target=emit_in_order)
        emitter.start()
        halfway.wait(timeout=10)
        session_directory.admit(str(workspace), needs_directory=True)
        emitter.join(timeout=10)
        regions = [record["tool_inputs"]["region"] for record in _activity_log(workspace)]
        assert regions == [str(n) for n in range(count)]

    def test_a_call_admitted_during_bind_writes_after_the_held_records(self, started, workspace):
        for region in ("held-1", "held-2"):
            emit_tool_activity(get_thing, (), {"region": region}, result=get_thing())
        log = workspace / ".sra" / "activity-log.jsonl"
        threads = []

        def admit_and_write_directly():
            assert session_directory.admit(str(workspace), needs_directory=True) is None
            append_jsonl_line(log, {"tool_inputs": {"region": "direct"}})

        build = session_directory.build_activity_sink

        def building_while_a_call_arrives(*args, **kwargs):
            sink = build(*args, **kwargs)

            def sink_that_lets_a_call_in(activity):
                if not threads:
                    threads.append(threading.Thread(target=admit_and_write_directly))
                    threads[0].start()
                    threads[0].join(timeout=0.2)
                sink(activity)

            return sink_that_lets_a_call_in

        with patch.object(session_directory, "build_activity_sink", building_while_a_call_arrives):
            session_directory.admit(str(workspace), needs_directory=True)
        threads[0].join(timeout=10)
        regions = [record["tool_inputs"]["region"] for record in _activity_log(workspace)]
        assert regions == ["held-1", "held-2", "direct"]

    def test_stop_clears_the_holding_sink(self, started, workspace):
        session_directory.stop()
        emit_tool_activity(get_thing, (), {}, result=get_thing())
        assert session_directory.admit(str(workspace), needs_directory=True) is None
        assert current_directory() is None


class TestThroughTheServer:
    def test_a_context_tool_is_refused_until_it_is_given_a_directory(self, started, workspace):
        refused = _call("sra_load_context", {})
        assert refused["error_type"] == "validation"
        assert refused["message"] == session_directory.DIRECTORY_REQUIRED_MESSAGE

        loaded = _call("sra_load_context", {"working_directory": str(workspace)})
        assert loaded["status"] == "success"
        assert current_directory() == str(workspace.resolve())
        assert [r["tool_name"] for r in _activity_log(workspace)] == [
            "load_sra_context",
            "load_sra_context",
        ]
        assert not (started / ".sra").exists()

    def test_after_binding_a_call_without_a_directory_uses_the_session_directory(
        self, started, workspace
    ):
        _call("sra_load_context", {"working_directory": str(workspace)})
        updates = {"updates": {"interview_answers": {"iac_methodology": ["CDK"]}}}
        _call("sra_save_context", updates)
        saved = _call("sra_save_context", {**updates, "customer_confirmed": True})
        assert saved["status"] == "success", saved
        assert (workspace / ".sra" / "context.json").is_file()
        assert not (started / ".sra").exists()

    @patch("sra_agent_mcp.server.check_config_status")
    def test_a_tool_without_a_working_directory_runs_before_binding(self, mock_check, started):
        mock_check.return_value = {"status": "success", "data": {}}
        assert _call("sra_check_config_status", {"region": "us-east-1"})["status"] == "success"
        mock_check.assert_called_once()

    @patch("sra_agent_mcp.server.run_gap_analysis")
    def test_gap_analysis_is_refused_until_the_directory_is_set(self, mock_run, started, workspace):
        mock_run.return_value = {"findings": [], "summary": {}, "errors": []}
        refused = json.loads(sra_run_gap_analysis(region="us-east-1"))
        assert refused["error_type"] == "validation"
        assert refused["message"] == session_directory.GAP_ANALYSIS_DIRECTORY_MESSAGE
        mock_run.assert_not_called()

        session_directory.admit(str(workspace), needs_directory=True)
        sra_run_gap_analysis(region="us-east-1")
        assert mock_run.call_args.kwargs["working_directory"] == str(workspace.resolve())
        refusal_record = _activity_log(workspace)[0]
        assert refusal_record["tool_name"] == "run_gap_analysis"
        assert refusal_record["event_type"] == "tool_error"
        assert "us-east-1" in json.dumps(refusal_record["tool_inputs"])


class TestMain:
    @patch("sra_agent_mcp.server.install_activity_sink")
    @patch("sra_agent_mcp.server.mcp")
    def test_main_in_the_plugin_root_holds_activity_instead(
        self, mock_mcp, mock_install, plugin_root, caplog
    ):
        with caplog.at_level(logging.INFO):
            main()
        mock_install.assert_not_called()
        assert f"with plugin root {plugin_root.resolve()} and working directory" in caplog.text
        assert session_directory.admit("", needs_directory=True) is not None

    @patch("sra_agent_mcp.server.install_activity_sink")
    @patch("sra_agent_mcp.server.mcp")
    def test_main_started_outside_the_plugin_root_holds_activity_too(
        self, mock_mcp, mock_install, plugin_root, workspace, monkeypatch, caplog
    ):
        monkeypatch.chdir(workspace)
        with caplog.at_level(logging.INFO):
            main()
        mock_install.assert_not_called()
        assert f"and working directory {workspace.resolve()}" in caplog.text
        assert session_directory.admit("", needs_directory=True) is not None
        assert not (workspace / ".sra").exists()
