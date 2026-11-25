# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the reset_sra_state tool."""

import json
import os
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import confirmed, owned_by_another_user, posix_only

import sra_agent_core.helpers.local_io as local_io
from sra_agent_core.helpers import resolve_working_dir
from sra_agent_core.tools import _approved_regions, _context_io
from sra_agent_core.tools._approved_regions import RegionsProposal
from sra_agent_core.tools.load_sra_context import load_sra_context
from sra_agent_core.tools.reset_sra_state import reset_sra_state
from sra_agent_core.tools.save_sra_context import save_sra_context

# The tool object shadows its own submodule as an attribute of the tools package, so reach the
# module for monkeypatching through sys.modules rather than the dotted attribute path.
_reset_module = sys.modules["sra_agent_core.tools.reset_sra_state"]

# Every test here is about the backup/clear behavior. The gate contract for this tool (schema
# delivery, refuse-and-touch-nothing, dry-run wording) is covered by the shared GATED harness in
# test_steering_independence.py, so state the approval once here.
reset_confirmed = confirmed(reset_sra_state)
save_confirmed = confirmed(save_sra_context)

_CONTEXT = {
    "schema_version": "1.0",
    "created_at": "2020-01-01T00:00:00+00:00",
    "updated_at": "2020-01-01T00:00:00+00:00",
    "interview_answers": {"iac_methodology": ["CDK"]},
}
_FINDINGS = {"schema_version": "1.0", "findings": [{"check_id": "SRA-1", "status": "open"}]}
_STORIES = {"schema_version": "1.0", "user_stories": [{"id": "s1"}]}


def _write(sra_dir, name, obj):
    """Write a .sra file the way its real writer does (indent=2 + trailing newline, utf-8)."""
    (sra_dir / name).write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


class TestResetSuccess:
    """A confirmed reset backs up then clears the session files."""

    def test_backs_up_and_clears_all_three(self, tmp_path, sra_dir):
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)
        _write(sra_dir, "user-stories.json", _STORIES)

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        data = result["data"]
        assert set(data["reset_files"]) == {"context.json", "findings.json", "user-stories.json"}
        assert len(data["backup_paths"]) == 3
        # The returned paths resolve to real files -- a wrong path would otherwise pass silently.
        assert all((tmp_path / p).is_file() for p in data["backup_paths"])
        # Each backup preserves its file's content (context byte-exactness is checked separately).
        assert _read(next(sra_dir.glob("user-stories.backup-*.json"))) == _STORIES
        assert _read(next(sra_dir.glob("findings.backup-*.json"))) == _FINDINGS

        # context.json is reinitialized to an empty context object.
        ctx = _read(sra_dir / "context.json")
        assert ctx["schema_version"] == "1.0"
        assert "interview_answers" not in ctx
        assert ctx["created_at"] == ctx["updated_at"]

        # findings.json and user-stories.json are removed.
        assert not (sra_dir / "findings.json").exists()
        assert not (sra_dir / "user-stories.json").exists()

    def test_backups_are_byte_exact_and_restorable(self, tmp_path, sra_dir):
        original = json.dumps(_CONTEXT, indent=2) + "\n"
        (sra_dir / "context.json").write_text(original, encoding="utf-8")

        reset_confirmed(working_directory=str(tmp_path))

        backups = list(sra_dir.glob("context.backup-*.json"))
        assert len(backups) == 1
        # Byte-for-byte: renaming the backup back to context.json restores the original exactly.
        assert backups[0].read_text(encoding="utf-8") == original

    def test_created_at_is_fresh_on_reset(self, tmp_path, sra_dir):
        _write(sra_dir, "context.json", _CONTEXT)
        reset_confirmed(working_directory=str(tmp_path))
        ctx = _read(sra_dir / "context.json")
        # A reset is a fresh start, not a continuation: created_at is renewed (the old value is
        # preserved only in the backup).
        assert ctx["created_at"] != _CONTEXT["created_at"]

    def test_only_existing_files_are_reset(self, tmp_path, sra_dir):
        _write(sra_dir, "context.json", _CONTEXT)  # findings/stories absent

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["data"]["reset_files"] == ["context.json"]
        assert len(result["data"]["backup_paths"]) == 1
        # The returned path resolves to a real file -- a wrong path would otherwise pass silently.
        assert (tmp_path / result["data"]["backup_paths"][0]).is_file()
        # Absent files are neither backed up nor created.
        assert not (sra_dir / "findings.json").exists()
        assert not (sra_dir / "user-stories.json").exists()
        assert not list(sra_dir.glob("findings.backup-*.json"))

    def test_activity_log_is_preserved_and_gains_a_reset_event(self, tmp_path, sra_dir):
        """The activity log is never cleared or backed up -- it is the audit trail -- and a
        successful reset appends its own context_reset event to it, so the reset is on record."""
        _write(sra_dir, "context.json", _CONTEXT)
        log = sra_dir / "activity-log.jsonl"
        log.write_text('{"event_type": "session_start"}\n', encoding="utf-8")

        result = reset_confirmed(working_directory=str(tmp_path))

        lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        # The pre-existing entry is preserved (not cleared), and the reset event is appended after.
        assert lines[0] == {"event_type": "session_start"}
        assert lines[-1]["event_type"] == "context_reset"
        assert "activity-log.jsonl" not in result["data"]["reset_files"]
        assert not list(sra_dir.glob("activity-log.backup-*"))

    def test_records_a_context_reset_event_naming_the_backups(self, tmp_path, sra_dir):
        """The reset event is a canonical record written to this call's own .sra: it names the tool,
        carries the context_reset event_type, and its summary points at the backups. Written to the
        working_directory reset acted on, not the sink's fixed cwd, so a non-cwd reset is on record
        where it happened."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        data = reset_confirmed(working_directory=str(tmp_path))["data"]

        events = [
            json.loads(line)
            for line in (sra_dir / "activity-log.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        reset_events = [e for e in events if e["event_type"] == "context_reset"]
        assert len(reset_events) == 1
        event = reset_events[0]
        assert event["tool_name"] == "reset_sra_state"
        # The summary points at a backup path, so the audit line is self-explanatory.
        assert data["backup_paths"][0].rsplit("/", 1)[-1] in event["summary"]

    def test_no_op_still_records_a_reset_event(self, tmp_path, sra_dir):
        """Even a no-op reset records a context_reset event. reset is in _SELF_LOGGING_TOOLS, so the
        activity sink skips its success tool_call; a no-op that logged nothing would leave the call
        with no audit record at all. The pre-existing log is preserved and the event appended after.
        """
        log = sra_dir / "activity-log.jsonl"
        log.write_text('{"event_type": "session_start"}\n', encoding="utf-8")

        result = reset_confirmed(working_directory=str(tmp_path))  # no session files exist

        assert result["data"]["reset_files"] == []
        lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert lines[0] == {"event_type": "session_start"}  # preserved, not cleared
        assert lines[-1]["event_type"] == "context_reset"
        assert lines[-1]["tool_name"] == "reset_sra_state"

    def test_reset_leaves_everything_but_session_files_alone(self, tmp_path, sra_dir):
        """A confirmed reset clears the three SESSION_FILES and NOTHING else in .sra/.

        Locks in the promise the tool's docstring makes: ingested custom context is preserved
        (``custom-context/`` and its contents), and any unrelated .sra content (a prior reset's
        backup, a rogue file) is not touched. By construction ``_clear`` only names SESSION_FILES,
        but this test is what would fail if a future refactor swept .sra/ by glob or added
        custom-context/ to the reset set -- deleting a customer's ingested documents on a reset,
        a data-loss regression the current suite doesn't catch.
        """
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        # Ingested custom context -- explicitly promised to survive.
        custom_dir = sra_dir / "custom-context"
        custom_dir.mkdir()
        custom_doc = custom_dir / "runbook.md"
        custom_doc_content = b"# runbook\nkeep me exactly."
        custom_doc.write_bytes(custom_doc_content)

        # A stale backup from a previous reset -- not a session file, must not be touched.
        stale_backup = sra_dir / "context.backup-2025-01-01T00-00-00.json"
        stale_backup.write_text("{}\n")

        # A rogue file unrelated to reset -- also must not be touched.
        rogue = sra_dir / "notes.txt"
        rogue.write_text("keep me")

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        # Session files are the ONLY things listed as reset.
        assert set(result["data"]["reset_files"]) == {"context.json", "findings.json"}
        # None of the preserved entries appear in reset_files or backup_paths.
        for path in ("custom-context", "notes.txt", stale_backup.name):
            assert not any(path in p for p in result["data"]["backup_paths"])
            assert path not in result["data"]["reset_files"]
        # And they are still on disk, byte-exact where content matters.
        assert custom_doc.read_bytes() == custom_doc_content
        assert stale_backup.is_file()
        assert rogue.read_text() == "keep me"

    def test_reset_without_context_clears_the_others_and_creates_none(self, tmp_path, sra_dir):
        """A workspace with findings/user-stories but no context.json: the others are cleared and
        the context reinit is skipped (context.json was not among the reset files), so no fresh
        context.json is created. Covers the branch where the reset set excludes context.json."""
        _write(sra_dir, "findings.json", _FINDINGS)
        _write(sra_dir, "user-stories.json", _STORIES)

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        assert set(result["data"]["reset_files"]) == {"findings.json", "user-stories.json"}
        assert not (sra_dir / "findings.json").exists()
        assert not (sra_dir / "user-stories.json").exists()
        # context.json was not in the reset set, so it is neither reinitialized nor created.
        assert not (sra_dir / "context.json").exists()

    def test_activity_log_append_failure_is_non_fatal(self, tmp_path, sra_dir, monkeypatch):
        """The reset already happened, so failing to append the audit event is a warning, not a
        reported failure: the reset still returns success. Covers the best-effort log branch."""
        _write(sra_dir, "context.json", _CONTEXT)
        monkeypatch.setattr(_reset_module, "append_jsonl_line", lambda *a, **k: "disk full")

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        assert result["data"]["reset_files"] == ["context.json"]
        # The context reinit still happened; only the audit append failed.
        assert "interview_answers" not in _read(sra_dir / "context.json")

    def test_load_context_reports_pre_assessment_after_reset(self, tmp_path, sra_dir):
        """The state the customer actually experiences: after a reset, load_sra_context reports a
        pre-assessment session -- empty interview, no findings on record."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        reset_confirmed(working_directory=str(tmp_path))

        loaded = load_sra_context(working_directory=str(tmp_path))
        assert loaded["status"] == "success"
        assert loaded["data"]["interview_answers"] == {}
        assert loaded["data"]["findings_metadata"] is None

    def test_two_resets_in_the_same_second_make_two_distinct_backups(
        self, tmp_path, sra_dir, monkeypatch
    ):
        """Two resets in the SAME second exercise copy_new's collision path: the second backup lands
        on a -2 suffix rather than overwriting the first, so no earlier state is lost. The clock is
        frozen so the collision is deterministic, not dependent on the test straddling a second."""
        _write(sra_dir, "context.json", _CONTEXT)
        fixed = datetime(2026, 8, 26, 12, 0, 0, tzinfo=timezone.utc)

        class _Frozen:
            @staticmethod
            def now(tz=None):
                return fixed

        monkeypatch.setattr(_reset_module, "datetime", _Frozen)

        reset_confirmed(working_directory=str(tmp_path))  # backs up + reinitializes context
        reset_confirmed(working_directory=str(tmp_path))  # same-second backup of the fresh context

        backups = sorted(p.name for p in sra_dir.glob("context.backup-*.json"))
        assert len(backups) == 2
        assert any(name.endswith("-2.json") for name in backups)  # the collision landed on -2

    def test_success_message_names_the_backups_and_how_to_undo(self, tmp_path, sra_dir):
        """The steering-independence rule: the payload itself tells the customer where the
        backups are and how to undo, so it works on a client that drops the prompt."""
        _write(sra_dir, "context.json", _CONTEXT)

        data = reset_confirmed(working_directory=str(tmp_path))["data"]

        assert data["backup_paths"][0] in data["message"]
        assert "rename" in data["message"].lower() and "undo" in data["message"].lower()


class TestResetNoop:
    """Nothing to reset is a success, not an error."""

    def test_noop_on_a_virgin_workspace_creates_the_audit_log_fresh(self, tmp_path):
        """A confirmed reset against a workspace with no .sra/ at all is a success no-op AND
        creates .sra/activity-log.jsonl fresh, carrying just the one context_reset entry.

        Covers the mkdir+create-log path in append_jsonl_line: reset is in _SELF_LOGGING_TOOLS, so
        the sink skips the success tool_call, and this is the only channel by which the call is
        audited. A no-op that recorded nothing would leave the call with no audit record at all
        (a bug this test was written for); asserting the file was created
        and holds the event locks it in against a regression that skipped the log write.
        """
        assert not (tmp_path / ".sra").exists()  # baseline: workspace is empty

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        assert result["data"]["reset_files"] == []
        assert result["data"]["backup_paths"] == []
        # .sra/ and activity-log.jsonl are created fresh; the log holds exactly one context_reset.
        log = tmp_path / ".sra" / "activity-log.jsonl"
        assert log.is_file()
        lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert len(lines) == 1
        assert lines[0]["event_type"] == "context_reset"
        assert lines[0]["tool_name"] == "reset_sra_state"

    def test_unconfirmed_noop_on_empty_workspace_creates_nothing(self, tmp_path):
        """An unconfirmed reset on a workspace with no session files creates NOTHING -- not the
        .sra/ directory, not activity-log.jsonl. The gate runs before any write, including the
        audit line the no-op success path emits: a refusal that touched the project would break
        human_gating.txt's "refuse-and-touch-nothing" contract."""
        assert not (tmp_path / ".sra").exists()  # baseline: workspace is empty

        result = reset_sra_state(working_directory=str(tmp_path))  # no customer_confirmed

        assert result["status"] == "error"  # refusal
        # The workspace is untouched: no .sra, no activity log.
        assert not (tmp_path / ".sra").exists()

    def test_a_normal_save_creates_no_backup(self, tmp_path, sra_dir):
        """Negative case: only reset writes *.backup-*.json; a normal save_sra_context does not."""
        save_confirmed(
            updates={"interview_answers": {"iac_methodology": ["CDK"]}},
            working_directory=str(tmp_path),
        )
        assert not list(sra_dir.glob("*.backup-*.json"))


class TestResetSafety:
    """A backup failure must not leave the workspace half-cleared, and a partial clear must never
    leave a fresh context beside the previous org's findings."""

    def test_invalid_working_directory_is_returned(self, monkeypatch):
        """A working-directory resolution error is returned unchanged, before anything is done."""
        monkeypatch.setattr(
            _reset_module,
            "resolve_working_dir",
            lambda wd: ("", {"status": "error", "error_type": "validation", "message": "bad dir"}),
        )
        result = reset_confirmed(working_directory="nope")
        assert result["status"] == "error" and result["error_type"] == "validation"

    def test_backup_failure_aborts_without_clearing(self, tmp_path, sra_dir, monkeypatch):
        """If a backup copy fails, nothing is cleared -- the workspace is left exactly as it was."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        def boom(*a, **k):
            raise OSError("disk full")

        monkeypatch.setattr(_reset_module, "copy_new", boom)
        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert "interview_answers" in _read(sra_dir / "context.json")  # unchanged
        assert (sra_dir / "findings.json").is_file()  # not cleared
        assert not list(sra_dir.glob("*.backup-*.json"))  # no backup left behind

    def test_partial_backup_failure_cleans_up_orphan_backups(self, tmp_path, sra_dir, monkeypatch):
        """If the first backup succeeds and a later one fails, the successful backup is removed
        rather than left orphaned. The reset returns error and the source files are untouched, so
        the workspace is exactly as it was -- no stale .backup-*.json without a paired reset.

        Real mixed case: the earlier test's ``boom`` patches ``copy_new`` to always raise, so no
        successful backup is ever made and the orphan-cleanup path never runs; this fails the
        second call only, so the first backup has to be removed on the way out.
        """
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        real_copy_new = _reset_module.copy_new
        calls = {"n": 0}

        def fail_second(source, destination):
            calls["n"] += 1
            if calls["n"] == 1:
                return real_copy_new(source, destination)
            raise OSError("disk full mid-backup")

        monkeypatch.setattr(_reset_module, "copy_new", fail_second)
        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "error"
        # Both sources are untouched -- nothing was cleared.
        assert "interview_answers" in _read(sra_dir / "context.json")
        assert (sra_dir / "findings.json").is_file()
        # The first successful backup was cleaned up rather than left orphaned.
        assert not list(sra_dir.glob("*.backup-*.json"))

    def test_source_vanished_between_check_and_backup_is_skipped(
        self, tmp_path, sra_dir, monkeypatch
    ):
        """A source file that disappears between the existence check and the backup is skipped,
        not treated as an error -- its absence is already the desired end state, the same
        reasoning ``_clear`` applies with ``missing_ok``. The reset continues with the remaining
        files, so a race with an external tool doesn't turn a reset into an abort.

        The mock actually removes ``findings.json`` at the point ``copy_new`` is invoked, matching
        the real race: a naive mock that only raises ``FileNotFoundError`` while the file is still
        on disk would let ``_clear`` unlink real data with no backup, which the reset must never do
        -- so the test would mask a data-loss path.
        """
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)
        findings_path = sra_dir / "findings.json"

        real_copy_new = _reset_module.copy_new

        def vanish_findings_at_backup(source, destination):
            if source.name == "findings.json":
                # Simulate the real race: an external tool removed the file between the existence
                # check and the backup. This is what "vanished" means; not a synthetic raise.
                source.unlink()
                raise FileNotFoundError(f"vanished: {source}")
            return real_copy_new(source, destination)

        monkeypatch.setattr(_reset_module, "copy_new", vanish_findings_at_backup)
        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        # The vanished file is NOT in backup_paths, but context.json's backup is.
        assert any("context.backup-" in path for path in result["data"]["backup_paths"])
        assert not any("findings.backup-" in path for path in result["data"]["backup_paths"])
        # findings.json is gone -- because it vanished before backup, not because _clear deleted
        # real data with no backup on disk. No orphan findings.backup-*.json either.
        assert not findings_path.exists()
        assert not list(sra_dir.glob("findings.backup-*.json"))

    def test_non_utf8_file_is_backed_up_byte_exact_and_cleared(self, tmp_path, sra_dir):
        """A non-UTF-8 file is copied byte-for-byte (copy_new never decodes), so reset backs it up
        and clears it like any other -- no special corrupt-file handling is needed."""
        raw = b"\xff\xfe\x00 not valid utf-8"
        _write(sra_dir, "context.json", _CONTEXT)
        (sra_dir / "findings.json").write_bytes(raw)

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        backups = list(sra_dir.glob("findings.backup-*.json"))
        assert len(backups) == 1 and backups[0].read_bytes() == raw  # byte-exact
        assert not (sra_dir / "findings.json").exists()  # cleared

    def test_reinit_failure_leaves_old_interview_and_no_findings(
        self, tmp_path, sra_dir, monkeypatch
    ):
        """If context reinit fails after backups, the partial state is safe -- findings/user-stories
        already cleared, context left as the OLD interview, never a fresh context beside old
        findings (which record_findings would merge the next org's rows into)."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)
        # write_text_atomic is used only for the context reinit; the backups go through copy_new.
        monkeypatch.setattr(_reset_module, "write_text_atomic", lambda *a, **k: "disk full")

        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert list(sra_dir.glob("context.backup-*.json"))  # the backup was made
        assert not (sra_dir / "findings.json").exists()  # findings cleared first
        assert "interview_answers" in _read(sra_dir / "context.json")  # context NOT reinitialized
        assert "backups are safe" in result["message"].lower()

    def test_findings_clear_failure_leaves_everything_intact(self, tmp_path, sra_dir, monkeypatch):
        """If clearing findings.json fails, it is reported and nothing is half-cleared. findings is
        unlinked before the context reinit, so a failure there leaves both the old interview AND the
        old findings -- never mixed-org state. Keyed on the filename, not a helper's internals."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)

        real_unlink = Path.unlink

        def selective_unlink(self, missing_ok=False):
            if self.name == "findings.json":
                raise OSError("file in use")
            return real_unlink(self, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", selective_unlink)
        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "error"
        assert list(sra_dir.glob("findings.backup-*.json"))  # backed up before the failed clear
        assert (sra_dir / "findings.json").is_file()  # not cleared -- the failure point
        assert "interview_answers" in _read(sra_dir / "context.json")  # context untouched
        assert "findings.json" in result["message"]

    def test_a_transient_sharing_violation_on_clear_is_retried(
        self, tmp_path, sra_dir, monkeypatch
    ):
        """A reader holding findings.json open on Windows delays the clear instead of failing it."""
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)
        real_unlink = Path.unlink
        in_use = PermissionError(13, "in use")
        in_use.winerror = 32  # type: ignore[attr-defined]  # POSIX's constructor drops winerror
        failures = [in_use]

        def unlink_failing_once(self, missing_ok=False):
            if self.name == "findings.json" and failures:
                raise failures.pop()
            return real_unlink(self, missing_ok=missing_ok)

        monkeypatch.setattr(local_io, "_SHARING_RETRY_DELAYS", (0, 0))
        monkeypatch.setattr(Path, "unlink", unlink_failing_once)
        result = reset_confirmed(working_directory=str(tmp_path))
        assert result["status"] == "success", result
        assert not (sra_dir / "findings.json").exists()
        assert failures == []

    @pytest.mark.skipif(os.name != "nt", reason="sharing violations exist only on Windows")
    def test_clears_a_file_a_reader_releases_within_the_retry_budget(self, tmp_path, sra_dir):
        _write(sra_dir, "context.json", _CONTEXT)
        _write(sra_dir, "findings.json", _FINDINGS)
        reader = open(sra_dir / "findings.json", encoding="utf-8")
        closer = threading.Timer(0.05, reader.close)
        closer.start()
        try:
            result = reset_confirmed(working_directory=str(tmp_path))
        finally:
            closer.join()
            reader.close()
        assert result["status"] == "success", result
        assert not (sra_dir / "findings.json").exists()


class TestResetConcurrency:
    """reset_sra_state holds the .sra state lock across its back-up-then-clear sequence.

    Tool calls are dispatched concurrently (see sra-agent-mcp), so without the lock a parallel
    save or record_findings could create or rewrite a session file between reset's existence check
    and its backup. This pins that the lock is held while a backup is taken, and released after.
    """

    def test_holds_the_state_lock_while_backing_up(self, tmp_path, sra_dir, monkeypatch):
        """A backup runs with the state lock held, and the lock is released once the call returns.

        Observed at copy_new, which reset calls only inside the locked critical section; the real
        primitive is invoked afterward so the reset still succeeds and clears normally.
        """
        _write(sra_dir, "context.json", _CONTEXT)
        real_copy_new = _reset_module.copy_new
        observed = {}

        def observing_copy_new(source, destination):
            observed["locked"] = _context_io._state_write_lock.locked()
            return real_copy_new(source, destination)

        monkeypatch.setattr(_reset_module, "copy_new", observing_copy_new)
        result = reset_confirmed(working_directory=str(tmp_path))

        assert result["status"] == "success"
        assert observed["locked"] is True
        assert _context_io._state_write_lock.locked() is False


class TestTheDryRunNamesTheProject:
    """The customer approves a reset of a directory they can see, not "the project"."""

    @pytest.mark.parametrize("seeded", [True, False], ids=["with-state", "empty"])
    def test_the_resolved_directory_is_named(self, tmp_path, seeded):
        if seeded:
            (tmp_path / ".sra").mkdir()
            (tmp_path / ".sra" / "context.json").write_text("{}", encoding="utf-8")
        message = reset_sra_state(working_directory=str(tmp_path))["message"]
        assert str(tmp_path.resolve()) in message


class TestALinkedSraLayoutIsRefusedByTheDryRun:
    """The dry run refuses what the confirmed call would refuse, so it never promises that write."""

    @pytest.mark.parametrize("linked", [".sra", "findings.json"], ids=["directory", "file"])
    def test_the_dry_run_refuses_it_and_writes_nothing(self, tmp_path, linked):
        project, elsewhere = tmp_path / "project", tmp_path / "elsewhere"
        project.mkdir()
        elsewhere.mkdir()
        if linked == ".sra":
            (project / ".sra").symlink_to(elsewhere, target_is_directory=True)
        else:
            (project / ".sra").mkdir()
            (project / ".sra" / "findings.json").symlink_to(elsewhere / "victim")

        result = reset_sra_state(working_directory=str(project))

        assert result["error_type"] == "validation", result
        assert "symbolic link" in result["message"]
        assert list(elsewhere.iterdir()) == []


class TestAnSraLayoutAnotherUserControlsIsRefused:
    """A confirmed reset backs up, clears and rewrites, so it makes the owner and link-count checks
    every other writer makes, before any of that."""

    @staticmethod
    def _seeded(tmp_path):
        sra = tmp_path / ".sra"
        sra.mkdir()
        (sra / "context.json").write_text(json.dumps(_CONTEXT))
        return sra

    @posix_only("the owner checks run on POSIX only")
    def test_a_directory_another_user_owns(self, tmp_path):
        sra = self._seeded(tmp_path)
        with patch("os.fstat", side_effect=owned_by_another_user(sra)):
            result = reset_confirmed(working_directory=str(tmp_path))
        assert result["error_type"] == "validation", result
        assert (
            f"refusing to write to \x02{sra}\x03: it is a directory owned by uid"
            in result["message"]
        )
        assert sorted(p.name for p in sra.iterdir()) == ["context.json"]
        assert json.loads((sra / "context.json").read_text()) == _CONTEXT

    @posix_only("the link-count check runs on POSIX only")
    def test_a_state_file_with_a_second_hard_link(self, tmp_path):
        sra = self._seeded(tmp_path)
        os.link(sra / "context.json", tmp_path / "also-the-context.json")
        result = reset_confirmed(working_directory=str(tmp_path))
        assert result["error_type"] == "validation", result
        assert f"refusing to write to \x02{sra / 'context.json'}\x03: it has 2 hard links" in (
            result["message"]
        )
        assert sorted(p.name for p in sra.iterdir()) == ["context.json"]
        assert json.loads((sra / "context.json").read_text()) == _CONTEXT


class TestResetForgetsTheRegionsReport:
    """The regions report a load showed is kept in process, not in .sra/, so clearing the files
    leaves it, and a load that shows no region keeps it. A save of approved_regions after a reset
    would otherwise record a report shown before it, perhaps for another organization."""

    @staticmethod
    def _shown(project):
        proposal = RegionsProposal(regions=("eu-west-1", "us-east-1"), source="s", governed=True)
        _approved_regions.remember_reported(project, proposal)
        return proposal

    @pytest.mark.parametrize("with_state", [True, False], ids=["reset", "nothing-to-reset"])
    def test_a_confirmed_reset_forgets_this_projects_report(self, tmp_path, sra_dir, with_state):
        if with_state:
            _write(sra_dir, "context.json", _CONTEXT)
        project, _ = resolve_working_dir(str(tmp_path))
        self._shown(project)
        elsewhere = self._shown("/projects/other")
        assert reset_confirmed(working_directory=str(tmp_path))["status"] == "success"
        assert _approved_regions.reported_for(project) is None
        assert _approved_regions.reported_for("/projects/other") == elsewhere

    def test_a_dry_run_keeps_the_report(self, tmp_path, sra_dir):
        _write(sra_dir, "context.json", _CONTEXT)
        project, _ = resolve_working_dir(str(tmp_path))
        shown = self._shown(project)
        assert reset_sra_state(working_directory=str(tmp_path))["status"] == "error"
        assert _approved_regions.reported_for(project) == shown

    def test_a_failed_backup_keeps_the_report(self, tmp_path, sra_dir, monkeypatch):
        _write(sra_dir, "context.json", _CONTEXT)
        project, _ = resolve_working_dir(str(tmp_path))
        shown = self._shown(project)

        def boom(*a, **k):
            raise OSError("disk full")

        monkeypatch.setattr(_reset_module, "copy_new", boom)
        assert reset_confirmed(working_directory=str(tmp_path))["status"] == "error"
        assert _approved_regions.reported_for(project) == shown


class TestThePersonIsAskedWithoutTheStateLock:
    """A person taking minutes to answer must not stall every other .sra writer."""

    def _sra(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        _write(sra_dir, "context.json", {"schema_version": "1.0"})
        return sra_dir

    def test_another_writer_can_take_the_lock_while_the_person_is_asked(self, tmp_path):
        from sra_agent_core.helpers.gating import Approval, human_approver

        self._sra(tmp_path)
        took_lock = []

        def _approver(request):
            # Another request's writer, on its own thread, while this one waits for a person.
            def _writer():
                # Bounded, so a lock still held while the person is asked fails the test rather
                # than taking the lock later, once the reset has finished.
                acquired = _context_io._state_write_lock.acquire(timeout=2)
                took_lock.append(acquired)
                if acquired:
                    _context_io._state_write_lock.release()

            writer = threading.Thread(target=_writer)
            writer.start()
            writer.join(timeout=5)
            return Approval.APPROVED

        reset_sra_state(working_directory=str(tmp_path))
        with human_approver(_approver):
            result = reset_sra_state(working_directory=str(tmp_path), customer_confirmed=True)

        assert took_lock == [True]
        assert result["status"] == "success", result
        assert result["data"]["backup_paths"]

    def test_the_reset_is_stamped_after_the_person_approves(self, tmp_path):
        """The backups, the fresh context and the event carry the time the reset happened."""
        import time

        from sra_agent_core.helpers.gating import Approval, human_approver

        sra_dir = self._sra(tmp_path)
        asked = []

        def _approver(request):
            time.sleep(0.01)
            asked.append(datetime.now(timezone.utc))
            return Approval.APPROVED

        reset_sra_state(working_directory=str(tmp_path))
        with human_approver(_approver):
            result = reset_sra_state(working_directory=str(tmp_path), customer_confirmed=True)

        assert result["status"] == "success", result
        lines = (sra_dir / "activity-log.jsonl").read_text(encoding="utf-8").splitlines()
        event = [json.loads(line) for line in lines if line.strip()][-1]
        assert event["event_type"] == "context_reset"
        assert datetime.fromisoformat(event["timestamp"]) >= asked[0]
        assert datetime.fromisoformat(_read(sra_dir / "context.json")["created_at"]) >= asked[0]

    def test_content_written_while_the_person_was_asked_is_backed_up_before_it_is_cleared(
        self, tmp_path
    ):
        """The person approved backing up and clearing the files, so what they hold then is kept."""
        from sra_agent_core.helpers.gating import Approval, human_approver

        sra_dir = self._sra(tmp_path)
        written = {"schema_version": "1.0", "interview_answers": {"written": "during the ask"}}

        def _approver(request):
            _write(sra_dir, "context.json", written)
            return Approval.APPROVED

        reset_sra_state(working_directory=str(tmp_path))
        with human_approver(_approver):
            result = reset_sra_state(working_directory=str(tmp_path), customer_confirmed=True)

        assert result["status"] == "success", result
        (backup,) = sra_dir.glob("context.backup-*.json")
        assert _read(backup) == written
        assert _read(sra_dir / "context.json").get("interview_answers", {}) == {}

    def test_a_file_written_while_the_person_was_asked_refuses_the_reset(self, tmp_path):
        from sra_agent_core.helpers.gating import Approval, human_approver

        sra_dir = self._sra(tmp_path)

        def _approver(request):
            _write(sra_dir, "findings.json", {"findings": []})
            return Approval.APPROVED

        reset_sra_state(working_directory=str(tmp_path))
        with human_approver(_approver):
            result = reset_sra_state(working_directory=str(tmp_path), customer_confirmed=True)

        assert result["error_type"] == "confirmation_required"
        assert "changed since its dry run" in result["message"]
        assert (sra_dir / "context.json").exists()
        assert (sra_dir / "findings.json").exists()

    @pytest.mark.skipif(os.name != "posix", reason="symlinks need POSIX permissions here")
    def test_a_file_swapped_for_a_link_while_the_person_was_asked_refuses_the_reset(self, tmp_path):
        """The link check ran before the ask, so it runs again once the lock is back."""
        from sra_agent_core.helpers.gating import Approval, human_approver

        sra_dir = self._sra(tmp_path)
        outside = tmp_path / "outside.json"
        outside.write_text('{"kept": true}', encoding="utf-8")

        def _approver(request):
            (sra_dir / "context.json").unlink()
            (sra_dir / "context.json").symlink_to(outside)
            return Approval.APPROVED

        reset_sra_state(working_directory=str(tmp_path))
        with human_approver(_approver):
            result = reset_sra_state(working_directory=str(tmp_path), customer_confirmed=True)

        assert result["error_type"] == "validation", result
        assert (sra_dir / "context.json").is_symlink()
        assert outside.read_text(encoding="utf-8") == '{"kept": true}'
        assert not list(sra_dir.glob("*.backup-*"))
