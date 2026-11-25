# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the .sra state store contract in _context_io.

The layout and schema constants are asserted here; the filesystem primitives they build on
(path validation, the bounded reader, the atomic write) are tested in test_local_io.py.
The size-limit and error-classification cases below stay here because they assert the
behaviour customers see through the .sra readers, not the primitive in isolation.
"""

import json
import os
import stat
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import confirmed, owned_by_another_user, owned_by_another_user_by_kind, posix_only

from sra_agent_core.helpers import MAX_JSON_FILE_SIZE_BYTES
from sra_agent_core.tools._context_io import (
    _CONTEXT_FILE,
    _DECLARED_FIELDS,
    _SCHEMA_VERSION,
    _SRA_DIR,
    _WORKFLOW_INHERITS,
    CUSTOM_CONTEXT_DIR,
    FIELDS_BY_PATH,
    REQUIRED_INTERVIEW_FIELDS,
    _index_by,
    _state_write_lock,
    custom_context_refusal,
    ensure_sra_dirs,
    get_sra_dir,
    read_context_json,
    sra_state_lock,
)
from sra_agent_core.tools.load_sra_context import load_sra_context
from sra_agent_core.tools.save_sra_context import save_sra_context


class TestSraStateLock:
    """Tests for the .sra state-store write lock context manager.

    The lock serializes the read-modify-write of the .sra store across concurrently dispatched
    tool calls; save_sra_context, record_findings, and reset_sra_state hold it. Its wiring into
    each tool is proven in those tools' own tests; here we pin the primitive itself.
    """

    def test_holds_the_lock_within_the_block_and_releases_after(self):
        assert _state_write_lock.locked() is False
        with sra_state_lock():
            assert _state_write_lock.locked() is True
        assert _state_write_lock.locked() is False

    def test_releases_the_lock_when_the_block_raises(self):
        """A failure inside the critical section must not strand the lock held forever."""
        with pytest.raises(ValueError):
            with sra_state_lock():
                raise ValueError("boom")
        assert _state_write_lock.locked() is False


class TestGetSraDir:
    """Tests for get_sra_dir."""

    def test_returns_sra_subdir(self, tmp_path):
        result = get_sra_dir(str(tmp_path))
        assert result == Path(str(tmp_path)) / ".sra"

    def test_returns_path_object(self, tmp_path):
        result = get_sra_dir(str(tmp_path))
        assert isinstance(result, Path)


class TestReadContextJson:
    """Tests for read_context_json."""

    def test_file_not_found_returns_none(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is None

    def test_valid_json_dict(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "context.json").write_text(json.dumps({"key": "value"}))
        data, error = read_context_json(sra_dir)
        assert error is None
        assert data == {"key": "value"}

    def test_invalid_json_returns_error(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "context.json").write_text("not json{{{")
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is not None
        assert "Invalid JSON" in error["message"]

    def test_non_dict_json_returns_error(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "context.json").write_text(json.dumps([1, 2, 3]))
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is not None
        assert "Invalid structure" in error["message"]
        assert "got list" in error["message"]

    def test_sra_dir_not_exists_returns_none(self, tmp_path):
        sra_dir = tmp_path / ".sra"  # doesn't exist
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is None

    def test_non_utf8_bytes_returns_error(self, tmp_path):
        """Non-UTF-8 bytes in context.json return an error instead of raising."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        # Write raw bytes that are not valid UTF-8
        (sra_dir / "context.json").write_bytes(b'\xff\xfe{"key": "value"}')
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is not None
        # Validation, not unexpected: a bad context file is something the agent can act on,
        # and load_sra_context must not classify the same file differently.
        assert error["error_type"] == "validation"
        assert "Cannot decode" in error["message"]
        assert "UTF-8" in error["message"]

    def test_oversized_file_returns_error(self, tmp_path):
        """The size guard applies to every reader, not just load_sra_context's path.

        save_sra_context reads through read_context_json before merging and rewriting, so
        without this guard an oversized context.json would be read wholly into memory and
        written back larger on each save.
        """
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        oversized = '{"pad": "' + "x" * (MAX_JSON_FILE_SIZE_BYTES + 1) + '"}'
        (sra_dir / "context.json").write_text(oversized)
        data, error = read_context_json(sra_dir)
        assert data is None
        assert error is not None
        assert error["error_type"] == "validation"
        assert "byte limit" in error["message"]

    def test_file_at_the_limit_is_accepted(self, tmp_path):
        """A file exactly at the limit is read, so the guard is off-by-one safe."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        # Pad a valid JSON object out to exactly the limit.
        envelope = '{"pad": ""}'
        body = "x" * (MAX_JSON_FILE_SIZE_BYTES - len(envelope))
        (sra_dir / "context.json").write_text('{"pad": "' + body + '"}')
        assert (sra_dir / "context.json").stat().st_size == MAX_JSON_FILE_SIZE_BYTES
        data, error = read_context_json(sra_dir)
        assert error is None
        assert data is not None and len(data["pad"]) == len(body)


class TestReadersAgreeOnTheSameFile:
    """load_sra_context and save_sra_context must classify a bad file identically.

    Both tools read .sra/context.json. They used to do it through separate readers, which
    drifted: the size guard existed only in load's copy (so save read an oversized file
    wholly into memory, merged it, and wrote it back larger), and the same corrupt file came
    back as validation from load but unexpected from save. Both now go through
    read_json_file. These tests fail if a second reader is ever reintroduced.
    """

    # (label, file content) — each is a defect read_json_file must reject.
    BAD_FILES = [
        ("corrupt_json", "{not json"),
        ("not_a_dict", "[1, 2, 3]"),
        ("oversized", '{"pad": "' + "x" * (MAX_JSON_FILE_SIZE_BYTES + 1) + '"}'),
    ]

    @staticmethod
    def _write(tmp_path, content):
        """Write content to tmp_path/.sra/context.json and return the working dir."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        (sra_dir / "context.json").write_text(content)
        return str(tmp_path)

    @pytest.mark.parametrize("label,content", BAD_FILES, ids=[b[0] for b in BAD_FILES])
    def test_both_tools_report_the_same_error_type(self, tmp_path, label, content):
        """The agent branches on error_type, so one defect must not read as two."""
        working_dir = self._write(tmp_path, content)

        load_result = load_sra_context(working_directory=working_dir)
        save_result = confirmed(save_sra_context)(
            {"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=working_dir,
        )

        assert load_result["status"] == "error"
        assert save_result["status"] == "error"
        assert load_result["error_type"] == save_result["error_type"] == "validation"

    def test_save_refuses_to_rewrite_an_oversized_file(self, tmp_path):
        """save must not read-merge-write a file over the limit, which would grow it.

        The oversized file is valid JSON, so nothing but the size guard stops save from
        loading all of it into memory and writing it back out larger than it started.
        """
        working_dir = self._write(
            tmp_path,
            '{"schema_version": "1.0", "pad": "' + "x" * (MAX_JSON_FILE_SIZE_BYTES + 1) + '"}',
        )
        context_path = tmp_path / ".sra" / "context.json"
        size_before = context_path.stat().st_size

        result = confirmed(save_sra_context)(
            {"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=working_dir,
        )

        assert result["status"] == "error"
        assert "byte limit" in result["message"]
        assert context_path.stat().st_size == size_before, "save rewrote an oversized file"

    def test_oversized_file_is_not_reported_as_corrupt(self, tmp_path):
        """An oversized file is valid JSON, so the agent must not be told to discard it.

        save's corrupt-file path offers confirm_overwrite_corrupt, which renames the file
        aside. Applying that message to a merely-too-large file would invite the agent to
        throw away intact customer context.
        """
        working_dir = self._write(
            tmp_path, '{"pad": "' + "x" * (MAX_JSON_FILE_SIZE_BYTES + 1) + '"}'
        )

        result = confirmed(save_sra_context)(
            {"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=working_dir,
        )

        assert "byte limit" in result["message"]
        assert "corrupt and cannot be parsed" not in result["message"]

    def test_corrupt_file_still_offers_the_overwrite_path(self, tmp_path):
        """Propagating the reader's message must not lose the recovery instruction."""
        working_dir = self._write(tmp_path, "{not json")

        result = confirmed(save_sra_context)(
            {"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=working_dir,
        )

        assert result["status"] == "error"
        assert "Invalid JSON" in result["message"]
        assert "confirm_overwrite_corrupt=True" in result["message"]

    def test_confirm_overwrite_corrupt_still_recovers(self, tmp_path):
        """The escape hatch keeps working: corrupt file backed up, fresh context written."""
        working_dir = self._write(tmp_path, "{not json")

        result = confirmed(save_sra_context)(
            {"interview_answers": {"approved_regions": ["us-east-1"]}},
            working_directory=working_dir,
            confirm_overwrite_corrupt=True,
        )

        assert result["status"] == "success"
        assert list((tmp_path / ".sra").glob("context.backup-*.json"))
        assert json.loads((tmp_path / ".sra" / "context.json").read_text())[
            "interview_answers"
        ] == {"approved_regions": ["us-east-1"]}


class TestWorkflowInheritance:
    """A workflow must require every field the workflows it subsumes require.

    The system prompt tells the agent gap_analysis subsumes assessment and implementation
    subsumes both. When that stopped holding here, gap_analysis required two fields instead of
    five: the interview never asked for the security tooling or log archive account, and the
    assessment then skipped the 18 audit rows and SRA-ORGANIZATIONS-09 for context nobody had
    been asked about. These tests fail if a field is ever added under the narrower workflow
    without the wider ones picking it up.
    """

    @staticmethod
    def _fields_for(workflow):
        """Return the field names a workflow requires."""
        return {
            name for name, field in REQUIRED_INTERVIEW_FIELDS.items() if workflow in field.workflows
        }

    @pytest.mark.parametrize(
        "workflow,inherited",
        [(w, i) for w, inh in _WORKFLOW_INHERITS.items() for i in inh],
        ids=[f"{w}_inherits_{i}" for w, inh in _WORKFLOW_INHERITS.items() for i in inh],
    )
    def test_a_workflow_requires_every_field_the_one_it_subsumes_requires(
        self, workflow, inherited
    ):
        """Derived from _WORKFLOW_INHERITS, so a new relation is covered without editing this."""
        missing = self._fields_for(inherited) - self._fields_for(workflow)
        assert (
            not missing
        ), f"{workflow} subsumes {inherited} but does not require {sorted(missing)}"

    def test_gap_analysis_requires_both_designated_account_ids(self):
        """Named directly, not derived: these two are what the audit rows are gated on.

        The generic test above would still pass if both fields were dropped from assessment as
        well, which would leave the same 19 checks unassessed.
        """
        assert {"security_tooling_account_id", "log_archive_account_id"} <= self._fields_for(
            "gap_analysis"
        )

    def test_every_declared_workflow_is_one_inheritance_knows(self):
        """A field declared for an unlisted workflow would silently inherit nothing."""
        declared = {w for f in REQUIRED_INTERVIEW_FIELDS.values() for w in f.workflows}
        assert declared <= set(_WORKFLOW_INHERITS), (
            f"REQUIRED_INTERVIEW_FIELDS names workflows missing from _WORKFLOW_INHERITS: "
            f"{sorted(declared - set(_WORKFLOW_INHERITS))}"
        )


class TestConstants:
    """Tests for module constants."""

    def test_sra_dir_constant(self):
        assert _SRA_DIR == ".sra"

    def test_context_file_constant(self):
        assert _CONTEXT_FILE == "context.json"

    def test_schema_version_constant(self):
        assert _SCHEMA_VERSION == "1.0"


class TestFieldsByPath:
    """FIELDS_BY_PATH is the writer's index into the registry, and must cover all of it.

    save_sra_context looks a field up by "<parent>.<subkey>" to decide what it will accept.
    A field reachable through the allowed keys but absent from this index would be written
    with no type rule and no declinable rule at all.
    """

    def test_every_declared_field_reaches_the_registry(self):
        """Two declarations sharing a name would leave one of them out of the registry.

        The registry is built by comprehension over _DECLARED_FIELDS, so a copy-pasted name
        loses a field silently: nine questions in the table, eight ever asked, and the writer
        rejecting the ninth as an unknown key.
        """
        assert len(REQUIRED_INTERVIEW_FIELDS) == len(_DECLARED_FIELDS)

    def test_every_field_is_reachable_by_its_own_path(self):
        for field in REQUIRED_INTERVIEW_FIELDS.values():
            assert FIELDS_BY_PATH[field.persisted_path] is field

    def test_registry_is_keyed_by_field_name(self):
        """The name in the payload and the registry key are the same string."""
        for name, field in REQUIRED_INTERVIEW_FIELDS.items():
            assert field.name == name


class TestIndexByRefusesACollision:
    """Both registries are built through _index_by, so a duplicate cannot import at all.

    The two tests above hold by construction now rather than by luck, but they only observe the
    table as it stands. These assert the guard itself, on a table that does collide, since that
    is the state no fixture of the real declarations can reach.

    Raised rather than asserted so it survives ``python -O``, which strips ``assert`` and would
    take the production half of this guard with it.
    """

    @staticmethod
    def _field(name, persisted_path):
        return replace(
            REQUIRED_INTERVIEW_FIELDS["approved_regions"], name=name, persisted_path=persisted_path
        )

    def test_a_duplicate_name_raises_and_names_the_value(self):
        one = self._field("approved_regions", "interview_answers.approved_regions")
        two = self._field("approved_regions", "interview_answers.somewhere_else")
        with pytest.raises(ValueError, match="duplicate name.*approved_regions"):
            _index_by("name", (one, two))

    def test_a_duplicate_persisted_path_raises_and_names_the_value(self):
        """Two fields on one path: the writer would apply one field's rules to the other's value."""
        one = self._field("approved_regions", "interview_answers.approved_regions")
        two = self._field("operating_regions", "interview_answers.approved_regions")
        with pytest.raises(ValueError, match="duplicate persisted_path"):
            _index_by("persisted_path", (one, two))

    def test_distinct_values_index_every_field(self):
        one = self._field("approved_regions", "interview_answers.approved_regions")
        two = self._field("operating_regions", "interview_answers.operating_regions")
        assert _index_by("name", (one, two)) == {"approved_regions": one, "operating_regions": two}


class TestIsEmpty:
    """The one emptiness rule both the reader and the writer judge by.

    Declared on the field so it cannot be answered two ways: save_sra_context refuses an empty
    value and load_sra_context reports the field outstanding, and those two have to mean the
    same thing or a value is written that comes straight back as a question.
    """

    FIELD = REQUIRED_INTERVIEW_FIELDS["approved_regions"]

    @pytest.mark.parametrize("value", ["", "   ", "\t\n", [], [""], ["  "], [None], [None, ""]])
    def test_blank_is_empty(self, value):
        """[""] and "  " type-check and read as answers, which is how they got stored at all.

        approved_regions holding [""] was the cost: _approved_regions drops the blank entry and
        the assessment falls back to the single caller region, while the interview reports the
        question answered.
        """
        assert self.FIELD.is_empty(value)

    @pytest.mark.parametrize(
        "value", ["Okta", "  Okta  ", ["us-east-1"], ["", "us-east-1"], ["bogus", "US-EAST-1"]]
    )
    def test_an_answer_is_not_empty(self, value):
        """A stray blank or bad entry among real ones does not refuse the whole answer."""
        assert not self.FIELD.is_empty(value)

    @pytest.mark.parametrize("value", [["bogus"], ["global", "NoRegion"], ["us east 1"], [0]])
    def test_a_region_list_with_no_region_code_is_empty(self, value):
        """It type-checks and reads as answered, but the assessment drops every entry and falls
        back to the single run region, so it is re-asked and refused like an empty list.
        """
        assert self.FIELD.is_empty(value)

    @pytest.mark.parametrize("value", [["Okta"], [0]])
    def test_a_list_field_without_an_item_rule_counts_any_non_blank_entry(self, value):
        assert not REQUIRED_INTERVIEW_FIELDS["identity_provider"].is_empty(value)

    @pytest.mark.parametrize("value", [7, {"a": 1}, {}])
    def test_a_value_of_the_wrong_type_is_not_judged_here(self, value):
        """Emptiness is not the objection to a dict.

        "must be a list", with an example, is — and answering True here would hand the agent a
        message about emptiness instead of the one that says what shape to send.
        """
        assert not self.FIELD.is_empty(value)


class TestTheSraDirectoriesAreOwnerOnly:
    """.sra/ and its staging folder hold customer state, so other users get no access."""

    @posix_only("Windows has no POSIX file modes")
    def test_both_are_created_owner_only_whatever_the_umask(self, tmp_path, any_umask):
        sra_dir = tmp_path / ".sra"
        assert ensure_sra_dirs(sra_dir) is None
        assert sra_dir.stat().st_mode & 0o777 == 0o700
        assert (sra_dir / CUSTOM_CONTEXT_DIR).stat().st_mode & 0o777 == 0o700

    @posix_only("Windows has no POSIX file modes")
    def test_both_are_created_owner_only_by_the_mkdir_alone(self, tmp_path, any_umask):
        """The narrowing after each mkdir is switched off, so the modes come from the mkdirs."""
        sra_dir = tmp_path / ".sra"
        with patch("sra_agent_core.tools._context_io.narrow_dir_to_owner"):
            assert ensure_sra_dirs(sra_dir) is None
        assert sra_dir.stat().st_mode & 0o777 == 0o700
        assert (sra_dir / CUSTOM_CONTEXT_DIR).stat().st_mode & 0o777 == 0o700


class TestTheSraDirectoryIsOwnedByTheCurrentUser:
    """Whatever each file's own mode is, the owner of the directory can replace the files in it.

    So the owner check belongs on the directory, and on every path that reads or writes .sra/
    rather than on the activity log alone. A directory another user owns lets them swap
    context.json, findings.json or the plan for content the agent is later handed, and drop files
    into custom-context/ that an upload would carry to the customer's knowledge base.
    """

    @posix_only("Windows has no POSIX file ownership")
    def test_creating_a_directory_another_user_owns_is_refused(self, tmp_path):
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir()
        with patch("os.fstat", side_effect=owned_by_another_user_by_kind(stat.S_ISDIR)):
            error = ensure_sra_dirs(sra_dir)
        assert error is not None and error["error_type"] == "validation"
        assert "not by the current user" in error["message"]
        # Refused before the staging folder is created.
        assert not (sra_dir / CUSTOM_CONTEXT_DIR).exists()

    @posix_only("Windows has no POSIX file ownership")
    def test_a_directory_another_user_creates_before_the_mkdir_is_refused(
        self, tmp_path, monkeypatch
    ):
        """.sra/ is missing at the first check, and another user creates it before the mkdir.

        The mkdir succeeds on their directory, so the owner check has to run again after it.
        """
        sra_dir = tmp_path / ".sra"
        real_mkdir = Path.mkdir

        def mkdir_after_another_user_won(self, *args, **kwargs):
            real_mkdir(self, *args, **kwargs)
            if self == sra_dir:
                monkeypatch.setattr(os, "fstat", owned_by_another_user(sra_dir))

        monkeypatch.setattr(Path, "mkdir", mkdir_after_another_user_won)

        error = ensure_sra_dirs(sra_dir)

        assert error is not None and error["error_type"] == "validation"
        assert "not by the current user" in error["message"]
        assert not (sra_dir / CUSTOM_CONTEXT_DIR).exists()

    @posix_only("Windows has no POSIX file ownership")
    def test_a_save_into_a_directory_another_user_owns_writes_nothing(self, tmp_path):
        (tmp_path / ".sra").mkdir()
        with patch("os.fstat", side_effect=owned_by_another_user_by_kind(stat.S_ISDIR)):
            result = save_sra_context(
                updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
                working_directory=str(tmp_path),
                customer_confirmed=True,
            )
        assert result["error_type"] == "validation", result
        assert "not by the current user" in result["message"]
        assert list((tmp_path / ".sra").iterdir()) == []

    @posix_only("Windows has no POSIX file ownership")
    def test_reading_the_staging_folder_of_a_directory_another_user_owns_is_refused(self, tmp_path):
        (tmp_path / ".sra" / CUSTOM_CONTEXT_DIR).mkdir(parents=True)
        with patch("os.fstat", side_effect=owned_by_another_user_by_kind(stat.S_ISDIR)):
            error = custom_context_refusal(tmp_path / ".sra")
        assert error is not None and "not by the current user" in error["message"]

    @posix_only("Windows has no POSIX file ownership")
    @pytest.mark.parametrize("owned", [".sra", ".sra/custom-context"])
    def test_each_staging_directory_is_checked_on_its_own(self, tmp_path, owned):
        """Only one of the two reads as another user's, so each half of the check is pinned."""
        (tmp_path / ".sra" / CUSTOM_CONTEXT_DIR).mkdir(parents=True)
        with patch("os.fstat", side_effect=owned_by_another_user(tmp_path / owned)):
            error = custom_context_refusal(tmp_path / ".sra")
        assert error is not None
        assert f"refusing to read \x02{tmp_path / owned}\x03: it is a directory owned by uid" in (
            error["message"]
        )

    @posix_only("Windows has no POSIX file modes")
    def test_an_existing_directory_loses_its_group_and_other_access(self, tmp_path):
        """An existing .sra/ keeps its mode through mkdir, and so do the files already in it.

        Each state file is narrowed only when it is next rewritten and a backup never is, so
        narrowing the directory is what protects the ones already there.
        """
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir(mode=0o755)
        backup = sra_dir / "findings.json.bak"
        backup.write_text("{}")
        backup.chmod(0o644)

        assert ensure_sra_dirs(sra_dir) is None

        assert sra_dir.stat().st_mode & 0o077 == 0
        # The file's own mode is untouched, and unreachable by another user without the directory.
        assert backup.stat().st_mode & 0o777 == 0o644

    @posix_only("Windows has no POSIX file modes")
    def test_an_existing_staging_folder_loses_its_group_and_other_access(self, tmp_path):
        custom_dir = tmp_path / ".sra" / CUSTOM_CONTEXT_DIR
        custom_dir.mkdir(parents=True)
        custom_dir.chmod(0o777)

        assert ensure_sra_dirs(tmp_path / ".sra") is None

        assert custom_dir.stat().st_mode & 0o777 == 0o700

    @posix_only("Windows has no POSIX file modes")
    def test_a_read_only_directory_does_not_become_writable(self, tmp_path):
        """Narrowing clears group and other bits. Setting the mode to 0o700 would add owner write
        to a directory deliberately left read-only, turning a permission denial into a success."""
        sra_dir = tmp_path / ".sra"
        sra_dir.mkdir(mode=0o555)
        try:
            ensure_sra_dirs(sra_dir)
            assert sra_dir.stat().st_mode & 0o777 == 0o500
        finally:
            sra_dir.chmod(0o700)


class TestTheSraDirectoryIsNotALink:
    """.sra/ planted as a link is refused before anything is written or read through it."""

    def test_creating_a_linked_sra_directory_is_refused(self, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (tmp_path / ".sra").symlink_to(elsewhere, target_is_directory=True)
        error = ensure_sra_dirs(tmp_path / ".sra")
        assert error is not None and error["error_type"] == "validation"
        assert list(elsewhere.iterdir()) == []

    def test_a_dangling_sra_link_is_refused_as_a_link(self, tmp_path):
        """The check before the mkdir names the link. Without it, the mkdir fails on the link with
        "File exists" and the refusal reads as an unexpected error."""
        (tmp_path / ".sra").symlink_to(tmp_path / "gone", target_is_directory=True)
        error = ensure_sra_dirs(tmp_path / ".sra")
        assert error is not None and error["error_type"] == "validation"
        assert "symbolic link" in error["message"]
        assert not (tmp_path / "gone").exists()

    def test_a_save_through_a_linked_sra_directory_writes_nothing(self, tmp_path):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (tmp_path / ".sra").symlink_to(elsewhere, target_is_directory=True)
        # Confirmed with no dry run before it, so the confirmation gate would refuse this call
        # too; only the link check gives a validation error naming the link.
        result = save_sra_context(
            updates={"interview_answers": {"iac_methodology": ["Terraform"]}},
            working_directory=str(tmp_path),
            customer_confirmed=True,
        )
        assert result["error_type"] == "validation", result
        assert "symbolic link" in result["message"]
        assert str(tmp_path.resolve() / ".sra") in result["message"]
        assert list(elsewhere.iterdir()) == []

    @pytest.mark.parametrize("linked", [".sra", ".sra/custom-context"])
    def test_a_linked_staging_folder_is_refused(self, tmp_path, linked):
        home = tmp_path / "home"
        home.mkdir()
        if linked != ".sra":
            (tmp_path / ".sra").mkdir()
        (tmp_path / linked).symlink_to(home, target_is_directory=True)
        error = custom_context_refusal(tmp_path / ".sra")
        assert error is not None and "refusing to read through" in error["message"]

    def test_a_real_staging_folder_is_accepted(self, tmp_path):
        (tmp_path / ".sra" / "custom-context").mkdir(parents=True)
        assert custom_context_refusal(tmp_path / ".sra") is None
