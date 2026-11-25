# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for helpers/export_io.py — the export filename convention and write paths.

No mocking of the filesystem: these helpers are thin wrappers over real I/O, and the guarantee
that matters (two concurrent writers never land in one file) only holds against real file
creation. Threads are used because that is how the collision actually arises — Strands runs tools
through a concurrent executor and the MCP server dispatches requests concurrently.
"""

import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest
from conftest import posix_only

from sra_agent_core.helpers import (
    export_directory_refusal,
    export_filename,
    join_csv_list,
    neutralize_csv_formula,
    write_new_export,
)
from sra_agent_core.helpers.export_io import _MAX_EXPORT_SUFFIX

_MOMENT = datetime(2026, 7, 30, 14, 30, 22, tzinfo=timezone.utc)


class TestExportFilename:
    """The naming convention is fixed."""

    def test_matches_the_documented_convention(self):
        assert export_filename("findings", "csv", _MOMENT) == "sra-findings-2026-07-30T14-30-22.csv"

    def test_time_is_hyphenated_not_colon_separated(self):
        """Colons are not filename-safe on every platform."""
        assert ":" not in export_filename("findings", "json", _MOMENT)

    def test_type_and_format_both_appear(self):
        name = export_filename("user-stories", "json", _MOMENT)
        assert name.startswith("sra-user-stories-")
        assert name.endswith(".json")


class TestWriteNewExport:
    """The single write path for customer-owned exports."""

    @posix_only("Windows has no POSIX file modes")
    def test_the_export_is_owner_only_whatever_the_umask(self, tmp_path, any_umask):
        written = write_new_export(tmp_path / "export.csv", "content")

        assert written.stat().st_mode & 0o777 == 0o600

    def test_writes_the_requested_path_when_free(self, tmp_path):
        target = tmp_path / "sra-findings-2026-07-30T14-30-22.csv"

        written = write_new_export(target, "content")

        assert written == target
        assert target.read_text() == "content"

    def test_appends_a_suffix_rather_than_overwriting(self, tmp_path):
        target = tmp_path / "export.csv"
        target.write_text("original")

        written = write_new_export(target, "second")

        assert written.name == "export-2.csv"
        assert target.read_text() == "original"
        assert written.read_text() == "second"

    def test_suffix_increments_past_existing_variants(self, tmp_path):
        target = tmp_path / "export.csv"
        target.write_text("first")
        (tmp_path / "export-2.csv").write_text("second")

        assert write_new_export(target, "third").name == "export-3.csv"

    def test_suffix_goes_before_the_extension(self, tmp_path):
        """A consumer globbing sra-findings-*.csv must still match the deduped name."""
        target = tmp_path / "sra-findings-2026-07-30T14-30-22.csv"
        target.write_text("first")

        written = write_new_export(target, "second")

        assert written.suffix == ".csv"
        assert written.match("sra-findings-*.csv")

    def test_writes_utf8_not_the_locale_encoding(self, tmp_path):
        target = tmp_path / "export.json"

        write_new_export(target, '{"service": "naïve ≥ config"}')

        assert "naïve ≥ config" in target.read_bytes().decode("utf-8")

    def test_raises_after_exhausting_the_suffix_range(self, tmp_path):
        target = tmp_path / "export.csv"
        target.write_text("taken")
        for n in range(2, _MAX_EXPORT_SUFFIX + 1):
            (tmp_path / f"export-{n}.csv").write_text("taken")

        with pytest.raises(FileExistsError, match="Could not find a free export filename"):
            write_new_export(target, "content")

    def test_unencodable_content_leaves_no_artifact(self, tmp_path):
        """A lone surrogate parses as str but cannot be UTF-8 encoded.

        os.open has already created the file by the time the encode fails, so a 0-byte export the
        customer could mistake for a real one must not survive.
        """
        target = tmp_path / "export.csv"

        with pytest.raises(UnicodeEncodeError):
            write_new_export(target, "a \ud800 b")

        assert not target.exists()
        assert list(tmp_path.iterdir()) == []

    def test_unencodable_content_does_not_disturb_an_existing_export(self, tmp_path):
        target = tmp_path / "export.csv"
        target.write_text("previous export")

        with pytest.raises(UnicodeEncodeError):
            write_new_export(target, "a \ud800 b")

        assert target.read_text() == "previous export"
        assert not (tmp_path / "export-2.csv").exists()


class TestWriteNewExportConcurrency:
    """The reason this helper exists rather than exists()-then-write.

    Checking availability and creating the file must be one operation. Otherwise two callers both
    see a name free and both write to it, producing a file whose contents belong to neither —
    observed as a row count neither caller reported, while both returned success.
    """

    @staticmethod
    def _write_concurrently(target, payloads):
        """Run one write_new_export per payload, all racing for the same requested path."""
        written = []
        lock = threading.Lock()
        barrier = threading.Barrier(len(payloads))

        def attempt(content):
            barrier.wait()  # maximize overlap on the create
            path = write_new_export(target, content)
            with lock:
                written.append((path, content))

        threads = [threading.Thread(target=attempt, args=(p,)) for p in payloads]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return written

    def test_concurrent_writers_each_get_their_own_file(self, tmp_path):
        payloads = [f"payload-{i}" for i in range(8)]

        written = self._write_concurrently(tmp_path / "export.csv", payloads)

        assert len({path for path, _ in written}) == len(payloads)
        assert len(list(tmp_path.iterdir())) == len(payloads)

    def test_no_content_is_lost_or_interleaved(self, tmp_path):
        """Each file holds exactly the payload its writer was given, whole."""
        payloads = [f"payload-{i}" for i in range(8)]

        written = self._write_concurrently(tmp_path / "export.csv", payloads)

        for path, content in written:
            assert path.read_text() == content
        assert {p.read_text() for p in tmp_path.iterdir()} == set(payloads)

    def test_larger_payloads_do_not_interleave(self, tmp_path):
        """Small strings can fit one buffered write; long ones expose a shared handle."""
        payloads = [f"writer-{i}:row\n" * 2000 for i in range(6)]

        written = self._write_concurrently(tmp_path / "export.csv", payloads)

        for path, content in written:
            text = path.read_text()
            assert text == content
            # Every line in a file came from one writer — an interleaved write would mix tags.
            assert len({line.split(":")[0] for line in text.splitlines()}) == 1


class TestCsvHelpers:
    """The spreadsheet-injection mitigation and the array-field join."""

    @pytest.mark.parametrize(
        "trigger", ["=", "+", "-", "@", "|", "\t", "\r", "  =", " |", "DDE(", " dde("]
    )
    def test_formula_triggers_are_neutralized(self, trigger):
        assert neutralize_csv_formula(f"{trigger}cmd|'/c calc'!A1").startswith("'")

    def test_ordinary_values_are_untouched(self):
        assert neutralize_csv_formula("AWS Config") == "AWS Config"

    def test_empty_value_is_untouched(self):
        assert neutralize_csv_formula("") == ""

    def test_list_joins_with_semicolons(self):
        assert join_csv_list(["Enable it", "Then verify"]) == "Enable it;Then verify"

    def test_empty_list_joins_to_empty_string(self):
        assert join_csv_list([]) == ""


class TestWriteNewExportBinaryModeFd:
    """write_new_export opens its fd with O_BINARY where the flag exists (Windows).

    Without it the fd is in C-runtime text mode under a text wrapper that already writes
    "\\r\\n" on Windows, so every line would end "\\r\\r\\n". POSIX has no O_BINARY, so a fake
    one is stood in and stripped before the real os.open; the file I/O itself is real.
    """

    def test_opens_in_binary_mode(self, tmp_path):
        # The real flag on Windows, so the file on disk shows the actual translation; a stand-in
        # bit elsewhere, stripped before the real os.open.
        real = getattr(os, "O_BINARY", 0)
        fake = real or 1 << 30
        real_open = os.open
        flags_seen = []

        def recording_open(path, flags, *args):
            flags_seen.append((Path(path), flags))
            return real_open(path, flags if real else flags & ~fake, *args)

        destination = tmp_path / "export.md"
        with (
            patch("sra_agent_core.helpers.export_io.O_BINARY", fake),
            patch("sra_agent_core.helpers.export_io.os.open", recording_open),
        ):
            assert write_new_export(destination, "a\nb\n") == destination
        assert [flags & fake for path, flags in flags_seen if path == destination] == [fake]
        assert destination.read_text(encoding="utf-8") == "a\nb\n"


class TestExportDirectoryRefusal:
    """No export goes into a directory coding agents load as configuration or instructions."""

    @pytest.mark.parametrize(
        "directory",
        ["/home/u/.kiro/steering", "/home/u/proj/.claude", "/home/u/proj/.GitHub/workflows"],
    )
    def test_an_agent_configuration_directory_is_refused(self, directory):
        refusal = export_directory_refusal(directory)
        assert refusal is not None and directory in refusal

    @pytest.mark.parametrize("directory", ["/home/u/proj", "/home/u/.workspace/src/proj"])
    def test_an_ordinary_directory_is_accepted(self, directory):
        # A dot-directory is not refused for being one: only the agent-configuration names are.
        assert export_directory_refusal(directory) is None
