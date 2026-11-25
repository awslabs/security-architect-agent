# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for bin/license_headers.py, the sweep that puts the Apache-2.0 header on code.

Covers that the sweep is idempotent, replaces the older dated header rather than stacking a second
one, leaves files under another license unchanged, and that ``--check`` fails before a write and
passes after it.

This file ships with the package and runs in the public repository's CI, where the package has
no list of published paths. Nothing here reads such a list from the package: the sweep falls back
to every code file in the package there, and these tests either pass a list they write
themselves or point the default at a path that does not exist.
"""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List, Sequence

import pytest
from _bin_scripts import BIN, load

lh = load("license_headers")

HEADER = "\n".join(lh.header_lines()) + "\n"
OLD = "# Copyright (c) 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.\n"
COPYRIGHT = "Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved."
UPSTREAM_COMMENT = f"# {COPYRIGHT}\n# SPDX-License-Identifier: MIT-0\nimport x\n"
# Line for line the shape of the upstream corpus's Lambda handlers.
UPSTREAM_DOCSTRING = (
    '"""Custom Resource to update alternate contacts for the account.\n'
    "\n"
    "Version: 1.0\n"
    "\n"
    "'account_alternate_contacts' solution in the repo, https://github.com/aws-samples/...\n"
    "\n"
    f"{COPYRIGHT}\n"
    "SPDX-License-Identifier: MIT-0\n"
    '"""\n'
    "import json\n"
)


class TestWithHeader:
    def test_a_bare_module_gets_the_header_before_its_docstring(self) -> None:
        assert lh.with_header('"""Doc."""\n\nx = 1\n') == HEADER + '"""Doc."""\n\nx = 1\n'

    def test_a_shebang_stays_on_line_one(self) -> None:
        text = "#!/usr/bin/env bash\nset -euo pipefail\n"
        assert lh.with_header(text) == "#!/usr/bin/env bash\n" + HEADER + "set -euo pipefail\n"

    def test_the_dated_header_is_replaced_not_stacked(self) -> None:
        out = lh.with_header(OLD + '"""Doc."""\n')
        assert out == HEADER + '"""Doc."""\n'
        assert out.count("Copyright") == 1

    def test_a_dated_apache_header_is_replaced_as_a_pair(self) -> None:
        text = OLD + "# SPDX-License-Identifier: Apache-2.0\n" + '"""Doc."""\n'
        assert lh.with_header(text) == HEADER + '"""Doc."""\n'

    def test_a_file_under_another_license_is_never_rewritten(self) -> None:
        # Relicensing is not the sweep's call, even when the identifier is one THIRD-PARTY does
        # not attribute: --check reports that file instead.
        text = OLD + "# SPDX-License-Identifier: MIT\n" + '"""Doc."""\n'
        assert lh.with_header(text) == text

    def test_an_upstream_mit0_comment_header_is_kept(self) -> None:
        assert lh.with_header(UPSTREAM_COMMENT) == UPSTREAM_COMMENT

    def test_an_upstream_mit0_docstring_header_is_kept(self) -> None:
        # The form aws-security-reference-architecture-examples uses: inside the docstring and
        # below the header window, so a window-only check would have prepended Apache-2.0 above it.
        assert lh.with_header(UPSTREAM_DOCSTRING) == UPSTREAM_DOCSTRING

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param("# Copyright (c) 2025 Amazon.com\n" + HEADER + "x = 1\n", id="old-above"),
            pytest.param(HEADER + "# Copyright (c) 2025 Amazon.com\n" + "x = 1\n", id="old-below"),
            pytest.param(HEADER + HEADER + "x = 1\n", id="stacked"),
            pytest.param(HEADER + lh.header_lines()[1] + "\n" + "x = 1\n", id="dup-spdx"),
        ],
    )
    def test_a_doubled_copyright_or_spdx_line_collapses_to_one_header(self, text: str) -> None:
        assert not lh.has_header(text)
        once = lh.with_header(text)
        assert once == HEADER + "x = 1\n"
        assert lh.has_header(once)
        assert lh.with_header(once) == once

    def test_a_coding_line_after_a_shebang_stays_on_line_two(self) -> None:
        text = "#!/usr/bin/env python\n# -*- coding: latin-1 -*-\nx = 1\n"
        out = lh.with_header(text)
        assert out == "#!/usr/bin/env python\n# -*- coding: latin-1 -*-\n" + HEADER + "x = 1\n"
        assert lh.with_header(out) == out

    def test_a_coding_line_on_line_one_stays_there(self) -> None:
        out = lh.with_header("# coding: utf-8\nx = 1\n")
        assert out == "# coding: utf-8\n" + HEADER + "x = 1\n"
        assert lh.with_header(out) == out

    def test_a_bom_stays_at_offset_zero_above_a_shebang(self) -> None:
        out = lh.with_header("\ufeff#!/bin/sh\necho hi\n")
        assert out == "\ufeff#!/bin/sh\n" + HEADER + "echo hi\n"

    def test_a_bom_stays_at_offset_zero_in_a_crlf_powershell_file(self) -> None:
        out = lh.with_header("\ufeffWrite-Host hi\r\n")
        assert out == "\ufeff" + HEADER.replace("\n", "\r\n") + "Write-Host hi\r\n"

    def test_a_headed_bom_file_has_the_header_and_is_not_rewritten(self) -> None:
        # Before the BOM was stripped, its first line read as "\ufeff# Copyright", so the header
        # was missed and every sweep stacked another one.
        text = "\ufeff" + HEADER + "x = 1\n"
        assert lh.has_header(text)
        assert lh.with_header(text) == text

    def test_idempotent(self) -> None:
        once = lh.with_header('"""Doc."""\n')
        assert lh.with_header(once) == once

    def test_crlf_files_get_crlf_header_lines(self) -> None:
        out = lh.with_header("Write-Host hi\r\n")
        assert out == HEADER.replace("\n", "\r\n") + "Write-Host hi\r\n"
        assert "\n" not in out.replace("\r\n", "")

    def test_an_empty_file_becomes_just_the_header(self) -> None:
        assert lh.with_header("") == HEADER


class TestLicenses:
    def test_an_attributed_upstream_license_counts_as_licensed(self) -> None:
        for text in (UPSTREAM_COMMENT, UPSTREAM_DOCSTRING):
            assert lh.foreign_licenses(text) == ["MIT-0"]
            assert lh.unattributed_licenses(text) == []
            assert lh.is_licensed(text)

    def test_a_license_notice_does_not_attribute_is_not(self) -> None:
        text = "# SPDX-License-Identifier: GPL-3.0-only\nimport x\n"
        assert lh.unattributed_licenses(text) == ["GPL-3.0-only"]
        assert not lh.is_licensed(text)

    def test_a_bare_file_is_not_licensed(self) -> None:
        assert not lh.is_licensed("import x\n")

    def test_an_identifier_quoted_in_code_is_not_the_files_license(self) -> None:
        # This module's own tests quote identifiers in string literals; only a whole line counts.
        text = 'BAD = "# SPDX-License-Identifier: MIT\\n"\n'
        assert lh.foreign_licenses(text) == []


class TestHasHeader:
    def test_requires_both_lines_in_order(self) -> None:
        assert lh.has_header(HEADER)
        assert not lh.has_header(lh.header_lines()[0] + "\n")
        assert not lh.has_header(lh.header_lines()[1] + "\n" + lh.header_lines()[0] + "\n")
        assert not lh.has_header(OLD + "# SPDX-License-Identifier: Apache-2.0\n")

    def test_a_header_buried_below_the_window_does_not_count(self) -> None:
        assert not lh.has_header("a\nb\nc\nd\n" + HEADER)


MANIFEST_TEXT = """\
# comment
src required
test required
bin required
setup.py required
tools.md optional sra-agent-mcp
"""

# MANIFEST_TEXT plus a path one distribution publishes at the repository root.
ROOT_MANIFEST_TEXT = MANIFEST_TEXT + "scripts root sra-agent-core\n"


def _package(root: Path, dist: str, files: Sequence[str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "pyproject.toml").write_text(f'[project]\nname = "{dist}"\n', encoding="utf-8")
    for rel in files:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("", encoding="utf-8")
    return root


def _manifest(tmp_path: Path, text: str = MANIFEST_TEXT) -> Path:
    path = tmp_path / "published-paths.txt"
    path.write_text(text, encoding="utf-8")
    return path


class TestPublishedTopLevelPaths:
    def test_required_entries_and_only_this_distributions_optional_ones(
        self, tmp_path: Path
    ) -> None:
        manifest = _manifest(tmp_path)
        mcp = lh.published_top_level_paths("sra-agent-mcp", manifest)
        core = lh.published_top_level_paths("sra-agent-core", manifest)
        assert mcp == ["src", "test", "bin", "setup.py", "tools.md"]
        assert core == ["src", "test", "bin", "setup.py"]

    def test_a_root_entry_is_published_from_its_own_distribution(self, tmp_path: Path) -> None:
        manifest = _manifest(tmp_path, ROOT_MANIFEST_TEXT)
        assert lh.published_top_level_paths("sra-agent-core", manifest)[-1] == "scripts"
        assert "scripts" not in lh.published_top_level_paths("sra-agent-mcp", manifest)

    def test_only_this_distributions_root_entries_are_repository_root_paths(
        self, tmp_path: Path
    ) -> None:
        manifest = _manifest(tmp_path, ROOT_MANIFEST_TEXT)
        assert lh.repository_root_paths("sra-agent-core", manifest) == ["scripts"]
        assert lh.repository_root_paths("sra-agent-mcp", manifest) == []

    @pytest.mark.parametrize(
        "line",
        [
            "src",
            "src requried",
            "tools.md optional",
            "tools.md optional sra-agent-nope",
            "scripts root",
            "scripts root sra-agent-nope",
            "scripts root sra-agent-core extra",
        ],
    )
    def test_a_malformed_entry_is_refused(self, tmp_path: Path, line: str) -> None:
        with pytest.raises(ValueError, match="malformed manifest entry"):
            lh.published_top_level_paths("sra-agent-mcp", _manifest(tmp_path, line + "\n"))

    def test_a_manifest_that_publishes_nothing_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="lists nothing"):
            lh.published_top_level_paths("sra-agent-mcp", _manifest(tmp_path, "# only\n"))


class TestCodeFiles:
    def test_without_the_default_manifest_every_code_file_in_the_package_is_swept(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The published repository's layout: no published-paths.txt, and uv's .venv inside the
        # package, which must not be swept.
        monkeypatch.setattr(lh, "MANIFEST", tmp_path / "absent" / "published-paths.txt")
        root = _package(
            tmp_path / "pkg",
            "sra-agent-mcp",
            (
                "src/pkg/a.py",
                "src/pkg/__pycache__/a.cpython-312.pyc",
                "test/test_a.py",
                "bin/tool.sh",
                "setup.py",
                "README.md",
                ".venv/pyvenv.cfg",
                ".venv/lib/site.py",
                "build/lib/b.py",
            ),
        )
        found = [p.relative_to(root).as_posix() for p in lh.code_files(root, lh.MANIFEST)]
        assert found == ["bin/tool.sh", "setup.py", "src/pkg/a.py", "test/test_a.py"]

    def test_an_explicit_manifest_that_is_missing_still_raises(self, tmp_path: Path) -> None:
        root = _package(tmp_path / "pkg", "sra-agent-mcp", ("src/a.py",))
        with pytest.raises(FileNotFoundError):
            lh.code_files(root, tmp_path / "typo.txt")

    def test_finds_code_under_the_published_paths_and_nothing_else(self, tmp_path: Path) -> None:
        root = _package(
            tmp_path / "pkg",
            "sra-agent-mcp",
            (
                "src/pkg/a.py",
                "src/pkg/__pycache__/a.cpython-312.pyc",
                "src/pkg/prompts/p.txt",
                "test/test_a.py",
                "bin/tool.sh",
                "bin/tool.ps1",
                "setup.py",
                "setup.cfg",
                "spec/design.py",
                "public/tool.sh",
            ),
        )
        found = [p.relative_to(root).as_posix() for p in lh.code_files(root, _manifest(tmp_path))]
        assert found == [
            "bin/tool.ps1",
            "bin/tool.sh",
            "public/tool.sh",
            "setup.py",
            "src/pkg/a.py",
            "test/test_a.py",
        ]

    def test_a_path_added_to_the_manifest_is_swept(self, tmp_path: Path) -> None:
        # The drift this guards: a published directory that the sweep never walks, so the header
        # test fails with advice that changes nothing.
        root = _package(tmp_path / "pkg", "sra-agent-core", ("scripts/upload.py",))
        before = lh.code_files(root, _manifest(tmp_path))
        after = lh.code_files(root, _manifest(tmp_path, MANIFEST_TEXT + "scripts required\n"))
        assert before == []
        assert [p.relative_to(root).as_posix() for p in after] == ["scripts/upload.py"]

    def test_a_root_path_is_swept_for_its_own_distribution(self, tmp_path: Path) -> None:
        core = _package(tmp_path / "core", "sra-agent-core", ("scripts/upload.py",))
        mcp = _package(tmp_path / "mcp", "sra-agent-mcp", ("scripts/upload.py",))
        manifest = _manifest(tmp_path, ROOT_MANIFEST_TEXT)
        assert [p.relative_to(core).as_posix() for p in lh.code_files(core, manifest)] == [
            "scripts/upload.py"
        ]
        assert lh.code_files(mcp, manifest) == []

    def test_an_optional_path_is_swept_only_for_its_own_distribution(self, tmp_path: Path) -> None:
        text = MANIFEST_TEXT + "tools optional sra-agent-mcp\n"
        mcp = _package(tmp_path / "mcp", "sra-agent-mcp", ("tools/gen.py",))
        core = _package(tmp_path / "core", "sra-agent-core", ("tools/gen.py",))
        assert len(lh.code_files(mcp, _manifest(tmp_path, text))) == 1
        assert lh.code_files(core, _manifest(tmp_path, text)) == []


def _args(package: Path, *extra: str) -> List[str]:
    return ["--root", str(package), "--manifest", str(package / "published-paths.txt"), *extra]


class TestMain:
    @pytest.fixture
    def package(self, tmp_path: Path) -> Path:
        _package(tmp_path, "sra-agent-mcp", ())
        _manifest(tmp_path, "src required\n")
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "bare.py").write_text("x = 1\n", encoding="utf-8")
        (tmp_path / "src" / "done.py").write_text(HEADER + "y = 2\n", encoding="utf-8")
        (tmp_path / "src" / "old.py").write_text(OLD + "z = 3\n", encoding="utf-8")
        return tmp_path

    def test_check_names_each_bare_file_and_exits_1(self, package: Path, capsys) -> None:
        assert lh.main(_args(package, "--check")) == 1
        err = capsys.readouterr().err
        assert "bare.py" in err and "old.py" in err and "done.py" not in err

    def test_write_fixes_only_the_bare_files_then_check_passes(self, package: Path, capsys) -> None:
        assert lh.main(_args(package)) == 0
        written = capsys.readouterr().out
        assert "bare.py" in written and "old.py" in written and "done.py" not in written
        assert (package / "src" / "bare.py").read_text("utf-8") == HEADER + "x = 1\n"
        assert (package / "src" / "old.py").read_text("utf-8") == HEADER + "z = 3\n"
        assert lh.main(_args(package, "--check")) == 0

    def test_an_upstream_file_is_left_alone_in_both_modes(self, package: Path, capsys) -> None:
        upstream = package / "src" / "upstream.py"
        upstream.write_text(UPSTREAM_DOCSTRING, encoding="utf-8")
        lh.main(_args(package))
        assert upstream.read_text("utf-8") == UPSTREAM_DOCSTRING
        assert "upstream.py" not in capsys.readouterr().out
        assert lh.main(_args(package, "--check")) == 0

    def test_an_unattributed_license_fails_both_modes_and_is_not_rewritten(
        self, package: Path, capsys
    ) -> None:
        text = "# SPDX-License-Identifier: GPL-3.0-only\nimport x\n"
        foreign = package / "src" / "foreign.py"
        foreign.write_text(text, encoding="utf-8")
        assert lh.main(_args(package)) == 1
        assert foreign.read_text("utf-8") == text
        assert "foreign.py declares GPL-3.0-only, which THIRD-PARTY does not attribute" in (
            capsys.readouterr().err
        )
        assert lh.main(_args(package, "--check")) == 1

    def test_check_works_from_any_directory(self, tmp_path: Path) -> None:
        # The manifest and the default --root come from the script's own location, so a run from a
        # directory with neither a pyproject.toml nor a manifest still checks this package.
        result = subprocess.run(
            [sys.executable, str(BIN / "license_headers.py"), "--check"],
            cwd=tmp_path,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr

    def test_the_printed_fix_works_from_another_directory_and_fixes_the_checked_root(
        self, package: Path, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        check = subprocess.run(
            [sys.executable, str(BIN / "license_headers.py"), "--check", *_args(package)],
            cwd=tmp_path_factory.mktemp("check_cwd"),
            capture_output=True,
            text=True,
        )
        assert check.returncode == 1
        commands = {line.split("add it with: ", 1)[1] for line in check.stderr.splitlines()}
        assert len(commands) == 1
        # Parsed the way each platform's shell reads it, so the quoting is tested without a shell.
        command = commands.pop()
        fix = subprocess.run(
            command if os.name == "nt" else shlex.split(command),
            cwd=tmp_path_factory.mktemp("fix_cwd"),
            capture_output=True,
            text=True,
        )
        assert fix.returncode == 0, fix.stderr
        assert lh.main(_args(package, "--check")) == 0

    def test_the_printed_fix_names_only_what_differs_from_the_defaults(self) -> None:
        command = lh.regenerate_command(lh.PACKAGE_ROOT, lh.MANIFEST)
        assert "--root" not in command and "--manifest" not in command

    def test_a_second_write_changes_nothing(self, package: Path) -> None:
        manifest = package / "published-paths.txt"
        lh.main(_args(package))
        before = {p: p.read_bytes() for p in lh.code_files(package, manifest)}
        lh.main(_args(package))
        assert {p: p.read_bytes() for p in lh.code_files(package, manifest)} == before
