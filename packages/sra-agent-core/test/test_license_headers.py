# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""License checks that sra-agent-core's own build runs.

Every ``.py``, ``.sh`` and ``.ps1`` file in the package carries the Apache-2.0 header, or keeps an
upstream license NOTICE attributes. The committed LICENSE is the Apache-2.0 text and NOTICE names
Amazon as the copyright holder. Every code file is checked, not only the published paths, so this
check is never looser than what a release publishes.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import List

import pytest

PACKAGE_ROOT = Path(__file__).parents[1]

CODE_SUFFIXES = (".py", ".sh", ".ps1")
HEADER = [
    "# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.",
    "# SPDX-License-Identifier: Apache-2.0",
]
HEADER_WINDOW = 4

# The licenses NOTICE attributes to material copied from upstream, which such a file may keep.
UPSTREAM_LICENSES = ("MIT-0", "CC-BY-SA-4.0")
_UPSTREAM_SPDX = re.compile(
    r"^[ \t]*(?:#[ \t]*)?SPDX-License-Identifier:[ \t]*(?:"
    + "|".join(re.escape(spdx) for spdx in UPSTREAM_LICENSES)
    + r")[ \t]*\r?$",
    re.M,
)

# Fixes the published paths in one run; a file outside them gets the two header lines by hand.
_SWEEP = "python bin/license_headers.py --root <path to this package>"


def _code_files(root: Path = PACKAGE_ROOT) -> List[str]:
    """Every code file in the package, relative to its root.

    The files git tracks when the package is a git checkout, so a virtualenv or any other untracked
    tree inside it is never collected. Otherwise a walk that skips build output, dot directories and
    any directory holding a pyvenv.cfg, which venv, virtualenv and uv all write.
    """
    names = _tracked_files(root) or _walked_files(root)
    return sorted(n for n in names if n.endswith(CODE_SUFFIXES) and (root / n).is_file())


def _tracked_files(root: Path) -> List[str]:
    """The files git tracks under ``root``, relative to it, or none outside a git checkout."""
    try:
        listed = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return [name for name in listed.decode("utf-8").split("\0") if name]


def _walked_files(root: Path) -> List[str]:
    """Every file under ``root``, skipping build output, dot directories and virtualenvs."""
    found: List[str] = []
    for directory, subdirs, files in os.walk(root):
        subdirs[:] = [
            d
            for d in subdirs
            if d not in ("build", "__pycache__")
            and d[0] != "."
            and not (Path(directory, d) / "pyvenv.cfg").exists()
        ]
        found.extend(Path(directory, name).relative_to(root).as_posix() for name in files)
    return found


def _has_header(text: str) -> bool:
    head = [line.rstrip("\r") for line in text.removeprefix("\ufeff").split("\n")[:HEADER_WINDOW]]
    return any(head[i : i + 2] == HEADER for i in range(len(head) - 1))


def test_the_package_has_code_files():
    assert "setup.py" in _code_files()


def test_a_virtualenv_in_a_package_outside_git_is_not_collected(tmp_path):
    (tmp_path / "setup.py").write_text("")
    (tmp_path / "venv" / "lib").mkdir(parents=True)
    (tmp_path / "venv" / "pyvenv.cfg").write_text("home = /usr/bin\n")
    (tmp_path / "venv" / "lib" / "site.py").write_text("")

    assert _code_files(tmp_path) == ["setup.py"]


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_only_tracked_files_are_collected_in_a_git_checkout(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "setup.py").write_text("")
    # A conda-style environment: no pyvenv.cfg, so only the tracked-file listing keeps it out.
    (tmp_path / "env" / "lib").mkdir(parents=True)
    (tmp_path / "env" / "lib" / "site.py").write_text("")
    subprocess.run(["git", "-C", str(tmp_path), "add", "setup.py"], check=True)

    assert _code_files(tmp_path) == ["setup.py"]


@pytest.mark.parametrize("rel", _code_files())
def test_every_code_file_carries_the_license_header(rel):
    text = (PACKAGE_ROOT / rel).read_text("utf-8")
    assert _has_header(text) or _UPSTREAM_SPDX.search(text), (
        f"{rel} has no Apache-2.0 header. Put these two lines at its top: {HEADER}. "
        f"For published paths, `{_SWEEP}` run from the sra-agent-mcp package does it."
    )


def test_the_license_is_the_apache_text():
    text = (PACKAGE_ROOT / "LICENSE").read_text("utf-8")
    assert text.lstrip().startswith("Apache License"), "LICENSE is not the Apache-2.0 text"
    assert "Version 2.0, January 2004" in text


def test_the_notice_names_amazon_as_the_copyright_holder():
    text = (PACKAGE_ROOT / "NOTICE").read_text("utf-8")
    assert "Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved." in text
