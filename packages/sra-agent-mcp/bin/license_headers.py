#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Put the Apache-2.0 header on every published code file, or check that it is there.

The header is a dateless Amazon copyright line and ``SPDX-License-Identifier: Apache-2.0``. It goes
on ``.py``, ``.sh`` and ``.ps1`` files. When a list of published paths is present, or passed with
``--manifest``, the sweep covers only the paths it names for the root's distribution, plus
``public/`` when the root has one. Without one, it covers every such file in the package.

A file that already has the header is left unchanged, and the older dated form
(``Copyright (c) 2026 ...``) is rewritten to the dateless one. A file that declares any other SPDX
identifier, anywhere in it, is never rewritten: it passes when the identifier is in
``UPSTREAM_LICENSES`` and is reported otherwise.

Exits 1 when ``--check`` finds a file without the header, or when either mode finds a license
outside ``UPSTREAM_LICENSES``; otherwise 0.

Run once per package, from any directory. ``--root`` defaults to this package, and the manifest is
found beside this script. From this package's root:

    python bin/license_headers.py
    python bin/license_headers.py --root ../sra-agent-core

``--check`` prints the command that fixes what it found, with absolute paths, so it runs as printed
from wherever the check ran.
"""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

HEADER_LINES = (
    "Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.",
    "SPDX-License-Identifier: Apache-2.0",
)

# The code formats a release publishes. Each comments with '#', the only syntax with_header writes.
CODE_SUFFIXES = (".py", ".sh", ".ps1")

_BIN = Path(__file__).resolve().parent
# An optional list of the top-level paths each package publishes. Without it, every code file in
# the package is swept.
MANIFEST = _BIN / "install_check" / "published-paths.txt"
# This package's root, the default --root.
PACKAGE_ROOT = _BIN.parent

# The distributions the manifest's optional and root entries may name.
DISTRIBUTIONS = ("sra-agent-core", "sra-agent-mcp")

# The manifest kinds that name one distribution: optional publishes under packages/<dist>/, root at
# the repository root.
_ONE_DIST_KINDS = ("optional", "root")

# Published at the repository root, from this package only; absent under any other root.
PUBLIC_DIR = "public"

# The header is expected within the first few lines: after a shebang, before anything else.
_HEADER_WINDOW = 4

# A copyright line in any earlier dated or undated spelling, which the sweep replaces rather than
# duplicates. The SPDX line is matched separately so a file with only the copyright gets it added.
_OLD_COPYRIGHT = re.compile(r"^#\s*Copyright\b.*Amazon\.com.*$")
_SPDX = re.compile(r"^#\s*SPDX-License-Identifier:")

# PEP 263's source-encoding declaration, which Python reads only on line 1 or 2.
_CODING = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+")
_BOM = "\ufeff"

# A license declaration anywhere in a file, alone on its line: a '#' comment, or a line inside a
# docstring the way upstream writes it. Whole lines only, so an identifier quoted in a string
# literal is not read as the file's own license.
_ANY_SPDX = re.compile(r"^[ \t]*(?:#[ \t]*)?SPDX-License-Identifier:[ \t]*(\S+)[ \t]*\r?$", re.M)
_APACHE = "Apache-2.0"

# The licenses THIRD-PARTY attributes to material copied from upstream, which such a file may keep.
UPSTREAM_LICENSES = ("MIT-0", "CC-BY-SA-4.0")


def regenerate_command(root: Path, manifest: Path) -> str:
    """The command that adds the header under ``root``, runnable from any directory.

    Args:
        root: The package root the check ran against.
        manifest: The published-paths.txt it read.

    Returns:
        This interpreter and script, plus ``--root`` and ``--manifest`` where they differ from the
        defaults, quoted for the platform's shell.
    """
    argv = [sys.executable, str(Path(__file__).resolve())]
    if root.resolve() != PACKAGE_ROOT:
        argv += ["--root", str(root.resolve())]
    if manifest.resolve() != MANIFEST:
        argv += ["--manifest", str(manifest.resolve())]
    return subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)


def header_lines() -> List[str]:
    """The header as comment lines, in order."""
    return [f"# {line}" for line in HEADER_LINES]


def has_header(text: str) -> bool:
    """True when ``text`` carries both header lines, in order, near the top, and nothing else there.

    "Nothing else" means no other copyright or SPDX line in the window: an older copyright line, a
    second SPDX line or a header stacked twice all make this False, so the sweep collapses them.
    """
    head = [line.rstrip("\r") for line in text.removeprefix(_BOM).split("\n")[:_HEADER_WINDOW]]
    wanted = header_lines()
    if not any(head[i : i + 2] == wanted for i in range(len(head) - 1)):
        return False
    copyrights = sum(1 for line in head if _OLD_COPYRIGHT.match(line))
    spdx_lines = sum(1 for line in head if _SPDX.match(line))
    return copyrights == 1 and spdx_lines == 1


def foreign_licenses(text: str) -> List[str]:
    """The SPDX identifiers other than Apache-2.0 that ``text`` declares, in order."""
    return [match.group(1) for match in _ANY_SPDX.finditer(text) if match.group(1) != _APACHE]


def unattributed_licenses(text: str) -> List[str]:
    """The identifiers in ``text`` that are neither Apache-2.0 nor attributed in THIRD-PARTY."""
    return [spdx for spdx in foreign_licenses(text) if spdx not in UPSTREAM_LICENSES]


def is_licensed(text: str) -> bool:
    """True when ``text`` carries the header, or keeps an upstream license THIRD-PARTY
    attributes."""
    if has_header(text):
        return True
    foreign = foreign_licenses(text)
    return bool(foreign) and not unattributed_licenses(text)


def with_header(text: str) -> str:
    """``text`` with the header in place; unchanged when it is already there.

    Also unchanged when ``text`` declares another license: relicensing is never the sweep's call.
    A leading BOM stays at offset 0. A shebang stays on line one, and a coding declaration on line
    one, or on line two after a shebang, stays above the header where PEP 263 reads it. An older
    copyright line within the window is replaced, and a stray SPDX line beside it is dropped so the
    two are never duplicated. Line endings follow the file: a CRLF file gets CRLF header lines.
    """
    if has_header(text) or foreign_licenses(text):
        return text
    bom = _BOM if text.startswith(_BOM) else ""
    text = text[len(bom) :]
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(newline)
    insert_at = 0
    if lines and (lines[0].startswith("#!") or _CODING.match(lines[0])):
        insert_at = 1
        if len(lines) > 1 and lines[0].startswith("#!") and _CODING.match(lines[1]):
            insert_at = 2
    window = lines[insert_at : insert_at + _HEADER_WINDOW]
    kept = [line for line in window if not (_OLD_COPYRIGHT.match(line) or _SPDX.match(line))]
    lines[insert_at : insert_at + _HEADER_WINDOW] = header_lines() + kept
    return bom + newline.join(lines)


def _manifest_entries(dist: str, manifest: Path) -> List[Tuple[str, str]]:
    """The ``(path, kind)`` entries of ``manifest`` that publish from ``dist``, in order.

    Parsed strictly: a line either is a whole-line comment or names a known kind, and an optional
    or root path names a known distribution.

    Raises:
        ValueError: On a malformed entry.
    """
    entries: List[Tuple[str, str]] = []
    for number, line in enumerate(manifest.read_text("utf-8").splitlines(), 1):
        fields = line.split()
        if not fields or fields[0].startswith("#"):
            continue
        if fields[1:] == ["required"]:
            entries.append((fields[0], fields[1]))
        elif len(fields) == 3 and fields[1] in _ONE_DIST_KINDS and fields[2] in DISTRIBUTIONS:
            if fields[2] == dist:
                entries.append((fields[0], fields[1]))
        else:
            raise ValueError(f"malformed manifest entry at {manifest.name}:{number}: {line!r}")
    return entries


def published_top_level_paths(dist: str, manifest: Path = MANIFEST) -> List[str]:
    """The top-level paths ``manifest`` publishes from distribution ``dist``.

    Includes the paths it publishes at the repository root, which ``repository_root_paths`` names.

    Raises:
        ValueError: On a malformed entry, or when nothing would be published from ``dist``.
    """
    paths = [path for path, _ in _manifest_entries(dist, manifest)]
    if not paths:
        raise ValueError(f"{manifest.name} lists nothing published from {dist}")
    return paths


def repository_root_paths(dist: str, manifest: Path = MANIFEST) -> List[str]:
    """The top-level paths of ``dist`` that publish at the repository root, not under its package.

    Raises:
        ValueError: On a malformed entry.
    """
    return [path for path, kind in _manifest_entries(dist, manifest) if kind == "root"]


def distribution_name(root: Path) -> str:
    """The distribution name in ``root``'s ``pyproject.toml``, which the manifest's entries use."""
    with (root / "pyproject.toml").open("rb") as handle:
        return str(tomllib.load(handle)["project"]["name"])


def code_files(root: Path, manifest: Path = MANIFEST) -> List[Path]:
    """The published code files under ``root``, sorted, ``__pycache__`` excluded.

    Read from ``manifest`` when it exists. Without the default one, the package holds only what
    was published, so every code file in it is swept (``package_code_files``). An explicit
    ``manifest`` that is missing still raises: that is a mistyped path.
    """
    if manifest == MANIFEST and not manifest.exists():
        return package_code_files(root)
    found: List[Path] = []
    for top in [*published_top_level_paths(distribution_name(root), manifest), PUBLIC_DIR]:
        start = root / top
        if start.is_file():
            # The manifest names declarative files too (pyproject.toml, LICENSE): only code counts.
            if start.suffix in CODE_SUFFIXES:
                found.append(start)
        elif start.is_dir():
            found.extend(
                path
                for path in start.rglob("*")
                if path.is_file()
                and path.suffix in CODE_SUFFIXES
                and "__pycache__" not in path.parts
            )
    return sorted(found)


def package_code_files(root: Path) -> List[Path]:
    """Every code file in the package at ``root``, sorted.

    The files git tracks when ``root`` is in a git checkout, so a virtualenv or other untracked
    tree is never collected. Otherwise a walk that skips build output, ``__pycache__``, dot
    directories and any directory holding a ``pyvenv.cfg``, which venv, virtualenv and uv all
    write: ``uv run`` creates ``.venv`` inside the package in the published repository.
    """
    names = _tracked_files(root) or _walked_files(root)
    return sorted(
        root / name
        for name in names
        if name.endswith(CODE_SUFFIXES)
        and "__pycache__" not in Path(name).parts
        and (root / name).is_file()
    )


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


def stale_files(paths: Iterable[Path]) -> List[Path]:
    """The files among ``paths`` the sweep would rewrite: header missing or in an older form."""
    return [path for path in paths if _read(path) != with_header(_read(path))]


def unattributed_files(paths: Iterable[Path]) -> List[Path]:
    """The files among ``paths`` that declare a license THIRD-PARTY does not attribute."""
    return [
        path for path in paths if not has_header(_read(path)) and unattributed_licenses(_read(path))
    ]


def _read(path: Path) -> str:
    # newline="" keeps CRLF as CRLF so a Windows script is not rewritten wholesale.
    with path.open(encoding="utf-8", newline="") as handle:
        return handle.read()


def _write(path: Path, text: str) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Add the header under a package root, or report the files that lack it.

    Args:
        argv: Command-line arguments; ``sys.argv[1:]`` when None.

    Returns:
        1 when a file declares a license other than Apache-2.0, MIT-0 or CC-BY-SA-4.0, or, with
        ``--check``, when a file's header is missing or out of date. 0 otherwise.
    """
    parser = argparse.ArgumentParser(
        description="Add the Apache-2.0 header to every published code file."
    )
    parser.add_argument("--root", type=Path, default=PACKAGE_ROOT, help="package root")
    parser.add_argument("--check", action="store_true", help="exit 1 instead of rewriting")
    parser.add_argument(
        "--manifest", type=Path, default=MANIFEST, help="published-paths.txt to read the paths from"
    )
    args = parser.parse_args(argv)

    files = code_files(args.root, args.manifest)
    stale = stale_files(files)
    # Reported in both modes and never rewritten: the fix is a THIRD-PARTY attribution with an
    # UPSTREAM_LICENSES entry, or a human decision.
    unattributed = unattributed_files(files)
    for path in unattributed:
        spdx = ", ".join(unattributed_licenses(_read(path)))
        print(f"{path} declares {spdx}, which THIRD-PARTY does not attribute", file=sys.stderr)
    if args.check:
        command = regenerate_command(args.root, args.manifest)
        for path in stale:
            print(f"{path} has no license header; add it with: {command}", file=sys.stderr)
        return 1 if stale or unattributed else 0
    for path in stale:
        _write(path, with_header(_read(path)))
        print(path)
    return 1 if unattributed else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
