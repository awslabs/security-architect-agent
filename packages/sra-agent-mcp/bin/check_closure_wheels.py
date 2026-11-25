#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Check that the runtime closure installs from binary wheels on every supported platform.

A git install builds sra-agent-core and sra-agent-mcp from source, which needs no compiler. A
THIRD-PARTY dependency without a wheel for the customer's platform also builds from source, and
that does need one -- so a platform where any third-party package resolves only as an sdist is
unsupported. This resolves the declared runtime dependencies of both packages for each
platform with ``uv pip compile --only-binary :all:`` and prints, per platform, whether it
resolved and which of the chosen wheels are compiled (not ``none-any``).

Run it on every release and whenever a dependency bound changes; the printed list is the record
of supported platforms, so a later bump can be diffed against it. Needs ``uv`` on PATH and
network access to PyPI; it resolves only, nothing is downloaded or installed.

    python bin/check_closure_wheels.py
    python bin/check_closure_wheels.py --python-version 3.15

Exits 1 if any supported platform fails to resolve. Out-of-scope platforms are reported but do
not fail the run.
"""

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

# (label, uv --python-platform target, supported?). The supported three are where the install was
# verified; Windows on ARM is listed so its status stays on record rather than unstated.
_PLATFORMS: Tuple[Tuple[str, str, bool], ...] = (
    ("macOS arm64", "aarch64-apple-darwin", True),
    ("Linux x86_64", "x86_64-unknown-linux-gnu", True),
    ("Windows x86_64", "x86_64-pc-windows-msvc", True),
    ("Windows arm64", "aarch64-pc-windows-msvc", False),
)

# requires-python is ">=3.12" with no upper bound, and uv hands a host without a suitable
# interpreter the NEWEST managed CPython (measured: a 3.11-only host got 3.14). So the floor alone
# is not what customers run. Add each new CPython here as uv starts offering it.
_DEFAULT_PYTHONS = ("3.12", "3.13", "3.14")

# Our own distributions: built from source by design, and the sibling is a direct git URL that
# PyPI cannot resolve.
_OWN_PREFIX = "sra-agent-"

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
# The sibling's pyproject: whichever directory beside this package holds sra-agent-core's source.
# Found by what it holds rather than by name, because the internal workspace and the published
# packages/<dist> layout name that directory differently.
_SIBLING_CANDIDATES = tuple(
    sorted(
        d / "pyproject.toml"
        for d in _PACKAGE_ROOT.parent.iterdir()
        if (d / "src" / "sra_agent_core").is_dir()
    )
)


def _requirement_name(spec: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if not match:
        raise SystemExit(f"unparseable requirement: {spec!r}")
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def _runtime_requirements(pyprojects: Sequence[Path]) -> List[str]:
    """Every third-party [project.dependencies] entry across the given manifests."""
    requirements: List[str] = []
    for path in pyprojects:
        project = tomllib.loads(path.read_text(encoding="utf-8"))["project"]
        for spec in project.get("dependencies", []):
            if not _requirement_name(spec).startswith(_OWN_PREFIX) and spec not in requirements:
                requirements.append(spec)
    return requirements


def _is_compiled(wheel_filename: str) -> bool:
    """True unless the wheel's ABI is ``none`` and its platform ``any``."""
    parts = wheel_filename[: -len(".whl")].split("-")
    return not (parts[-2] == "none" and parts[-1] == "any")


def _resolve(
    uv: str, requirements_file: Path, platform: str, python: str
) -> Tuple[bool, List[str], str]:
    """Resolve for one target. Returns (ok, compiled "name==version (wheel)" lines, error text)."""
    with tempfile.TemporaryDirectory() as out_dir:
        lock = Path(out_dir) / "pylock.toml"
        completed = subprocess.run(
            [
                uv,
                "pip",
                "compile",
                str(requirements_file),
                "--python-version",
                python,
                "--python-platform",
                platform,
                "--only-binary",
                ":all:",
                "--quiet",
                "--output-file",
                str(lock),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if completed.returncode != 0:
            return False, [], completed.stderr.strip()
        packages = tomllib.loads(lock.read_text(encoding="utf-8"))["packages"]
    compiled = []
    for package in packages:
        # One line per package: a lock can list several wheels for one target (abi3 builds for
        # two minimum Pythons, a universal2 beside an arm64), and any one of them is enough.
        filenames = [w["url"].rsplit("/", 1)[-1] for w in package.get("wheels", [])]
        platform_wheels = [f for f in filenames if _is_compiled(f)]
        if platform_wheels:
            compiled.append(f"{package['name']}=={package['version']} ({platform_wheels[0]})")
    return True, sorted(compiled), ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--python-version",
        action="append",
        dest="pythons",
        help=f"repeatable; default {', '.join(_DEFAULT_PYTHONS)}",
    )
    parser.add_argument(
        "--pyproject",
        action="append",
        type=Path,
        dest="pyprojects",
        help="repeatable; default this package's and sra-agent-core's",
    )
    args = parser.parse_args(argv)

    uv = shutil.which("uv")
    if uv is None:
        print("FAIL: uv is not on PATH (https://docs.astral.sh/uv/)", file=sys.stderr)
        return 1
    pyprojects = args.pyprojects
    if pyprojects is None:
        sibling = next((p for p in _SIBLING_CANDIDATES if p.is_file()), None)
        if sibling is None:
            print(
                "FAIL: sra-agent-core's pyproject.toml not found beside this package; "
                "pass --pyproject for both manifests",
                file=sys.stderr,
            )
            return 1
        pyprojects = [_PACKAGE_ROOT / "pyproject.toml", sibling]
    pythons = args.pythons or list(_DEFAULT_PYTHONS)

    requirements = _runtime_requirements(pyprojects)
    print("requirements:", ", ".join(requirements))
    failed_supported = []
    with tempfile.TemporaryDirectory() as work:
        requirements_file = Path(work) / "requirements.in"
        requirements_file.write_text("\n".join(requirements) + "\n", encoding="utf-8")
        for label, platform, supported in _PLATFORMS:
            for python in pythons:
                ok, compiled, error = _resolve(uv, requirements_file, platform, python)
                scope = "supported" if supported else "out of scope"
                print(f"\n== {label} / CPython {python} ({scope}): {'OK' if ok else 'FAIL'}")
                if ok:
                    for line in compiled:
                        print(f"   {line}")
                else:
                    print("   " + error.replace("\n", "\n   "))
                    if supported:
                        failed_supported.append(f"{label} / CPython {python}")
    if failed_supported:
        print(
            f"\nFAIL: no all-binary resolution for {', '.join(failed_supported)}", file=sys.stderr
        )
        return 1
    print("\nOK: every supported platform resolves from binary wheels")
    return 0


if __name__ == "__main__":
    sys.exit(main())
