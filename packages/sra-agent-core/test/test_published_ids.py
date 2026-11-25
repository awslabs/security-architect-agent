# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Fails the change that puts a real-looking account or organization ID into a published file.

An ID passes when it is one of AWS's documented examples, or has a placeholder's shape: one
repeated digit (000000000000), a run that counts up or down by one (234567890123, 987654321098),
or a zero-padded counter of at most five digits (000000000051), as tests that generate many
accounts write them.
"""

from pathlib import Path
from typing import Iterable, Iterator, List, Tuple

import pytest
from test_packaging import WITHHELD_TESTS, repo_root

# The rule is defined once, in the package, so the server package's published-tree test uses the
# same one.
from sra_agent_core.helpers.placeholder_ids import is_example_account, real_looking_ids

PACKAGE_ROOT = Path(__file__).resolve().parents[1]

# Where the public tree puts this package's files.
PUBLISHED_AT = "packages/sra-agent-core/"
# Paths the public tree takes from this package.
_PUBLISHED_TREES = ("src", "test")
PUBLISHED_FILES = (
    "pyproject.toml",
    "setup.py",
    "README.md",
    "LICENSE",
    "NOTICE",
    "bin/extract_check_registry.py",
    "bin/gap_analysis_e2e_script.py",
)
# Published at the repository root. Inside this package in the internal workspace; at the
# repository root, two levels above this package, in the published tree.
ROOT_FILES = ("scripts/upload_corpus.py",)
_LISTED_FILES = (*PUBLISHED_FILES, *ROOT_FILES)
# Never committed: what a local build or test run leaves behind.
_GENERATED_DIRS = frozenset({"__pycache__", ".pytest_cache", ".mypy_cache"})


def _locate(rel: str, package_root: Path = PACKAGE_ROOT) -> Path:
    return (repo_root(package_root) if rel in ROOT_FILES else package_root) / rel


def published_paths() -> Iterator[Tuple[str, Path]]:
    """Yield (path in the public tree, file to read) for each file this package publishes."""
    for tree in _PUBLISHED_TREES:
        for path in sorted((PACKAGE_ROOT / tree).rglob("*")):
            rel = path.relative_to(PACKAGE_ROOT)
            if (
                path.is_file()
                and rel.as_posix() not in WITHHELD_TESTS
                and not any(p in _GENERATED_DIRS or p.endswith(".egg-info") for p in rel.parts)
            ):
                yield PUBLISHED_AT + rel.as_posix(), path
    for rel in PUBLISHED_FILES:
        yield PUBLISHED_AT + rel, _locate(rel)
    for rel in ROOT_FILES:
        yield rel, _locate(rel)


def _hits(files: Iterable[Tuple[str, Path]]) -> List[Tuple[str, int, str]]:
    hits = []
    for rel, path in files:
        if not path.is_file():
            continue  # test_every_listed_file_exists reports it.
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # Skips files that are not UTF-8 text.
        for number, line in enumerate(text.splitlines(), 1):
            hits.extend((rel, number, value) for value in real_looking_ids(line))
    return hits


def test_every_listed_file_exists() -> None:
    # Names a listed file that no longer exists.
    missing = [rel for rel in _LISTED_FILES if not _locate(rel).is_file()]
    assert not missing


@pytest.mark.parametrize("internal", [True, False])
def test_a_root_file_is_found_in_either_layout(tmp_path: Path, internal: bool) -> None:
    package = tmp_path / ("workspace/src/core" if internal else "packages/sra-agent-core")
    script_root = package if internal else tmp_path
    package.mkdir(parents=True)
    if internal:
        (package / "Config").write_text("")
    (script_root / "scripts").mkdir(exist_ok=True)
    (script_root / "scripts" / "upload_corpus.py").write_text("")
    assert _locate("scripts/upload_corpus.py", package) == script_root / "scripts/upload_corpus.py"


def test_the_internal_layout_never_reads_a_root_file_from_two_levels_up(tmp_path: Path) -> None:
    package = tmp_path / "workspace/src/core"
    package.mkdir(parents=True)
    (package / "Config").write_text("")
    (package.parents[1] / "scripts").mkdir()
    (package.parents[1] / "scripts" / "upload_corpus.py").write_text("")
    assert _locate("scripts/upload_corpus.py", package) == package / "scripts/upload_corpus.py"


def test_the_scan_reaches_the_root_files() -> None:
    assert set(ROOT_FILES) <= {rel for rel, _ in published_paths()}


def test_no_published_file_names_a_real_looking_id() -> None:
    hits = _hits(published_paths())
    assert not hits, "\n".join(f"{rel}:{number}: {value}" for rel, number, value in hits)


def test_the_scan_reports_a_planted_id_and_not_a_placeholder(tmp_path: Path) -> None:
    # Built from pieces so this file does not carry the values it plants.
    account, org = "5" + "83920174615", "o-" + "zq81mxw0p4"
    (tmp_path / "a.py").write_text(
        f"x = '{account}'\n"
        f"y = '{org}'\n"
        "ok = ['111122223333', '000000000000', '234567890123', '987654321098', '000000000051']\n"
        "detector = '98fe76d543c2ba109876543210fedcba'\n"
        "org = 'o-abc1234567'\n"
    )
    assert _hits([("a.py", tmp_path / "a.py")]) == [("a.py", 1, account), ("a.py", 2, org)]


def test_a_large_zero_padded_counter_is_not_a_placeholder() -> None:
    # A counter of up to five digits passes; six digits fail.
    assert is_example_account("000000010001")
    assert not is_example_account("000000" + "100001")
