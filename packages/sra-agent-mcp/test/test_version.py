# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_mcp.version: the handshake version and the --version report.

importlib.metadata is replaced with small fakes because the cases that matter -- a git install,
two packages from different commits, a sibling that is missing -- cannot be produced by the
internal build this suite runs in. The real metadata path is covered by test_server.py, which
asserts the handshake reports the installed distribution's version.
"""

import json
from importlib.metadata import PackageNotFoundError
from typing import Dict, Optional
from unittest.mock import patch

import pytest

from sra_agent_mcp import version as version_module
from sra_agent_mcp.version import UNKNOWN, server_version, version_report

_REPO = "https://github.com/awslabs/security-architect-agent"
_COMMIT_A = "a" * 40
_COMMIT_B = "b" * 40


class _FakeDistribution:
    def __init__(self, version: str, direct_url: Optional[str]) -> None:
        self.version = version
        self._direct_url = direct_url

    def read_text(self, filename: str) -> Optional[str]:
        assert filename == "direct_url.json"
        return self._direct_url


def _git_direct_url(commit: str, subdirectory: str, ref: Optional[str] = "v1.0.0") -> str:
    vcs_info: Dict[str, str] = {"vcs": "git", "commit_id": commit}
    if ref is not None:
        vcs_info["requested_revision"] = ref
    return json.dumps({"url": _REPO, "vcs_info": vcs_info, "subdirectory": subdirectory})


def _installed(**dists: Optional[_FakeDistribution]):
    """Patch distribution() to serve the given fakes by name; None or absent means not installed."""

    def fake_distribution(name: str) -> _FakeDistribution:
        found = dists.get(name.replace("-", "_"))
        if found is None:
            raise PackageNotFoundError(name)
        return found

    return patch.object(version_module, "distribution", fake_distribution)


class TestServerVersion:
    def test_is_the_installed_distribution_version(self):
        with _installed(sra_agent_mcp=_FakeDistribution("1.2.3", None)):
            assert server_version() == "1.2.3"

    def test_is_unknown_rather_than_the_sdk_version_when_not_installed(self):
        with _installed():
            assert server_version() == UNKNOWN


class TestVersionReport:
    def test_git_install_from_one_commit_names_url_ref_subdirectory_and_commit(self):
        with _installed(
            sra_agent_mcp=_FakeDistribution(
                "1.0.0", _git_direct_url(_COMMIT_A, "packages/sra-agent-mcp")
            ),
            sra_agent_core=_FakeDistribution(
                "1.0.0", _git_direct_url(_COMMIT_A, "packages/sra-agent-core")
            ),
        ):
            lines = version_report()
        assert lines == [
            f"sra-agent-mcp 1.0.0 from {_REPO}@v1.0.0#subdirectory=packages/sra-agent-mcp "
            f"(commit {_COMMIT_A})",
            f"sra-agent-core 1.0.0 from {_REPO}@v1.0.0#subdirectory=packages/sra-agent-core "
            f"(commit {_COMMIT_A})",
        ]

    def test_different_commits_are_flagged(self):
        with _installed(
            sra_agent_mcp=_FakeDistribution(
                "1.0.0", _git_direct_url(_COMMIT_A, "packages/sra-agent-mcp")
            ),
            sra_agent_core=_FakeDistribution(
                "1.0.0", _git_direct_url(_COMMIT_B, "packages/sra-agent-core", ref=None)
            ),
        ):
            lines = version_report()
        assert len(lines) == 3
        # No requested_revision recorded: the line names the URL without an @ref.
        assert lines[1] == (
            f"sra-agent-core 1.0.0 from {_REPO}#subdirectory=packages/sra-agent-core "
            f"(commit {_COMMIT_B})"
        )
        assert lines[2].startswith("WARNING:") and "different commits" in lines[2]
        assert _COMMIT_A[:12] in lines[2] and _COMMIT_B[:12] in lines[2]

    def test_different_versions_are_flagged(self):
        with _installed(
            sra_agent_mcp=_FakeDistribution("1.0.1", None),
            sra_agent_core=_FakeDistribution("1.0.0", None),
        ):
            lines = version_report()
        assert lines[:2] == ["sra-agent-mcp 1.0.1", "sra-agent-core 1.0.0"]
        assert len(lines) == 3 and "different versions" in lines[2]

    def test_install_without_a_commit_reports_versions_only(self):
        with _installed(
            sra_agent_mcp=_FakeDistribution("1.0.0", None),
            sra_agent_core=_FakeDistribution("1.0.0", None),
        ):
            assert version_report() == ["sra-agent-mcp 1.0.0", "sra-agent-core 1.0.0"]

    def test_missing_sibling_is_reported_not_raised(self):
        with _installed(sra_agent_mcp=_FakeDistribution("1.0.0", None)):
            assert version_report() == ["sra-agent-mcp 1.0.0", "sra-agent-core (not installed)"]

    @pytest.mark.parametrize(
        "direct_url, suffix",
        [
            (
                json.dumps({"url": "file:///src/core", "dir_info": {"editable": True}}),
                " (editable)",
            ),
            (
                json.dumps({"url": "file:///tmp/core.whl", "subdirectory": "pkg"}),
                "#subdirectory=pkg",
            ),
        ],
        ids=["editable", "local-archive"],
    )
    def test_non_vcs_direct_urls_name_the_source(self, direct_url, suffix):
        with _installed(
            sra_agent_mcp=_FakeDistribution("1.0.0", None),
            sra_agent_core=_FakeDistribution("1.0.0", direct_url),
        ):
            lines = version_report()
        assert lines[1].startswith("sra-agent-core 1.0.0 from file:///")
        assert lines[1].endswith(suffix)
        assert len(lines) == 2

    @pytest.mark.parametrize("raw", ["{not json", "[]", '"a string"', "null"])
    def test_unreadable_direct_url_is_reported_not_raised(self, raw):
        with _installed(
            sra_agent_mcp=_FakeDistribution("1.0.0", raw),
            sra_agent_core=_FakeDistribution("1.0.0", None),
        ):
            lines = version_report()
        assert lines[0] == "sra-agent-mcp 1.0.0 (unreadable direct_url.json)"

    @pytest.mark.parametrize(
        "raw",
        [
            json.dumps({"url": "file:///src/core", "vcs_info": "not-a-dict"}),
            json.dumps({"url": "file:///src/core", "dir_info": True}),
        ],
        ids=["vcs_info-not-a-dict", "dir_info-not-a-dict"],
    )
    def test_a_wrongly_shaped_sub_object_is_treated_as_absent(self, raw):
        with _installed(
            sra_agent_mcp=_FakeDistribution("1.0.0", None),
            sra_agent_core=_FakeDistribution("1.0.0", raw),
        ):
            lines = version_report()
        assert lines[1] == "sra-agent-core 1.0.0 from file:///src/core"
        assert len(lines) == 2
