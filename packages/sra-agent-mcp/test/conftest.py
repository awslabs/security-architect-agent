# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures for the sra-agent-mcp test suite.

Deliberately small. sra-agent-core's conftest carries a large set of boto3 mock builders and
autouse fixtures (client-cache clearing, a default AWS_REGION, sleep suppression) because its
tests reach real AWS call paths. Nothing here does: this package's tests exercise MCP
registration, JSON serialization, the parameter schemas, and the startup config, and the tools
they do invoke write files rather than call AWS.

Copying those autouse fixtures across would be actively harmful -- an autouse
``monkeypatch.setenv("AWS_REGION", ...)`` would fight test_config.py, whose whole subject is
what happens when that variable is unset or malformed.
"""

import os
import signal
from pathlib import Path

import pytest

# The suite tests the default install. The registry is built when the server is imported, so the
# opt-in setting is cleared from the caller's shell first, or it would add the upload tools.
os.environ.pop("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", None)

from sra_agent_core.helpers import Approval, clear_session_directory  # noqa: E402
from sra_agent_mcp import server, session_directory  # noqa: E402

_PACKAGE_ROOT = Path(__file__).resolve().parents[1]
README_LOCATIONS = (_PACKAGE_ROOT / "public" / "README.md", _PACKAGE_ROOT.parents[1] / "README.md")


def published_readme() -> str:
    """The text of the README published at the repository root, from whichever location has it."""
    path = next((p for p in README_LOCATIONS if p.is_file()), None)
    assert path, f"no README.md at any of {[str(p) for p in README_LOCATIONS]}"
    return path.read_text(encoding="utf-8")


def flat(text: str) -> str:
    """``text`` with backticks and asterisks removed and each run of whitespace made one space."""
    return " ".join(text.replace("`", "").replace("*", "").split())


@pytest.fixture(autouse=True)
def _restore_sigterm_handler():
    """Undo the SIGTERM handler that every test invoking the real main() installs.

    main() calls signal.signal(signal.SIGTERM, _handle_sigterm) as its first action, before it
    resolves the config -- so even the exit-2 path installs it. A signal handler is
    process-global, so without this the first such test leaves the pytest process itself raising
    SystemExit(143) on SIGTERM for the rest of the run.

    Here rather than in one test module because two of them call main(): test_server.py's
    TestMainEntryPoint and test_config.py's TestConfigIsHonouredByMain.
    """
    original = signal.getsignal(signal.SIGTERM)
    yield
    # getsignal returns None when the incoming handler was not installed from Python, and
    # signal.signal rejects None -- which in an autouse teardown would fail every test here.
    if original is not None:
        signal.signal(signal.SIGTERM, original)


@pytest.fixture(autouse=True)
def _no_plugin_session(monkeypatch):
    """Run every test outside a plugin root, with no session directory set."""
    monkeypatch.delenv(session_directory.PLUGIN_ROOT_VARIABLE, raising=False)
    session_directory.stop()
    clear_session_directory()
    yield
    session_directory.stop()
    clear_session_directory()


@pytest.fixture(autouse=True)
def _a_person_approves(request, monkeypatch):
    """Stand in for the person a gated write's elicitation prompt reaches, approving each one.

    A test calling a tool through mcp.call_tool has no client session to elicit from, so without
    this every confirmed write would be refused as having no one to ask. Tests of the approver
    itself request the ``real_approver`` fixture, which leaves it in place.
    """
    if "real_approver" not in request.fixturenames:
        monkeypatch.setattr(
            server._ElicitingApprover, "__call__", lambda self, approval: Approval.APPROVED
        )


@pytest.fixture
def real_approver():
    """Opt a test out of _a_person_approves, so the server's own approver answers."""


@pytest.fixture
def sra_dir(tmp_path):
    """Create a .sra directory in a temp path for the context and export tests.

    Same fixture as sra-agent-core's, and it has to be duplicated rather than imported: a
    package's conftest is not importable from another package's test tree.
    """
    d = tmp_path / ".sra"
    d.mkdir()
    return d
