# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What this server reports about its own version: to MCP clients, and to ``--version``.

A git install pins nothing a customer can read back: there is no index version to quote, and
``uvx`` resolves a ref into its cache without leaving a manifest behind. So the only reliable way
to tie a bug report to a tree is the ``direct_url.json`` each installed distribution carries
(PEP 610), which records the URL, the requested ref, and the commit it resolved to.
``version_report`` reads it for both distributions, and flags them coming from different commits
or declaring different versions -- the mismatch the pinned sibling ref exists to prevent, made
visible instead of silent if it happens anyway.
"""

import json
from importlib.metadata import PackageNotFoundError, distribution
from typing import List, Optional, Tuple

DIST_NAME = "sra-agent-mcp"
SIBLING_DIST = "sra-agent-core"

# Reported when the distribution metadata is absent, e.g. running from a source tree on
# PYTHONPATH. Deliberately not the mcp SDK's version, which is not this server's.
UNKNOWN = "unknown"


def server_version() -> str:
    """This distribution's version, for the MCP initialize handshake's serverInfo."""
    try:
        return distribution(DIST_NAME).version
    except PackageNotFoundError:
        return UNKNOWN


def _describe(dist_name: str) -> Tuple[str, Optional[str], Optional[str]]:
    """One distribution's report line, its version, and the commit it was built from (if any)."""
    try:
        dist = distribution(dist_name)
    except PackageNotFoundError:
        return f"{dist_name} (not installed)", None, None
    line = f"{dist_name} {dist.version}"
    raw = dist.read_text("direct_url.json")
    if not raw:
        # An internal build or an index install: nothing more to say about where it came from.
        return line, dist.version, None
    try:
        direct_url = json.loads(raw)
    except json.JSONDecodeError:
        direct_url = None
    # Malformed JSON and a non-object top level say equally little about where this came from.
    if not isinstance(direct_url, dict):
        return f"{line} (unreadable direct_url.json)", dist.version, None
    url = direct_url.get("url", "?")
    subdirectory = direct_url.get("subdirectory")
    where = f"#subdirectory={subdirectory}" if subdirectory else ""
    # A vcs_info or dir_info of the wrong shape is treated as absent: the URL is still worth
    # reporting, and --version must never end in a traceback.
    vcs = direct_url.get("vcs_info")
    if isinstance(vcs, dict):
        commit = vcs.get("commit_id")
        ref = vcs.get("requested_revision")
        at = f"@{ref}" if ref else ""
        return f"{line} from {url}{at}{where} (commit {commit})", dist.version, commit
    dir_info = direct_url.get("dir_info")
    if isinstance(dir_info, dict) and dir_info.get("editable"):
        return f"{line} from {url} (editable)", dist.version, None
    return f"{line} from {url}{where}", dist.version, None


def version_report() -> List[str]:
    """Lines for ``sra-agent-mcp --version``: both distributions, then any mismatch warnings."""
    mcp_line, mcp_version, mcp_commit = _describe(DIST_NAME)
    core_line, core_version, core_commit = _describe(SIBLING_DIST)
    lines = [mcp_line, core_line]
    if mcp_version and core_version and mcp_version != core_version:
        lines.append(
            f"WARNING: {DIST_NAME} {mcp_version} and {SIBLING_DIST} {core_version} declare "
            f"different versions; they are released together and should match"
        )
    if mcp_commit and core_commit and mcp_commit != core_commit:
        lines.append(
            f"WARNING: {DIST_NAME} and {SIBLING_DIST} were built from different commits "
            f"({mcp_commit[:12]} vs {core_commit[:12]}); reinstall both from one release tag"
        )
    return lines
