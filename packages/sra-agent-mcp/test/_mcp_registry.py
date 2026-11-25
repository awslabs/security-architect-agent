# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""One documented reach-in to FastMCP's private tool registry, shared by the test suite.

The tests read what the server actually registered: names, input schemas
(``Tool.parameters["properties"]``) and one output schema (``Tool.output_schema``). Only
FastMCP's internal ``Tool`` spells them that way -- the public ``await mcp.list_tools()`` is
async and returns ``types.Tool``, whose equivalents are ``inputSchema`` / ``outputSchema``.
So the private access is deliberate, named here once rather than at every call site, and
pinned to ``mcp>=1,<2`` (see pyproject.toml): renaming that dict is a one-line fix, renaming
those attributes is not -- they are read at the call sites.

Uncollected by pytest for want of a ``test_`` prefix; importable by siblings because ``test/``
is on ``sys.path`` under the default prepend import mode.
"""

from typing import Any, Dict


def registered_tools(mcp: Any) -> Dict[str, Any]:
    """Return ``{mcp_name: Tool}`` for every tool registered with the MCP server.

    Args:
        mcp: The FastMCP server instance (``sra_agent_mcp.server.mcp``).

    Returns:
        A shallow copy, so a caller cannot add or drop entries on the live registry.
    """
    return dict(mcp._tool_manager._tools)
