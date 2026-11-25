# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the sra-agent-core module."""

from conftest import discover_tools

import sra_agent_core
import sra_agent_core.tools as tools
from sra_agent_core.tools import NON_TOOL_EXPORTS, __all__


def test_sra_agent_core_importable():
    """Test sra_agent_core is importable."""
    assert sra_agent_core is not None


def test_tools_are_discoverable():
    """Discovery finds tools at all, so the completeness test below cannot pass vacuously.

    Every assertion in test_tools_module_exports_every_tool is driven by discover_tools().
    If walk_packages silently returned nothing — a renamed package, a moved __path__, a
    Strands change to the decorator's type — that test would pass while checking nothing.
    """
    assert len(discover_tools()) > 30


def test_tools_module_exports_every_tool():
    """Every @tool function in the package is exported from sra_agent_core.tools.

    Consumers import from the package, so a tool missing from __all__ is invisible to the
    agent even though its module compiles and its own unit tests pass. Deriving the expected
    set from the code means adding a tool needs no edit here, while forgetting to export one
    fails with the tool's name and defining module.
    """
    missing = {
        name: tool.__module__ for name, tool in discover_tools().items() if name not in set(__all__)
    }
    assert not missing, f"tools defined but not exported from sra_agent_core.tools: {missing}"


def test_all_exports_are_tools_or_known_helpers():
    """Nothing in __all__ is a stale name or an accidentally undecorated tool.

    The complement of the test above: it catches names left in __all__ after a tool was
    deleted, and tools that lost their @tool decorator (which would import fine but never
    reach the agent as a callable tool).
    """
    discovered = discover_tools()
    unaccounted = [
        name for name in __all__ if name not in discovered and name not in NON_TOOL_EXPORTS
    ]
    assert not unaccounted, (
        f"exported names that are neither @tool functions nor known helpers: {unaccounted}. "
        f"Add intentional non-tool exports to NON_TOOL_EXPORTS."
    )


def test_all_exports_are_importable():
    """Test every name in __all__ resolves on the module (catches typos the count misses)."""
    for name in __all__:
        assert getattr(tools, name) is not None


def test_no_duplicate_exports():
    """__all__ has no repeated names, which a hand-edited list can accumulate silently."""
    assert len(__all__) == len(set(__all__))
