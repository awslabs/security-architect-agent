# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The prompt assertions that can only be made where the MCP registry is.

All of these moved here from sra-agent-core's test_prompts.py when the server moved: they read
``mcp.instructions`` and the registry via ``registered_tools``, which no longer exist in that
package, and the gating tables among them are keyed by ``sra_`` names, which are this package's
concern. Everything in test_prompts.py that asserts on the content of prompts/ stayed behind.

What they guard is delivery rather than content -- that the composed prompt is the one the server
actually hands the client, that the gating prose names the tools the schema actually gates, and
that no registered write reaches the client without a gating decision having been made about it.
"""

import re

from _mcp_registry import registered_tools
from conftest import flat

from sra_agent_core.prompts import (
    CUSTOM_CONTEXT_EXTENSION,
    FULL_SYSTEM_PROMPT,
    HUMAN_GATING,
    exempt_list,
    gate_list,
)
from sra_agent_mcp.config import CUSTOM_CONTEXT_TOOLS
from sra_agent_mcp.server import _TOOLS, mcp

# Read-only tool-name prefixes. A tool that only reads needs no gate; classifying by prefix keeps
# this from being a per-tool list to maintain. HEURISTIC limit: a mutating tool wearing a read
# verb (a hypothetical sra_get_and_delete_) would be miscounted read-only --
# test_no_write_tool_is_classified_read_only guards the known writes against exactly that.
_READ_ONLY_PREFIXES = (
    "sra_check_",
    "sra_get_",
    "sra_list_",
    "sra_describe_",
    "sra_load_",
    "sra_retrieve_",
)

# Tools that write but carry NO code gate, each mapped to the "do NOT need confirmation" bullet
# that documents why. All three write the assessment's own output: findings.json is what the
# customer asked for and merges idempotently (record_findings, and run_gap_analysis which writes
# findings as it finds them); the activity log is an append-only audit trail. An entry here is a
# reviewed decision -- test_exempt_write_is_documented_in_the_steering keeps it from being an
# oversight.
_EXEMPT_WRITE_TOOLS = {
    # mcp tool name -> phrase in the HUMAN_GATING exempt list that documents the exemption
    "sra_record_findings": "Recording assessment findings to .sra/findings.json",
    "sra_run_gap_analysis": "Recording assessment findings to .sra/findings.json",
    "sra_log_activity": "Appending to .sra/activity-log.jsonl",
}

# There used to be a fourth bucket here, for a write whose only gate was a "MUST ask ... these too"
# bullet: sra_ingest_custom_context, which sent customer documents to S3 while taking no
# customer_confirmed. It takes one now, so it is code-gated like the rest and the bucket has no
# members. Removed rather than kept empty, because a classification with nothing in it makes its own
# guard pass over an empty set -- the vacuity this file spends three tests guarding against
# elsewhere. If a prompt-only write is ever wanted again, the fail-closed invariant below is what
# will demand the decision: an unclassified tool fails the build, and adding the bucket back is one
# of the ways to answer it.


def _gated_tools():
    """The gated set, selected from the registry by the presence of customer_confirmed.

    Selecting on that parameter means this helper cannot assert it, so the hardcoded == 7 canary
    in test_every_gated_tool_is_named_in_the_gating_prompt is what stands in: seven is the number
    of tools registered by default whose schema carries it, and a gated tool losing it drops that
    to six.

    The count alone does not pin *which* seven, though. One tool losing the parameter while
    another gained it would keep the total at seven. sra-agent-core's GATED table closes that from
    the other side, asserting customer_confirmed per-tool on the signature FastMCP builds this
    schema from. The pair is the guard; neither half is sufficient alone.
    """
    return {
        mcp_name: tool
        for mcp_name, tool in registered_tools(mcp).items()
        if "customer_confirmed" in tool.parameters["properties"]
    }


def _read_only_tools() -> set:
    """MCP tool names classified read-only by verb prefix -- no gate required."""
    return {name for name in registered_tools(mcp) if name.startswith(_READ_ONLY_PREFIXES)}


class TestTheServerDeliversTheComposedPrompt:
    """The composed prompt is worth nothing if the server publishes something else."""

    def test_server_instructions_are_the_composed_prompt(self):
        """The MCP server must use FULL_SYSTEM_PROMPT as its instructions."""
        assert mcp.instructions == FULL_SYSTEM_PROMPT


class TestThePromptNamesRegisteredTools:
    """A tool the prompt names must be one the client actually lists, under that name.

    The prompt reaches the model beside the tool list the client received, so a name that is not
    on that list sends the model looking for a tool it cannot call. The Strands function name is
    the usual way that happens: record_findings is registered as sra_record_findings, and
    load_sra_context as sra_load_context, which is not a prefix of it.
    """

    def test_every_sra_name_in_the_prompt_is_a_registered_tool(self):
        """The opt-in upload tools are the exception, and the steering says they may be absent."""
        named = set(re.findall(r"\bsra_[a-z_]+\b", FULL_SYSTEM_PROMPT))
        unregistered = named - set(registered_tools(mcp)) - set(CUSTOM_CONTEXT_TOOLS)
        assert (
            not unregistered
        ), f"the prompt names tools the server does not register: {unregistered}"

    def test_the_prompt_says_the_opt_in_tools_may_be_absent(self):
        """Naming a tool the client may not list is safe only if the prompt says what to do then."""
        for name in CUSTOM_CONTEXT_TOOLS:
            assert name not in registered_tools(mcp)
        assert "do not offer uploads" in flat(CUSTOM_CONTEXT_EXTENSION)
        assert all(name in CUSTOM_CONTEXT_EXTENSION for name in CUSTOM_CONTEXT_TOOLS)

    def test_the_prompt_uses_no_function_name_in_place_of_a_registered_name(self):
        renamed = {fn.tool_name: name for fn, name in _TOOLS if fn.tool_name != name}
        assert renamed, "no renamed tools found, so this test would pass vacuously"
        bare = {
            function_name: registered
            for function_name, registered in renamed.items()
            if re.search(rf"(?<![a-z_]){function_name}(?![a-z_])", FULL_SYSTEM_PROMPT)
        }
        assert not bare, f"the prompt names these tools by function name, not by tool name: {bare}"


class TestTheGatingPromptAgreesWithTheSchema:
    """The prose must not contradict the gate the tools enforce, or one of the two is wrong."""

    def test_every_gated_tool_is_named_in_the_gating_prompt(self):
        """Derived from the registry, so an eighth gated tool cannot ship unmentioned.

        The count floor is the point: read from the schema, this loop passes over an empty set,
        so renaming the parameter, the one change that would break the gate everywhere at
        once, would turn the test green rather than red. Seven are registered by default: the six
        local writers and sra_record_findings, which is gated when it resolves a finding.
        sra_ingest_custom_context is the eighth, registered only when
        SRA_ENABLE_CUSTOM_CONTEXT_INGEST is on, and the gating prompt names it too. The count's own
        history is why it is here at all. It is what caught human_gating.txt still saying "Four
        tools" after the plan writer was added.
        """
        gated = _gated_tools()
        # Canary: bump this count when a gated tool is added or removed. Unlike the loops in
        # _gated_tools()'s callers, this floor is not "covered for free" -- it is hardcoded on
        # purpose so a change to the gated set is a deliberate edit here, not a silent pass.
        assert len(gated) == 7, sorted(gated)
        for mcp_name in [*gated, "sra_ingest_custom_context"]:
            assert mcp_name in HUMAN_GATING, mcp_name

    def test_customer_confirmed_is_boolean_in_every_gated_schema(self):
        """FastMCP builds the schema from the signature — boolean must survive that translation."""
        for mcp_name, tool in _gated_tools().items():
            prop = tool.parameters["properties"]["customer_confirmed"]
            assert prop["type"] == "boolean", mcp_name

    def test_each_gated_tool_is_named_in_the_gate_list(self):
        """Tightens the check above to the gate list: naming a gated tool only in the exempt
        section -- or deleting its gate line so only an exempt mention remains -- fails here,
        which an unscoped `name in HUMAN_GATING` would miss.
        """
        gate_list_text = gate_list()
        for name in sorted(_gated_tools()):
            assert name in gate_list_text, f"{name} is code-gated but is not named in the gate list"


class TestWriteGatingCoverage:
    """Reverse guard: every tool is classified, so no write reaches the client ungated.

    TestTheGatingPromptAgreesWithTheSchema proves the forward direction -- every code-gated tool
    (one taking customer_confirmed) is named in the steering. This class proves the complement,
    fail-closed: every registered tool is code-gated, an exempt write, or read-only, and anything
    left over fails the build. That forces a gating decision on every new write tool -- the same
    way an unclassified prompt file fails sra-agent-core's test_every_prompt_file_is_classified --
    and closes the fail-open gap a write-name-prefix heuristic would leave for a novel-verb write.

    Keyed on the MCP registry, the surface the client calls and where customer_confirmed lives.
    The registry holds only real tools, so unlike a scan of tools.__all__ this needs no ignore-set
    for non-tool exports (ErrorType, clear_client_cache are simply absent here).
    """

    def test_every_tool_is_gated_exempt_or_read_only(self):
        """Fail-closed invariant: a tool that is neither code-gated, an exempt write, nor
        read-only fails here. Adding a new write tool (a novel verb, or the KB upload) without a
        decision -- the fail-open gap the old write-prefix heuristic left -- now fails the build.
        """
        classified = set(_gated_tools()) | _read_only_tools() | set(_EXEMPT_WRITE_TOOLS)
        unclassified = set(registered_tools(mcp)) - classified
        assert not unclassified, (
            f"tools with no gating decision (gate with customer_confirmed, add to "
            f"_EXEMPT_WRITE_TOOLS with a reason, or -- if read-only -- name it with a read "
            f"prefix): {sorted(unclassified)}"
        )

    def test_no_write_tool_is_classified_read_only(self):
        """Anti-vacuity floor for the guard above: if a known write ever matched a read prefix,
        the read-only bucket would swallow it and the invariant would pass over an empty set.
        Keeps the read-only and write classifications disjoint.
        """
        writes = set(_gated_tools()) | set(_EXEMPT_WRITE_TOOLS)
        misread = writes & _read_only_tools()
        assert not misread, f"write tools matched a read-only prefix: {sorted(misread)}"

    def test_exempt_write_tools_are_registered(self):
        """Every exempt-write name is a real, registered tool -- catches a rename/removal."""
        missing = set(_EXEMPT_WRITE_TOOLS) - set(registered_tools(mcp))
        assert not missing, f"exempt-write allowlist names unknown tools: {sorted(missing)}"

    def test_exempt_write_is_documented_in_the_steering(self):
        """An exempt write must be documented in the 'do NOT need confirmation' list, so an
        undocumented ungated write -- indistinguishable from an oversight -- fails. Scoped to the
        exempt list so a phrase found only in the gate list would not satisfy it.
        """
        exempt_list_text = exempt_list()
        for name, phrase in sorted(_EXEMPT_WRITE_TOOLS.items()):
            assert phrase in exempt_list_text, (
                f"{name} is an ungated write but the exempt list does not document it "
                f"(missing {phrase!r})"
            )
