# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Generate the tool reference (tools.md) and the README's tool summary from the live registry.

Two numbers in the README were hand-maintained: how many tools the server exposes and how many
of them are gated, the registry already knows both. So does every tool's description, which
is its docstring in sra-agent-core. This module reads them off the server the way a client does,
through ``FastMCP.list_tools()``, and renders two outputs from one pass:

* ``tools.md``, the full reference: each tool's group, whether it is gated, its parameters as the
  input schema publishes them, and its description verbatim.
* The block in ``README.md`` between the ``generated:tools-summary`` markers: the count, one row
  per group, and the gated set.

Both are committed, and ``test/test_tools_doc.py`` fails the build when either differs from what
this module renders, so the files cannot drift from the registry the way the counts did.

Run from the package root::

    python -m sra_agent_mcp._tools_doc            # rewrite tools.md and the README block
    python -m sra_agent_mcp._tools_doc --check    # exit 1 if either is stale
"""

import argparse
import asyncio
import inspect
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sra_agent_core.helpers.gating import CONDITIONALLY_GATED as CORE_CONDITIONALLY_GATED
from sra_agent_mcp.config import CUSTOM_CONTEXT_INGEST_ENV

# Group label, then the module prefixes whose tools belong to it, in the order the README lists
# them. Keyed on the module a tool is defined in because that is the one grouping the code already
# has; the section comments in ``_TOOLS`` are for a human reading server.py and nothing can read
# them. A tool from a module no row names fails generation rather than landing in a catch-all, so
# adding a service means deciding where it is listed.
_GROUPS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    (
        "Knowledge Base",
        (
            "sra_agent_core.tools.retrieve_knowledge",
            "sra_agent_core.tools.list_ingested_context",
            "sra_agent_core.tools.list_custom_context_files",
            "sra_agent_core.tools.ingest_custom_context",
        ),
    ),
    (
        "Session context",
        (
            "sra_agent_core.tools.load_sra_context",
            "sra_agent_core.tools.save_sra_context",
            "sra_agent_core.tools.reset_sra_state",
            "sra_agent_core.tools.log_activity",
        ),
    ),
    ("Plan", ("sra_agent_core.tools.plan",)),
    ("Export", ("sra_agent_core.tools.export",)),
    ("Findings", ("sra_agent_core.tools.findings",)),
    ("AWS Config", ("sra_agent_core.tools.config_service",)),
    ("AWS Organizations", ("sra_agent_core.tools.organizations",)),
    ("Amazon GuardDuty", ("sra_agent_core.tools.guardduty",)),
    ("AWS CloudTrail", ("sra_agent_core.tools.cloudtrail",)),
    ("AWS Security Hub", ("sra_agent_core.tools.securityhub",)),
    ("Assessment", ("sra_agent_mcp.server",)),
)

# The parameter whose presence in a tool's input schema is what gates it. The same test the
# prompt-delivery suite uses to select the gated set, so the two cannot disagree about which
# tools those are.
GATE_PARAMETER = "customer_confirmed"

# sra-agent-core's CONDITIONALLY_GATED keyed by the registered name, sra_ followed by the Core
# tool's name. test_tools_doc checks each against the server's registry.
CONDITIONALLY_GATED = {f"sra_{name}": part for name, part in CORE_CONDITIONALLY_GATED.items()}

SUMMARY_START = "<!-- generated:tools-summary -->"
SUMMARY_END = "<!-- /generated:tools-summary -->"

_REGENERATE = "python -m sra_agent_mcp._tools_doc"


@dataclass(frozen=True)
class Parameter:
    """One input-schema property, reduced to what the reference table shows."""

    name: str
    type: str
    required: bool
    default: str


@dataclass(frozen=True)
class ToolEntry:
    """One registered tool, as a client sees it."""

    name: str
    group: str
    gated: bool
    description: str
    parameters: Tuple[Parameter, ...]


def group_for(module: str) -> str:
    """Return the group a tool defined in ``module`` is listed under.

    Args:
        module: The ``__module__`` of the tool's function.

    Returns:
        The group label.

    Raises:
        LookupError: When no group names the module. Deliberately not a fallback group: a new tool
            module has to be placed in the README on purpose.
    """
    for label, prefixes in _GROUPS:
        if any(module == prefix or module.startswith(prefix + ".") for prefix in prefixes):
            return label
    raise LookupError(f"no README group for tools defined in {module}; add it to _GROUPS")


def schema_type(schema: Dict[str, Any]) -> str:
    """Render a JSON-schema property's type the way the reference table shows it.

    Args:
        schema: One property from a tool's input schema.

    Returns:
        A short type name: ``string``, ``array of string``, ``string or null``, and so on.
    """
    if "anyOf" in schema:
        return " or ".join(schema_type(option) for option in schema["anyOf"])
    kind = schema.get("type")
    if kind == "array":
        return f"array of {schema_type(schema.get('items', {}))}"
    return str(kind) if kind else "any"


def _parameters(input_schema: Dict[str, Any]) -> Tuple[Parameter, ...]:
    """Reduce an input schema to the rows of the parameter table, in declaration order."""
    required = set(input_schema.get("required", []))
    return tuple(
        Parameter(
            name=name,
            type=schema_type(prop),
            required=name in required,
            default=json.dumps(prop["default"]) if "default" in prop else "",
        )
        for name, prop in input_schema.get("properties", {}).items()
    )


def collect_tools() -> List[ToolEntry]:
    """Read every registered tool off the server, in the README's group order.

    Through ``list_tools()`` rather than ``_TOOLS``: the registry is what a client is offered, and
    ``sra_run_gap_analysis`` is registered with ``@mcp.tool()`` directly, so ``_TOOLS`` alone
    undercounts by one.

    Returns:
        One entry per tool, grouped in ``_GROUPS`` order and in registration order within a group.

    Raises:
        LookupError: When a tool's module has no group, or a registered name has no module-level
            attribute on the server to read its module from.
    """
    # Imported here so importing this module stays cheap: server builds the whole registry, which
    # imports every tool in sra-agent-core.
    from sra_agent_mcp import server

    order = {label: index for index, (label, _) in enumerate(_GROUPS)}
    entries = []
    for tool in asyncio.run(server.mcp.list_tools()):
        registered = getattr(server, tool.name, None)
        if registered is None:
            raise LookupError(f"{tool.name} is registered but is not an attribute of the server")
        schema = tool.inputSchema
        entries.append(
            ToolEntry(
                name=tool.name,
                group=group_for(registered.__module__),
                gated=GATE_PARAMETER in schema.get("properties", {}),
                description=inspect.cleandoc(tool.description or ""),
                parameters=_parameters(schema),
            )
        )
    # sorted() is stable, so registration order survives within each group.
    return sorted(entries, key=lambda entry: order[entry.group])


def _groups_in_order(entries: Sequence[ToolEntry]) -> List[Tuple[str, List[ToolEntry]]]:
    """The entries bucketed by group, keeping only groups that have a tool."""
    buckets: Dict[str, List[ToolEntry]] = {}
    for entry in entries:
        buckets.setdefault(entry.group, []).append(entry)
    return [(label, buckets[label]) for label, _ in _GROUPS if label in buckets]


def _counts_sentence(entries: Sequence[ToolEntry]) -> str:
    """The count line both outputs open with."""
    gated = sum(1 for entry in entries if entry.gated)
    conditional = [entry for entry in entries if entry.name in CONDITIONALLY_GATED]
    head = f"{len(entries)} tools, all prefixed `sra_`. Of these, "
    if not conditional:
        return (
            head
            + f"{gated} are gated on a `{GATE_PARAMETER}` parameter and refuse to act without it."
        )
    names = ", ".join(f"`{entry.name}`" for entry in conditional)
    parts = ", ".join(CONDITIONALLY_GATED[entry.name] for entry in conditional)
    return (
        head + f"{gated} take a `{GATE_PARAMETER}` parameter. {gated - len(conditional)} of them "
        f"refuse to act without it, and {names} needs it only for {parts}."
    )


def render_summary(entries: Sequence[ToolEntry]) -> str:
    """Render the README block that sits between the summary markers, markers excluded.

    Args:
        entries: The tools, as ``collect_tools`` returns them.

    Returns:
        The block's text, ending in a newline.
    """
    lines = [
        _counts_sentence(entries),
        "Every tool's parameters and full description are in [tools.md](tools.md).",
        "",
        "| Group | Tools |",
        "|---|---|",
    ]
    for label, members in _groups_in_order(entries):
        lines.append(f"| {label} | {', '.join(f'`{entry.name}`' for entry in members)} |")
    gated = [
        f"`{entry.name}`"
        for entry in entries
        if entry.gated and entry.name not in CONDITIONALLY_GATED
    ]
    gated += [
        f"and `{entry.name}` for {CONDITIONALLY_GATED[entry.name]}"
        for entry in entries
        if entry.name in CONDITIONALLY_GATED
    ]
    lines += ["", f"Gated: {', '.join(gated)}."]
    return "\n".join(lines) + "\n"


def _fence(text: str) -> str:
    """A code fence longer than any backtick run in ``text``, so a description cannot close it."""
    longest = run = 0
    for char in text:
        run = run + 1 if char == "`" else 0
        longest = max(longest, run)
    return "`" * max(3, longest + 1)


def _optional_tools_sentence() -> str:
    """Name the opt-in tools, which the default install does not register, with their setting."""
    from sra_agent_mcp import server

    by_setting: Dict[str, List[str]] = {}
    for _fn, name, setting in server._OPTIONAL_TOOLS:
        by_setting.setdefault(setting, []).append(f"`{name}`")
    return " ".join(
        f"{' and '.join(names)} are registered only when `{setting}` is on, so they are not "
        'listed here. public/README.md says how to turn them on, under "Uploading your own '
        'documents".'
        for setting, names in by_setting.items()
    )


def render_tools_md(entries: Sequence[ToolEntry]) -> str:
    """Render tools.md.

    Descriptions go in as fenced text rather than as markdown: they are docstrings, whose indented
    Args blocks would render as code and whose underscores as emphasis, and the point of this file
    is to show exactly what the client is handed.

    Args:
        entries: The tools, as ``collect_tools`` returns them.

    Returns:
        The file's text, ending in a newline.
    """
    lines = [
        f"<!-- Generated by `{_REGENERATE}` from the server's tool registry. Do not edit by hand:",
        "     test/test_tools_doc.py fails the build when this file is stale. -->",
        "",
        "# Tool reference",
        "",
        _counts_sentence(entries),
        "Each description below is what an MCP client receives for the tool, with the docstring's",
        "indentation removed.",
        "",
        _optional_tools_sentence(),
    ]
    for label, members in _groups_in_order(entries):
        lines += ["", f"## {label}"]
        for entry in members:
            lines += ["", f"### `{entry.name}`", ""]
            if entry.name in CONDITIONALLY_GATED:
                lines += [
                    f"**Partly gated:** {CONDITIONALLY_GATED[entry.name]} refuses to act unless "
                    f"`{GATE_PARAMETER}` is `true`. Any other call does not need it.",
                    "",
                ]
            elif entry.gated:
                lines += [f"**Gated:** refuses to act unless `{GATE_PARAMETER}` is `true`.", ""]
            if entry.parameters:
                lines += ["| Parameter | Type | Required | Default |", "|---|---|---|---|"]
                for param in entry.parameters:
                    default = f"`{param.default}`" if param.default else ""
                    required = "yes" if param.required else "no"
                    lines.append(f"| `{param.name}` | {param.type} | {required} | {default} |")
            else:
                lines.append("No parameters.")
            fence = _fence(entry.description)
            lines += ["", f"{fence}text", entry.description, fence]
    return "\n".join(lines) + "\n"


def splice_summary(readme: str, summary: str) -> str:
    """Replace the README's generated block with ``summary``.

    Args:
        readme: The README's current text.
        summary: The block from ``render_summary``.

    Returns:
        The README with the block between the markers replaced.

    Raises:
        ValueError: When the markers are missing, repeated, or out of order. Refused rather than
            appended, because a README that lost its markers would otherwise gain a second summary
            beside a stale first one.
    """
    if readme.count(SUMMARY_START) != 1 or readme.count(SUMMARY_END) != 1:
        raise ValueError(f"README must contain exactly one {SUMMARY_START} and one {SUMMARY_END}")
    head, rest = readme.split(SUMMARY_START)
    if SUMMARY_END not in rest:
        raise ValueError(f"{SUMMARY_END} comes before {SUMMARY_START} in the README")
    _, tail = rest.split(SUMMARY_END)
    return f"{head}{SUMMARY_START}\n{summary}{SUMMARY_END}{tail}"


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Rewrite, or check, tools.md and the README summary under a package root.

    Args:
        argv: Command-line arguments; ``sys.argv[1:]`` when None.

    Returns:
        0 when the files were written or are current; 1 when ``--check`` found them stale.
    """
    parser = argparse.ArgumentParser(
        prog=_REGENERATE, description="Regenerate tools.md and the README tool summary."
    )
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="package root")
    parser.add_argument("--check", action="store_true", help="exit 1 instead of rewriting")
    args = parser.parse_args(argv)

    # The generated files describe the default install, so the opt-in setting in the caller's
    # shell must not add its tools. Cleared while collect_tools imports the server, which builds
    # the registry at import, and restored after.
    saved = os.environ.pop(CUSTOM_CONTEXT_INGEST_ENV, None)
    try:
        entries = collect_tools()
    finally:
        if saved is not None:
            os.environ[CUSTOM_CONTEXT_INGEST_ENV] = saved
    readme_path = args.root / "README.md"
    tools_path = args.root / "tools.md"
    readme = readme_path.read_text(encoding="utf-8")
    wanted = {
        tools_path: render_tools_md(entries),
        readme_path: splice_summary(readme, render_summary(entries)),
    }
    current = {path: path.read_text(encoding="utf-8") if path.exists() else "" for path in wanted}
    stale = [path for path, text in wanted.items() if current[path] != text]

    if args.check:
        for path in stale:
            print(f"{path} is stale; regenerate with: {_REGENERATE}", file=sys.stderr)
        return 1 if stale else 0
    for path in stale:
        path.write_text(wanted[path], encoding="utf-8")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
