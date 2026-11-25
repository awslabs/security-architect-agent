# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_mcp._tools_doc, the generated tool reference and README summary.

The drift tests are the point. The README's tool count was hand-maintained and went stale more
than once (47 documented against 53 registered at one stage), and the gated count sat in prose
nothing checked. Both files are now rendered from the registry and committed, and these tests
fail the build the moment either stops matching what the server actually registers. The failure
message says how to regenerate, because the fix is always the same command rather than an edit.
"""

import os
import re
from pathlib import Path

import pytest

from sra_agent_core.helpers.gating import CONDITIONALLY_GATED as CORE_CONDITIONALLY_GATED
from sra_agent_mcp import _tools_doc
from sra_agent_mcp._tools_doc import (
    CONDITIONALLY_GATED,
    SUMMARY_END,
    SUMMARY_START,
    collect_tools,
    group_for,
    main,
    render_summary,
    render_tools_md,
    schema_type,
    splice_summary,
)
from sra_agent_mcp.server import _OPTIONAL_TOOLS, _TOOLS

PACKAGE_ROOT = Path(__file__).parents[1]
REGENERATE = "python -m sra_agent_mcp._tools_doc (from the package root)"
# The sibling package's checkout, found by what it holds rather than by name, because the internal
# workspace and a public clone name its directory differently.
CORE_READMES = sorted(
    d / "README.md"
    for d in PACKAGE_ROOT.parent.iterdir()
    if (d / "src" / "sra_agent_core").is_dir()
)

# Import names, which share the prefix but are not tools.
_IMPORT_NAMES = {"sra_agent_core", "sra_agent_mcp"}


@pytest.fixture(scope="module")
def entries():
    """The registry, read once for the module: building it imports every tool in sra-agent-core."""
    return collect_tools()


class TestTheCommittedFilesMatchTheRegistry:
    def test_tools_md_is_current(self, entries):
        committed = (PACKAGE_ROOT / "tools.md").read_text(encoding="utf-8")
        assert committed == render_tools_md(entries), f"tools.md is stale; run: {REGENERATE}"

    def test_the_readme_summary_is_current(self, entries):
        readme = (PACKAGE_ROOT / "README.md").read_text(encoding="utf-8")
        assert readme == splice_summary(
            readme, render_summary(entries)
        ), f"the README tool summary is stale; run: {REGENERATE}"


class TestCoresReadmeNamesRegisteredTools:
    def test_every_sra_name_in_cores_readme_is_a_registered_tool(self, entries):
        # Core's README names tools as this server exposes them, but Core cannot import _TOOLS,
        # so its own test maps function names through a copy of the renames. A rename here that
        # the copy lacks leaves the README naming a tool this server does not register.
        found = [path for path in CORE_READMES if path.is_file()]
        if not found:
            pytest.skip("sra-agent-core is not checked out beside this package")
        text = found[0].read_text(encoding="utf-8")
        named = set(re.findall(r"\bsra_[a-z_]+\b", text)) - _IMPORT_NAMES
        assert named, "no sra_ names found in Core's README, so this test would pass vacuously"
        # The opt-in tools are named in the README on purpose: a customer has to be told the tool
        # exists and which setting turns it on. They are not in the default registry.
        optional = {name for _fn, name, _setting in _OPTIONAL_TOOLS}
        unregistered = named - {entry.name for entry in entries} - optional
        assert not unregistered, f"Core's README names unregistered tools: {sorted(unregistered)}"


class TestWhatTheRegistryReadingCovers:
    def test_tools_md_names_each_opt_in_tool_and_its_setting(self, entries):
        intro = render_tools_md(entries).split("\n## ")[0]
        assert (
            "`sra_ingest_custom_context` and `sra_list_ingested_context` are registered only when "
            "`SRA_ENABLE_CUSTOM_CONTEXT_INGEST` is on, so they are not listed here."
        ) in intro
        assert '"Uploading your own documents"' in intro
        public = (PACKAGE_ROOT / "public" / "README.md").read_text(encoding="utf-8")
        assert "#### Uploading your own documents" in public

    def test_every_registered_tool_is_listed_once(self, entries):
        # Read through list_tools(), so sra_run_gap_analysis, registered with @mcp.tool()
        # directly rather than through _TOOLS, is counted like any other exposed tool.
        names = [entry.name for entry in entries]
        assert len(names) == len(set(names))
        assert "sra_run_gap_analysis" in names

    def test_the_gated_set_is_the_customer_confirmed_set(self, entries):
        # Pinned by name, so a tool gaining or losing the parameter moves this and
        # test_prompt_delivery.py's canary together. sra_ingest_custom_context is absent because
        # it is opt-in and not registered by default: it still carries customer_confirmed, and
        # test_prompt_delivery.py asserts it stays unregistered.
        gated = {entry.name for entry in entries if entry.gated}
        assert gated == {
            "sra_save_context",
            "sra_reset_state",
            "sra_save_user_stories",
            "sra_export_architecture_diagram",
            "sra_export_user_stories",
            "sra_export_findings",
            # Gated when a call would resolve an open finding.
            "sra_record_findings",
        }


class TestAToolGatedForPartOfWhatItDoes:
    def test_each_name_is_the_one_the_server_registers_for_the_core_tool(self):
        registered = {tool.tool_name: name for tool, name in _TOOLS}
        assert CONDITIONALLY_GATED == {
            registered[name]: part for name, part in CORE_CONDITIONALLY_GATED.items()
        }

    def test_the_summary_names_it_once_in_the_gated_sentence(self, entries):
        gated = render_summary(entries).split("Gated: ")[1].split("\n")[0]
        assert gated.endswith(
            ", and `sra_record_findings` for a call that would mark an open finding resolved."
        )
        assert gated.count("sra_record_findings") == 1

    def test_the_only_one_is_record_findings_and_the_gate_is_in_its_description(self, entries):
        assert set(CONDITIONALLY_GATED) == {"sra_record_findings"}
        description = next(e for e in entries if e.name == "sra_record_findings").description
        assert "open finding resolved does need it" in description

    def test_tools_md_says_it_is_partly_gated_and_not_that_it_always_refuses(self, entries):
        text = render_tools_md(entries)
        section = text.split("### `sra_record_findings`")[1].split("\n### ")[0]
        assert "**Partly gated:**" in section
        assert "Any other call does not need it." in section
        assert "**Gated:**" not in section
        always = [e for e in entries if e.gated and e.name not in CONDITIONALLY_GATED]
        assert text.count("**Gated:** refuses to act unless") == len(always)

    def test_the_counts_say_how_many_always_refuse(self, entries):
        sentence = render_tools_md(entries).split("\n")[5]
        gated = sum(1 for e in entries if e.gated)
        assert f"{gated} take a `customer_confirmed` parameter" in sentence
        assert f"{gated - 1} of them refuse to act without it" in sentence
        assert "`sra_record_findings` needs it only for" in sentence

    def test_the_readme_gated_line_does_not_list_it_with_the_always_gated(self, entries):
        line = next(
            line for line in render_summary(entries).splitlines() if line.startswith("Gated: ")
        )
        assert ", `sra_record_findings`," not in line
        assert line.endswith(
            ", and `sra_record_findings` for " + CONDITIONALLY_GATED["sra_record_findings"] + "."
        )


class TestGrouping:
    def test_a_submodule_is_grouped_with_its_package(self):
        assert group_for("sra_agent_core.tools.guardduty._checks") == "Amazon GuardDuty"

    def test_a_prefix_does_not_match_a_sibling_whose_name_merely_starts_with_it(self):
        # sra_agent_core.tools.plan must not claim a hypothetical sra_agent_core.tools.planner.
        with pytest.raises(LookupError):
            group_for("sra_agent_core.tools.planner")

    def test_a_tool_from_an_unlisted_module_fails_generation_rather_than_landing_anywhere(self):
        with pytest.raises(LookupError, match="add it to _GROUPS"):
            group_for("sra_agent_core.tools.inspector")


class TestSchemaTypes:
    @pytest.mark.parametrize(
        ("schema", "rendered"),
        [
            ({"type": "string"}, "string"),
            ({"type": "array", "items": {"type": "string"}}, "array of string"),
            ({"anyOf": [{"type": "number"}, {"type": "null"}]}, "number or null"),
            (
                {"anyOf": [{"type": "array", "items": {"type": "object"}}, {"type": "null"}]},
                "array of object or null",
            ),
            ({}, "any"),
        ],
    )
    def test_renders(self, schema, rendered):
        assert schema_type(schema) == rendered


class TestSplicing:
    def test_replaces_only_what_is_between_the_markers(self):
        readme = f"before\n{SUMMARY_START}\nold\n{SUMMARY_END}\nafter\n"
        assert (
            splice_summary(readme, "new\n")
            == f"before\n{SUMMARY_START}\nnew\n{SUMMARY_END}\nafter\n"
        )

    @pytest.mark.parametrize(
        "readme",
        [
            "no markers at all\n",
            f"{SUMMARY_START}\nonly a start\n",
            f"{SUMMARY_START}\n{SUMMARY_END}\n{SUMMARY_START}\n{SUMMARY_END}\n",
            f"{SUMMARY_END}\nbackwards\n{SUMMARY_START}\n",
        ],
    )
    def test_refuses_a_readme_whose_markers_are_not_one_ordered_pair(self, readme):
        # Refused rather than appended: a README that lost a marker would otherwise gain a second
        # summary beside a stale first one, and the drift test would pass on the new one.
        with pytest.raises(ValueError):
            splice_summary(readme, "new\n")


class TestTheDescriptionFence:
    def test_a_description_containing_a_fence_cannot_close_it(self):
        assert _tools_doc._fence("uses ``` inside") == "````"

    def test_the_default_fence_is_three_backticks(self):
        assert _tools_doc._fence("plain `code` only") == "```"


class TestTheCommandLine:
    """What the publish step runs: --check must fail on stale files and pass on current ones."""

    @pytest.fixture
    def root(self, tmp_path):
        (tmp_path / "README.md").write_text(
            f"# x\n\n{SUMMARY_START}\nstale\n{SUMMARY_END}\n", encoding="utf-8"
        )
        return tmp_path

    def test_check_reports_stale_files_and_writes_nothing(self, root, capsys):
        assert main(["--root", str(root), "--check"]) == 1
        assert not (root / "tools.md").exists()
        assert "stale" in capsys.readouterr().err

    def test_writing_makes_a_following_check_pass(self, root):
        assert main(["--root", str(root)]) == 0
        assert (root / "tools.md").exists()
        assert "stale" not in (root / "README.md").read_text(encoding="utf-8")
        assert main(["--root", str(root), "--check"]) == 0

    def test_the_callers_environment_is_left_as_it_was(self, root, monkeypatch):
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", "0")

        main(["--root", str(root), "--check"])

        assert os.environ["SRA_ENABLE_CUSTOM_CONTEXT_INGEST"] == "0"

    def test_the_opt_in_in_the_callers_shell_does_not_change_the_generated_files(self):
        """Run in a fresh interpreter, so the server is first imported by main with the opt-in set.

        The files describe the default install, so the upload tools the opt-in registers must not
        appear in them, and a current checkout must still pass --check.
        """
        import os
        import subprocess
        import sys

        root = Path(__file__).resolve().parents[1]
        env = {
            **os.environ,
            "SRA_ENABLE_CUSTOM_CONTEXT_INGEST": "1",
            "PYTHONPATH": os.pathsep.join(path for path in sys.path if path),
        }

        completed = subprocess.run(
            [sys.executable, "-m", "sra_agent_mcp._tools_doc", "--root", str(root), "--check"],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

        assert completed.returncode == 0, completed.stderr[-2000:]
