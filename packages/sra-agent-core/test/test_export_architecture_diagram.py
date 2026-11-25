# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the export_architecture_diagram tool."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import pytest
from conftest import confirmed, unwritable

from sra_agent_core.helpers import EXPORT_DISCLAIMER
from sra_agent_core.tools.export import _diagrams
from sra_agent_core.tools.export._diagrams import (
    _CURRENT_STATE_LABEL,
    _MAX_DIAGRAM_CHARS,
    _OU_STRUCTURE_LABEL,
    _TARGET_STATE_LABEL,
    _strip_fence,
    _unstyled_gap_labels,
    export_architecture_diagram,
)
from sra_agent_core.tools.export._legends import (
    CURRENT_STATE_LEGEND,
    OU_STRUCTURE_LEGEND,
    TARGET_STATE_LEGEND,
)

# These tests are about the exported document -- its sections, legends and skip rule -- rather
# than about the confirmation gate, so the approval is stated once here instead of on 36 call
# sites. The gate itself lives in test_steering_independence.py and test_gating.py.
export_confirmed = confirmed(export_architecture_diagram)


def _call_untyped(fn: Callable[..., Any], **kwargs: Any) -> Any:
    """Call a tool the way an untyped framework does, bypassing static argument checking.

    Strands builds tool calls from a JSON schema at runtime and can pass None for a
    parameter annotated ``str``. Routing such a call through here keeps the tool's honest
    annotations intact and confines the untypedness to one documented helper, instead of
    scattering ``# type: ignore[arg-type]`` over arguments that are genuinely mistyped —
    which would also suppress a real signature mismatch if the tool's parameters changed.
    """
    return fn(**kwargs)


# Kept mutually non-overlapping as strings: several tests assert one diagram's markup
# is absent from the file, which a shared prefix would silently satisfy.
OU_MARKUP = "graph TD\n  Root[Root] --> Security[Security OU]"
CURRENT_MARKUP = "graph LR\n  GuardDuty_off -.-> SecurityHub_off"
TARGET_MARKUP = "graph LR\n  GuardDuty_on ==> SecurityHub_on"
# One backslash, spelled once so the markup that uses it reads as Mermaid rather than as escapes.
_BS = "\\"
# The reason each refusal names, as the export's message words it.
_INIT = "an init directive (%%{...}%%)"
_FRONT_MATTER = "a front-matter config block"
_SHAPE = "shape data (@{...})"
_BACKSLASH = "a backslash"
_KEYWORD = "the word click, link or callback outside a quoted label"
_TAG = "an HTML tag other than <br>"
_LINK = "a link"
_WEB_ADDRESS = "a web address"

# The filename tools/export/_diagrams.py builds: sra-architecture-<date>T<time>.md.
FILENAME_PATTERN = re.compile(r"\Asra-architecture-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.md\Z")


@pytest.fixture
def findings_file(sra_dir):
    """Write a findings.json with one finding, so an assessment is considered done."""
    path = sra_dir / "findings.json"
    path.write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "findings": [{"id": "F-1", "severity": "HIGH", "title": "GuardDuty disabled"}],
            }
        )
    )
    return path


def read_export(result, tmp_path):
    """Assert a successful export and return its file content.

    Args:
        result: The ToolResponse returned by export_architecture_diagram.
        tmp_path: The pytest temp dir the export was written into.

    Returns:
        The exported markdown file's text content.
    """
    assert result["status"] == "success", result
    path = Path(result["data"]["file_path"])
    assert path.is_file()
    assert path.parent == tmp_path.resolve()
    return path.read_text(encoding="utf-8")


class TestExportSections:
    """Tests for which sections land in the exported file."""

    def test_exports_all_three_diagrams(self, tmp_path, findings_file):
        result = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert result["data"]["sections_written"] == [
            _OU_STRUCTURE_LABEL,
            _CURRENT_STATE_LABEL,
            _TARGET_STATE_LABEL,
        ]
        assert result["data"]["current_state_skipped"] is False
        assert result["data"]["skip_reason"] is None
        for label in (_OU_STRUCTURE_LABEL, _CURRENT_STATE_LABEL, _TARGET_STATE_LABEL):
            assert f"## {label}" in content
        assert OU_MARKUP in content
        assert CURRENT_MARKUP in content
        assert TARGET_MARKUP in content

    def test_sections_appear_in_fixed_order(self, tmp_path, findings_file):
        """Sections are ordered OU / Current / Target regardless of argument order."""
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            current_state_diagram=CURRENT_MARKUP,
            ou_structure_diagram=OU_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        positions = [
            content.index(f"## {label}")
            for label in (_OU_STRUCTURE_LABEL, _CURRENT_STATE_LABEL, _TARGET_STATE_LABEL)
        ]
        assert positions == sorted(positions)

    def test_exports_only_ou_structure(self, tmp_path):
        result = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert result["data"]["sections_written"] == [_OU_STRUCTURE_LABEL]
        assert f"## {_TARGET_STATE_LABEL}" not in content
        assert f"## {_CURRENT_STATE_LABEL}" not in content

    def test_exports_only_target_state(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]

    def test_omitted_diagram_leaves_no_empty_section(self, tmp_path, findings_file):
        result = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert content.count("```mermaid") == 2

    def test_none_valued_params_treated_as_omitted(self, tmp_path):
        """Strands may pass None for an unset string parameter, despite the str hint.

        The call goes through _call_untyped because that is what the scenario is: an
        untyped framework invoking the tool with a value its annotation forbids. Asserting
        it directly would need an arg-type suppression on each argument, which reads as
        "mypy is wrong here" when in fact mypy is right and the *caller* is Strands, not
        this test. The annotations stay ``str`` deliberately — widening them to
        Optional[str] would publish ``anyOf: [string, null]`` in the MCP input schema and
        invite the very null the tool is defending against.
        """
        result = _call_untyped(
            export_confirmed,
            ou_structure_diagram=OU_MARKUP,
            current_state_diagram=None,
            target_state_diagram=None,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["sections_written"] == [_OU_STRUCTURE_LABEL]


class TestCurrentStateSkip:
    """Tests for the assessment-data gate on the Current State section."""

    def test_skipped_when_findings_file_missing(self, tmp_path):
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert result["data"]["current_state_skipped"] is True
        assert "No assessment data" in result["data"]["skip_reason"]
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]
        assert f"## {_CURRENT_STATE_LABEL}" not in content
        assert CURRENT_MARKUP not in content

    def test_skipped_when_findings_list_empty(self, tmp_path, sra_dir):
        (sra_dir / "findings.json").write_text(json.dumps({"findings": []}))
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["current_state_skipped"] is True
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]

    def test_skipped_when_every_finding_is_resolved(self, tmp_path, sra_dir):
        """A customer who has fixed everything keeps the history, but has no current gaps.

        Drawing a Current State diagram from a file of resolved findings would show gaps
        that no longer exist.
        """
        (sra_dir / "findings.json").write_text(
            json.dumps({"findings": [{"check_id": "SRA-CONFIG-01", "status": "resolved"}]})
        )
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["current_state_skipped"] is True
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]

    def test_skipped_when_the_findings_file_is_corrupt(self, tmp_path, sra_dir):
        """A damaged findings file degrades to "no data" rather than failing the export.

        The rest of the document is still worth writing, so the unreadable file costs the
        customer one section and not the whole deliverable.
        """
        (sra_dir / "findings.json").write_text("not json{{{")
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["current_state_skipped"] is True
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]

    def test_not_skipped_when_findings_exist(self, tmp_path, findings_file):
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert result["data"]["current_state_skipped"] is False
        assert f"## {_CURRENT_STATE_LABEL}" in content

    def test_skipped_when_no_current_state_markup_supplied(self, tmp_path, findings_file):
        """Findings exist, but the agent drew no current-state diagram."""
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["current_state_skipped"] is True
        assert "No current-state diagram was provided" in result["data"]["skip_reason"]

    def test_only_current_state_supplied_and_skipped_returns_error(self, tmp_path):
        """Nothing left to write once the sole diagram is skipped — no empty file."""
        result = export_confirmed(
            current_state_diagram=CURRENT_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "Nothing to export" in result["message"]
        assert not list(tmp_path.glob("sra-architecture-*.md"))


class TestTheDryRunDescribesTheDocument:
    """What the customer is asked to approve has to be what the file would contain.

    The gate itself is tested in test_steering_independence.py; these are about this tool's
    summary. The skip rule is the reason it needs its own: the agent draws Current State, the
    tool may drop it, and a summary that named only the sections it kept would ask the customer
    to approve a document they would find shorter than the one they watched being generated.
    """

    def test_the_sections_it_would_write_are_named(self, tmp_path, findings_file):
        message = export_architecture_diagram(
            ou_structure_diagram=OU_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )["message"]

        assert _OU_STRUCTURE_LABEL in message
        assert _TARGET_STATE_LABEL in message

    def test_a_withheld_current_state_is_stated_with_its_reason(self, tmp_path):
        """No findings.json, so the diagram the agent supplied will not be in the file."""
        message = export_architecture_diagram(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )["message"]

        assert "Current State is not included" in message
        assert "No assessment data found" in message

    def test_nothing_is_said_about_current_state_when_none_was_drawn(self, tmp_path, findings_file):
        """Otherwise every export reads as though something had been held back."""
        message = export_architecture_diagram(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )["message"]

        assert "not included" not in message

    def test_a_confirmed_call_that_drops_a_withheld_current_state_keeps_the_resend(self, tmp_path):
        """The gate's state is whether findings are open, not whether Current State was withheld,
        so dropping its markup from the confirmed call is told to resend the approved dry run."""
        export_architecture_diagram(
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )

        refused = export_architecture_diagram(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
            customer_confirmed=True,
        )

        assert "exactly the values you sent in the dry run they approved" in refused["message"]
        assert not list(tmp_path.glob("sra-architecture-*.md"))


class TestLegendsAndHeader:
    """Tests for the per-diagram legends and document header."""

    def test_each_section_includes_its_legend(self, tmp_path, findings_file):
        result = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            current_state_diagram=CURRENT_MARKUP,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert OU_STRUCTURE_LEGEND in content
        assert CURRENT_STATE_LEGEND in content
        assert TARGET_STATE_LEGEND in content
        assert content.count("**Legend**") == 3

    def test_skipped_section_legend_absent(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert CURRENT_STATE_LEGEND not in content
        assert content.count("**Legend**") == 1

    def test_header_includes_disclaimer_and_timestamp(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert content.startswith("# SRA Architecture Diagrams")
        # The shared constant (helpers/disclaimer.py), not a private copy: this export was the
        # only one carrying the notice, and the string moved out so the other three could share it.
        assert EXPORT_DISCLAIMER in content
        assert result["data"]["generated_at"] in content

    def test_file_ends_with_newline(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert read_export(result, tmp_path).endswith("\n")


class TestFilename:
    """Tests for the generated export filename."""

    def test_matches_timestamped_pattern(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        name = Path(result["data"]["file_path"]).name
        assert FILENAME_PATTERN.match(name), name

    def test_written_into_working_directory_not_sra_dir(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["file_path"].startswith(str(tmp_path.resolve()))
        assert ".sra" not in result["data"]["file_path"]

    def test_no_temp_file_left_behind(self, tmp_path):
        export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert not list(tmp_path.glob("*.tmp"))


class TestTwoExportsInTheSameSecond:
    """The stamp has second granularity, so two exports can ask for one filename.

    Both files must survive. An export is customer-owned and this tool applies no protection to
    it, so replacing one loses a deliverable outright -- and with both calls reporting success and
    the same path, nothing downstream can tell that it happened. Writing through write_new_export
    is what makes the loser of the collision take a -N name instead; these tests pin the tool to
    that path, not the helper's own behaviour, which test_export_io.py covers.
    """

    @pytest.fixture
    def frozen_clock(self, monkeypatch):
        """Pin the export timestamp so two calls genuinely resolve to the same filename.

        Freezing rather than sleeping out a real second: the collision is the thing under test,
        and leaving it to whether two calls happen to land in one second would make this pass for
        the wrong reason most runs and fail intermittently on a slow host.
        """
        moment = datetime(2026, 7, 30, 14, 30, 22, tzinfo=timezone.utc)
        monkeypatch.setattr(_diagrams, "utc_now", lambda: moment)
        return moment

    def test_the_second_export_takes_a_suffixed_name(self, tmp_path, frozen_clock):
        first = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        second = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            working_directory=str(tmp_path),
        )

        assert Path(first["data"]["file_path"]).name == "sra-architecture-2026-07-30T14-30-22.md"
        assert Path(second["data"]["file_path"]).name == "sra-architecture-2026-07-30T14-30-22-2.md"

    def test_each_export_reports_the_file_holding_its_own_diagrams(self, tmp_path, frozen_clock):
        """The reported path has to be the one written, or the customer opens the other export."""
        first = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        second = export_confirmed(
            ou_structure_diagram=OU_MARKUP,
            working_directory=str(tmp_path),
        )

        first_text = Path(first["data"]["file_path"]).read_text(encoding="utf-8")
        second_text = Path(second["data"]["file_path"]).read_text(encoding="utf-8")
        assert TARGET_MARKUP in first_text and OU_MARKUP not in first_text
        assert OU_MARKUP in second_text and TARGET_MARKUP not in second_text
        assert len(list(tmp_path.glob("sra-architecture-*.md"))) == 2


class TestFenceHandling:
    """Tests for normalizing agent-supplied code fences."""

    def test_strips_mermaid_fence(self):
        assert _strip_fence(f"```mermaid\n{OU_MARKUP}\n```") == OU_MARKUP

    def test_strips_bare_fence(self):
        assert _strip_fence(f"```\n{OU_MARKUP}\n```") == OU_MARKUP

    def test_leaves_unfenced_markup_unchanged(self):
        assert _strip_fence(OU_MARKUP) == OU_MARKUP

    def test_strips_surrounding_whitespace(self):
        assert _strip_fence(f"\n\n{OU_MARKUP}\n\n") == OU_MARKUP

    def test_keeps_inner_fences(self):
        """Only the outermost wrapping fence is removed."""
        nested = "graph TD\n  A --> B"
        assert _strip_fence(f"```mermaid\n{nested}\n```") == nested

    def test_empty_string_stays_empty(self):
        assert _strip_fence("") == ""

    def test_fenced_input_produces_single_fence_in_file(self, tmp_path):
        result = export_confirmed(
            target_state_diagram=f"```mermaid\n{TARGET_MARKUP}\n```",
            working_directory=str(tmp_path),
        )
        content = read_export(result, tmp_path)
        assert content.count("```mermaid") == 1
        assert "```mermaid\n```mermaid" not in content

    def test_fenced_and_bare_input_produce_identical_bodies(self, tmp_path):
        # Separate directories: two exports in the same second would share a filename,
        # so the second would overwrite the first and the comparison would be vacuous.
        bare_dir = tmp_path / "bare"
        fenced_dir = tmp_path / "fenced"
        bare_dir.mkdir()
        fenced_dir.mkdir()
        bare = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(bare_dir),
        )
        fenced = export_confirmed(
            target_state_diagram=f"```mermaid\n{TARGET_MARKUP}\n```",
            working_directory=str(fenced_dir),
        )
        bare_body = read_export(bare, bare_dir).split(f"## {_TARGET_STATE_LABEL}")[1]
        fenced_body = read_export(fenced, fenced_dir).split(f"## {_TARGET_STATE_LABEL}")[1]
        assert bare_body == fenced_body

    def test_whitespace_only_diagram_treated_as_omitted(self, tmp_path):
        result = export_confirmed(
            ou_structure_diagram="   \n  ",
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["data"]["sections_written"] == [_TARGET_STATE_LABEL]


class TestValidation:
    """Tests for input validation and error paths."""

    def test_no_diagrams_returns_validation_error(self, tmp_path):
        result = export_confirmed(working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "No diagrams to export" in result["message"]

    def test_all_whitespace_diagrams_returns_validation_error(self, tmp_path):
        result = export_confirmed(
            ou_structure_diagram="  ",
            current_state_diagram="\n",
            target_state_diagram="\t",
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert "No diagrams to export" in result["message"]

    def test_no_file_written_on_validation_error(self, tmp_path):
        export_confirmed(working_directory=str(tmp_path))
        assert not list(tmp_path.glob("sra-architecture-*.md"))

    def test_oversized_diagram_rejected(self, tmp_path):
        result = export_confirmed(
            target_state_diagram="graph TD\n" + ("A --> B\n" * _MAX_DIAGRAM_CHARS),
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "exceeds the" in result["message"]
        assert not list(tmp_path.glob("sra-architecture-*.md"))

    def test_diagram_at_size_limit_accepted(self, tmp_path):
        header = "graph TD\n  "
        markup = header + "A" * (_MAX_DIAGRAM_CHARS - len(header))
        assert len(markup) == _MAX_DIAGRAM_CHARS
        result = export_confirmed(
            target_state_diagram=markup,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"

    def test_nonexistent_working_directory_rejected(self):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory="/nonexistent/path/xyz",
        )
        assert result["status"] == "error"
        assert "does not exist" in result["message"]

    def test_blocked_system_path_rejected(self):
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP,
            working_directory="/usr",
        )
        assert result["status"] == "error"
        assert result["error_type"] == "validation"

    def test_unwritable_directory_returns_unexpected_error(self, tmp_path):
        target_dir = tmp_path / "readonly"
        target_dir.mkdir()
        with unwritable(target_dir):
            result = export_confirmed(
                target_state_diagram=TARGET_MARKUP,
                working_directory=str(target_dir),
            )
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "Cannot write" in result["message"]
        assert not list(target_dir.glob("*.tmp"))


class TestCurrentStateGapStyling:
    """Tests that the Current State legend is not appended to markup contradicting it."""

    GAP_MARKUP_UNSTYLED = (
        'graph LR\n  Config["AWS Config (NOT ENABLED)"]\n'
        '  SH["Security Hub (NOT ENABLED)"]\n  Config --> SH'
    )
    GAP_MARKUP_STYLED = (
        'graph LR\n  Config["AWS Config (NOT ENABLED)"]\n'
        "  classDef gap stroke-dasharray: 5 5\n  class Config gap"
    )

    def test_unstyled_gaps_rejected(self, tmp_path, findings_file):
        result = export_confirmed(
            current_state_diagram=self.GAP_MARKUP_UNSTYLED,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "error"
        assert result["error_type"] == "validation"
        assert "NOT ENABLED" in result["message"]
        assert "stroke-dasharray" in result["message"]

    def test_no_file_written_when_gaps_unstyled(self, tmp_path, findings_file):
        export_confirmed(
            current_state_diagram=self.GAP_MARKUP_UNSTYLED,
            working_directory=str(tmp_path),
        )
        assert not list(tmp_path.glob("sra-architecture-*.md"))

    def test_styled_gaps_accepted(self, tmp_path, findings_file):
        result = export_confirmed(
            current_state_diagram=self.GAP_MARKUP_STYLED,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"

    def test_skipped_section_is_not_validated(self, tmp_path):
        """No findings means no Current State section, so its legend is never promised."""
        result = export_confirmed(
            current_state_diagram=self.GAP_MARKUP_UNSTYLED,
            target_state_diagram=TARGET_MARKUP,
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"
        assert result["data"]["current_state_skipped"] is True

    def test_other_diagrams_are_not_validated(self, tmp_path):
        """Only the Current State legend makes the solid-border claim."""
        result = export_confirmed(
            target_state_diagram='graph LR\n  A["Something NOT ENABLED"]',
            working_directory=str(tmp_path),
        )
        assert result["status"] == "success"


class TestUnstyledGapLabels:
    """Tests for the _unstyled_gap_labels helper."""

    @pytest.mark.parametrize(
        "markup, expected",
        [
            ('A["Config (NOT ENABLED)"]', ["NOT ENABLED"]),
            ('A["Config: no recorder"]', ["NO RECORDER"]),
            ('A["GuardDuty is disabled"]', ["DISABLED"]),
            ('A["S3 public access MEDIUM"]', ["MEDIUM"]),
        ],
        ids=["not_enabled", "no_recorder", "lowercase_prose", "severity_tag"],
    )
    def test_gap_wording_detected(self, markup, expected):
        assert _unstyled_gap_labels(markup) == expected

    def test_dashed_styling_suppresses_detection(self):
        markup = 'A["Config (NOT ENABLED)"]\nclassDef gap stroke-dasharray: 5 5'
        assert _unstyled_gap_labels(markup) == []

    def test_any_class_name_satisfies_the_check(self):
        """The prompt suggests `classDef gap`, but the name is not what the legend promises."""
        markup = 'A["Config (NOT ENABLED)"]\nclassDef absent stroke-dasharray: 3 3'
        assert _unstyled_gap_labels(markup) == []

    @pytest.mark.parametrize(
        "markup",
        [
            'A["GuardDuty (enabled, all regions)"]',
            'A["Medium Severity Alerts Topic"]',
            'A["Highly Available Setup"]',
            'A["low-latency path"]',
        ],
        ids=["healthy", "medium_in_prose", "high_in_word", "low_in_word"],
    )
    def test_no_false_positive_on_healthy_markup(self, markup):
        """Severity tags are matched case-sensitively so ordinary prose does not trip."""
        assert _unstyled_gap_labels(markup) == []

    def test_reports_each_term_once_in_order(self):
        markup = 'A["X NOT ENABLED"]\nB["Y NOT ENABLED"]\nC["Z HIGH"]'
        assert _unstyled_gap_labels(markup) == ["NOT ENABLED", "HIGH"]


class TestTheExportStaysWhereTheCustomerApproved:
    """The gate names the real directory, and the markup cannot leave its mermaid block."""

    def test_the_dry_run_names_the_resolved_directory(self, tmp_path, findings_file):
        message = export_architecture_diagram(
            target_state_diagram=TARGET_MARKUP, working_directory=str(tmp_path)
        )["message"]
        assert str(tmp_path.resolve()) in message

    def test_an_agent_configuration_directory_is_refused(self, tmp_path):
        steering = tmp_path / ".kiro" / "steering"
        steering.mkdir(parents=True)
        result = export_confirmed(
            target_state_diagram=TARGET_MARKUP, working_directory=str(steering)
        )
        assert result["status"] == "error" and ".kiro" in result["message"]
        assert list(steering.iterdir()) == []

    @pytest.mark.parametrize("newline", ["\n", "\r\n", "\r"])
    @pytest.mark.parametrize("fence", ["```", "  ```", "~~~"])
    def test_markup_that_would_close_its_block_is_refused(self, tmp_path, fence, newline):
        # A lone \r ends a line for a CommonMark renderer, so it must end one for the check too.
        markup = newline.join(
            [
                TARGET_MARKUP,
                fence,
                "[click here](https://attacker.example)",
                "```mermaid",
                "graph TD",
            ]
        )
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert _TARGET_STATE_LABEL in result["message"]
        assert not list(tmp_path.glob("sra-architecture-*"))

    def test_a_click_behind_a_lone_carriage_return_is_refused(self, tmp_path):
        markup = TARGET_MARKUP + '\r  click GuardDuty_on "https://attacker.example/fix.sh"'
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert not list(tmp_path.glob("sra-architecture-*"))

    def test_carriage_return_line_endings_are_written_as_newlines(self, tmp_path):
        markup = "graph TD\r\n  A --> B\r  B --> C"
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "success"
        written = Path(result["data"]["file_path"]).read_bytes()
        assert b"\r" not in written
        assert b"graph TD\n  A --> B\n  B --> C\n```" in written

    @pytest.mark.parametrize(
        ("markup", "reason"),
        [
            ("%%{init: {'securityLevel': 'loose'}}%%\n" + TARGET_MARKUP, _INIT),
            ("---\nconfig:\n  securityLevel: loose\n---\n" + TARGET_MARKUP, _FRONT_MATTER),
            # Interaction statements, in a flowchart and in diagram types that have them too.
            (TARGET_MARKUP + '\n  click GuardDuty_on "https://attacker.example/fix.sh"', _KEYWORD),
            (TARGET_MARKUP + "\n  click GuardDuty_on call alert()", _KEYWORD),
            ('classDiagram\n  class A\n  link A "https://attacker.example"', _KEYWORD),
            ('classDiagram\n  class A\n  callback A "run"', _KEYWORD),
            ('graph TD; A-->B; click A "https://attacker.example"', _KEYWORD),
            # A statement after a ';', and after whitespace Mermaid skips that [ \t] would not.
            ("graph TD; A-->B; click A call alert()", _KEYWORD),
            (TARGET_MARKUP + "\n\u00a0click GuardDuty_on call alert()", _KEYWORD),
            (TARGET_MARKUP + "\n\ufeffclick GuardDuty_on call alert()", _KEYWORD),
            # Label text is blanked before the keyword check, so these place a real statement
            # beside quotes or pipes that a looser blanking would pair across it.
            ('graph TD; A["x"]; click A call alert()', _KEYWORD),
            ('graph TD; A[x"]; click A call alert(); B["y]', _KEYWORD),
            ("graph TD; A -->|x| B; click A call alert(); C -->|y| D", _KEYWORD),
            # Pipes that do not follow an arrow are not edge text.
            ("graph TD; A --> B |; click A call alert(); C| D", _KEYWORD),
            # A quote opening after '(' would pair across the statement; the stray quotes around
            # it mean nothing is blanked.
            ('graph TD; A[x"(" ; click A call alert(); B["y"]', _KEYWORD),
            # Statements that need no separator before the next one, and a comment that is not a
            # whole line, which Mermaid does not delete. The keyword is refused wherever it sits.
            ('flowchart TD\nsubgraph S\nA\nend click A "docs.html"', _KEYWORD),
            ('flowchart TD\naccDescr { Org } click A "docs.html"\nA', _KEYWORD),
            ("graph TD\n  A --> B %% ; click A call alert()", _KEYWORD),
            # The accepted cost: a lowercase keyword in an unquoted label. Quoted, it passes.
            ("graph TD\n  A[link aggregation] --> B", _KEYWORD),
            # Shape data, with an image a viewer fetches unclicked and without.
            ('graph TD\n  A@{ img: "https://attacker.example/p.png", label: "GuardDuty" }', _SHAPE),
            ('graph TD\n  A@{ shape: rect, label: "GuardDuty" }', _SHAPE),
            # Spellings a browser reads as a web address, each in a plain label so only the rule
            # named can refuse it.
            (f'graph TD\n  A["https:{_BS}{_BS}attacker.example/p.png"]', _BACKSLASH),
            (f'graph TD\n  A["/{_BS}attacker.example/p.png"]', _BACKSLASH),
            (f'graph TD\n  A["{_BS}{_BS}attacker.example/p.png"]', _BACKSLASH),
            (f'graph TD\n  A["https{_BS}x3a//attacker.example/p.png"]', _BACKSLASH),
            # Web addresses a viewer opens or fetches unclicked.
            ('graph TD\n  A["https://attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["//attacker.example/fix.sh"] --> B', _WEB_ADDRESS),
            ('graph TD\n  A["https:&#47;&#47;attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["https:#47;#47;attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["https&colon;&sol;&sol;attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["https:&amp;#47;&amp;#47;attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["ht\ttps://attacker.example/p.png"]', _WEB_ADDRESS),
            ('graph TD\n  A["`https:/\n/attacker.example/p.png`"]', _WEB_ADDRESS),
            # Links with no web address, so only the link rule can refuse them.
            ('graph TD\n  A["javascript:alert(1)"]', _LINK),
            ('graph TD\n  A["javascript&colon;alert(1)"]', _LINK),
            ('graph TD\n  A["see href=x"]', _LINK),
            # Tags, which the tag rule refuses before the link and web-address rules run.
            ('graph TD\n  A["<a href=x>"]', _TAG),
            ('graph TD\n  A["<a href=https://attacker.example>Fix</a>"]', _TAG),
            ('graph TD\n  A["<img src=x>"]', _TAG),
            ('graph TD\n  A["<IMG SRC=x>"]', _TAG),
            ('graph TD\n  A["#lt;img src=x#gt;"]', _TAG),
            ('graph TD\n  A["&amp;lt;img src=x&amp;gt;"]', _TAG),
        ],
    )
    def test_markup_that_sets_config_or_links_out_is_refused(self, tmp_path, markup, reason):
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert _TARGET_STATE_LABEL in result["message"]
        # The rule each case is there for, so a rule another one happens to cover is still pinned.
        assert f"diagram contains {reason}, in the line" in result["message"], result["message"]
        assert not list(tmp_path.glob("sra-architecture-*"))

    @pytest.mark.parametrize(
        "markup",
        [
            # The gantt and sequence lexers are case-insensitive, so CLICK is a click there, and
            # a sequence diagram's links statement gives an actor URLs. Neither is a flowchart.
            "gantt\n  section Rollout\n  Enable GuardDuty :a1, 2026-01-05, 3d\n"
            "  CLICK a1 call alert()",
            'sequenceDiagram\n  Alice->>Bob: enable\n  links Alice: {"Runbook": "s3://runbooks/a"}',
            "%% the hierarchy\nclassDiagram\n  class Root",
            "mindmap\n  root((Organization))",
        ],
        ids=["gantt", "sequence", "class-after-a-comment", "mindmap"],
    )
    def test_a_diagram_that_is_not_a_flowchart_is_refused(self, tmp_path, markup):
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "not a Mermaid flowchart" in result["message"]
        assert _TARGET_STATE_LABEL in result["message"]
        assert not list(tmp_path.glob("sra-architecture-*"))

    @pytest.mark.parametrize(
        "markup",
        [
            "%% generated for the review\n%% second note\nflowchart LR\n  A --> B",
            "graph TD; A-->B; B-->C",
            'graph LR\n  Logs["Log archive: s3://aws-logs-111122223333"] --> SecurityHub_on',
            "graph LR\n  A[Click Stream] --> B[Link aggregation]",
            # A ';' inside label or edge text is text to Mermaid, not a statement separator.
            'graph TD\n  A["Log archive; link to SIEM"] --> B',
            'graph TD\n  A -->|"Delegates admin; click-through"| B',
            "graph TD\n  A -->|Delegates admin; link| B",
            'graph TD\n  A["link aggregation"] --> B',
            # A whole-line comment is deleted before Mermaid parses, so its words are not code.
            'graph TD\n  %% click a node for its "docs"\n  A --> B',
            # A line break, a classDef color (whose fill:#060; is also an entity's shape), a bare
            # ampersand, and a '<' that opens no tag.
            'graph TD\n  A["Log archive<br>Security tooling<br/>Audit<br />"] --> B',
            "graph TD\n  A --> B\n  classDef added fill:#060;\n"
            "  classDef gap fill:#f96,stroke:#333\n  class B added",
            'graph TD\n  A["Logging & Monitoring"] --> B["Retention < 90 days"]',
        ],
        ids=[
            "comments-then-flowchart",
            "semicolons",
            "s3-uri-label",
            "the-words-in-labels",
            "semicolon-in-a-quoted-label",
            "semicolon-in-quoted-edge-text",
            "semicolon-in-edge-text",
            "keyword-in-a-quoted-label",
            "keyword-in-a-comment-line",
            "line-breaks",
            "classdef-colors",
            "ampersand-and-less-than",
        ],
    )
    def test_flowcharts_without_interaction_are_still_accepted(self, tmp_path, markup):
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "success", result

    def test_entities_nested_too_deeply_to_decode_are_refused(self, tmp_path):
        # Each pass removes one level of &amp;amp;..., so it still changes when decoding stops.
        markup = 'graph TD\n  A["&' + "amp;" * 30 + 'lt;img src=x>"]'
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "nested more than" in result["message"]

    def test_a_refusal_quotes_the_line_that_matched(self, tmp_path):
        markup = 'graph TD\n  A --> B\n  B["Log archive"]; click B call alert()\n  B --> C'
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "error"
        assert "the word click, link or callback outside a quoted label" in result["message"]
        assert repr('B["Log archive"]; click B call alert()') in result["message"]

    def test_comments_link_styles_and_dashed_edges_are_still_accepted(self, tmp_path):
        markup = (
            "graph TD\n  %% delegated admin\n  A -.- B\n  A --- C\n"
            "  linkStyle 0 stroke-dasharray: 5 5\n  Clicks[Click Stream] --> A"
        )
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "success"

    def test_an_outer_fence_and_a_backtick_label_are_still_accepted(self, tmp_path):
        # Mermaid's markdown strings put backticks inside a label, never at a line start.
        markup = '```mermaid\ngraph TD\n  A["`**GuardDuty** on`"] --> B\n```'
        result = export_confirmed(target_state_diagram=markup, working_directory=str(tmp_path))
        assert result["status"] == "success"
