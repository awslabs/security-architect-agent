# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the prompts module and modular steering prompts.

Almost all of the value here is in the steering tests below, which assert that what a
prompt tells the agent still matches what the code accepts: the diagram symbols the export
legends define, and the finding fields record_findings owns. Those are the assertions that
catch a prompt drifting away from its implementation, which nothing else would.
"""

import importlib
import re
from pathlib import Path
from typing import List, Tuple
from unittest.mock import patch

import pytest

from sra_agent_core.helpers import gating
from sra_agent_core.prompts import (
    _PROMPTS_DIR,
    ACTIVITY_LOGGING,
    ARCHITECTURE_DIAGRAMS,
    ASSESSMENT_LESS_OPERATION,
    CAPABILITY_SCOPE,
    CHANNEL_COMPOSED,
    CHANNEL_EXCLUDED,
    CONTEXT_DELETION_PREVENTION,
    CUSTOM_CONTEXT_EXTENSION,
    DATA_BOUNDARIES,
    EXEMPT_HEADING,
    FINDINGS_EXPORT,
    FULL_SYSTEM_PROMPT,
    GATE_DECLARATION_ANCHOR,
    HUMAN_GATING,
    INTENT_ROUTING,
    INTERVIEW_PROMPTING,
    KB_UPLOAD_GATE,
    OUTPUT_FORMAT_AND_TONE_GUIDANCE,
    PLAN_AND_USER_STORY_OUTPUT,
    PREBUILT_CONTEXT_SOURCES,
    PROMPT_DELIVERY,
    RECORDING_FINDINGS,
    REQUIREMENT_GENERATION,
    RISK_SCORING,
    SESSION_PERSISTENCE,
    SYSTEM_PROMPT,
    UNINSTALL_PROCESS,
    PromptEntry,
    _check_delivery,
    gate_list,
    load_prompt,
)
from sra_agent_core.tools import _context_io
from sra_agent_core.tools._context_io import INTERVIEW_GUIDANCE, REQUIRED_INTERVIEW_FIELDS
from sra_agent_core.tools.export._legends import (
    CURRENT_STATE_LEGEND,
    OU_STRUCTURE_LEGEND,
    TARGET_STATE_LEGEND,
)
from sra_agent_core.tools.ingest_custom_context import retention_disclosure
from sra_agent_core.tools.plan import CONTROL_TYPES, SECURITY_CAPABILITIES, save_user_stories
from sra_agent_core.tools.plan._schema import quoted_choices
from sra_agent_core.tools.plan._tools import DESCRIPTION_VALUES


class TestLoadPrompt:
    """Tests for load_prompt utility."""

    def test_loads_system_prompt(self):
        result = load_prompt("system_prompt.txt")
        assert len(result) > 0
        assert "SRA" in result

    def test_nonexistent_file_raises(self):
        with pytest.raises(FileNotFoundError):
            load_prompt("nonexistent_file.txt")

    def test_raises_file_not_found_with_path_info(self):
        """The FileNotFoundError includes the file path information."""
        with pytest.raises(FileNotFoundError) as exc_info:
            load_prompt("does_not_exist.txt")
        assert "does_not_exist.txt" in str(exc_info.value)

    def test_returns_stripped_content(self):
        result = load_prompt("system_prompt.txt")
        assert not result.endswith("\n")
        assert not result.startswith("\n")

    def test_loads_a_prompt_from_the_prompts_directory(self):
        """Resolves a bare filename against the package directory, not the working directory.

        Asserted against the real file rather than a patched read, because path resolution is
        the part of this function that can be wrong in a way a mock would hide -- a prompt
        loaded relative to the working directory passes in the suite and fails once installed.
        """
        result = load_prompt("system_prompt.txt")
        assert "AWS Security Reference Architecture" in result
        assert "\n" in result

    def test_a_missing_prompt_raises_and_names_the_file(self):
        """The loader does not substitute an empty prompt for a file it cannot find.

        A silently empty system prompt is an agent with no instructions, which fails much
        later and much less legibly than an import-time error naming the file.
        """
        with pytest.raises(FileNotFoundError) as exc_info:
            load_prompt("does_not_exist.txt")
        assert "does_not_exist.txt" in str(exc_info.value)

    def test_reads_every_prompt_as_utf8_whatever_the_locale(self):
        """The prompts contain non-ASCII (em dashes, arrows), so the read must name UTF-8.

        read_text() without an encoding uses the locale's, cp1252 on most Windows installs,
        so the client would receive every such character as mojibake. Checked through
        the real read with a locale that cannot be UTF-8, so a dropped encoding= fails here on
        any OS rather than only on Windows.
        """
        real_read_text = Path.read_text

        def cp1252_default(self, encoding=None, errors=None):
            return real_read_text(self, encoding=encoding or "cp1252", errors=errors)

        prompt_files = sorted(_PROMPTS_DIR.glob("*.txt"))
        assert any(max(p.read_bytes(), default=0) > 127 for p in prompt_files)
        # Expected text read the same way, so a CRLF checkout (Git for Windows' default, and
        # what uv installs from git there) compares equal after newline translation.
        expected = {p.name: p.read_text(encoding="utf-8").strip() for p in prompt_files}
        with patch.object(Path, "read_text", cp1252_default):
            for path in prompt_files:
                assert load_prompt(path.name) == expected[path.name]

    def test_strips_only_trailing_not_leading_content(self):
        """load_prompt uses strip() which removes both leading and trailing whitespace."""
        with patch.object(Path, "read_text", return_value="\n  content with spaces  \n"):
            result = load_prompt("any_file.txt")
        assert result == "content with spaces"

    def test_returns_empty_string_for_whitespace_only_file(self):
        """load_prompt returns empty string if file contains only whitespace."""
        with patch.object(Path, "read_text", return_value="   \n\n  "):
            result = load_prompt("any_file.txt")
        assert result == ""

    def test_preserves_internal_newlines(self):
        """load_prompt preserves newlines within the prompt content."""
        with patch.object(Path, "read_text", return_value="line1\nline2\nline3\n"):
            result = load_prompt("any_file.txt")
        assert "line1\nline2\nline3" == result


class TestPromptConstants:
    """Tests that all prompt constants load and contain expected content."""

    def test_system_prompt_has_identity(self):
        assert "Security Reference Architecture" in SYSTEM_PROMPT

    def test_the_no_results_rule_claims_no_coverage_on_its_own(self):
        # An empty, loading or failed knowledge base returns nothing too, so the claim is left to
        # the retrieval's next_actions.
        assert "only when next_actions say so" in SYSTEM_PROMPT
        assert "a knowledge base that is empty, still loading or failed to load" in SYSTEM_PROMPT

    def test_system_prompt_has_session_startup(self):
        assert "Session Startup" in SYSTEM_PROMPT

    def test_system_prompt_has_workflow_classification(self):
        assert "assessment" in SYSTEM_PROMPT
        assert "implementation" in SYSTEM_PROMPT
        assert "gap_analysis" in SYSTEM_PROMPT

    def test_interview_prompting_non_empty(self):
        assert len(INTERVIEW_PROMPTING) > 0
        assert "interview" in INTERVIEW_PROMPTING.lower()

    def test_human_gating_non_empty(self):
        assert len(HUMAN_GATING) > 0
        assert "MUST ask for confirmation" in HUMAN_GATING

    def test_requirement_generation_non_empty(self):
        assert len(REQUIREMENT_GENERATION) > 0
        assert "Knowledge Base" in REQUIREMENT_GENERATION

    def test_architecture_diagrams_non_empty(self):
        assert len(ARCHITECTURE_DIAGRAMS) > 0
        assert "Mermaid" in ARCHITECTURE_DIAGRAMS

    def test_assessment_less_operation_non_empty(self):
        assert len(ASSESSMENT_LESS_OPERATION) > 0
        assert "without a prior assessment" in ASSESSMENT_LESS_OPERATION

    def test_plan_and_user_story_output_non_empty(self):
        assert len(PLAN_AND_USER_STORY_OUTPUT) > 0
        assert "EPIC" in PLAN_AND_USER_STORY_OUTPUT
        # Gate: plan generation must be explicitly blocked until approval
        assert "approval" in PLAN_AND_USER_STORY_OUTPUT.lower()
        assert "Do NOT generate" in PLAN_AND_USER_STORY_OUTPUT
        # Dual-mode output
        assert "Inline" in PLAN_AND_USER_STORY_OUTPUT
        assert "Exported" in PLAN_AND_USER_STORY_OUTPUT
        assert "JSON" in PLAN_AND_USER_STORY_OUTPUT
        assert "CSV" in PLAN_AND_USER_STORY_OUTPUT
        # Not-assessed annotation
        assert "not assessed" in PLAN_AND_USER_STORY_OUTPUT

    def test_risk_scoring_non_empty(self):
        assert len(RISK_SCORING) > 0
        assert "severity" in RISK_SCORING.lower()

    def test_data_boundaries_non_empty(self):
        assert len(DATA_BOUNDARIES) > 0
        assert "Secrets Manager" in DATA_BOUNDARIES

    def test_context_deletion_prevention_non_empty(self):
        assert len(CONTEXT_DELETION_PREVENTION) > 0
        assert ".sra/" in CONTEXT_DELETION_PREVENTION

    def test_capability_scope_non_empty(self):
        assert len(CAPABILITY_SCOPE) > 0
        assert "Do NOT" in CAPABILITY_SCOPE

    def test_prebuilt_context_sources_non_empty(self):
        assert len(PREBUILT_CONTEXT_SOURCES) > 0
        assert "SRA Knowledge Base" in PREBUILT_CONTEXT_SOURCES

    def test_session_persistence_non_empty(self):
        assert len(SESSION_PERSISTENCE) > 0
        assert "sra_load_context" in SESSION_PERSISTENCE

    def test_intent_routing_non_empty(self):
        assert len(INTENT_ROUTING) > 0
        assert "workflow" in INTENT_ROUTING.lower()

    def test_activity_logging_non_empty(self):
        assert len(ACTIVITY_LOGGING) > 0
        assert "sra_log_activity" in ACTIVITY_LOGGING

    def test_output_format_and_tone_guidance_non_empty(self):
        assert len(OUTPUT_FORMAT_AND_TONE_GUIDANCE) > 0
        assert "Tone" in OUTPUT_FORMAT_AND_TONE_GUIDANCE

    def test_custom_context_extension_non_empty(self):
        assert len(CUSTOM_CONTEXT_EXTENSION) > 0
        assert "custom-context" in CUSTOM_CONTEXT_EXTENSION

    def test_custom_context_extension_names_the_ingestion_logging_calls(self):
        """The ingestion events are agent-written, so the steering must name the mechanism.

        Neither tool writes ingestion_start/ingestion_complete, and no hook produces them (a
        tool-call hook emits tool_call records instead), so this steering is the only thing
        that puts them in .sra/activity-log.jsonl — which is what the update detection in the
        session-start flow compares last-modified timestamps against. A bullet that says only
        "log the ingestion event" is not actionable, so assert the call and both event types
        are named.
        """
        assert "log_activity" in CUSTOM_CONTEXT_EXTENSION
        assert "ingestion_start" in CUSTOM_CONTEXT_EXTENSION
        assert "ingestion_complete" in CUSTOM_CONTEXT_EXTENSION
        # The log must land in the same .sra/ the files were staged in, so the steering has to
        # tell the agent to pass the working_directory through rather than defaulting to cwd.
        assert "working_directory" in CUSTOM_CONTEXT_EXTENSION

    def test_custom_context_extension_requires_naming_the_source_directory(self):
        """The confirmation gate has to say which folder is being ingested, not just which files.

        working_directory is caller-supplied and may point at any directory the working-dir
        allowlist permits, so any folder carrying its own .sra/custom-context/ — a cloned
        repository, say — is a candidate staging area. The file list alone looks identical
        whichever one it came from, so the directory is the only thing that lets the customer
        tell their own project from one they never staged. Both tools return it as "directory".
        """
        assert "directory" in CUSTOM_CONTEXT_EXTENSION

    def test_custom_context_extension_tells_the_customer_where_to_stage_documents(self):
        """When no files are staged, the agent must surface the folder, not stay silent.

        The staging directory is otherwise undiscoverable: list_custom_context_files reads
        .sra/custom-context/ but never creates it, and the folder is materialized only as a
        side effect of the store being written. So the only thing that tells a first-time
        customer where to put their own documents is this steering — assert it names both the
        path and the supported types, and caps the nudge so it does not repeat every session.
        """
        assert ".sra/custom-context/" in CUSTOM_CONTEXT_EXTENSION
        assert "once" in CUSTOM_CONTEXT_EXTENSION
        for file_type in ("PDF", ".md", ".txt", ".json"):
            assert file_type in CUSTOM_CONTEXT_EXTENSION

    def test_custom_context_extension_relays_the_retention_disclosure(self):
        """The steering tells the agent to present the dry run's retention text."""
        flat = " ".join(CUSTOM_CONTEXT_EXTENSION.split())
        assert retention_disclosure("bucket").startswith("Once ingested")
        assert retention_disclosure("bucket").endswith("until they are removed.")
        assert (
            'Quote word for word the part that begins "Once ingested" and ends "until they are '
            'removed."' in flat
        )
        assert "Do not paraphrase, shorten or drop it." in flat
        assert (
            "Make that call before asking the customer to approve, and present its dry run in the "
            "same reply" in flat
        )


class TestFullSystemPrompt:
    """Tests for the composed FULL_SYSTEM_PROMPT."""

    def test_system_prompt_is_first(self):
        assert FULL_SYSTEM_PROMPT.startswith(SYSTEM_PROMPT)

    def test_recording_is_composed_before_export(self):
        """The export prompt refers to the file recording produces, so recording must come first."""
        assert FULL_SYSTEM_PROMPT.index(RECORDING_FINDINGS) < FULL_SYSTEM_PROMPT.index(
            FINDINGS_EXPORT
        )


# Classification is derived from the single delivery table in prompts/__init__.py rather than
# repeated here. _COMPOSED are the files in FULL_SYSTEM_PROMPT; _NON_COMPOSED are excluded on
# purpose.
_COMPOSED = {entry.filename for entry in PROMPT_DELIVERY if entry.channel == CHANNEL_COMPOSED}
_NON_COMPOSED = {entry.filename for entry in PROMPT_DELIVERY if entry.channel != CHANNEL_COMPOSED}


def _dependency_present(depends_on: str) -> bool:
    """True if a ``"module:attribute"`` dependency can be imported, i.e. it exists in the code."""
    module, attr = depends_on.split(":")
    # ImportError only: a module that exists but fails to import is a bug to surface, not a
    # dependency that has not landed, and swallowing it would quietly switch this guard off.
    try:
        return hasattr(importlib.import_module(module), attr)
    except ImportError:
        return False


def _dependency_mismatches(entries) -> list:
    """Entries whose declared dependency contradicts their channel, as readable messages."""
    problems = []
    for entry in entries:
        if not entry.depends_on:
            continue
        present = _dependency_present(entry.depends_on)
        if entry.channel == CHANNEL_COMPOSED and not present:
            problems.append(f"{entry.filename} is composed but its dependency is missing")
        elif entry.channel != CHANNEL_COMPOSED and present:
            problems.append(f"{entry.filename} is excluded but its dependency landed")
    return problems


class TestPromptCompositionGuards:
    """Guards that catch prompt files missing from FULL_SYSTEM_PROMPT.

    That the *server* publishes FULL_SYSTEM_PROMPT as its instructions is asserted in
    sra-agent-mcp's test_prompt_delivery.py, which is where the FastMCP instance now lives.
    """

    def test_every_prompt_file_is_classified(self):
        """Every prompt file has a delivery channel in PROMPT_DELIVERY, none silently missing."""
        on_disk = {p.name for p in _PROMPTS_DIR.glob("*.txt")}
        assert (
            on_disk == _COMPOSED | _NON_COMPOSED
        ), f"Unclassified files: {on_disk - (_COMPOSED | _NON_COMPOSED)}"

    def test_composed_prompts_are_in_full_system_prompt(self):
        """Every composed prompt must appear in FULL_SYSTEM_PROMPT."""
        for name in sorted(_COMPOSED):
            # UTF-8, as load_prompt reads it.
            body = (_PROMPTS_DIR / name).read_text(encoding="utf-8").strip()
            assert (
                body in FULL_SYSTEM_PROMPT
            ), f"{name} is composed but missing from FULL_SYSTEM_PROMPT"

    def test_deferred_prompts_are_not_composed(self):
        """An excluded prompt must stay out of the always-on blob."""
        for name in sorted(_NON_COMPOSED):
            # UTF-8: a mis-decoded body is never "in" the blob, so this check could not fail.
            body = (_PROMPTS_DIR / name).read_text(encoding="utf-8").strip()
            assert body not in FULL_SYSTEM_PROMPT, f"{name} is excluded but composed"

    def test_every_dependency_matches_its_channel(self):
        """An entry's declared dependency decides whether it may be held back.

        Walks the table rather than a list kept beside it, so a file waiting on code says what it
        waits on in its own row. A file waiting on a story says so in its note instead.
        """
        assert _dependency_mismatches(PROMPT_DELIVERY) == []

    def test_an_excluded_file_whose_dependency_landed_is_flagged(self):
        """An excluded file whose dependency is importable is flagged as a stale deferral."""
        entry = PromptEntry(
            "a.txt", CHANNEL_EXCLUDED, "waiting", "sra_agent_core.prompts:load_prompt"
        )
        assert _dependency_mismatches([entry]) == ["a.txt is excluded but its dependency landed"]

    def test_a_composed_file_whose_dependency_is_gone_is_flagged(self):
        """A composed file would steer the model towards code that no longer exists."""
        entry = PromptEntry("a.txt", CHANNEL_COMPOSED, "", "sra_agent_core.prompts:no_such_thing")
        assert _dependency_mismatches([entry]) == [
            "a.txt is composed but its dependency is missing"
        ]

    def test_intent_routing_lists_valid_workflows(self):
        """intent_routing.txt must mention every workflow recognized by load_sra_context."""
        valid_workflows = {w for f in REQUIRED_INTERVIEW_FIELDS.values() for w in f.workflows}
        for workflow in valid_workflows:
            assert (
                workflow in INTENT_ROUTING
            ), f'workflow "{workflow}" from REQUIRED_INTERVIEW_FIELDS missing in intent_routing.txt'

        # Reverse check: the prompt must not name workflows the code doesn't recognize.
        quoted = set(re.findall(r'"(\w+)"', INTENT_ROUTING.split("\n\n")[0]))
        assert (
            quoted == valid_workflows
        ), f"intent_routing.txt names workflows the code rejects: {quoted - valid_workflows}"


class TestCheckDelivery:
    """_check_delivery runs at import, so these pin the three defects it exists to reject."""

    def test_an_undeclared_channel_is_rejected(self):
        with pytest.raises(ValueError, match="undeclared channel.*a.txt"):
            _check_delivery([PromptEntry("a.txt", "compossed")])  # type: ignore[arg-type]

    def test_a_duplicate_entry_is_rejected(self):
        entries = [PromptEntry("a.txt", CHANNEL_COMPOSED), PromptEntry("a.txt", CHANNEL_COMPOSED)]
        with pytest.raises(ValueError, match="more than once.*a.txt"):
            _check_delivery(entries)

    def test_an_entry_with_no_file_is_rejected(self):
        with pytest.raises(ValueError, match="no file in prompts/.*system_promt.txt"):
            _check_delivery([PromptEntry("system_promt.txt", CHANNEL_COMPOSED)])

    def test_a_malformed_depends_on_is_rejected(self):
        entry = PromptEntry("system_prompt.txt", CHANNEL_COMPOSED, "", "sra_agent_core.tools")
        with pytest.raises(ValueError, match="module:attribute.*system_prompt.txt"):
            _check_delivery([entry])

    def test_an_excluded_entry_without_a_note_is_rejected(self):
        with pytest.raises(ValueError, match="no note.*a.txt"):
            _check_delivery([PromptEntry("a.txt", CHANNEL_EXCLUDED)])


def _required_events() -> set:
    """The event types activity_logging.txt lists as bullets for the model to log itself."""
    bullets = [line for line in ACTIVITY_LOGGING.splitlines() if line.startswith("- ")]
    return {name for line in bullets for name in re.findall(r"[a-z]+(?:_[a-z]+)+", line)}


class TestCorrectedProseMatchesTheCode:
    """Each prose correction is pinned to the code fact it now agrees with.

    These files were composed only after their text stopped contradicting the code. Each test
    reads the fact from the code and asserts the prose agrees, so the old wording cannot return
    without a failure naming the fact it contradicts.
    """

    def test_activity_logging_credits_the_runtime_sink_not_strands_hooks(self):
        from sra_agent_core.tools import _activity_sink

        assert hasattr(_activity_sink, "install_activity_sink")
        assert "Strands" not in ACTIVITY_LOGGING
        assert "logged automatically" in ACTIVITY_LOGGING

    def test_activity_logging_names_the_registered_tool_and_real_event_types(self):
        from sra_agent_core.tools._activity_log import _EVENT_TYPES

        assert "sra_log_activity" in ACTIVITY_LOGGING
        required = _required_events()
        assert required, "the required events are no longer listed as bullets"
        assert required <= _EVENT_TYPES, f"not loggable event types: {required - _EVENT_TYPES}"

    def test_the_required_events_also_reach_the_model_in_the_tool_description(self):
        """No steering file ships, so the description is the channel that survives.

        A client that drops instructions= never sees activity_logging.txt, but every client
        receives the tool description. The events the prompt requires must be named there too.
        """
        from sra_agent_core.tools.log_activity import log_activity

        description = log_activity.tool_spec["description"]
        when_to_call = description.split("When to call it.")[1].split("\n\n")[0]
        missing = {event for event in _required_events() if event not in when_to_call}
        assert not missing, f"required by the prompt but not in the tool description: {missing}"

    def test_the_prompts_do_not_call_the_agent_read_only(self):
        """sra_ingest_custom_context uploads to S3 and the knowledge base, so it is not true."""
        import inspect

        from sra_agent_core.tools.ingest_custom_context import ingest_custom_context

        # A gated write: it takes customer_confirmed because it uploads to S3 and the KB.
        assert (
            "customer_confirmed" in inspect.signature(ingest_custom_context._tool_func).parameters
        )
        for text in (CAPABILITY_SCOPE, DATA_BOUNDARIES):
            assert "read-only access" not in text
            assert "access is read-only" not in text

    def test_findings_export_offers_only_the_formats_the_tool_writes(self):
        from sra_agent_core.tools.findings._render import CSV_COLUMNS
        from sra_agent_core.tools.findings._tools import _VALID_FORMATS

        assert _VALID_FORMATS == {"json", "csv"}
        assert "Do not save a markdown findings file yourself" in FINDINGS_EXPORT
        assert "markdown FILE" not in FINDINGS_EXPORT
        assert "severity_rationale" not in CSV_COLUMNS
        assert "until a producer populates" not in FINDINGS_EXPORT

    def test_risk_scoring_leaves_severity_to_the_registry(self):
        from sra_agent_core.tools.findings._validate import _REGISTRY_OWNED_KEYS

        assert "severity" in _REGISTRY_OWNED_KEYS
        assert "severity_rationale" not in RISK_SCORING
        assert "Elevate" not in RISK_SCORING
        assert "downgrade" not in RISK_SCORING

    def test_assessment_less_operation_leaves_export_metadata_to_the_renderer(self):
        from sra_agent_core.tools.findings._render import ExportMetadata

        assert "assessment_timestamp" in ExportMetadata.__annotations__
        assert "assessment_timestamp" not in ASSESSMENT_LESS_OPERATION

    def test_the_plan_annotation_trigger_matches_what_the_writer_reports(self):
        """The trigger used to key on services without tools, so it never fired for GuardDuty or
        Security Hub plans written with no assessment. It now keys on what save_user_stories
        itself reports: a plan with no recorded finding behind it is unverified."""
        from sra_agent_core.tools.plan import unverified_actions

        assert "no assessment tool for" not in PLAN_AND_USER_STORY_OUTPUT
        assert "not backed by a finding recorded" in PLAN_AND_USER_STORY_OUTPUT
        assert "not assessed" in unverified_actions(False)[0]

    def test_output_format_keeps_only_style_guidance(self):
        """The trimmed half named a plan header, a template and finding fields no file defines."""
        for removed in ("plan header block", "EPIC/Story template", "check name"):
            assert removed not in OUTPUT_FORMAT_AND_TONE_GUIDANCE


# Human gating is enforced two ways: some tools take a customer_confirmed parameter and write
# nothing without it, while other gates are carried by the steering prose alone. What this file
# checks is the prose half -- that the shipped text still says what the gates depend on it saying.
#
# The tool half lives in sra-agent-mcp's test_prompt_delivery.py, keyed on the MCP registry: that
# every gated tool is named in the steering, and the fail-closed reverse guard that every
# registered tool is classified code-gated, an exempt write, or read-only.
# Those read customer_confirmed off the registered schemas and are keyed by sra_ names, both of
# which are sra-agent-mcp's concern, and Core cannot import that package.

# The one gate NO tool enforces in code: full plan / user-story generation. Every other gate has a
# customer_confirmed tool behind it (sra-agent-mcp's test_prompt_delivery.py covers those, from the
# registry); for this one the prose in the gate list is the only control, so a dropped bullet is a
# silently removed gate. A concept substring, not the full bullet, so a reword that keeps the gate
# stays green while a deletion fails.
#
# The KB upload and the forced re-index are not among them: sra_ingest_custom_context takes
# customer_confirmed, and force_reindex is part of what its dry run must match. Their bullets are
# still pinned, below, for what the parameter cannot carry: that a customer document leaves the
# machine, and that a forced re-index needs its own dry run, which a reported problem does not
# replace.
_PROMPT_ONLY_GATES = ("Generating a full implementation plan or user story set",)

# The forced re-index's bullet, and what it must still tell the agent to do.
_FORCED_REINDEX_GATE = "Forcing a re-index of content the customer has already uploaded"
_FORCED_REINDEX_DUTIES = ("force_reindex=true", "dry run", "is not itself the approval")


class TestTheGatesCarriedByTheSteeringAlone:
    """One gate has no tool behind it, so the shipped prose is the whole control.

    Everything keyed on a tool -- the forward check that each code-gated tool is named in the
    steering, and the fail-closed reverse guard that every registered tool is classified -- reads
    the MCP registry and lives in sra-agent-mcp's test_prompt_delivery.py. What is left here needs
    only the prompt text: the prose-only gate, the anchors its scoping depends on, and the KB
    upload's and forced re-index's bullets, pinned for what the parameter cannot carry.
    """

    def test_human_gating_keeps_the_anchors_the_split_depends_on(self):
        """The gate/exempt split reads these anchors; a re-heading must fail loudly here rather
        than silently narrow a section to nothing and pass the scoped check below vacuously."""
        assert GATE_DECLARATION_ANCHOR in HUMAN_GATING
        assert EXEMPT_HEADING in HUMAN_GATING

    def test_reordering_the_two_sections_fails_loudly_rather_than_emptying_the_slice(self):
        """Both anchors present but swapped: the slice would start past its stop and come back "",
        which fails every containment check above without saying that the prose, not a gate, moved.
        The anchors-present test cannot catch this, so the helper raises instead."""
        swapped = f"{EXEMPT_HEADING}\n- Reading a configuration.\n{GATE_DECLARATION_ANCHOR}\n"
        with patch("sra_agent_core.prompts.HUMAN_GATING", swapped):
            with pytest.raises(ValueError, match="must precede the exempt list"):
                gate_list()

    def test_prompt_only_gates_survive_in_the_gate_list(self):
        """The gate no tool can enforce -- full plan / user-story generation -- has only the
        prose behind it, so deleting its bullet must fail here. Scoped to the gate list so a stray
        mention in the exempt section could not satisfy it.
        """
        gate_list_text = gate_list()
        for phrase in _PROMPT_ONLY_GATES:
            assert phrase in gate_list_text, (
                f"prompt-only gate has no code enforcement and is now missing from the gate "
                f"list: {phrase!r}"
            )

    def test_the_kb_upload_declaration_survives_in_the_gate_list(self):
        """The upload is code-gated now, so this is not the check that keeps it gated -- the
        parameter is, and sra-agent-mcp asserts the parameter reaches the client. What the bullet
        still carries is everything the parameter cannot: that the staged files are listed and
        presented first, and that one confirmation covers the batch. Deleting it would leave a
        tool that refuses and no instruction anywhere for what to do about the refusal, which is
        how the confirmation loop was measured breaking in the first place.

        Kept scoped to the gate list because that is where a reader looks for the obligation; a
        mention drifting into the exempt section would say the opposite of what is meant.
        """
        assert KB_UPLOAD_GATE in gate_list(), (
            f"the Knowledge Base upload's declaration is missing from the gate list "
            f"({KB_UPLOAD_GATE!r}); ingest_custom_context still refuses without "
            f"customer_confirmed, so the steering now says nothing about how to satisfy it"
        )

    def test_the_forced_reindex_bullet_says_to_present_its_own_dry_run(self):
        """force_reindex is in the ingest gate's payload, so the code refuses a forced re-index
        that no forced dry run preceded. What it cannot do is stop the agent from treating the
        customer's report of missing content as the approval and then being refused, which asks
        the customer twice. Scoped to the bullet, so the duties are not satisfied by another one.
        """
        text = gate_list()
        start = text.find(_FORCED_REINDEX_GATE)
        assert start >= 0, f"the gate list has no bullet {_FORCED_REINDEX_GATE!r}"
        bullet = text[start:].split("\n- ", 1)[0].split("\n\n", 1)[0]
        bullet = " ".join(bullet.split())
        missing = [duty for duty in _FORCED_REINDEX_DUTIES if duty not in bullet]
        assert not missing, f"the forced re-index's bullet no longer says {missing}: {bullet!r}"

    def test_the_forced_reindex_bullet_says_an_upload_approved_with_it_is_one_call(self):
        """sra_ingest_custom_context keeps only its latest dry run, so a forced re-index made as a
        dry run of its own, beside an upload approved with it, would withdraw the upload's. Scoped
        to the bullet, like the duties above."""
        text = gate_list()
        start = text.find(_FORCED_REINDEX_GATE)
        assert start >= 0, f"the gate list has no bullet {_FORCED_REINDEX_GATE!r}"
        bullet = " ".join(text[start:].split("\n- ", 1)[0].split("\n\n", 1)[0].split())
        assert "An upload and a forced re-index approved together are one call" in bullet
        assert "send every file in a single call with force_reindex=true" in bullet


def diagram_block() -> str:
    """Return the full text of the Architecture Diagrams steering prompt.

    Now lives in architecture_diagrams.txt / ARCHITECTURE_DIAGRAMS rather than
    embedded in system_prompt.txt, so this helper just returns the constant.
    """
    return ARCHITECTURE_DIAGRAMS


def findings_block():
    """Return the Recording Findings steering prompt.

    The section moved out of system_prompt.txt into its own steering file, so this returns the
    constant rather than slicing the composed prompt. Kept as a helper so the assertions below
    read the same as the other steering blocks and do not each name the file.

    Returns:
        The Recording Findings section text.
    """
    return RECORDING_FINDINGS


def legend_symbols(legend: str) -> set:
    """Extract the backticked symbols from a legend's table.

    Args:
        legend: One of the *_LEGEND constants.

    Returns:
        The set of code-span contents appearing in the legend.
    """
    return set(re.findall(r"`([^`]+)`", legend))


class TestArchitectureDiagramSteering:
    """Tests that the diagram steering block stays in sync with the export legends.

    The exported file states what each symbol means, so the prompt must tell the agent
    to draw with exactly those symbols. A legend change without a matching prompt change
    makes the exported legend a false promise, which these tests catch.
    """

    @pytest.mark.parametrize(
        "legend",
        [OU_STRUCTURE_LEGEND, CURRENT_STATE_LEGEND, TARGET_STATE_LEGEND],
        ids=["ou_structure", "current_state", "target_state"],
    )
    def test_every_legend_symbol_is_specified_in_the_prompt(self, legend):
        block = diagram_block()
        for symbol in legend_symbols(legend):
            assert symbol in block, f"legend symbol {symbol!r} is not in the steering block"

    @pytest.mark.parametrize("border", ["solid border", "dashed border", "bold border"])
    def test_border_conventions_are_specified(self, border):
        """The legends describe borders in prose rather than code spans."""
        assert border in diagram_block().lower()

    def test_names_the_export_tool(self):
        assert "export_architecture_diagram" in diagram_block()

    def test_names_every_diagram_parameter(self):
        block = diagram_block()
        for param in ("ou_structure_diagram", "current_state_diagram", "target_state_diagram"):
            assert param in block

    def test_covers_all_three_diagram_types(self):
        block = diagram_block()
        for diagram_type in ("OU Structure", "Current State", "Target State"):
            assert diagram_type in block

    def test_requires_quoting_labels_containing_parentheses(self):
        """Mermaid fails to parse `A[Name (suffix)]`, so the prompt must require quotes.

        The (Delegated Admin) suffix and the account-count labels both put parentheses
        inside a bracketed label, which renders as a parse error rather than a diagram.
        Nothing else in the suite parses Mermaid, so this instruction is the only guard.
        """
        block = diagram_block()
        assert 'Audit["Security Tooling (Delegated Admin)"]' in block
        assert "Quote any node label containing parentheses" in block

    def test_no_unquoted_parenthesized_label_examples(self):
        """Every parenthesized label example is quoted, except the one marked "never"."""
        # Drop the counter-example the rule itself cites as wrong before scanning.
        block = re.sub(r"never `[^`]*`", "", diagram_block())
        offenders = re.findall(r"\[[^\]\\\"`]*\([^)]*\)[^\]]*\]", block)
        assert not offenders, f"unquoted parenthesized labels in the prompt: {offenders}"

    def test_forbids_drawing_accounts_as_ou_shaped_nodes(self):
        """Node shape is the only OU-vs-account signal, so square-bracketed accounts lie."""
        block = diagram_block()
        assert "never draw an account with square brackets" in block
        assert '(("Management"))' in block

    def test_caps_diagram_size_and_says_what_to_cut(self):
        """A cap without cut rules just moves the guesswork onto the model."""
        block = diagram_block()
        assert "under roughly 15 nodes" in block
        assert "two deep" in block
        assert "one representative member account" in block
        assert "not once per feature" in block
        assert "Leave out supporting infrastructure" in block

    def test_forbids_symbols_the_legend_does_not_define(self):
        """Undefined marks are unreadable: the legend is all the reader gets."""
        block = diagram_block()
        assert "Do not invent symbols the legend does not define" in block
        # Labelled edges are the sanctioned alternative, so the escape hatch must be named.
        assert "labelled edge" in block

    def test_instructs_agent_not_to_write_its_own_legend(self):
        """The tool appends the legend; a second one in the markup would duplicate it."""
        assert "Do not write your own legend" in diagram_block()

    def test_explains_the_current_state_skip(self):
        """The agent must be able to explain a skipped section rather than retrying."""
        block = diagram_block()
        assert "current_state_skipped" in block
        assert "findings.json" in block


def findings_export_block():
    """Return the full text of the Findings Export steering prompt.

    Now lives in findings_export.txt / FINDINGS_EXPORT rather than embedded in
    system_prompt.txt, so this helper just returns the constant.

    Returns:
        The Findings Export section text.
    """
    return FINDINGS_EXPORT


class TestTheGatingPromptAgreesWithTheTools:
    """The prose must not contradict the gate the tools enforce, or one of the two is wrong.

    architecture_diagrams.txt told the agent the diagram export "needs no confirmation gate"
    while the tool had grown one. On a client that does deliver steering, that is worse than
    silence: the agent skips the confirmation it was told was unnecessary, gets a refusal the
    prompt says cannot happen, and has no instruction for what to do with it.

    The companion assertion -- that the gating prompt names every tool the *schema* gates, and
    that there are still exactly six of them -- moved to sra-agent-mcp's test_prompt_delivery.py
    with the registry it reads. It cannot be restated here from the prompts alone: deriving the
    gated set from prose is what it exists to catch.
    """

    def test_the_gating_prompt_names_every_reason_the_ask_can_fail(self):
        """The refusal says the prompt could not be shown, was dismissed, timed out or was unread.

        A model told the prompt "was shown but failed" would say a customer saw a prompt they
        never saw, so the steering lists the same four reasons the refusal does.
        """
        text = " ".join(HUMAN_GATING.split())
        refusal = " ".join(gating._ASK_FAILED.split())
        for reason in (
            "could not be shown",
            "was dismissed",
            "was not answered in time",
            "its answer could not be read",
        ):
            assert reason in refusal
            assert reason in text.replace("or its answer", "its answer")
        assert "was shown but" not in text

    def test_the_gating_prompt_names_the_parameter_that_carries_the_rule(self):
        """It points at the tools rather than restating them, so it has to name the mechanism."""
        assert "customer_confirmed" in HUMAN_GATING

    def test_each_gated_tools_own_block_names_the_parameter(self):
        """The block a model reads when it is about to call the tool is where this belongs."""
        assert "customer_confirmed" in ARCHITECTURE_DIAGRAMS
        assert "customer_confirmed" in FINDINGS_EXPORT
        assert "customer_confirmed" in PLAN_AND_USER_STORY_OUTPUT
        assert "customer_confirmed" in SESSION_PERSISTENCE
        assert "customer_confirmed" in INTERVIEW_PROMPTING

    def test_the_update_path_is_gated_like_the_end_of_interview_save(self):
        """A file can describe two save paths, and the check above is satisfied by either one.

        That is what happened here. The end-of-interview bullet was migrated to name
        sra_save_context and customer_confirmed=true, and the later "customer asks to update a
        field they already answered" bullet was left saying only "persist" -- so the check above
        passed on the mention it did have. An agent on the update path summarized the change, got
        the customer's approval, called without the parameter, and the gate came back asking for
        the same approval a second time, which is the one thing the gating prompt's own principles
        rule out.

        Asserted on the bullet rather than the file, because a bullet is the unit a model follows.
        The count floor matters: reworded away, a search for the phrase finds nothing and this
        would pass on a file that no longer describes the update path at all.
        """
        bullets = [
            line
            for line in INTERVIEW_PROMPTING.splitlines()
            if "update a previously answered field" in line
        ]
        assert len(bullets) == 1, bullets
        assert "sra_save_context" in bullets[0]
        assert "customer_confirmed=true" in bullets[0]

    def test_the_context_prompts_name_the_save_tool_as_the_mcp_client_lists_it(self):
        """The composed prompt is the MCP server's instructions, and only that.

        save_sra_context is the Strands name for the function; over MCP it is registered
        sra_save_context, so a bullet spelling it the Python way points the agent at a tool its
        client does not list. Both files that persist context had one bullet each doing that while
        naming it correctly in another.

        Scoped to this one tool, not swept across every name: the other prompt files still carry
        unprefixed names (load_sra_context, record_findings and log_activity among them), which is
        the same defect and a change of its own. Widening this assertion is how that gets picked up.
        """
        assert "save_sra_context" not in INTERVIEW_PROMPTING
        assert "save_sra_context" not in SESSION_PERSISTENCE

    def test_the_diagram_export_is_not_described_as_ungated(self):
        """The contradiction itself, pinned."""
        assert "no confirmation gate" not in ARCHITECTURE_DIAGRAMS

    def test_the_question_rule_puts_a_proposed_value_to_the_customer(self):
        """The bullet that says to ask the description is the one a model follows for each question.

        Asserted on that bullet, not the file, for the reason the update-path test gives.
        """
        bullets = [
            line
            for line in INTERVIEW_PROMPTING.splitlines()
            if line.startswith("- Ask ONE question at a time")
        ]
        assert len(bullets) == 1, bullets
        assert '"proposed"' in bullets[0]
        assert "confirm" in bullets[0]

    def test_a_proposed_account_contradicting_none_names_where_aws_found_it(self):
        # The log archive account is proposed from Control Tower or an account's name, not from a
        # registration, so the rule for "we don't have one" names both.
        text = " ".join(INTERVIEW_PROMPTING.split())
        assert (
            "a delegated-administrator registration for the security tooling account; the Control "
            "Tower landing zone or an account's name for the log archive account" in text
        )

    def test_the_guidance_records_provenance_for_the_security_tooling_account_only(self):
        # A confirmed log archive account needs no source key, and one sent beside it would describe
        # the security tooling account instead.
        text = " ".join(INTERVIEW_GUIDANCE.split())
        assert (
            "When they confirm a proposed security tooling account, save it with "
            "organization.security_tooling_account_source" in text
        )
        assert "a registration naming one" not in text

    def test_the_interview_prompt_defers_to_the_response_payload(self):
        """Two statements of one rule drift; the prose names which copy wins.

        The response is the authoritative one because it is the copy that always arrives.
        """
        assert "interview_guidance" in INTERVIEW_PROMPTING
        assert "next_question" in INTERVIEW_PROMPTING


# Naming this many of a field's values in one prompt is listing them.
_LISTED = 3


def _restated(text: str, choices: Tuple[str, ...]) -> List[str]:
    """The choices a text restates: every one it names once it names _LISTED, else any it quotes."""
    folded = text.casefold()
    named = [choice for choice in choices if choice.casefold() in folded]
    if len(named) >= _LISTED:
        return named
    return [choice for choice in named if f'"{choice.casefold()}"' in folded]


class TestTheFixedStoryValuesAreStatedOnce:
    """The values a story field accepts are listed in save_user_stories' generated description.

    The prompt files are delivered verbatim, so they cannot be filled in from the constant, and a
    list written into one would be a copy that stays put when the constant changes. So the prompts
    point at the description, and the description is generated.
    """

    def test_the_description_lists_every_capability(self):
        description = save_user_stories.tool_spec["description"]
        assert all(f'"{capability}"' in description for capability in SECURITY_CAPABILITIES)

    def test_the_description_says_to_choose_from_the_list_at_scope_confirmation(self):
        """The scope gate lives in the steering, which a client can drop, so the tool description
        also has to say when the capability is chosen and which value is sent."""
        description = " ".join(save_user_stories.tool_spec["description"].split())
        assert (
            "Choose each epic's capability from this list when you propose the epics for the "
            "customer's approval, and send the capability they approved" in description
        )

    def test_the_description_lists_every_control_type(self):
        description = save_user_stories.tool_spec["description"]
        assert all(f'"{control_type}"' in description for control_type in CONTROL_TYPES)

    def test_the_description_asks_for_the_optional_story_fields_on_every_story(self):
        """The save_user_stories description asks for success_criteria, definition_of_done and
        dependencies on every story."""
        description = " ".join(save_user_stories.tool_spec["description"].split())
        assert (
            "Fill in success_criteria, definition_of_done and dependencies on every story"
            in description
        )

    def test_the_plan_steering_asks_for_them_too(self):
        _, _, generation = PLAN_AND_USER_STORY_OUTPUT.partition("Plan generation (after gate):")
        assert (
            "Give every story its success criteria, definition of done and dependencies"
            in " ".join(generation.split())
        )

    def test_no_placeholder_is_left_unfilled(self):
        description = save_user_stories.tool_spec["description"]
        assert all(token not in description for token in DESCRIPTION_VALUES)

    @pytest.mark.parametrize("path", sorted(_PROMPTS_DIR.glob("*.txt")), ids=lambda p: p.name)
    def test_no_prompt_restates_the_capabilities(self, path):
        restated = _restated(path.read_text(encoding="utf-8"), SECURITY_CAPABILITIES)
        assert not restated, f"{path.name} names {restated}; point at the tool description instead"

    @pytest.mark.parametrize("path", sorted(_PROMPTS_DIR.glob("*.txt")), ids=lambda p: p.name)
    def test_no_prompt_restates_the_control_types(self, path):
        restated = _restated(path.read_text(encoding="utf-8"), CONTROL_TYPES)
        assert not restated, f"{path.name} names {restated}; point at the tool description instead"

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("GuardDuty provides threat detection.", []),
            ("Threat detection and incident response are separate teams.", []),
            ('Use "Threat detection" for this epic.', ["Threat detection"]),
            (
                "Pick security governance, threat detection or data protection.",
                ["Security governance", "Threat detection", "Data protection"],
            ),
            (quoted_choices(SECURITY_CAPABILITIES), list(SECURITY_CAPABILITIES)),
        ],
    )
    def test_a_restatement_is_a_quoted_value_or_a_list(self, text, expected):
        assert _restated(text, SECURITY_CAPABILITIES) == expected

    def test_the_scope_gate_picks_from_the_list_and_the_save_sends_the_same(self):
        gate, _, rest = PLAN_AND_USER_STORY_OUTPUT.partition("Plan generation (after gate):")
        assert (
            "the list the\n   sra_save_user_stories description gives for security_capability"
            in (gate)
        )
        assert "security_capability as the capability the customer approved" in rest


class TestThePlanSteeringNamesTheWriter:
    """The plan prompt described two output modes for a file that had no writer.

    It told the agent to render the plan inline and to export it, and said nothing about
    persisting it -- because there was nothing to say: ``.sra/user-stories.json`` was written by
    whatever filesystem access the client happened to grant. On a client that delivers steering,
    following this block exactly produced a plan that vanished with the session and an export
    with nothing to read. These tests pin the third mode, and the fact that the prose no longer
    restates the export's columns from memory.
    """

    def test_names_the_writer(self):
        assert "sra_save_user_stories" in PLAN_AND_USER_STORY_OUTPUT

    def test_says_that_rendering_the_plan_inline_persists_nothing(self):
        """The gap the missing writer left in the agent's model of its own output."""
        assert "Rendering the plan inline persists nothing" in " ".join(
            PLAN_AND_USER_STORY_OUTPUT.split()
        )

    def test_forbids_writing_the_plan_file_directly(self):
        """The bypass that produced the malformed plans, named as a bypass."""
        assert "never write to .sra/user-stories.json directly" in PLAN_AND_USER_STORY_OUTPUT

    def test_names_the_flat_shape_the_writer_accepts(self):
        """A client sent epics with stories nested inside; the prose now rules that out."""
        assert "one flat entry per story" in PLAN_AND_USER_STORY_OUTPUT
        assert "Do not nest stories inside" in PLAN_AND_USER_STORY_OUTPUT

    def test_tells_the_agent_to_save_before_exporting(self):
        """The export reads the saved plan, so the order is not the agent's choice."""
        assert "save the plan before exporting" in PLAN_AND_USER_STORY_OUTPUT

    def test_does_not_restate_the_export_columns(self):
        """The prose listed columns the export has never had: description, estimated_days.

        A prompt that enumerates a schema is a copy that nothing validates, and this one had
        already gone stale. The columns are the schema table's rows; the block now says so
        rather than naming them.
        """
        assert "estimated_days" not in PLAN_AND_USER_STORY_OUTPUT
        assert "the order\n  the schema declares them" in PLAN_AND_USER_STORY_OUTPUT


class TestScopeApprovalIsNotSaveApproval:
    """The plan flow has two approvals, and the agent was seen merging them in both directions."""

    @staticmethod
    def _normalized(text: str) -> str:
        return " ".join(text.split())

    def test_the_scope_gate_approves_drafting_and_nothing_else(self):
        gate, _, _ = PLAN_AND_USER_STORY_OUTPUT.partition("Plan generation (after gate):")
        assert (
            'do not save before drafting, and a reply such as "go ahead and draft the stories" '
            "is not approval to save" in self._normalized(gate)
        )

    def test_saving_needs_its_own_approval(self):
        persisted = PLAN_AND_USER_STORY_OUTPUT.partition("Persisted (.sra/user-stories.json):")[2]
        assert "Saving needs its own approval, separate from the scope gate's" in self._normalized(
            persisted
        )

    def test_the_tool_description_says_so_for_clients_without_the_steering(self):
        description = self._normalized(save_user_stories.tool_spec["description"])
        assert (
            "Approving the epic list at scope confirmation is not approval to save" in description
        )

    def test_the_save_s_dry_run_is_the_one_question(self):
        """The plan steering makes the save's dry run the only save question."""
        persisted = self._normalized(
            PLAN_AND_USER_STORY_OUTPUT.partition("Persisted (.sra/user-stories.json):")[2]
        )
        assert "the save's dry run is the one question that asks for it" in persisted
        assert "call sra_save_user_stories without customer_confirmed in the same turn" in persisted
        assert "with every story in the plan worded as you last rendered it" in persisted
        assert "Do not ask whether the customer is happy with the plan, or whether to save it" in (
            persisted
        )

    def test_an_approved_dry_run_is_not_put_to_them_again(self):
        persisted = self._normalized(
            PLAN_AND_USER_STORY_OUTPUT.partition("Persisted (.sra/user-stories.json):")[2]
        )
        assert "send the same call with the same stories and customer_confirmed=true, without " in (
            persisted
        )
        assert (
            "make a new dry run with every story in the revised plan, not only the changed ones"
            in persisted
        )

    def test_the_tool_description_puts_the_dry_run_with_the_plan(self):
        description = self._normalized(save_user_stories.tool_spec["description"])
        assert "Make the dry run in the turn you present the plan" in description
        assert (
            "a confirmed call is accepted only for values a dry run showed, so asking in your own "
            "words first has the customer approve the same save twice" in description
        )


class TestFindingsExportSteering:
    """Tests that the export steering keeps 'ask before guessing a format' explicit.

    A live model was told "export the findings" — scope named, format absent — and, rather
    than asking, exported CSV while offering to switch. The export is reversible, but the
    behavior violates the rule; the fix is a stated default that asking wins when the format
    is not explicit. These tests pin that default so a later prompt edit cannot quietly drop it.
    """

    def test_names_the_export_tool(self):
        assert "sra_export_findings" in findings_export_block()

    def test_asking_is_the_default_when_format_is_absent(self):
        """The gap that let the slip through: no stated default for the ambiguous case."""
        block = findings_export_block()
        assert "asking is the default" in block

    def test_forbids_guessing_a_format_with_an_offer_to_switch(self):
        """The exact shape of the observed failure — pick one, then offer to change it."""
        block = findings_export_block()
        assert "do not narrate one you picked with an offer to switch" in block

    def test_scope_without_format_is_still_an_ask(self):
        """ "Export the findings" names scope (all) but not format, so it must not auto-run."""
        block = findings_export_block()
        assert "ask which format before calling" in block

    def test_explicit_format_is_treated_as_confirmation(self):
        """The happy-path escape hatch must survive: a named format exports directly."""
        block = findings_export_block()
        assert "already states the format and scope" in block
        assert "export directly" in block

    def test_forbids_shell_or_handwritten_exports(self):
        """The tool is the only sanctioned producer — bypasses skip schema and neutralization."""
        block = findings_export_block()
        assert "do not write one with a shell command" in block


class TestRecordFindingsSteering:
    """Tests that the findings steering block matches what record_findings accepts.

    The tool rejects a registry-owned field rather than ignoring it, so a prompt that tells
    the agent to supply one turns every finding into a round trip that records nothing.
    These tests pin the negative half of the instruction, which is the half a later edit
    is most likely to drop.
    """

    def test_names_both_tools(self):
        block = findings_block()
        assert "record_findings" in block
        assert "list_sra_checks" in block

    def test_says_a_call_that_resolves_a_finding_is_gated(self):
        """The call that marks an open finding resolved returns a dry run, as human_gating says."""
        block = " ".join(findings_block().split())
        assert "no confirmation gate" not in block
        assert "needs no confirmation" in block
        assert "would mark an open finding resolved" in block
        assert "customer_confirmed=true" in block
        assert "dry run" in block
        assert "resolved" in " ".join(HUMAN_GATING.split())

    def test_requires_a_catalogued_check_id(self):
        """A finding with no check_id is the hollow record the registry exists to prevent."""
        block = findings_block()
        assert "check_id" in block
        assert "Do not invent a check id" in block

    @pytest.mark.parametrize(
        "field",
        [
            "title",
            "service",
            "severity",
            "base_severity",
            "account_type",
            "check_logic",
            "remediation_steps",
        ],
    )
    def test_forbids_authoring_every_registry_owned_field(self, field):
        """validate_item rejects each of these, so the prompt must name each of them."""
        assert field in findings_block()

    def test_never_instructs_the_agent_to_supply_a_severity(self):
        """A severity the model authored is indistinguishable from the published one.

        The only sentences mentioning severity must be the ones forbidding it, so this
        scans for an instruction to assign or choose one rather than trusting the wording.
        """
        block = findings_block().lower()
        for sentence in re.split(r"(?<=[.!])\s+", block):
            if "severity" not in sentence:
                continue
            assert any(
                marker in sentence
                for marker in ("do not", "never", "not supply", "attaches", "registry")
            ), f"severity mentioned without forbidding it: {sentence.strip()!r}"

    def test_explains_that_registry_fields_are_rejected_not_ignored(self):
        """Without this the agent reads the rule as advisory and keeps passing them."""
        assert "rejected rather than ignored" in findings_block()

    def test_names_the_fields_the_agent_does_supply(self):
        block = findings_block()
        for field in ("existing_value", "gap_description", "remediation_variant"):
            assert field in block

    def test_explains_when_to_pass_an_account_id(self):
        """The delegated-admin case is the only one, and it has to be stated as the only one."""
        block = findings_block()
        assert "Do not supply account_id" in block
        assert "delegated administrator" in block

    def test_requires_declaring_the_assessed_scope_and_warns_against_over_declaring(self):
        """Over-declared scope marks another service's real gaps as fixed."""
        block = findings_block()
        assert "assessed" in block
        assert "resolved" in block
        assert "over-declaring" in block.lower()

    def test_tells_the_agent_to_read_the_rejections(self):
        block = findings_block()
        assert "rejected" in block
        assert "index" in block

    def test_states_that_adding_or_updating_findings_needs_no_confirmation(self):
        """The gating rules cover writes to customer state; adding or updating is a merge."""
        assert "Adding or updating findings needs no confirmation" in findings_block()

    def test_steers_toward_run_gap_analysis_for_a_whole_service(self):
        """It assesses and records the catalogued checks itself, so it is now the first choice."""
        block = findings_block()
        assert "sra_run_gap_analysis" in block
        assert "cannot be recorded" not in block

    def test_tells_the_agent_not_to_re_record_what_the_analysis_wrote(self):
        """It writes to findings.json itself; recording its gaps again is a wasted round trip."""
        assert "do not re-record" in findings_block().lower()

    def test_says_what_the_analysis_leaves_for_the_manual_tools(self):
        """Otherwise the agent reads "call the analysis" as "the analysis is all there is"."""
        block = findings_block()
        assert "unassessed" in block
        assert "does not cover" in block

    def test_explains_why_an_unrecorded_gap_is_lost(self):
        """The agent skips the call unless it knows the conversation is not the record."""
        assert "findings.json" in findings_block()

    def test_a_deadline_retry_runs_each_later_region_once_in_all(self):
        """A narrowed retry of a Region lists the same regions_remaining as its first call. The
        deadline action comes first, so the retry usually precedes the later Regions' runs: the
        block says to run each of them once in all, not to skip them."""
        text = " ".join(findings_block().split())
        assert "do not go back to a Region already called" in text
        assert (
            "That call lists the same regions_remaining as the Region's first call: still call "
            "each of those Regions once in all, skipping only the ones already called."
        ) in text
        assert "do not run those Regions again" not in text


# No test that the module exports load_prompt and SYSTEM_PROMPT: this file imports both at
# module scope, so their absence fails collection rather than one assertion.


class TestTheGateSaysToWaitForTheCustomer:
    """Agents confirmed straight after their own dry run, so the steering forbids the same turn."""

    def test_the_dry_run_and_the_confirmed_call_are_not_sent_together(self):
        assert "never send the dry run and the confirmed call in the same turn" in " ".join(
            HUMAN_GATING.split()
        )

    def test_the_dry_run_itself_is_what_the_customer_sees(self):
        assert "Put the dry run itself to the customer rather than a summary you wrote" in " ".join(
            HUMAN_GATING.split()
        )

    def test_a_dependent_write_is_dry_run_after_the_write_it_depends_on(self):
        # An export's dry run fingerprints the saved plan, and a save's says whether it replaces
        # one, so either taken before the write it depends on is refused when confirmed.
        assert "Make its dry run once the write it depends on has landed" in " ".join(
            HUMAN_GATING.split()
        )

    def test_the_one_write_tools_take_everything_approved_in_one_call(self):
        # A new dry run of one withdraws its earlier one, so two dry runs approved together would
        # leave one of them unwritable.
        text = " ".join(HUMAN_GATING.split())
        assert "run the independent ones before asking" in text
        assert (
            "sra_save_context, sra_save_user_stories, sra_ingest_custom_context and "
            "sra_reset_state are the exception: each writes once per approval, and a new dry run "
            "of one replaces its earlier one" in text
        )
        assert "Put everything approved together into one call to each" in text
        assert "a reset has nothing to merge, so present its latest dry run" in text

    # What each one-write tool's description says beyond the replacement, keyed like
    # _LATEST_DRY_RUN_ONLY, so a tool added to that set without a description sentence fails below.
    _ONE_WRITE_ALSO = {
        "ingest_custom_context": "with force_reindex=true",
        "reset_sra_state": "the one to confirm is the dry run you presented last",
        "save_sra_context": "into one updates dict",
        "save_user_stories": "so put every story the customer is approving into one call",
    }

    def test_the_one_write_descriptions_cover_exactly_the_latest_dry_run_only_tools(self):
        assert set(self._ONE_WRITE_ALSO) == gating._LATEST_DRY_RUN_ONLY

    @pytest.mark.parametrize("name", sorted(gating._LATEST_DRY_RUN_ONLY))
    def test_each_one_write_tool_says_a_new_dry_run_replaces_the_earlier_one(self, name):
        also = self._ONE_WRITE_ALSO.get(name, "")
        tool = getattr(importlib.import_module("sra_agent_core.tools"), name)
        description = " ".join(tool.tool_spec["description"].split())
        assert "A new dry run of this tool replaces its earlier one" in description
        # Non-empty, or the next assertion holds for any description.
        assert also, f"{name} has no phrase in _ONE_WRITE_ALSO saying what its replacement means"
        assert also in description

    def test_a_confirmed_call_that_drifted_resends_the_approved_dry_run(self):
        text = " ".join(HUMAN_GATING.split())
        assert (
            "A confirmed call refused with a dry run still on record, when the customer approved "
            "that dry run and asked for no change, needs no second approval" in text
        )
        assert "send that dry run's values again, unchanged, with customer_confirmed=true" in text


class TestTheInterviewConfirmsTheToolsDryRun:
    """The gate writes only what its dry run showed, so the interview's one prompt is that dry run.

    A confirmed save with no matching dry run is refused, so asking from the agent's own summary
    means asking the customer a second time.
    """

    @staticmethod
    def _text() -> str:
        return " ".join(INTERVIEW_PROMPTING.split())

    def test_the_batch_is_confirmed_from_the_dry_run(self):
        assert "Its dry run lists exactly what would be written" in self._text()
        assert "send that same sra_save_context call, with the same values" in self._text()

    def test_a_correction_is_a_new_dry_run(self):
        assert "call sra_save_context again without customer_confirmed with the corrected" in (
            self._text()
        )

    def test_a_later_update_is_confirmed_from_its_dry_run(self):
        assert "The dry run they just approved is that approval" in self._text()

    def test_the_example_is_presented_after_the_dry_run(self):
        assert "call sra_save_context without customer_confirmed before you show the customer" in (
            self._text()
        )
        assert "Never write that summary yourself before the dry run" in self._text()
        assert "leaves the confirmed call with no matching dry run" in self._text()

    def test_the_tool_description_says_to_present_its_own_values(self):
        from sra_agent_core.tools import save_sra_context

        description = " ".join(save_sra_context.tool_spec["description"].split())
        assert "a confirmed call with no matching dry run is refused" in description

    def test_no_bullet_saves_on_the_agent_s_own_summary(self):
        assert "persist all answers in a single sra_save_context call" not in self._text()
        assert "summarize what will change, confirm once" not in self._text()


def _uninstall_step(number: int) -> str:
    """One numbered step of the uninstall guidance, with its line wrapping undone."""
    match = re.search(rf"^{number}\. (.*?)(?=^\d+\. |\Z)", UNINSTALL_PROCESS, re.M | re.S)
    assert match, f"uninstall_process.txt has no step {number}"
    return " ".join(match.group(1).split())


class TestUninstallProcess:
    """Pins the excluded uninstall_process.txt to agent-only behavior and the README pointer."""

    def test_it_points_at_the_readme_and_carries_no_procedure_of_its_own(self):
        assert "the README's Removing it section, which is the procedure" in _uninstall_step(2)
        assert not re.search(r"\baws [a-z0-9-]+ [a-z0-9-]+", UNINSTALL_PROCESS)
        assert not re.search(r"\bcdk\b", UNINSTALL_PROCESS, re.IGNORECASE)

    def test_it_lists_only_what_it_can_read_and_asks_for_the_rest(self):
        step = _uninstall_step(1)
        assert "the audit account from their context" in step
        assert "ask the customer for the names and regions" in step
        assert "README step 0 lists the rest" in step

    def test_it_sends_the_customer_to_step_0_before_the_server_goes(self):
        pointer = _uninstall_step(2)
        assert "starting with step 0" in pointer
        assert "before step 1 removes the registration and this server" in pointer
        assert "the checklist" in pointer

    def test_it_gives_only_the_value_it_can_read(self):
        # The model sees context, not its own environment, so it offers the audit account alone.
        assert _uninstall_step(3) == (
            "Give them the audit account ID from their context, since the README's step 3 needs it."
        )

    def test_it_runs_and_writes_nothing(self):
        assert _uninstall_step(4) == (
            "Do not run any of it yourself, and do not write the teardown commands yourself."
        )

    def test_deleting_the_sra_directory_is_an_informed_decision(self):
        local = _uninstall_step(5)
        written = [value for name, value in vars(_context_io).items() if name.endswith("_FILE")]
        assert written
        for name in (
            *written,
            f"{_context_io.CUSTOM_CONTEXT_DIR}/",
            "the backups made before a reset",
            "any exports in the working directory",
        ):
            assert name in local, name
        assert "the customer's decision, not a step" in local
        assert "explicit confirmation" in local
