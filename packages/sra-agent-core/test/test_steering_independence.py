# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The rules that must hold on a client which delivers no steering at all.

prompts/ reaches the model as ``FastMCP(instructions=...)`` or as a client steering file. Both
are optional in MCP, and Kiro drops both, so an agent there receives none of these rules and
can write .sra/context.json without asking anyone. On such a client a rule stated only in
prompts/ never reaches the model.

So this file imports nothing from prompts/. It asserts the rules on the two channels a client
cannot discard -- the parameter every caller has to transmit to call a tool at all, and the
response payload the model reads -- which is what makes them rules rather than requests.
The individual tools' own behaviour is tested beside them; what is tested here is delivery.

Two rules are covered. The human gating one, whose channel is the ``customer_confirmed``
parameter and a refusal at the write. And the knowledge base one, whose channels are the tool
description and the record: without steering, a flow can complete with zero retrievals, so the
middle classes assert that the obligation arrives in every description, that an
unreachable knowledge base ends the attempt instead of redirecting it to the model's memory, that a
plan cannot be saved before the guidance behind it was retrieved, and that none of this reaches the
deterministic verdict path.

The last class is about the payload channel itself rather than either rule: an action that names a
tool is undeliverable to two of the three clients that read it, whatever it says. It holds over
every module that writes one, which is why it lives here and not beside any of them.

This package is transport-agnostic, so nothing here reads the MCP registry. The gate is pinned in
two halves instead: ``GATED`` below asserts ``customer_confirmed`` per-tool on the signature, and
sra-agent-mcp's test_prompt_delivery.py asserts that exactly seven registered tools carry it in the
input schema. FastMCP derives that schema from the signature, which is what makes the pair
equivalent to a per-tool schema assertion -- neither half is sufficient alone, so a change to the
gated set has to be reflected in both.
"""

import importlib
import inspect
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Tuple
from unittest.mock import MagicMock, patch

import pytest
from conftest import confirmed

import sra_agent_core.agents.gap_analysis as gap_analysis_module
import sra_agent_core.tools as tools_package
from sra_agent_core.checks.coverage import EVIDENCE_ONLY_TOOLS, checks_for_tool
from sra_agent_core.helpers import clear_client_cache
from sra_agent_core.helpers.contracts import ErrorType
from sra_agent_core.helpers.gating import CUSTOMER_CONFIRMED_DOC
from sra_agent_core.helpers.grounding import (
    KB_GROUNDING_DOC,
    KB_PRECEDENCE_DOC,
    corpus_state_topics_action,
    no_results_actions,
)
from sra_agent_core.helpers.response import CORPUS_STATES
from sra_agent_core.tools._approved_regions import REGION_DRIFT_GUIDANCE
from sra_agent_core.tools._context_io import (
    INTERVIEW_GUIDANCE,
    KB_GUIDANCE_EVENT,
    KB_GUIDANCE_SOURCES_KEY,
    KB_RETRIEVAL_EVENT,
    REQUIRED_INTERVIEW_FIELDS,
)
from sra_agent_core.tools._next_actions import next_actions
from sra_agent_core.tools.export import export_architecture_diagram, export_user_stories
from sra_agent_core.tools.findings import export_findings, record_findings
from sra_agent_core.tools.ingest_custom_context import ingest_custom_context
from sra_agent_core.tools.load_sra_context import load_sra_context
from sra_agent_core.tools.plan import example_story, retrieve_plan_guidance, save_user_stories
from sra_agent_core.tools.reset_sra_state import reset_sra_state
from sra_agent_core.tools.retrieve_knowledge import retrieve_knowledge
from sra_agent_core.tools.save_sra_context import save_sra_context

_STAMP = "2026-08-01T10:00:00+00:00"

TARGET_MARKUP = "graph LR\n  GuardDuty ==> SecurityHub"


def _normalized(text: str) -> str:
    """Collapse whitespace so a docstring's reflowed sentence can be matched as one line.

    The obligation is one sentence in gating.py and is wrapped across three lines wherever it
    appears in an Args entry. Comparing the raw text would fail on the line breaks alone, which
    is a formatting difference, not the drift these tests are looking for.

    Args:
        text: Any prose, wrapped or not.

    Returns:
        The same words separated by single spaces.
    """
    return " ".join(text.split())


def _seed_nothing(working_dir: Path) -> None:
    """No setup: the tool reaches its gate on an empty project directory."""


def _seed_findings(working_dir: Path) -> None:
    """Write a findings.json holding one open gap, so export_findings has rows to offer.

    Args:
        working_dir: The project directory that will hold .sra.
    """
    sra_dir = working_dir / ".sra"
    sra_dir.mkdir(exist_ok=True)
    (sra_dir / "findings.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "created_at": _STAMP,
                "updated_at": _STAMP,
                "findings": [
                    {
                        "check_id": "SRA-GUARDDUTY-01",
                        "account_id": "111111111111",
                        "region": "us-east-1",
                        "service": "Amazon GuardDuty",
                        "severity": "HIGH",
                        "title": "GuardDuty is not enabled",
                    }
                ],
            }
        )
    )


def _seed_guidance_silence(working_dir: Path) -> None:
    """Record that guidance was retrieved for the example story's gap, and none came back.

    The writer refuses a story citing a gap nothing was ever retrieved for, which is a rule about
    grounding and not about the gate this file is testing. Recorded as a silence -- the retrieval
    ran, the knowledge base had nothing -- so the story needs no ``grounded_in`` value and the call
    reaches its gate on the merits of the gate alone.

    Args:
        working_dir: The project directory that will hold .sra.
    """
    sra_dir = working_dir / ".sra"
    sra_dir.mkdir(exist_ok=True)
    with (sra_dir / "activity-log.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "timestamp": _STAMP,
                    "event_type": KB_GUIDANCE_EVENT,
                    "tool_name": "retrieve_plan_guidance",
                    KB_GUIDANCE_SOURCES_KEY: {example_story()["source"][0]: []},
                }
            )
            + "\n"
        )


def _seed_plan(working_dir: Path) -> None:
    """Save one user story through the plan writer, so export_user_stories has a plan to offer.

    Seeded through the tool that owns the file rather than by hand. The export used to treat an
    empty project directory as a zero-story export, so this case reached its gate with nothing on
    disk; now that an empty plan is refused, the fixture has to be a real plan -- and writing it
    with the writer means reaching the export's gate at all is evidence the two halves agree about
    the shape on disk.

    Args:
        working_dir: The project directory that will hold .sra.
    """
    _seed_guidance_silence(working_dir)
    result = confirmed(save_user_stories)([example_story()], working_directory=str(working_dir))
    assert result["status"] == "success", result


def _seed_custom_context(working_dir: Path) -> None:
    """Stage one document in .sra/custom-context/, so the uploader has something to upload.

    Without an eligible file the call uploads nothing and never reaches its gate, which is
    deliberate (see the tool) and would make every assertion below pass for the wrong reason.

    Args:
        working_dir: The project directory that will hold .sra.
    """
    custom_dir = working_dir / ".sra" / "custom-context"
    custom_dir.mkdir(parents=True)
    (custom_dir / "policy.md").write_text("The customer's own encryption standard.")


def _seed_context(working_dir: Path) -> None:
    """Write a context.json so reset_sra_state has state to back up and clear.

    A context file specifically: reset reinitializes context.json in place while removing
    findings/user-stories, so seeding context is what lets the confirmed call add a backup without
    net-removing a file -- which "a confirmed call wrote something" (the file-set grew) requires.

    Args:
        working_dir: The project directory that will hold .sra.
    """
    sra_dir = working_dir / ".sra"
    sra_dir.mkdir(exist_ok=True)
    (sra_dir / "context.json").write_text(
        json.dumps({"schema_version": "1.0", "created_at": _STAMP, "updated_at": _STAMP})
    )


def _call_save(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return save_sra_context(
        {"interview_answers": {"approved_regions": ["us-east-1"]}},
        working_directory=str(working_dir),
        **kwargs,
    )


def _call_export_findings(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return export_findings(export_format="csv", working_directory=str(working_dir), **kwargs)


def _call_export_stories(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return export_user_stories(export_format="json", working_directory=str(working_dir), **kwargs)


def _call_save_stories(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return save_user_stories([example_story()], working_directory=str(working_dir), **kwargs)


def _call_export_diagram(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return export_architecture_diagram(
        target_state_diagram=TARGET_MARKUP,
        working_directory=str(working_dir),
        **kwargs,
    )


def _call_resolve_all(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    """The resolve-everything call an injected instruction would make: no findings, whole scope."""
    return record_findings(
        findings=[],
        assessed=[{"account_id": "111111111111", "region": "us-east-1"}],
        working_directory=str(working_dir),
        **kwargs,
    )


def _call_reset(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return reset_sra_state(working_directory=str(working_dir), **kwargs)


# The destination the upload's refusal has to name. The bucket comes from the environment the call
# below sets, so it is a constant here rather than a literal in two places.
_CONTENT_BUCKET = "sra-content-bucket"
_UPLOAD_DEST = f"s3://{_CONTENT_BUCKET}/content/custom/"


def _call_ingest(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    """Call the uploader with its configuration present and every AWS client replaced.

    The unconfirmed call this file is about makes no AWS call at all -- the gate sits in front of
    the first upload -- but the confirmed control case does, so both run against a stub client
    rather than moto. What is being tested here is that the parameter is delivered and honoured,
    not the upload, and test_ingest_custom_context.py owns the upload against real S3 shapes.

    Args:
        working_dir: The project directory holding .sra/custom-context/.
        kwargs: Forwarded to the tool, so a caller can add customer_confirmed.

    Returns:
        The tool's response.
    """
    client = MagicMock()
    client.start_ingestion_job.return_value = {
        "ingestionJob": {"ingestionJobId": "job-1", "status": "STARTING"}
    }
    env = {
        "SRA_CONTENT_BUCKET": _CONTENT_BUCKET,
        "SRA_KNOWLEDGE_BASE_ID": "kb-1",
        "SRA_KB_DATA_SOURCE_ID": "ds-1",
    }
    # safe_call caches clients by service/region/credentials, so a client built by another test
    # would be used in place of this stub.
    clear_client_cache()
    with (
        patch.dict("os.environ", env),
        patch("sra_agent_core.helpers.client.boto3.client", return_value=client),
    ):
        return ingest_custom_context(
            files=["policy.md"], working_directory=str(working_dir), **kwargs
        )


class Gated(NamedTuple):
    """One gated tool and everything a test needs to reach its gate.

    A named tuple rather than a plain one so each test takes a single ``case`` parameter and
    reads the two or three fields it uses by name, instead of unpacking five positionally and
    ignoring most of them.

    Attributes:
        name: The tool's Python name, used as the test id.
        fn: The tool itself, as Strands sees it.
        seed: Setup that makes the gate reachable on an empty project directory.
        call: A well-formed call to the tool, forwarding any kwargs.
        dest: The destination the refusal has to name, exactly as the customer will read it.
            The three exports name a pattern rather than a filename because their stamp is taken
            when the write happens. The three .sra/ writers name a fixed path because they have one.
        writes_locally: Whether a confirmed call leaves something in the project directory. True
            for the seven that write to .sra/ or export a file beside it. False for
            ingest_custom_context, whose write is the upload itself -- which is the reason it is
            gated, and the reason the confirmed-call assertion has to read the other way round
            for it: an upload that also scribbled in the project directory would be a defect.
    """

    name: str
    fn: Any
    seed: Callable[[Path], None]
    call: Callable[..., Dict[str, Any]]
    dest: str
    writes_locally: bool = True


# Table-driven so the next gated tool is covered by every test below at the cost of one line -- a
# gate that fails to refuse an unconfirmed call, or refuses but still touches the project, is
# exactly the defect this file exists to catch.
GATED: List[Gated] = [
    Gated(
        "save_sra_context",
        save_sra_context,
        _seed_nothing,
        _call_save,
        ".sra/context.json",
    ),
    Gated(
        "save_user_stories",
        save_user_stories,
        _seed_guidance_silence,
        _call_save_stories,
        ".sra/user-stories.json",
    ),
    Gated(
        "export_findings",
        export_findings,
        _seed_findings,
        _call_export_findings,
        "sra-findings-<timestamp>.csv",
    ),
    Gated(
        "export_user_stories",
        export_user_stories,
        _seed_plan,
        _call_export_stories,
        "sra-user-stories-<timestamp>.json",
    ),
    Gated(
        "export_architecture_diagram",
        export_architecture_diagram,
        _seed_findings,
        _call_export_diagram,
        "sra-architecture-<timestamp>.md",
    ),
    # Gated only when a call would resolve an open finding, which is the call this row makes.
    Gated(
        "record_findings",
        record_findings,
        _seed_findings,
        _call_resolve_all,
        ".sra/findings.json",
    ),
    Gated(
        "reset_sra_state",
        reset_sra_state,
        _seed_context,
        _call_reset,
        ".sra/<name>.backup-<timestamp>.json",
    ),
    # The odd one out, and the one with the most riding on the gate: every case above writes a file
    # the customer could delete, while this one sends their documents to S3 and re-indexes a
    # Knowledge Base. It was the last write here whose confirmation was carried by steering alone,
    # which is to say by the channel Kiro drops.
    Gated(
        "ingest_custom_context",
        ingest_custom_context,
        _seed_custom_context,
        _call_ingest,
        _UPLOAD_DEST,
        writes_locally=False,
    ),
]
GATED_IDS = [case.name for case in GATED]

KB_URI = "s3://sra-kb/guardduty.md"
KB_QUERY = "GuardDuty delegated administrator"


@pytest.fixture
def kb(monkeypatch):
    """A configured knowledge base returning one passage from a known source.

    Module-level rather than nested in one class: both the ordering tests and the payload-wording
    invariant need a retrieval that succeeds, and a second copy of this is a second thing to keep
    in step with the tool's response shape.

    Yields the mock client so a test can assert on what reached it.
    """
    monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "kb-test-123")
    client = MagicMock()
    client.retrieve.return_value = {
        "retrievalResults": [
            {
                "content": {"text": "Delegate GuardDuty administration to the audit account."},
                "score": 0.9,
                "location": {"type": "S3", "s3Location": {"uri": KB_URI}},
            }
        ]
    }
    with patch("sra_agent_core.helpers.client.boto3.client", return_value=client):
        yield client


def _call_retrieve(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return retrieve_knowledge(query=KB_QUERY, working_directory=str(working_dir), **kwargs)


def _call_plan_guidance(working_dir: Path, **kwargs: Any) -> Dict[str, Any]:
    return retrieve_plan_guidance(
        capabilities=[KB_QUERY], working_directory=str(working_dir), **kwargs
    )


class Grounded(NamedTuple):
    """One tool that retrieves SRA guidance, and how to reach it.

    Attributes:
        name: The tool's Python name, used as the test id.
        fn: The tool itself, whose ``__doc__`` is the description every client receives.
        call: A well-formed call against a project directory, forwarding any kwargs.
    """

    name: str
    fn: Any
    call: Callable[..., Dict[str, Any]]


# Table-driven for the same reason GATED is: the next tool that retrieves guidance is covered by
# every test below at the cost of one line. A tool that retrieves and states no obligation is the
# defect, and it looks exactly like a tool that was added carefully.
GROUNDED: List[Grounded] = [
    Grounded("retrieve_knowledge", retrieve_knowledge, _call_retrieve),
    Grounded("retrieve_plan_guidance", retrieve_plan_guidance, _call_plan_guidance),
]
GROUNDED_IDS = [case.name for case in GROUNDED]


def _files(root: Path) -> set:
    """Return every path under root, so a refusal can be asserted to have written nothing."""
    return {path.relative_to(root) for path in root.rglob("*")}


# Every module that composes an action for a response payload. Three of them state theirs as
# module-level constants and are scanned as text; _next_actions builds its strings inline, so it is
# called instead. Both halves are needed and the completeness of the pair is itself asserted below.
_ACTION_MODULES = [
    "sra_agent_core.tools._next_actions",
    "sra_agent_core.helpers.grounding",
    "sra_agent_core.tools.plan._guidance",
    "sra_agent_core.tools.plan._tools",
    "sra_agent_core.agents.gap_analysis",
]

# The states next_actions distinguishes, as (missing_fields, findings, stories, plan document):
# nothing on record at all, an assessment with no plan, and a plan that predates the findings.
# Between them every sentence it composes is produced, which is what has to be checked -- a rule
# about delivered text holds over the branch that was not taken in the fixture too.
_LOADER_STATES = [
    ([{"field": "organization_id"}], None, None, None),
    ([], {"count": 3, "updated_at": _STAMP}, None, None),
    ([], {"count": 3, "updated_at": _STAMP}, {"count": 2}, {"assessment_timestamp": "2026-01-01"}),
]

# Producers whose actions exist only once composed, keyed by the module they live in so the coverage
# check below can tell that the constant scan's blind spot is somebody's business.
_INLINE_PRODUCERS: Dict[str, Callable[[], List[str]]] = {
    "sra_agent_core.tools._next_actions": lambda: [
        action for state in _LOADER_STATES for action in next_actions(*state)
    ],
    "sra_agent_core.helpers.grounding": lambda: [
        action for state in CORPUS_STATES for action in no_results_actions(corpus={"state": state})
    ]
    + corpus_state_topics_action({"state": "in_progress"}, ["a topic"])
    + no_results_actions(3, 0.4),
}


def _action_constants() -> List[Tuple[str, str, str]]:
    """Collect every module-level action constant across the producing modules.

    Returns:
        (module_name, constant_name, text) for each ``*_ACTION`` string, private ones included --
        gap_analysis keeps all four of its behind an underscore, and a rule about what reaches the
        customer does not care about a module's export list.
    """
    found: List[Tuple[str, str, str]] = []
    for module_name in _ACTION_MODULES:
        module = importlib.import_module(module_name)
        for name in sorted(dir(module)):
            value = getattr(module, name)
            if name.endswith("_ACTION") and isinstance(value, str):
                found.append((module_name, name, value))
    return found


ACTION_CONSTANTS = _action_constants()
ACTION_CONSTANT_IDS = [
    f"{module.rsplit('.', 1)[-1]}.{name}" for module, name, _ in ACTION_CONSTANTS
]


def _tool_names() -> set:
    """Every name a client could know one of this package's tools by.

    Derived from the export list rather than written out. The three copies of this rule that used to
    live beside three of the producers each carried a hand-listed three or four names, so the tools
    added after them were unchecked, which is the failure a rule stated in one place per producer
    always has.

    The prefixed MCP spellings are not enumerated here -- they live in sra-agent-mcp, and
    ``_names_a_tool`` already catches the bare ``sra_`` prefix they all share, which is what a
    Kiro-mangled name reduces to anyway.

    Returns:
        The Python names the Strands agent calls.
    """
    return {name for name in tools_package.__all__ if name.islower()}


TOOL_NAMES = _tool_names()


def _names_a_tool(action: str) -> List[str]:
    """Return the tool names appearing in an action, plus the prefix that catches the rest.

    Args:
        action: One action string, formatted or not.

    Returns:
        What was found, empty when the action names no tool. ``sra_`` is reported as itself: Kiro
        prefixes the MCP names again (mcp_sra_agent_sra_save_user_stories), so the exact spellings
        cannot be enumerated and the prefix is what they all share.
    """
    found = [name for name in sorted(TOOL_NAMES) if name in action]
    if "sra_" in action:
        found.append("sra_")
    return found


def _answered_context() -> Dict[str, Any]:
    """Build a context.json with every registry field answered by its own declared example.

    Derived from REQUIRED_INTERVIEW_FIELDS rather than written out, so a field added later does
    not silently leave this "complete" context incomplete and turn the guidance assertions into
    tests of the wrong branch.

    Returns:
        A context document in which no field is outstanding for any workflow.
    """
    context: Dict[str, Any] = {"schema_version": "1.0", "interview_answers": {}, "organization": {}}
    for field in REQUIRED_INTERVIEW_FIELDS.values():
        parent, subkey = field.persisted_path.split(".", 1)
        context[parent][subkey] = field.example
    return context


def _gated_by_signature() -> set:
    """Every exported tool whose signature takes customer_confirmed.

    Keyed on the signature rather than the MCP registry because this package has no MCP dependency
    -- and because the signature is what FastMCP derives the published schema from, so the two are
    the same fact read at different ends. Non-tool exports fall out on their own: they either are
    not lowercase callables or simply do not take the parameter.

    Returns:
        The Python names of the gated tools.
    """
    gated = set()
    for name in tools_package.__all__:
        attribute = getattr(tools_package, name)
        if not name.islower() or not callable(attribute):
            continue
        if "customer_confirmed" in inspect.signature(attribute).parameters:
            gated.add(name)
    return gated


class TestTheGatedTableIsComplete:
    """GATED is hand-maintained, so a gated tool added to the package but not to the table would
    silently skip every invariant below. Tie the table to the exported tools so that can't recur --
    this is the guard reset_sra_state was missing when it first shipped gated.

    A tool gated but never exported from tools/__init__ would still be invisible here;
    sra-agent-mcp's hardcoded count of registered gated tools is what catches that from the other
    side."""

    def test_every_gated_tool_is_in_the_table(self):
        gated = _gated_by_signature()
        covered = {case.name for case in GATED}
        assert gated == covered, f"GATED is out of sync with the tool package: {gated ^ covered}"


class TestTheGateIsCarriedByTheSignature:
    """The obligation has to arrive through the channel a client cannot drop.

    Asserted on the signature because that is what FastMCP builds the published input schema
    from; the schema side of the pair is asserted in sra-agent-mcp (see the module docstring).
    """

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_parameter_defaults_to_unconfirmed(self, case):
        """Defaulting True would make the gate opt-in, which is no gate at all.

        Last in the signature and defaulted, so it is also not a breaking change for a caller
        that passes arguments positionally.
        """
        parameters = inspect.signature(case.fn).parameters
        assert parameters["customer_confirmed"].annotation is bool
        assert parameters["customer_confirmed"].default is False
        assert list(parameters)[-1] == "customer_confirmed"

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_obligation_is_documented_in_the_tool_description(self, case):
        """The description travels with the schema, so it is where the rule can be stated.

        Asserted verbatim against the shared constant because four hand-written paraphrases of
        one rule is how they come to disagree, and the weakest of them becomes the real rule.
        """
        assert _normalized(CUSTOMER_CONFIRMED_DOC) in _normalized(case.fn.__doc__ or "")


class TestAnUnconfirmedCallWritesNothing:
    """The gate has to be a refusal, not a warning.

    Each of these is the call Kiro made with no steering delivered: a well-formed write with no
    approval behind it. The file-set comparison is the assertion that matters -- a refusal that
    still creates .sra/, or renames a file aside, has already changed the customer's project.
    """

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_it_refuses_and_touches_no_file(self, tmp_path, case):
        case.seed(tmp_path)
        before = _files(tmp_path)

        result = case.call(tmp_path)

        assert result["status"] == "error", result
        # confirmation_required rather than validation: the call was well formed and is waiting on
        # the customer, which is a different event from a malformed one and is counted separately.
        assert result["error_type"] == ErrorType.CONFIRMATION_REQUIRED
        assert "Nothing was written" in result["message"]
        assert _files(tmp_path) == before, "a refused call changed the project directory"

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_same_call_succeeds_once_confirmed(self, tmp_path, case):
        """Otherwise the refusal above could be any other failure wearing the gate's message.

        The file-set check runs in whichever direction the tool's write goes. For the six local
        writers a confirmed call has to leave something behind, or "it wrote nothing" and "it
        refused" are indistinguishable. For the uploader the same evidence is the opposite
        comparison: its write went to S3, so the project directory must come out untouched, and a
        confirmed upload that left a file there would be writing somewhere it never said it would.
        """
        case.seed(tmp_path)
        before = _files(tmp_path)

        case.call(tmp_path)
        result = case.call(tmp_path, customer_confirmed=True)

        assert result["status"] == "success", result
        if case.writes_locally:
            assert _files(tmp_path) > before, "a confirmed call wrote nothing"
        else:
            assert _files(tmp_path) == before, "a confirmed call wrote into the project directory"

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_refusal_says_what_it_would_have_written(self, tmp_path, case):
        """A refusal is a dry run: the agent must be able to quote it to the customer.

        Without the destination and the values, the agent has to describe a write it can only
        guess at -- or give up on the tool and use its client's own filesystem access instead.
        """
        case.seed(tmp_path)

        message = case.call(tmp_path)["message"]

        assert "Would write" in message
        assert "customer_confirmed=True" in message

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_refusal_names_where_it_would_have_written(self, tmp_path, case):
        """A count with no destination is not something a customer can approve.

        They are agreeing to a file appearing in their project directory, so the summary has to
        say which file -- a pattern for the timestamped exports, the fixed path for the save.
        """
        case.seed(tmp_path)

        assert case.dest in case.call(tmp_path)["message"]

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_the_refusal_quotes_no_timestamped_filename(self, tmp_path, case):
        """A stamp in the dry run is a promise about a name the confirmed call will not use.

        Each export takes its stamp when the write happens, and findings exports may take a -N
        suffix on collision, so the refused call's name is not the written one. The destination
        is a pattern for that reason, and the real name comes back in the success response.
        """
        case.seed(tmp_path)

        message = case.call(tmp_path)["message"]

        assert not re.search(r"-\d{4}-\d{2}-\d{2}", message), message


class TestAConfirmedCallNeedsItsDryRun:
    """A confirmed call writes only what this tool just showed as a dry run, and only once."""

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_a_confirmed_call_with_no_dry_run_writes_nothing(self, tmp_path, case):
        case.seed(tmp_path)
        before = _files(tmp_path)

        result = case.call(tmp_path, customer_confirmed=True)

        assert result["error_type"] == ErrorType.CONFIRMATION_REQUIRED, result
        assert "No dry run of this call has been shown" in result["message"]
        assert _files(tmp_path) == before, "a confirmed call with no dry run changed the project"

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_a_dry_run_for_another_project_does_not_count(self, tmp_path, case):
        shown, written = tmp_path / "shown", tmp_path / "written"
        for project in (shown, written):
            project.mkdir()
            case.seed(project)
        before = _files(written)

        case.call(shown)
        result = case.call(written, customer_confirmed=True)

        assert result["error_type"] == ErrorType.CONFIRMATION_REQUIRED, result
        assert _files(written) == before

    @pytest.mark.parametrize("case", GATED, ids=GATED_IDS)
    def test_one_dry_run_authorizes_one_write(self, tmp_path, case):
        case.seed(tmp_path)
        case.call(tmp_path)

        first = case.call(tmp_path, customer_confirmed=True)
        second = case.call(tmp_path, customer_confirmed=True)

        assert first["status"] == "success", first
        if case.name == "record_findings":
            # The first call resolved everything, so the second has nothing left to resolve and
            # is an ungated call that changes no finding.
            assert second["status"] == "success", second
            assert second["data"]["resolved"] == 0
        else:
            assert second["error_type"] == ErrorType.CONFIRMATION_REQUIRED, second


class TestTheInterviewRulesRideOnThePayload:
    """One question at a time, and confirm before saving, delivered with the questions."""

    def test_the_guidance_and_the_next_question_come_back_together(self, sra_dir):
        """The two facts an agent needs to pace the interview, in the response it already reads."""
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))

        data = load_sra_context(working_directory=str(sra_dir.parent))["data"]

        assert data["interview_guidance"] == INTERVIEW_GUIDANCE
        assert data["next_question"] == data["missing_fields"][0]

    def test_the_next_question_carries_the_whole_field_entry(self, sra_dir):
        """An agent that reads only next_question still gets the type, example and declinability.

        Reducing it to the question text would make the one key an agent is most likely to use
        the one key that cannot be answered from.
        """
        (sra_dir / "context.json").write_text(json.dumps({"schema_version": "1.0"}))

        question = load_sra_context(working_directory=str(sra_dir.parent))["data"]["next_question"]

        assert set(question) >= {"field", "description", "expected_type", "example", "declinable"}

    def test_both_are_null_once_nothing_is_outstanding(self, sra_dir):
        """Guidance for an interview that is not happening would sit in every later call."""
        (sra_dir / "context.json").write_text(json.dumps(_answered_context()))

        data = load_sra_context(working_directory=str(sra_dir.parent))["data"]

        assert data["interview_complete"] is True
        assert data["next_question"] is None
        assert data["interview_guidance"] is None

    def test_the_guidance_states_the_rules_prose_used_to_carry_alone(self):
        """The two that failed: the pacing, and the confirmation before the save."""
        assert "one at a time" in INTERVIEW_GUIDANCE
        assert "customer_confirmed" in INTERVIEW_GUIDANCE
        assert "approval" in INTERVIEW_GUIDANCE

    def test_the_guidance_names_neither_name_of_the_save_tool(self):
        """It is read by a Strands agent and by an MCP client, which have different names for it.

        save_sra_context to Strands, sra_save_context over MCP. This text goes to both, so either
        name would send half its readers looking for a tool their client does not list -- the same
        mistake the refusal message made, in the one channel a client cannot drop.
        """
        assert "save_sra_context" not in INTERVIEW_GUIDANCE
        assert "sra_save_context" not in INTERVIEW_GUIDANCE

    def test_the_drift_guidance_names_no_tool_and_requires_confirmation(self):
        """Returned with region_drift while the interview guidance is null, under the same rules."""
        assert "save_sra_context" not in REGION_DRIFT_GUIDANCE
        assert "sra_save_context" not in REGION_DRIFT_GUIDANCE
        assert "customer_confirmed" in REGION_DRIFT_GUIDANCE
        assert "save_as" in REGION_DRIFT_GUIDANCE


class TestWhatIsDeliberatelyNotGated:
    """An ungated writer has to be a decision on the record, not an oversight.

    record_findings is gated only when a call would resolve an open finding. Adding or updating
    findings is not, because the customer asked for the assessment and a prompt in every region
    would stall it.
    """

    def test_recording_new_findings_needs_no_confirmation(self, tmp_path):
        result = record_findings(
            findings=[
                {
                    "check_id": "SRA-GUARDDUTY-01",
                    "account_id": "111111111111",
                    "region": "us-east-1",
                    "existing_value": "no detector",
                    "gap_description": "GuardDuty is off",
                }
            ],
            working_directory=str(tmp_path),
            region="us-east-1",
        )
        assert result["status"] == "success", result
        assert result["data"]["recorded"] == 1

    def test_record_findings_documents_when_it_is_ungated(self):
        """Undocumented, the next writer copies the omission rather than the reasoning."""
        doc = _normalized(record_findings.__doc__ or "")
        assert "Recording new or updated findings needs no customer confirmation" in doc
        assert "would mark at least one open finding resolved does need it" in doc

    def test_reading_the_context_is_not_gated(self):
        """load_sra_context is called silently at session start; a prompt there gates hello."""
        assert "customer_confirmed" not in inspect.signature(load_sra_context).parameters


class TestTheGroundingRuleRidesOnTheDescription:
    """The other rule that was only ever prose, and the same channel argument.

    A whole assessment-to-user-story flow completed in Kiro with zero retrievals. The tool was
    registered and available; the rule requiring it was in FULL_SYSTEM_PROMPT, which arrives as
    ``FastMCP(instructions=...)`` and is discarded. So the obligation now lives in the description,
    which a client cannot drop and still call the tool.
    """

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_the_precedence_rule_is_stated_verbatim(self, case):
        """Every retrieving tool says the same thing about what its results outrank.

        Pinned against the constant rather than read for sense, because two paraphrases of "the
        knowledge base wins" eventually disagree about whether it wins, and the weaker one is the
        one a model will find first.
        """
        assert _normalized(KB_PRECEDENCE_DOC) in _normalized(case.fn.__doc__ or ""), case.name

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_it_says_when_to_call_it_before_it_says_what_it_does(self, case):
        """Mechanism first is how the old description read, and it went uncalled.

        The imperative has to be in the opening, not below a paragraph about semantic search: a
        model choosing between forty tools reads the first sentences of each.
        """
        doc = _normalized(case.fn.__doc__ or "")
        assert "Call this before" in doc, case.name
        assert doc.index("Call this before") < 200, doc[:200]

    def test_the_retrieval_tool_names_every_occasion_that_requires_it(self):
        """The full obligation, which only the general retrieval carries.

        A tool that retrieves for one occasion names that one -- retrieve_plan_guidance says
        "before generating requirements, an implementation plan or user stories" and nothing about
        answering questions, which it cannot be used for. This is the tool for all of them.
        """
        assert _normalized(KB_GROUNDING_DOC) in _normalized(retrieve_knowledge.__doc__ or "")

    def test_the_two_wordings_cannot_drift_apart(self):
        """The full obligation is the shared rule with the occasions prefixed, not a second rule."""
        assert KB_GROUNDING_DOC.endswith(KB_PRECEDENCE_DOC)

    def test_the_next_actions_belong_to_the_retrieval(self):
        """The knowledge base has no next_actions, so the rule says they come with the retrieval."""
        assert "If a retrieval returns no results, its next_actions say why" in KB_PRECEDENCE_DOC

    # That the words actually leave the process -- FastMCP building each description from __doc__,
    # and the gap-analysis tool pointing at the retrieval that must follow it -- is asserted in
    # sra-agent-mcp's test_server.py, against the registry this package cannot see.


class TestNoKnowledgeBaseMeansNoAnswer:
    """An unreachable knowledge base has to end the attempt, not redirect it to memory.

    With SRA_KNOWLEDGE_BASE_ID unset the retrieval used to return a validation error, which reads
    to a model as "your call was malformed" -- and the obvious repair for a malformed call is to
    stop making it and answer from what you already know. That is the one outcome these tools exist
    to prevent, so the failure is classified by what to do about it instead.
    """

    @pytest.fixture(autouse=True)
    def unconfigured(self, monkeypatch):
        """Strip the knowledge base configuration, which is the deployment being tested."""
        monkeypatch.delenv("SRA_KNOWLEDGE_BASE_ID", raising=False)

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_it_refuses_as_ungrounded_rather_than_as_a_bad_request(self, tmp_path, case):
        result = case.call(tmp_path)

        assert result["status"] == "error", result
        assert result["error_type"] == "ungrounded", case.name

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_the_refusal_names_the_missing_configuration(self, tmp_path, case):
        """The half written for whoever has to fix the deployment rather than for the model."""
        assert "SRA_KNOWLEDGE_BASE_ID" in case.call(tmp_path)["message"], case.name

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_the_refusal_says_not_to_answer_from_memory_instead(self, tmp_path, case):
        """An error type is a label; the instruction is the part that changes what happens next."""
        assert "your own knowledge" in case.call(tmp_path)["message"], case.name

    @pytest.mark.parametrize("case", GROUNDED, ids=GROUNDED_IDS)
    def test_no_content_comes_back_with_the_refusal(self, tmp_path, case):
        """Partial guidance beside a refusal is the degradation this is meant to rule out."""
        assert "data" not in case.call(tmp_path), case.name


class TestThePlanCannotBeWrittenBeforeTheGuidanceIsRetrieved:
    """A plan written after its guidance is retrieved, run with no steering at all.

    Nothing in this class configures a prompt, a steering file or an instruction. What holds the
    order is the retrieval recording its sources and the writer refusing a citation it cannot find
    there, so the order does not depend on the client delivering any steering.
    """

    def _log_events(self, working_dir: Path) -> List[str]:
        """The event types in the project's activity log, in the order they were appended.

        Args:
            working_dir: The project directory.

        Returns:
            The event types, empty when there is no log yet.
        """
        log = working_dir / ".sra" / "activity-log.jsonl"
        if not log.is_file():
            return []
        return [json.loads(line)["event_type"] for line in log.read_text().splitlines() if line]

    def test_the_retrieval_is_recorded_before_any_plan_exists(self, tmp_path, kb):
        """The ordering claim, asserted on the record rather than on a call count."""
        (tmp_path / ".sra").mkdir()

        result = _call_plan_guidance(tmp_path)

        assert result["status"] == "success", result
        assert KB_RETRIEVAL_EVENT in self._log_events(tmp_path)
        assert not (tmp_path / ".sra" / "user-stories.json").exists()

    def test_a_story_citing_nothing_retrieved_is_refused_and_the_same_story_saves_after(
        self, tmp_path, kb
    ):
        """The two halves in one test, because the ordering is the claim and not either half.

        "SRA best practice" is verbatim what four stories of the observed plan cited. Refusing it
        and then accepting the retrieved URI is what makes retrieval a precondition of the plan
        rather than advice about it.
        """
        (tmp_path / ".sra").mkdir()
        story = example_story()
        story["source"] = ["SRA best practice"]

        refused = confirmed(save_user_stories)([story], working_directory=str(tmp_path))

        assert refused["status"] == "error", refused
        assert "SRA best practice" in refused["message"]
        assert not (tmp_path / ".sra" / "user-stories.json").exists()

        retrieved = _call_plan_guidance(tmp_path)["data"]["citable_sources"]
        story["source"] = list(retrieved)
        saved = confirmed(save_user_stories)([story], working_directory=str(tmp_path))

        assert saved["status"] == "success", saved["message"]
        assert retrieved == [KB_URI]

    def test_the_query_is_composed_by_the_tool_and_not_by_the_model(self, tmp_path, kb):
        """A retrieval a model was never told to make also has no query a model wrote.

        The capability given here reaches the knowledge base as the query, and after an assessment
        the queries come from the check registry instead -- either way it is code that composes
        them, which is what makes "it retrieved" independent of what any prompt asked for.
        """
        (tmp_path / ".sra").mkdir()

        _call_plan_guidance(tmp_path)

        assert kb.retrieve.call_args.kwargs["retrievalQuery"]["text"] == KB_QUERY


class TestTheKnowledgeBaseIsNotInTheVerdictPath:
    """The boundary the deterministic assessment was built to hold.

    Verdicts are code over an AWS response, graded from the check registry. Guidance retrieved from
    the knowledge base is prose, and prose that could decide whether a check passed would put a
    model back in the one place the rewrite removed it from. So the retrieval tools must be
    unreachable from the assessment, not merely unused by it.
    """

    @pytest.mark.parametrize("tool", ["retrieve_knowledge", "retrieve_plan_guidance"])
    def test_no_check_takes_its_evidence_from_a_retrieval(self, tool):
        assert checks_for_tool(tool) == []

    @pytest.mark.parametrize("tool", ["retrieve_knowledge", "retrieve_plan_guidance"])
    def test_serving_no_check_is_declared_rather_than_left_to_be_noticed(self, tool):
        """Otherwise it reads as a wiring oversight, which is what EVIDENCE_ONLY_TOOLS is for."""
        assert tool in EVIDENCE_ONLY_TOOLS

    def test_the_assessment_calls_nothing_that_reads_the_knowledge_base(self):
        """A source scan, because an unused import is one edit away from a used one.

        Names, not prose: gap_analysis.py discusses the knowledge base at length -- it has to, to
        say what the next step owes it -- and what must not appear is a tool, a client or a
        parameter that would let this code read it.
        """
        assess_dir = Path(gap_analysis_module.__file__).parent.parent / "assess"
        sources = list(assess_dir.rglob("*.py")) + [Path(gap_analysis_module.__file__)]
        assert len(sources) > 1, "the assessment package was not found"
        for path in sources:
            text = path.read_text(encoding="utf-8")
            for name in (
                "retrieve_knowledge",
                "retrieve_plan_guidance",
                "bedrock-agent-runtime",
                "knowledgeBaseId",
            ):
                assert name not in text, f"{path.name} names {name}"


class TestNoActionNamesTheToolThatPerformsIt:
    """The rule every payload-borne action obeys, asserted once over every module that writes one.

    The same text reaches a Strands agent, an MCP client and Kiro, which know the plan writer as
    save_user_stories, sra_save_user_stories and mcp_sra_agent_sra_save_user_stories. Naming any one
    of them sends the other two readers looking for a tool their client does not list, and a model
    that cannot find the tool it was told to call does not stop -- it can write the file with the
    client's own filesystem tool instead. So an action describes the outcome and leaves
    the model to pick the tool from the list its client gave it.

    Delivery, which is what this file is for: three near-identical copies of this test used to sit
    beside three of the producers, each checking its own hand-written three or four names, and the
    producer added after them was covered by none of them. Here the names come from the export list
    and the producers are enumerated, so the next one either joins the scan or fails the coverage
    check below.
    """

    def test_the_names_it_forbids_are_the_ones_clients_were_actually_given(self):
        """A derivation that quietly returned nothing would pass every assertion under it.

        The prefixed spellings are not in TOOL_NAMES -- they are registered in sra-agent-mcp, which
        this package cannot import -- so what is asserted for them is the ``sra_`` prefix they all
        reduce to, which is the half of the rule enforceable from here.
        """
        assert len(TOOL_NAMES) > 20
        assert "save_user_stories" in TOOL_NAMES
        assert _names_a_tool("call sra_save_user_stories") == ["save_user_stories", "sra_"]

    def test_every_producer_is_reached_by_one_of_the_two_scans(self):
        """The completeness gate, and the reason the inline half exists.

        A module whose actions are composed in the body contributes no constant, so a scan of
        constants alone reports it as clean while checking none of its text. _next_actions is that
        module today and was the one the old per-producer copies covered least directly.
        """
        scanned = {module for module, _, _ in ACTION_CONSTANTS} | set(_INLINE_PRODUCERS)
        assert scanned == set(_ACTION_MODULES)

    def test_the_constants_were_found_rather_than_the_scan_coming_back_empty(self):
        assert len(ACTION_CONSTANTS) >= 10

    @pytest.mark.parametrize(
        "text", [text for _, _, text in ACTION_CONSTANTS], ids=ACTION_CONSTANT_IDS
    )
    def test_no_action_constant_names_a_tool(self, text):
        assert _names_a_tool(text) == []

    @pytest.mark.parametrize(
        "module", sorted(_INLINE_PRODUCERS), ids=lambda name: name.rsplit(".", 1)[-1]
    )
    def test_no_composed_action_names_a_tool(self, module):
        """The other half: strings that exist only once the branch that builds them is taken."""
        actions = _INLINE_PRODUCERS[module]()

        assert actions
        for action in actions:
            assert _names_a_tool(action) == [], action

    def test_a_live_payload_carries_no_tool_name(self, tmp_path, kb):
        """Through the tool rather than through its constants, because a payload is what a model
        reads: the formatted values land in these sentences too, and a check id or a topic
        substituted into one is as much of the delivered text as the template around it."""
        actions = _call_plan_guidance(tmp_path)["data"]["next_actions"]

        assert actions
        for action in actions:
            assert _names_a_tool(action) == [], action


class TestTheConfirmedHelper:
    """conftest.confirmed() fails, naming the tool, when a dry run writes."""

    def test_a_dry_run_that_succeeds_fails_naming_the_tool(self):
        from conftest import confirmed

        def writes_without_asking(**kwargs):
            return {"status": "success", "data": {}}

        with pytest.raises(AssertionError, match="writes_without_asking succeeded without"):
            confirmed(writes_without_asking)()
