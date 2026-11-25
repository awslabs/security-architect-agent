# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Prompt loading utilities for Security Architect Agent for AWS.

Prompts are stored as plain text files in this directory so they can be
iterated on independently of code changes. Use load_prompt() to read them
at runtime.
"""

from pathlib import Path
from types import MappingProxyType
from typing import Iterable, Literal, Mapping, NamedTuple, Tuple, get_args

_PROMPTS_DIR = Path(__file__).parent


def load_prompt(name: str) -> str:
    """Load a prompt file by name from the prompts directory.

    Args:
        name: Filename (e.g. 'system_prompt.txt').

    Returns:
        The prompt text content, stripped of trailing whitespace.

    Raises:
        FileNotFoundError: If the prompt file does not exist.
    """
    path = _PROMPTS_DIR / name
    # Prompts contain non-ASCII; the locale default is cp1252 on Windows.
    return path.read_text(encoding="utf-8").strip()


# How each prompt file reaches the model. The only channel that ships inside the artifact is
# FULL_SYSTEM_PROMPT, which the MCP server sends as instructions= -- optional in MCP, and observed
# being discarded (test_steering_independence.py). Everything not composed is excluded on purpose,
# and its note says what delivers it instead. Strings rather than an Enum, as in assess/_verdict.py;
# Channel is the closed set, so mypy rejects an entry whose channel is not one of these.
Channel = Literal["composed", "excluded"]
CHANNEL_COMPOSED: Channel = "composed"  # joined into FULL_SYSTEM_PROMPT
CHANNEL_EXCLUDED: Channel = "excluded"  # not composed; the note names what delivers it instead

VALID_CHANNELS = frozenset(get_args(Channel))


class PromptEntry(NamedTuple):
    """One prompt file, the channel that delivers it, and the code its guidance relies on.

    ``note`` is required on an excluded entry: why it is held back and what delivers it instead.
    On a composed entry it records which of the file's rules still reach the model when a client
    drops instructions=, and which reach it only through that channel.

    ``depends_on`` names the code the file's guidance describes, as ``"module:attribute"``. A
    composed entry's dependency must exist, and an excluded entry whose dependency exists is
    stale; test_prompts.py walks the table and enforces both.
    """

    filename: str
    channel: Channel
    note: str = ""
    depends_on: str = ""


# The single declaration of the delivered set. Order is the compose order for FULL_SYSTEM_PROMPT:
# recording precedes export, because the export prompt refers to the file recording produces. The
# first thirteen are the files composed before this table existed, unchanged and in their original
# order.
PROMPT_DELIVERY: Tuple[PromptEntry, ...] = (
    PromptEntry("system_prompt.txt", CHANNEL_COMPOSED),
    PromptEntry("interview_prompting.txt", CHANNEL_COMPOSED),
    PromptEntry("human_gating.txt", CHANNEL_COMPOSED),
    PromptEntry("requirement_generation.txt", CHANNEL_COMPOSED),
    PromptEntry("architecture_diagrams.txt", CHANNEL_COMPOSED),
    PromptEntry("recording_findings.txt", CHANNEL_COMPOSED),
    PromptEntry("findings_export.txt", CHANNEL_COMPOSED),
    PromptEntry("capability_scope.txt", CHANNEL_COMPOSED),
    PromptEntry("prebuilt_context_sources.txt", CHANNEL_COMPOSED),
    PromptEntry("session_persistence.txt", CHANNEL_COMPOSED),
    PromptEntry("intent_routing.txt", CHANNEL_COMPOSED),
    PromptEntry("context_deletion_prevention.txt", CHANNEL_COMPOSED),
    PromptEntry("custom_context_extension.txt", CHANNEL_COMPOSED),
    PromptEntry(
        "activity_logging.txt",
        CHANNEL_COMPOSED,
        "Survives without instructions=: the events to log, and a warning not to pass raw "
        "secrets, are both in the sra_log_activity description.",
        "sra_agent_core.tools.log_activity:log_activity",
    ),
    PromptEntry(
        "output_format_and_tone_guidance.txt",
        CHANNEL_COMPOSED,
        "Style guidance only, so nothing load-bearing is lost when instructions= is dropped.",
    ),
    PromptEntry(
        "data_boundaries.txt",
        CHANNEL_COMPOSED,
        "Survives without instructions=: the export writers insert the disclaimer, and member "
        "accounts are reached through a read-only role, and the untrusted tool output rule also "
        "reaches the model as untrusted_data_notice on every response that labels text. The "
        "retention rule reaches the model only through instructions=.",
        "sra_agent_core.helpers.disclaimer:EXPORT_DISCLAIMER",
    ),
    PromptEntry(
        "risk_scoring.txt",
        CHANNEL_COMPOSED,
        "Presentation guidance only (the rollup and the priority mapping), so nothing "
        "load-bearing is lost when instructions= is dropped.",
    ),
    PromptEntry(
        "assessment_less_operation.txt",
        CHANNEL_COMPOSED,
        "Survives without instructions=: the knowledge base obligation is in the retrieving "
        "tools' descriptions (test_steering_independence.py). The annotation rule is "
        "instructions= only.",
        "sra_agent_core.tools.retrieve_knowledge:retrieve_knowledge",
    ),
    PromptEntry(
        "plan_and_user_story_output.txt",
        CHANNEL_COMPOSED,
        "Survives without instructions=: sra_save_user_stories enforces customer_confirmed, the "
        "flat story shape and the citations. The scope confirmation gate is instructions= only.",
        "sra_agent_core.tools.plan._tools:save_user_stories",
    ),
    PromptEntry(
        "uninstall_process.txt",
        CHANNEL_EXCLUDED,
        "Not composed, and nothing else delivers it. Customers follow the README's Removing it "
        "section, the procedure this file points at.",
    ),
)


def _check_delivery(entries: Iterable[PromptEntry]) -> None:
    """Reject the table defects nothing downstream would notice.

    A channel outside VALID_CHANNELS drops its file from every delivery path, which is the defect
    this table exists to prevent (mypy also catches it statically; this catches it anywhere mypy
    did not run). A duplicate entry composes the same file twice. An excluded entry without a note
    is a file held back with no record of what delivers it. A filename with no file behind it would
    otherwise fail later with an error that does not name the row, and a ``depends_on`` that is not
    ``"module:attribute"`` would break the dependency test rather than state what is wrong.

    Args:
        entries: The delivery table to validate.

    Raises:
        ValueError: On the first defect class found, naming every offending file.
    """
    entries = tuple(entries)
    unknown = [e.filename for e in entries if e.channel not in VALID_CHANNELS]
    if unknown:
        raise ValueError(f"PROMPT_DELIVERY entries with an undeclared channel: {unknown}")
    filenames = [e.filename for e in entries]
    duplicates = sorted({name for name in filenames if filenames.count(name) > 1})
    if duplicates:
        raise ValueError(f"PROMPT_DELIVERY lists these files more than once: {duplicates}")
    unexplained = [e.filename for e in entries if e.channel != CHANNEL_COMPOSED and not e.note]
    if unexplained:
        raise ValueError(f"Excluded PROMPT_DELIVERY entries with no note: {unexplained}")
    missing = [e.filename for e in entries if not (_PROMPTS_DIR / e.filename).is_file()]
    if missing:
        raise ValueError(f"PROMPT_DELIVERY entries with no file in prompts/: {missing}")
    malformed = [e.filename for e in entries if e.depends_on and e.depends_on.count(":") != 1]
    if malformed:
        raise ValueError(f"PROMPT_DELIVERY depends_on must be 'module:attribute': {malformed}")


# Before _PROMPT_TEXT is built, so a bad row fails here with its filename rather than there.
_check_delivery(PROMPT_DELIVERY)

# Each file's text, loaded once from the filename in its table row, so a row cannot pair one file's
# name with another file's text. The named constants below are views into this.
_PROMPT_TEXT: Mapping[str, str] = MappingProxyType(
    {entry.filename: load_prompt(entry.filename) for entry in PROMPT_DELIVERY}
)

SYSTEM_PROMPT = _PROMPT_TEXT["system_prompt.txt"]
INTERVIEW_PROMPTING = _PROMPT_TEXT["interview_prompting.txt"]
HUMAN_GATING = _PROMPT_TEXT["human_gating.txt"]
REQUIREMENT_GENERATION = _PROMPT_TEXT["requirement_generation.txt"]
ARCHITECTURE_DIAGRAMS = _PROMPT_TEXT["architecture_diagrams.txt"]
RECORDING_FINDINGS = _PROMPT_TEXT["recording_findings.txt"]
FINDINGS_EXPORT = _PROMPT_TEXT["findings_export.txt"]
ASSESSMENT_LESS_OPERATION = _PROMPT_TEXT["assessment_less_operation.txt"]
PLAN_AND_USER_STORY_OUTPUT = _PROMPT_TEXT["plan_and_user_story_output.txt"]
RISK_SCORING = _PROMPT_TEXT["risk_scoring.txt"]
DATA_BOUNDARIES = _PROMPT_TEXT["data_boundaries.txt"]
CONTEXT_DELETION_PREVENTION = _PROMPT_TEXT["context_deletion_prevention.txt"]
CAPABILITY_SCOPE = _PROMPT_TEXT["capability_scope.txt"]
PREBUILT_CONTEXT_SOURCES = _PROMPT_TEXT["prebuilt_context_sources.txt"]
SESSION_PERSISTENCE = _PROMPT_TEXT["session_persistence.txt"]
INTENT_ROUTING = _PROMPT_TEXT["intent_routing.txt"]
ACTIVITY_LOGGING = _PROMPT_TEXT["activity_logging.txt"]
OUTPUT_FORMAT_AND_TONE_GUIDANCE = _PROMPT_TEXT["output_format_and_tone_guidance.txt"]
CUSTOM_CONTEXT_EXTENSION = _PROMPT_TEXT["custom_context_extension.txt"]
UNINSTALL_PROCESS = _PROMPT_TEXT["uninstall_process.txt"]

# Anchors into HUMAN_GATING. The first two bound the gate list against the exempt list, so a check
# scoped to one section cannot be satisfied by a mention in the other -- a gated tool named only
# under "do NOT need confirmation" would pass an unscoped `in HUMAN_GATING` while its real gate line
# was gone. The third is the declaration for the one gated write whose effects are not local:
# sra_ingest_custom_context takes customer_confirmed and refuses without it, so this bullet is no
# longer the enforcement -- it used to be, which is why the anchor exists. What it is now is the one
# place the steering says a customer document leaves the machine at all, and the phrase the
# gate-list check indexes on, so deleting the line still costs something: not the gate, but every
# instruction about listing the files first and confirming the batch once.
#
# Here rather than in either test suite because both index into this prompt -- sra-agent-core's
# test_prompts.py for the prose-only gates, sra-agent-mcp's test_prompt_delivery.py for the
# registry-keyed checks -- and a reword of human_gating.txt has to break in one place, not two.
GATE_DECLARATION_ANCHOR = "enforce their own gate"
EXEMPT_HEADING = "You do NOT need confirmation for:"
KB_UPLOAD_GATE = "Uploading customer documents to the Knowledge Base"


def gate_list() -> str:
    """The steering from the customer_confirmed declaration up to the exempt heading: the gate
    paragraph and the 'MUST ask ... these too' bullets.

    A gated tool or prompt-only phrase must be named in here, not merely somewhere in the blob
    where an exempt-list mention -- or the 'Human Gating:' title above the declaration -- would
    satisfy the check. Both anchors bound the slice, so it cannot widen: renaming either raises
    ValueError from index(), and reordering the two sections raises the ValueError below, since a
    start past the stop would otherwise slice to "" -- failing every containment check with no
    indication that the prose, not the gate, is what moved.

    Here rather than in either test suite for the same reason the anchors are: the slice is a
    property of human_gating.txt, and it lived twice -- once per package -- so a reword of the
    prose broke in a package that does not own it. No production caller: the agent is steered by
    HUMAN_GATING whole. Both test suites call gate_list(); only sra-agent-mcp's calls exempt_list().

    Raises:
        ValueError: If either anchor is absent, or the exempt heading precedes the declaration.
    """
    start = HUMAN_GATING.index(GATE_DECLARATION_ANCHOR)
    stop = HUMAN_GATING.index(EXEMPT_HEADING)
    if stop < start:
        raise ValueError(
            f"human_gating.txt has {EXEMPT_HEADING!r} before {GATE_DECLARATION_ANCHOR!r}; "
            "the gate list must precede the exempt list for this slice to bound it"
        )
    return HUMAN_GATING[start:stop]


def exempt_list() -> str:
    """The steering from the exempt heading onward: the 'do NOT need confirmation' bullets.

    The complement of gate_list(); see it for why both live beside the prose.

    One anchor bounds this slice, so it does not check ordering the way gate_list() does: were the
    exempt heading ever moved above the declaration, this would widen to swallow the gate bullets,
    and a phrase living only in the gate list would satisfy the scoped exempt-list check that reads
    it. gate_list() raises on that ordering and both suites call it, so the reorder cannot pass
    silently -- that is where the invariant is enforced, not here.
    """
    return HUMAN_GATING[HUMAN_GATING.index(EXEMPT_HEADING) :]


# Composed full prompt: system prompt + all modular steering prompts, from the table above.
# Use this when initializing the agent to include all behavioral guidance.
FULL_SYSTEM_PROMPT = "\n\n".join(
    _PROMPT_TEXT[entry.filename] for entry in PROMPT_DELIVERY if entry.channel == CHANNEL_COMPOSED
)
