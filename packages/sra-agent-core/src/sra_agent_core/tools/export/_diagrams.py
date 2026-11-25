# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Architecture diagram export tool for Security Architect Agent for AWS.

Assembles the Mermaid diagrams the agent generated during the session into a single
markdown file with labeled sections and per-diagram legends.

The agent supplies the Mermaid markup; this tool owns the file: section order and
labels, legends, the Current State skip rule, and the collision-guarded write.
Generation stays in the steering prompt because deciding what to draw is a reasoning
task, while producing a stable, testable artifact is not.

Naming and writing go through helpers.export_io, the same path export_findings takes: one
filename convention between the two, and an O_EXCL create, so neither can land on a file
the other wrote. export_user_stories shares that write and its guarantee but not the
naming -- it stamps to the microsecond, where export_filename stamps to the second.
"""

import html
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    MARKDOWN_DISCLAIMER_BLOCK,
    ToolResponse,
    export_directory_refusal,
    export_filename,
    export_filename_pattern,
    observe_tool,
    require_confirmation,
    resolve_working_dir,
    success_response,
    unexpected_error,
    utc_now,
    validation_error,
    write_new_export,
)
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._context_io import _FINDINGS_FILE, get_sra_dir
from sra_agent_core.tools.export._legends import (
    CURRENT_STATE_LEGEND,
    OU_STRUCTURE_LEGEND,
    TARGET_STATE_LEGEND,
)
from sra_agent_core.tools.findings import has_open_findings

logger = logging.getLogger(__name__)

# Bound on a single diagram's markup. Mermaid diagrams are text; a readable
# architecture diagram is a few KB at most, so this only trips on a runaway
# generation and keeps the written file bounded.
_MAX_DIAGRAM_CHARS = 100_000

# Section headings, in the order they appear in the exported document. The Current
# State label is referenced by the skip logic, so it is a constant rather than a
# repeated literal.
_OU_STRUCTURE_LABEL = "OU Structure"
_CURRENT_STATE_LABEL = "Current State"
_TARGET_STATE_LABEL = "Target State"

# The schema version of the exported document's structure. Bump it if section labels or
# ordering change, so downstream consumers of the file can tell the layouts apart.
_EXPORT_SCHEMA_VERSION = "1.0"

# The artifact kind and extension the shared filename helpers build from, giving
# sra-architecture-<timestamp>.md. Named here rather than inlined at the two call sites
# because one of them writes the file and the other tells the customer its name, and those
# two disagreeing is the failure this module's naming is supposed to prevent.
_EXPORT_TYPE = "architecture"
_EXPORT_FORMAT = "md"

# Matches a fenced code block wrapping the whole diagram, with or without a language
# tag. The agent is asked for bare markup but often returns a fenced block; stripping
# it here means the tool emits exactly one fence per section either way.
_FENCE_PATTERN = re.compile(
    r"\A\s*```[ \t]*[A-Za-z0-9_-]*[ \t]*\r?\n(?P<body>.*?)\r?\n?[ \t]*```\s*\Z",
    re.DOTALL,
)

# A fence line left inside the markup once the outer fence is stripped. Mermaid never needs one,
# and in the exported markdown it would close the mermaid block, so whatever follows it would be
# written as markdown: links, images, or instructions for an agent that reads the file. Mermaid's
# own backtick strings sit inside a label, never at the start of a line, so they do not match.
_INNER_FENCE_PATTERN = re.compile(r"^[ \t]*(```|~~~)", re.MULTILINE)
# Mermaid that changes how the file renders or what a click does, none of which an SRA diagram
# needs. Each entry is (pattern, what it is, the text it is matched against): _RAW is the markup
# as sent, _OUTSIDE_LABELS has comment lines, quoted labels and edge text blanked
# (_without_label_text), _DECODED has entities decoded line by line (_decoded), and
# _DECODED_AS_URL is also matched with tabs and line breaks removed, as a URL parser drops them.
#
# The keyword pattern has no statement anchor on purpose. Anchored to the places a statement can
# start, it missed a ';', the end of a subgraph and an accDescr block, so the keyword is refused
# anywhere outside labels; a lowercase keyword in an unquoted label is refused too, and the
# message names the line so the label can be quoted. Entities are decoded rather than refused
# because #...; is also the shape of a classDef color (fill:#060;).
_RAW, _OUTSIDE_LABELS, _DECODED, _DECODED_AS_URL = "raw", "outside labels", "decoded", "url"
_ACTIVE_MERMAID_PATTERNS: Tuple[Tuple[re.Pattern, str, str], ...] = (
    # An init directive, %%{...}%%.
    (re.compile(r"%%\{"), "an init directive (%%{...}%%)", _RAW),
    # A front-matter block opening on the first line.
    (re.compile(r"\A---[ \t]*$", re.MULTILINE), "a front-matter config block", _RAW),
    # Shape data, A@{ ... }, which carries image nodes and their string escapes.
    (re.compile(r"@\{"), "shape data (@{...})", _RAW),
    # Any backslash, which a URL reads as '/' and shape data reads as an escape.
    (re.compile(r"\\"), "a backslash", _RAW),
    # The interaction keywords as lowercase words, as the flowchart lexer matches them.
    (
        re.compile(r"\b(click|link|callback)\b"),
        "the word click, link or callback outside a quoted label",
        _OUTSIDE_LABELS,
    ),
    # A '<' followed at once by a letter, '/' and a letter, '!' or '?', other than <br>.
    (
        re.compile(r"<(?!/?br\s*/?>)(?:/?[a-z]|[!?])", re.IGNORECASE),
        "an HTML tag other than <br>",
        _DECODED,
    ),
    # An href attribute name or a javascript: scheme.
    (re.compile(r"\bhref\b|javascript:", re.IGNORECASE), "a link", _DECODED_AS_URL),
    # http:// or https://, or a scheme-relative //host. An s3:// URI is not matched.
    (
        re.compile(r"https?://|(?<![\w:/])//(?=\w)", re.IGNORECASE),
        "a web address",
        _DECODED_AS_URL,
    ),
)
# Mermaid's entity syntax: #60; for a number, #lt; for a name. Mermaid rewrites it to &...; before
# the browser decodes it. #x3c; is read as hex too, which Mermaid does not do; decoding more than a
# renderer does can only refuse more.
_MERMAID_ENTITY_PATTERN = re.compile(r"(?<!&)#(\w+);")
# Decoding stops once a pass changes nothing. Each pass that changes the text shortens it or turns
# a # into a &, so it ends; the cap only bounds the work.
_MAX_DECODE_PASSES = 20
# Comments, label and edge text, blanked before the keyword pattern runs. Each is narrower than
# Mermaid's own rule on purpose: text blanked here is text the keyword pattern cannot see, so a
# span Mermaid would read as code must never match. A comment counts only when it is a whole line,
# which Mermaid deletes before parsing, and only after spaces, tabs, U+00A0 or U+FEFF, a subset
# of the whitespace Mermaid allows there (Python's \s also takes control characters JavaScript's
# does not). A quoted string counts only when it opens right after a node shape or edge-label
# opener and closes on the same line, and edge text only when its pipe follows an arrow (-->,
# ---, ==>, -.->) and it holds no quote.
_COMMENT_LINE_PATTERN = re.compile(r"^[ \t\u00a0\ufeff]*%%(?!\{)[^\n]*", re.MULTILINE)
_QUOTED_LABEL_PATTERN = re.compile(r'(?<=[\[({>|])([ \t]*)"[^"\n]*"')
_EDGE_TEXT_PATTERN = re.compile(r'(?<=[->=])([ \t]*)\|[^|"\n]*\|')
# How much of the offending line a refusal quotes, so the model can tell which text to change.
_MAX_QUOTED_LINE_CHARS = 120
# The diagram type the export takes: a flowchart, named on the first line once comment lines are
# removed. Other types have grammars the patterns above do not model.
_LEADING_COMMENTS_PATTERN = re.compile(r"(?:[\s\ufeff]*%%(?!\{)[^\n]*(?:\n|\Z))*")
_FLOWCHART_PATTERN = re.compile(r"[\s\ufeff]*(graph|flowchart)\b")
# Text in a node label that says a control is absent or deficient. Mermaid's default
# border is solid, and CURRENT_STATE_LEGEND certifies a solid border as "currently
# enabled", so a gap named in a label but left unstyled renders as its own opposite.
#
# Two patterns because the two forms need different case rules. Prose is matched
# case-insensitively, since how the model phrases a label varies. Severity tags are
# matched case-sensitively: the prompt asks for them in caps, and matching any case
# would flag benign labels like "Medium Severity Alerts Topic" on a healthy diagram.
_GAP_PROSE_PATTERN = re.compile(
    r"\b(NOT ENABLED|NOT CONFIGURED|NOT RECORDING|DISABLED|MISSING|ABSENT|NO RECORDER)\b",
    re.IGNORECASE,
)
_SEVERITY_TAG_PATTERN = re.compile(r"\b(HIGH|MEDIUM|LOW)\b")

# The classDef that produces a dashed border. Only the property is matched, not a class
# name: the prompt suggests `classDef gap`, but any class name styling a dashed border
# satisfies the legend, and pinning the name would reject valid markup.
_DASHED_STYLE_PATTERN = re.compile(r"stroke-dasharray", re.IGNORECASE)

# CommonMark ends a line at \n, \r\n or a lone \r, and re.MULTILINE's ^ only follows \n. Normalized
# before validation and writing, so the checks below see the same lines a renderer will.
_LINE_ENDING_PATTERN = re.compile(r"\r\n?")


def _strip_fence(markup: str) -> str:
    """Remove a surrounding markdown code fence from diagram markup, if present.

    Args:
        markup: Raw diagram markup as supplied by the agent.

    Returns:
        The markup with every line ending as \\n, one enclosing code fence removed and outer
        whitespace stripped. Unfenced input is otherwise unchanged.
    """
    markup = _LINE_ENDING_PATTERN.sub("\n", markup)
    match = _FENCE_PATTERN.match(markup)
    if match:
        return match.group("body").strip()
    return markup.strip()


def _is_flowchart(markup: str) -> bool:
    """Say whether markup is a Mermaid flowchart, the way Mermaid decides it.

    Args:
        markup: Fence-free Mermaid markup.

    Returns:
        True when the first line after any comment lines starts with graph or flowchart.
    """
    comments = _LEADING_COMMENTS_PATTERN.match(markup)
    return _FLOWCHART_PATTERN.match(markup, comments.end() if comments else 0) is not None


def _build_section(label: str, markup: str, legend: str) -> str:
    """Render one diagram as a labeled markdown section.

    Args:
        label: Human-readable section heading (e.g. "OU Structure").
        markup: Fence-free Mermaid markup.
        legend: The legend text for this diagram type.

    Returns:
        The section as markdown: heading, fenced mermaid block, then the legend.
    """
    return f"## {label}\n\n```mermaid\n{markup}\n```\n\n{legend}"


def _build_document(sections: List[str], generated_at: str) -> str:
    """Assemble the full markdown document from its rendered sections.

    Args:
        sections: Rendered section strings, already in display order.
        generated_at: ISO 8601 UTC timestamp for the header.

    Returns:
        The complete markdown document text, newline-terminated.
    """
    header = (
        "# SRA Architecture Diagrams\n\n"
        f"- **Generated:** {generated_at}\n"
        f"- **Export schema version:** {_EXPORT_SCHEMA_VERSION}\n\n"
        f"{MARKDOWN_DISCLAIMER_BLOCK}"
    )
    return "\n\n".join([header, *sections]) + "\n"


def _unstyled_gap_labels(markup: str) -> List[str]:
    """Return gap wording found in a current-state diagram that has no dashed styling.

    The legend appended to the Current State section states that a solid border means a
    control is currently enabled. Mermaid draws a solid border by default, so a node
    whose label says the control is absent, but which carries no dashed-border classDef,
    renders as the opposite of what its own label says and of what the legend certifies.
    Detecting the disagreement needs both halves: gap wording present, styling absent.

    Args:
        markup: Fence-free Mermaid markup for the current-state diagram.

    Returns:
        The distinct gap terms found when no dashed styling is present, in the order
        they appear. Empty when the markup is styled or names no gaps.
    """
    if _DASHED_STYLE_PATTERN.search(markup):
        return []
    seen: List[str] = []
    for pattern in (_GAP_PROSE_PATTERN, _SEVERITY_TAG_PATTERN):
        for match in pattern.finditer(markup):
            term = match.group(0).upper()
            if term not in seen:
                seen.append(term)
    return seen


def _without_label_text(markup: str) -> str:
    """Blank comment lines, quoted labels and edge text, keeping every other character in place.

    Args:
        markup: Fence-free Mermaid markup.

    Returns:
        The markup with each span _COMMENT_LINE_PATTERN, _QUOTED_LABEL_PATTERN or
        _EDGE_TEXT_PATTERN matches replaced by spaces of the same length, so a match in it is at
        the same offset in ``markup``. Comments go first, so a quote in one is not taken for a
        label's. When a quote is left over, the markup's quoting is not the simple kind those
        patterns model, so nothing is blanked and the keyword pattern sees all of it.
    """

    def blank(match: "re.Match[str]") -> str:
        return " " * len(match.group(0))

    blanked = _COMMENT_LINE_PATTERN.sub(blank, markup)
    blanked = _EDGE_TEXT_PATTERN.sub(blank, _QUOTED_LABEL_PATTERN.sub(blank, blanked))
    return markup if '"' in blanked else blanked


def _line_at(markup: str, offset: int) -> str:
    """The line holding ``offset``, stripped and cut to _MAX_QUOTED_LINE_CHARS, for a refusal."""
    start = markup.rfind("\n", 0, offset) + 1
    end = markup.find("\n", offset)
    return _shortened(markup[start : end if end != -1 else len(markup)])


def _shortened(line: str) -> str:
    line = line.strip()
    if len(line) > _MAX_QUOTED_LINE_CHARS:
        return line[:_MAX_QUOTED_LINE_CHARS] + "..."
    return line


def _decoded(line: str) -> Optional[str]:
    """Decode HTML entities and Mermaid's #...; entities in one line, until a pass changes nothing.

    Args:
        line: One line of markup. An entity cannot span a line break.

    Returns:
        The decoded line, or None when it still changes after _MAX_DECODE_PASSES passes, which is
        markup nested too deeply to say what a browser would see.
    """

    def to_html(match: "re.Match[str]") -> str:
        name = match.group(1)
        if name.isdigit() or re.fullmatch(r"x[0-9a-fA-F]+", name):
            return f"&#{name};"
        return f"&{name};"

    for _ in range(_MAX_DECODE_PASSES):
        # HTML entities first, so the #47; inside an &#47; is not also read as Mermaid's.
        decoded = _MERMAID_ENTITY_PATTERN.sub(to_html, html.unescape(line))
        if decoded == line:
            return line
        line = decoded
    return None


def _offending_line(pattern: re.Pattern, view: str, markup: str, outside: str) -> Optional[str]:
    """The line a pattern matches in, read the way ``view`` says, or None when it matches nowhere.

    Args:
        pattern: One of _ACTIVE_MERMAID_PATTERNS.
        view: _RAW and _OUTSIDE_LABELS match the markup, or the markup with label text blanked;
            _DECODED matches each line decoded; _DECODED_AS_URL also matches the raw line, each
            line decoded with tabs removed, and every line decoded and joined with no break.
        markup: Fence-free Mermaid markup.
        outside: ``_without_label_text(markup)``.

    Returns:
        The line, as sent, for the refusal to quote. For a match across a line break, the two
        lines it joins.
    """
    if view in (_RAW, _OUTSIDE_LABELS):
        # Blanking keeps offsets, so the line is read from the markup as sent. The match's last
        # character, since a match can start with the line break before it.
        match = pattern.search(outside if view == _OUTSIDE_LABELS else markup)
        return _line_at(markup, match.end() - 1) if match else None
    lines = markup.split("\n")
    decoded = [_decoded(line) or "" for line in lines]
    for line, text in zip(lines, decoded):
        if view == _DECODED_AS_URL:
            text = text.replace("\t", "")
            if pattern.search(line):
                return _shortened(line)
        if pattern.search(text):
            return _shortened(line)
    if view == _DECODED_AS_URL and pattern.search("".join(t.replace("\t", "") for t in decoded)):
        for i in range(len(lines) - 1):
            if pattern.search((decoded[i] + decoded[i + 1]).replace("\t", "")):
                return _shortened(f"{lines[i].strip()} {lines[i + 1].strip()}")
        return _shortened(lines[0])
    return None


def _validate_diagrams(diagrams: List[Tuple[str, str, str]]) -> Optional[ToolResponse]:
    """Validate the supplied diagram markup before any file is written.

    Args:
        diagrams: Tuples of (label, markup, legend) for every diagram type,
            including those the caller left empty.

    Returns:
        A validation error when no diagram was supplied, or one exceeds the size cap, would end
        its block early, carries config, interaction or a web address, or is not a flowchart,
        else None.
    """
    if not any(markup for _, markup, _ in diagrams):
        return validation_error(
            "No diagrams to export. Supply at least one of ou_structure_diagram, "
            "current_state_diagram, or target_state_diagram."
        )
    for label, markup, _ in diagrams:
        if len(markup) > _MAX_DIAGRAM_CHARS:
            return validation_error(
                f"{label} diagram is {len(markup)} characters, which exceeds the "
                f"{_MAX_DIAGRAM_CHARS} character limit."
            )
        if _INNER_FENCE_PATTERN.search(markup):
            return validation_error(
                f"{label} diagram contains a line starting with ``` or ~~~, which would end its "
                f"mermaid block early and put the rest of the text in the file as markdown. Send "
                f"Mermaid markup only."
            )
        nested = next((line for line in markup.split("\n") if _decoded(line) is None), None)
        if nested is not None:
            return validation_error(
                f"{label} diagram contains entities nested more than {_MAX_DECODE_PASSES} levels "
                f"deep, in the line {quote_untrusted(repr(_shortened(nested)))}. Write the "
                f"characters themselves and send the diagram again."
            )
        outside = _without_label_text(markup)
        for pattern, what, view in _ACTIVE_MERMAID_PATTERNS:
            line = _offending_line(pattern, view, markup, outside)
            if line is not None:
                return validation_error(
                    f"{label} diagram contains {what}, in the line {quote_untrusted(repr(line))}. "
                    f"The export takes nodes, edges, subgraphs and classDef styling only; remove "
                    f"it and send the diagram again."
                )
        if markup and not _is_flowchart(markup):
            return validation_error(
                f"{label} diagram is not a Mermaid flowchart. The export takes flowcharts only: "
                f"start the diagram with graph or flowchart and a direction, such as graph TD."
            )
    return None


def _validate_current_state_styling(markup: str) -> Optional[ToolResponse]:
    """Reject current-state markup that would contradict the legend appended to it.

    Checked only once the Current State section is known to be written: a skipped
    section carries no legend, so unstyled gaps in markup that never reaches the file
    are not a false promise to anyone.

    Args:
        markup: Fence-free Mermaid markup for the current-state diagram.

    Returns:
        A validation error naming the gap terms found and how to style them, else None.
    """
    unstyled = _unstyled_gap_labels(markup)
    if not unstyled:
        return None
    return validation_error(
        f"{_CURRENT_STATE_LABEL} diagram names gaps "
        f"({', '.join(quote_untrusted(term) for term in unstyled)}) but styles no node with a "
        f"dashed border, so every node would render solid, which the appended legend defines as "
        f"currently enabled. Add a dashed classDef and apply it to the gap nodes, e.g. 'classDef "
        f"gap stroke-dasharray: 5 5' with 'class GuardDuty gap'."
    )


@tool
@observe_tool
def export_architecture_diagram(
    ou_structure_diagram: str = "",
    current_state_diagram: str = "",
    target_state_diagram: str = "",
    working_directory: str = "",
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Export the architecture diagrams generated this session to a markdown file.

    Writes every supplied Mermaid diagram to a single timestamped markdown file in
    the working directory, as labeled sections in a fixed order (OU Structure,
    Current State, Target State). Each section includes a legend explaining its
    symbols, and the document carries the standard SRA advisory disclaimer.

    Always writes a new file; an existing export is never replaced, so a name already
    taken gets a -N suffix. Report the file_path the response returns rather than the
    name presented for approval, which may not be the one written.

    Pass the Mermaid markup you generated for each diagram type. Omit a parameter
    (or pass an empty string) for any diagram you did not produce. Markup may be
    bare or wrapped in a ```mermaid fence; either is accepted. Each diagram must be a
    flowchart, starting with graph or flowchart. Markup with a fence line inside it is refused,
    since it would end the diagram block early, as is markup with an init directive,
    front-matter config, shape data (@{...}), a backslash, the word click, link or callback
    outside a quoted label (quote a label that uses one), an HTML tag other than <br>, an
    href, or a web address, including one spelled with entities.

    The Current State section is skipped when .sra/findings.json holds no open findings,
    because that diagram depicts the environment as assessed and would otherwise imply an
    assessment that never ran, or show gaps the customer has since fixed. When it is
    skipped, tell the customer their export covers the target architecture only.

    Args:
        ou_structure_diagram: Mermaid markup for the OU hierarchy diagram.
        current_state_diagram: Mermaid markup for the current-state diagram.
        target_state_diagram: Mermaid markup for the SRA-aligned target-state diagram.
        working_directory: Directory to write the export into, and whose .sra folder
            is checked for assessment data. Defaults to the session's working directory. A
            directory inside an agent configuration folder such as .kiro or .claude is refused.
        customer_confirmed: Whether the customer has approved this export. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, this writes nothing and returns the sections and
            destination for you to present — including whether Current State was skipped, which the
            customer needs to hear before approving.

    Returns:
        On success: {"status": "success", "data": {"file_path": str,
            "sections_written": [...], "current_state_skipped": bool,
            "skip_reason": str | None, "generated_at": str}}
        On failure: {"status": "error", "error_type": "validation" | "unexpected", "message": "..."}
        Unconfirmed: {"status": "error", "error_type": "confirmation_required", "message": "..."}
    """
    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error is not None:
        return dir_error
    directory_refusal = export_directory_refusal(effective_dir)
    if directory_refusal is not None:
        return validation_error(directory_refusal)

    # Normalize every diagram up front: the Strands framework may pass None for an
    # omitted string parameter, and fences are stripped so each section is fenced once.
    diagrams: List[Tuple[str, str, str]] = [
        (_OU_STRUCTURE_LABEL, _strip_fence(ou_structure_diagram or ""), OU_STRUCTURE_LEGEND),
        (_CURRENT_STATE_LABEL, _strip_fence(current_state_diagram or ""), CURRENT_STATE_LEGEND),
        (_TARGET_STATE_LABEL, _strip_fence(target_state_diagram or ""), TARGET_STATE_LEGEND),
    ]

    validation = _validate_diagrams(diagrams)
    if validation is not None:
        return validation

    # Decide the Current State skip before rendering, so the reason can be reported
    # even when the agent did supply markup for it.
    current_state_skipped = False
    skip_reason: Optional[str] = None
    current_state_markup = next(m for label, m, _ in diagrams if label == _CURRENT_STATE_LABEL)
    # Read even when Current State was not sent: it is the gate's state below.
    open_findings = has_open_findings(get_sra_dir(effective_dir))
    if not current_state_markup:
        current_state_skipped = True
        skip_reason = "No current-state diagram was provided."
    elif not open_findings:
        current_state_skipped = True
        skip_reason = (
            f"No assessment data found in {_FINDINGS_FILE}; a current-state diagram "
            f"would imply an assessment that has not run."
        )

    # Only when the section will actually be written does its legend become a promise.
    if not current_state_skipped:
        styling_error = _validate_current_state_styling(current_state_markup)
        if styling_error is not None:
            return styling_error

    sections: List[str] = []
    sections_written: List[str] = []
    for label, markup, legend in diagrams:
        if not markup:
            continue
        if label == _CURRENT_STATE_LABEL and current_state_skipped:
            logger.info("Skipping Current State section: %s", for_log(skip_reason))
            continue
        sections.append(_build_section(label, markup, legend))
        sections_written.append(label)

    if not sections:
        return validation_error(
            "Nothing to export: the only diagram supplied was Current State, which "
            f"was skipped. {skip_reason}"
        )

    generated = utc_now()
    generated_at = generated.isoformat()
    requested = Path(effective_dir) / export_filename(_EXPORT_TYPE, _EXPORT_FORMAT, generated)

    # Gated immediately before the write, so the refusal names the sections and the destination
    # the customer is being asked to approve. A withheld Current State belongs in that summary:
    # the agent generated that diagram, so the customer is approving less than they watched it
    # produce. Not mentioned when no markup was supplied for it -- nothing was withheld then.
    # Named as a pattern, not as requested.name: the stamp is taken per call, so the confirmed
    # call writes a different filename than any exact name quoted here, and write_new_export may
    # add a -N suffix on top of that.
    withheld = ""
    if current_state_markup and current_state_skipped:
        withheld = f" Current State is not included: {skip_reason}"
    refusal = require_confirmation(
        customer_confirmed,
        tool="export_architecture_diagram",
        summary=(
            f"Would write {len(sections_written)} diagram section(s) "
            f"({', '.join(sections_written)}) to a new file in {quote_untrusted(effective_dir)}, "
            f"named {export_filename_pattern(_EXPORT_TYPE, _EXPORT_FORMAT)}.{withheld}"
        ),
        payload={
            "directory": effective_dir,
            "diagrams": [(label, markup) for label, markup, _ in diagrams],
        },
        # Whether the assessment has open findings, read from the project. An export without
        # Current State is refused as a state change too if a finding opens or the last one closes
        # between its dry run and the confirmed call.
        state={"open_findings": open_findings},
        scope=effective_dir,
    )
    if refusal is not None:
        return refusal

    try:
        # write_new_export rather than write_text_atomic. The stamp has second granularity, so two
        # confirmed exports in one second resolve to one path -- an agent retry, or a customer who
        # clicked twice -- and an atomic replace would silently drop the first while both calls
        # reported success. That is unrecoverable: an export is customer-owned and this tool
        # applies no protection to it. O_EXCL lets the kernel pick the winner and hands the loser
        # the next free -N name.
        #
        # It raises rather than returning a message, and ValueError is caught beside OSError: the
        # markup is model-generated, and a lone surrogate in it type-checks as str but cannot be
        # UTF-8 encoded, which would otherwise escape a tool that promises an error envelope.
        destination = write_new_export(requested, _build_document(sections, generated_at))
    except (OSError, ValueError) as e:
        return unexpected_error(f"Cannot write {requested.name}: {quote_untrusted(str(e))}")

    logger.info(
        "Exported %d diagram section(s) to %s (current_state_skipped=%s)",
        len(sections_written),
        destination,
        current_state_skipped,
    )

    data: Dict[str, Any] = {
        # The path write_new_export created, not the one asked for: on a collision they differ,
        # and reporting the requested name would point the customer at someone else's file.
        "file_path": str(destination),
        "sections_written": sections_written,
        "current_state_skipped": current_state_skipped,
        "skip_reason": skip_reason,
        "generated_at": generated_at,
    }
    return success_response(data)
