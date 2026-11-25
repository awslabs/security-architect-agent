# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The save_user_stories @tool function: the only writer of .sra/user-stories.json.

Writing the plan is a tool like the rest -- validated, gated on the customer's approval, atomic,
and audited -- because an agent with no such tool writes the file through its client's own
filesystem access, in a shape of its own invention that the export refuses.

Whole-file, not incremental. The plan is one document: its stories are grouped into epics and
reference one another, so there is no coherent way to add a story to a plan the caller has not
sent. Every save therefore replaces the story list outright, and the confirmation summary says so
by naming what is on record now as well as what would replace it -- a customer approving a save
needs to know they are approving a replacement.

Three things are read rather than asked for, on the ``record_findings`` principle that the code
supplies what it can look up. ``created_at`` comes from the existing file, so re-saving a plan
does not reset its age. ``assessment_timestamp`` comes from ``findings.json``, because the plan
being derived from an assessment is a fact about the project and not something an agent should
be asked to timestamp; a project with no assessment yields null, which the export already treats
as an assessment-less plan. And each story's ``prescribed_remediation`` is filled in from the
findings of the check it cites, which is the difference between a plan that says what to enable and
one that says how.

That last one is read rather than asked for. An agent asked to carry each gap's prescribed fix into
its story can put the steps in a field of its own invention and, told the field does not exist,
delete the text rather than move it, leaving a plan that names its gaps and no remedy. The
steps are the registry's own words, resolved per account and region when the finding was recorded --
which is why ``record_findings`` refuses caller-supplied remediation -- so there was never anything
for a model to contribute here beyond a citation, and copying them across is this tool's work.
"""

import json
import logging
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.checks import known_check_ids
from sra_agent_core.helpers import (
    DISCLAIMER_KEY,
    EXPORT_DISCLAIMER,
    ErrorResponse,
    ToolResponse,
    append_jsonl_line,
    load_json_safe,
    observe_tool,
    require_confirmation,
    resolve_working_dir,
    success_response,
    unexpected_error,
    validation_error,
    write_text_atomic,
)
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted, unquote
from sra_agent_core.tools._context_io import (
    _ACTIVITY_LOG_FILE,
    _SRA_DIR,
    _USER_STORIES_FILE,
    ensure_sra_dirs,
    get_sra_dir,
    read_context_json,
    sra_refusal,
    sra_state_lock,
    sra_state_unlocked,
)
from sra_agent_core.tools.findings import read_findings
from sra_agent_core.tools.plan._citations import recorded_guidance
from sra_agent_core.tools.plan._prescriptions import (
    prerequisite_check_ids,
    prescriptions_by_check,
)
from sra_agent_core.tools.plan._schema import (
    CONTROL_TYPES,
    PLAN_SCHEMA_VERSION,
    PRESCRIBED_REMEDIATION,
    SECURITY_CAPABILITIES,
    STORIES_KEY,
    epic_index,
    quoted_choices,
)
from sra_agent_core.tools.plan._validate import validate_plan

logger = logging.getLogger(__name__)

# How many stories the prescription note names before it counts the rest. The note exists to point
# at what to look at, and a plan where every story lacks steps is one fact about the plan rather
# than sixteen facts about stories.
_MAX_NAMED_STORIES = 5

# What the agent is told when a story cites an assessed check and the recorded assessment prescribed
# nothing for it. The steps belong to the assessment, so there is nothing here for a model to write:
# the remedy is to cite the check that does prescribe the fix, if the story closes an assessed gap
# at all. Reported after the write rather than at the confirmation gate, because this is not a
# defect in the plan the customer approved -- a plan of guidance-derived stories is legitimate, and
# reaches this note not at all -- and the gate's summary is the customer's to read, not the agent's.
_UNPRESCRIBED_ACTION = (
    "No remediation steps were filled in for {stories}, because the recorded assessment "
    "prescribes no fix for the check(s) they cite. Where such a story closes an assessed gap, "
    "cite that check's id in source and save again and its steps are added. Do not write the "
    "steps into the story yourself: there is no field that would hold them."
)

# What the agent is told when a story cites an assessed check but nothing has been assessed yet.
# Distinguished from the note above because the cause is not a finding that prescribed nothing --
# there is no finding -- and the remedy is to run the assessment rather than to correct a citation.
# The note above, used here, would name a cause that does not exist and prescribe an edit that adds
# no steps however many times it is made.
_NO_ASSESSMENT_ACTION = (
    "No remediation steps were filled in for {stories}, because no assessment is recorded for this "
    "project yet. Run one and save the plan again, and the steps prescribed for the check(s) these "
    "stories cite are added. Do not write the steps into the story yourself: there is no field "
    "that would hold them."
)

# What the agent is told when no assessment is on record at all, on the dry run and on the save. A
# plan written that way is SRA guidance only, and the annotation that says so is mandated by the
# steering (plan_and_user_story_output.txt, requirement_generation.txt, data_boundaries.txt).
# Stated here as well because this payload reaches the model on clients that drop instructions=,
# and it arrives before the model presents the stories. Code cannot put the words into the model's
# prose, but it can say they are due. The second form is for a findings.json that exists but
# cannot be read: the stories are just as unverified, and "no assessment is on record" would not
# be true of them.
_NOT_ASSESSED_ACTION = (
    "No assessment is on record for this project, so these stories are SRA guidance only and were "
    'not verified against the account. Present them annotated "(SRA best practice — not '
    'assessed)".'
)
_UNVERIFIED_ACTION = (
    "The recorded assessment could not be read, so these stories were not verified against the "
    'account. Present them annotated "(SRA best practice — not assessed)".'
)

# What the agent is told when findings.json cannot be read at all. Distinguished from the notes
# above because the plans differ in nothing an agent can see: every story lacks steps either way,
# and only this one is worth retrying.
_UNREADABLE_FINDINGS_ACTION = (
    "No story carries remediation steps, because the recorded assessment could not be read: "
    "{reason} The plan itself is saved and unaffected; save it again once the assessment reads "
    "cleanly and the steps are filled in."
)


# What the agent is told when a plan scoped to other gaps leaves out an open prerequisite finding.
# Given on the dry run as well as the save, so the customer hears it before approving.
_OMITTED_PREREQUISITES_ACTION = (
    "This plan leaves out the open prerequisite finding(s) {check_ids}: every other story assumes "
    "the organization and its security tooling and log archive accounts exist. Tell the customer, "
    "and if they want them in this plan, add the stories that close them as its first epic."
)


def unverified_actions(findings_present: bool, unreadable: Optional[str] = None) -> List[str]:
    """The next_actions entry saying a plan is unverified, or nothing when an assessment backs it.

    Public so a stand-in for save_user_stories returns exactly what this tool returns, rather
    than a copy of the text that could drift from it.

    Args:
        findings_present: Whether a readable assessment is on record.
        unreadable: Why findings.json could not be read, or None when it was absent or read.

    Returns:
        One entry when the stories are unverified, else an empty list.
    """
    if findings_present:
        return []
    return [_UNVERIFIED_ACTION if unreadable else _NOT_ASSESSED_ACTION]


def _read_existing(sra_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[ErrorResponse]]:
    """Read the plan currently on record, refusing one this version cannot interpret.

    An unreadable plan is refused rather than overwritten, and deliberately without an override
    parameter. The incoming payload replaces the story list wholesale, so overwriting looks free
    -- but a file that fails to parse may be a plan that was truncated mid-write, and its stories
    are the customer's work. The remedy the refusal offers puts that call where it belongs: move
    the file aside, then save.

    Args:
        sra_dir: The project's .sra directory.

    Returns:
        A ``(document, error)`` pair. ``(None, None)`` when no plan exists yet, which is the
        normal first-save case rather than a failure.
    """
    document, error = load_json_safe(sra_dir / _USER_STORIES_FILE, _USER_STORIES_FILE)
    if error is not None:
        propagated: ErrorResponse = {
            **error,
            "message": (
                f"{error['message']} The existing plan was left untouched. Move or delete "
                f"{_SRA_DIR}/{_USER_STORIES_FILE} to start a fresh plan, then save again."
            ),
        }
        return None, propagated
    if document is None:
        return None, None

    version = document.get("schema_version")
    # Any recorded version that is not this one is refused, including one that is not a string:
    # a plan carrying 1.0 as a JSON number is not a plan this tool wrote, and the export refuses
    # to read it, so silently saving over it would delete a file the customer can still recover
    # by hand while telling them nothing. An absent or empty version is the only free case --
    # there is nothing there to disagree with.
    if version is not None and version != "" and version != PLAN_SCHEMA_VERSION:
        return None, validation_error(
            f"{_USER_STORIES_FILE} has schema_version {quote_untrusted(repr(version))}, but this "
            f"version of the tool only writes '{PLAN_SCHEMA_VERSION}'. It was not written by this "
            f"tooling; update the package, or move the file aside if you mean to start a fresh "
            f"plan, rather than saving over a plan this version cannot read."
        )
    return document, None


def _existing_story_count(document: Optional[Dict[str, Any]]) -> int:
    """Count the stories a save would replace.

    Args:
        document: The plan currently on record, or None when there is none.

    Returns:
        How many story objects it holds; 0 when absent or when the list is malformed. A count is
        all this is for -- the summary says what is being replaced, and "0" for an unreadable
        list is honest, since nothing readable is there to lose.
    """
    rows = (document or {}).get(STORIES_KEY)
    if not isinstance(rows, list):
        return 0
    return sum(1 for row in rows if isinstance(row, dict))


def _findings_document(sra_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Read the recorded assessment once, for everything the save takes from it.

    Read once rather than per use: the timestamp and every story's prescribed steps come out of the
    same file, and reading it twice is how the plan's ``assessment_timestamp`` comes to describe a
    different revision of the assessment than its steps were copied from.

    Args:
        sra_dir: The project's .sra directory.

    Returns:
        A ``(document, unreadable)`` pair, where ``unreadable`` is the reason the file could not be
        read and None when it could. Both are None when there is simply no assessment yet, which is
        why the reason is returned rather than inferred from a missing document: a plan written
        before any assessment and a plan written beside a corrupt one are the same document on disk
        and different things to tell the agent.
    """
    document, error = read_findings(sra_dir)
    if error is not None:
        return None, error["message"]
    return document, None


def _gate_state(sra_dir: Path) -> Dict[str, Any]:
    """The state the save's dry run fingerprints, read again from disk."""
    existing, _ = _read_existing(sra_dir)
    findings, _ = _findings_document(sra_dir)
    return {
        "replacing": _existing_story_count(existing),
        "assessment_timestamp": _assessment_timestamp(findings),
        "prescriptions": prescriptions_by_check(findings, open_only=False),
    }


def _assessment_timestamp(document: Optional[Dict[str, Any]]) -> Optional[str]:
    """Read when the assessment this plan follows from was last recorded.

    Args:
        document: The parsed findings.json, or None when there is no readable assessment.

    Returns:
        findings.json's ``updated_at``, or None when there is no readable assessment. An
        unreadable assessment degrades to None rather than failing the save: the timestamp is
        provenance the export passes through, and losing it must not cost the customer their plan.
    """
    updated_at = (document or {}).get("updated_at")
    return updated_at if isinstance(updated_at, str) else None


def _apply_prescriptions(
    stories: List[Dict[str, Any]], prescriptions: Dict[str, List[str]]
) -> List[str]:
    """Fill each story's prescribed remediation in from the checks it cites.

    Args:
        stories: The validated stories, mutated in place. Each gets a ``prescribed_remediation``
            list, empty when nothing it cites prescribes anything.
        prescriptions: Every finding's remediation texts by check, open or not
            (``prescriptions_by_check(findings, open_only=False)``): a story keeps stating how its
            gap was closed after it has been closed, so a plan re-saved after a re-assessment must
            not silently lose the steps from every story the customer has since finished.

    Returns:
        The ids of the stories that cite an assessed check and were still left with no steps, in
        plan order, for the agent to be told about. Not an error: a story derived from knowledge
        base guidance cites the passage's source rather than a check, has no prescription to carry,
        and is a normal story rather than a defective one -- so it is not counted here at all. It
        was, and that is how the note came to be attached to every plan written from guidance
        alone, which is a supported flow with nothing missing from it.
    """
    # The registry's ids, to tell a citation that claims an assessed gap from one naming a retrieved
    # passage. The same partition _validate applies to decide which citations it can check at all.
    assessed_checks = known_check_ids()
    unprescribed: List[str] = []
    for story in stories:
        steps: List[str] = []
        cites_a_check = False
        for citation in story["source"]:
            if citation in assessed_checks:
                cites_a_check = True
            # Deduplicated across the story's citations rather than per citation: two checks of the
            # same service often prescribe the same command, and the cap in _prescriptions bounds
            # what one check contributes, not what one story may legitimately need to do.
            for text in prescriptions.get(citation, ()):
                if text not in steps:
                    steps.append(text)
        story[PRESCRIBED_REMEDIATION] = steps
        if not steps and cites_a_check:
            unprescribed.append(story["story_id"])
    return unprescribed


def _gap_coverage(
    stories: List[Dict[str, Any]], document: Optional[Dict[str, Any]]
) -> Tuple[int, List[str]]:
    """Count how many of the assessment's open gaps this plan has a story for.

    The question a plan is finally judged on, and the one nothing recorded: a plan covering a third
    of the findings and a plan covering all of them are the same shape, the same story count and the
    same success response. It was answerable only by diffing findings.json against user-stories.json
    by hand, which is not something anyone does unprompted -- and the guidance retrieval used to cap
    at twelve gaps, so a partial plan was the likely outcome rather than an unlucky one.

    Open gaps only, from the same grouping the prescriptions use, so "what the plan still owes" is
    measured against what the assessment still reports rather than against its history.

    Args:
        stories: The plan's stories, each with its ``source`` citations.
        document: The parsed findings.json, or None when there is no assessment to compare against.

    Returns:
        A ``(covered, uncovered)`` pair: how many open gap checks a story cites, and the ids of
        those no story cites, sorted. Both zero and empty when there is no assessment -- a plan
        written from guidance alone owes no gaps and must not read as missing every one of them.
    """
    open_gaps = set(prescriptions_by_check(document, open_only=True))
    if not open_gaps:
        return 0, []
    cited = {citation for story in stories for citation in story["source"]}
    return len(open_gaps & cited), sorted(open_gaps - cited)


def _uncovered_prerequisites(
    stories: List[Dict[str, Any]],
    epics: "OrderedDict[str, str]",
    document: Optional[Dict[str, Any]],
    context: Optional[Dict[str, Any]],
    guardrail_blocked: AbstractSet[str],
) -> str:
    """Say which prerequisite finding the plan owes its first epic and does not put there.

    A plan owes its first epic every open prerequisite finding it cites. A whole-assessment plan,
    one citing every open gap that is not a prerequisite, owes it every open prerequisite that the
    guardrail did not block, and each blocked one it cites. A plan scoped to other gaps owes none it
    does not cite, and ``_omitted_prerequisites`` names those.

    Args:
        stories: The plan's stories, each with its ``epic_id`` and ``source`` citations.
        epics: The plan's epics in plan order, from ``epic_index``; the first is the first epic.
        document: The parsed findings.json, or None when there is no assessment on record.
        context: The parsed context.json, or None when there is none or it cannot be read.
        guardrail_blocked: The gaps whose latest recorded plan guidance the guardrail blocked, from
            ``recorded_guidance``.

    Returns:
        The refusal, naming each owed prerequisite the first epic leaves out and the stories citing
        it in later epics, or "" when the first epic covers every one the plan owes.
    """
    prerequisites = prerequisite_check_ids(document, context)
    if not prerequisites or not epics:
        return ""
    first = next(iter(epics))
    covered = {
        citation for story in stories if story["epic_id"] == first for citation in story["source"]
    }
    missing = [
        check_id
        for check_id in _owed_prerequisites(stories, document, prerequisites, guardrail_blocked)
        if check_id not in covered
    ]
    if not missing:
        return ""
    moves = []
    for check_id in missing:
        elsewhere = [
            f"story {quote_untrusted(str(story['story_id']))} "
            f"(epic {quote_untrusted(str(story['epic_id']))})"
            for story in stories
            if check_id in story["source"]
        ]
        moves.append(
            f"{check_id}: move {', '.join(elsewhere)} into it"
            if elsewhere
            else f"{check_id}: add a story citing it to it, after retrieving its guidance"
        )
    return (
        f"The plan's first epic, {quote_untrusted(str(first))} "
        f"({quote_untrusted(str(epics[first]))}), does not cover every open prerequisite finding. "
        f"These are the organization, security tooling account and log archive account every other "
        f"story builds on, so the stories that close them come first. {'; '.join(moves)}."
    )


def _owed_prerequisites(
    stories: List[Dict[str, Any]],
    document: Optional[Dict[str, Any]],
    prerequisites: List[str],
    guardrail_blocked: AbstractSet[str],
) -> List[str]:
    """The open prerequisite findings this plan must close in its first epic.

    Args:
        stories: The plan's stories, each with its ``source`` citations.
        document: The parsed findings.json, or None when there is no assessment on record.
        prerequisites: The open prerequisite findings, from ``prerequisite_check_ids``.
        guardrail_blocked: The gaps whose latest recorded plan guidance the guardrail blocked, from
            ``recorded_guidance``. A whole-assessment plan owes one only when it cites it, since
            its story can be saved but is not required. Read from the record rather than from the
            absence of guidance, which a prerequisite a scoped retrieval left out shares.

    Returns:
        For a whole-assessment plan, one citing each open gap that is not a prerequisite and not
        guardrail-blocked (and there is at least one), every prerequisite the guardrail did not
        block plus each blocked one the plan cites. Otherwise only the ones the plan cites. In the
        order ``prerequisites`` gives.
    """
    cited = {citation for story in stories for citation in story["source"]}
    open_gaps = set(prescriptions_by_check(document, open_only=True))
    others = open_gaps - set(prerequisites) - guardrail_blocked
    if others and others <= cited:
        return [c for c in prerequisites if c not in guardrail_blocked or c in cited]
    return [check_id for check_id in prerequisites if check_id in cited]


def _omitted_prerequisites(
    stories: List[Dict[str, Any]],
    document: Optional[Dict[str, Any]],
    context: Optional[Dict[str, Any]],
    guardrail_blocked: AbstractSet[str],
) -> List[str]:
    """The next_actions entry for a plan scoped away from an open prerequisite finding.

    Args:
        stories: The plan's stories, each with its ``source`` citations.
        document: The parsed findings.json, or None when there is no assessment on record.
        context: The parsed context.json, or None when there is none or it cannot be read.
        guardrail_blocked: The gaps whose latest recorded plan guidance the guardrail blocked, from
            ``recorded_guidance``.

    Returns:
        One entry naming the open prerequisite findings the plan neither cites nor owes and the
        guardrail did not block, or an empty list when there are none.
    """
    prerequisites = prerequisite_check_ids(document, context)
    owed = set(_owed_prerequisites(stories, document, prerequisites, guardrail_blocked))
    # A blocked one is left out because the guardrail left no guidance to ground its story in, so
    # a plan scoped away from it is not told to add one.
    omitted = [
        check_id
        for check_id in prerequisites
        if check_id not in owed and check_id not in guardrail_blocked
    ]
    if not omitted:
        return []
    return [_OMITTED_PREREQUISITES_ACTION.format(check_ids=", ".join(omitted))]


def _prescription_note(
    unprescribed: List[str], unreadable: Optional[str], assessed: bool
) -> List[str]:
    """Say what a saved plan is missing, if anything, in the agent's terms.

    Three states, because the same missing steps have three different causes and three different
    remedies: the assessment could not be read and is worth retrying, no assessment exists and one
    has to be run, or one exists and prescribed nothing for what these stories cite, which is a
    citation to correct. A plan of guidance-derived stories reaches none of them, since such a story
    cites no check and is not counted as missing anything.

    Args:
        unprescribed: The ids of check-citing stories that carry no steps, from
            ``_apply_prescriptions``.
        unreadable: Why the assessment could not be read, or None when it could.
        assessed: Whether an assessment is on record at all. False with ``unreadable`` None means no
            findings.json exists yet, which is not a fault in the plan or in its citations.

    Returns:
        A one-element list holding the note, or an empty list when nothing is missing. An unreadable
        assessment is reported instead of, not alongside, the per-story note: it leaves every story
        unprescribed, and naming them all would restate one cause as many effects.
    """
    if unreadable is not None:
        return [_UNREADABLE_FINDINGS_ACTION.format(reason=unreadable)]
    if not unprescribed:
        return []
    # Story ids were written by the model, so each is quoted as data.
    quoted = [quote_untrusted(str(story_id)) for story_id in unprescribed]
    if len(quoted) <= _MAX_NAMED_STORIES:
        named = ", ".join(quoted)
    else:
        listed = ", ".join(quoted[:_MAX_NAMED_STORIES])
        named = f"{listed} and {len(quoted) - _MAX_NAMED_STORIES} more"
    if not assessed:
        return [_NO_ASSESSMENT_ACTION.format(stories=named)]
    return [_UNPRESCRIBED_ACTION.format(stories=named)]


def _plan_size(
    stories: List[Dict[str, Any]], epics: "OrderedDict[str, str]", working_dir: str
) -> str:
    """State how big the plan is and where it goes.

    Shared by the dry run and the success message so the customer approves a sentence and is then
    told the same one back. Assembled twice, they drifted the first time either was reworded.

    Args:
        stories: The validated stories.
        epics: Their epics, from ``epic_index``.
        working_dir: The resolved project, named so the customer approves a write to a
            directory they can see.

    Returns:
        The counts and the destination, with no leading verb -- the caller supplies "Would write"
        or "Saved".
    """
    return (
        f"{len(stories)} user story(ies) across {len(epics)} epic(s) to "
        f"{_SRA_DIR}/{_USER_STORIES_FILE} in {quote_untrusted(str(working_dir))}"
    )


def _describe_plan(
    stories: List[Dict[str, Any]],
    epics: "OrderedDict[str, str]",
    replacing: int,
    working_dir: str,
) -> str:
    """Render the pending save for the confirmation gate.

    Counts, epic titles and each epic's security capability, the one epic field the customer
    approves at scope confirmation, then every story's id and quoted title.

    Args:
        stories: The validated stories about to be written.
        epics: Their epics, from ``epic_index``. Passed in rather than grouped here so the one
            grouping serves the summary, the response payload and the audit record.
        replacing: How many stories are currently on record.
        working_dir: The resolved project the plan is written in.

    Returns:
        The summary sentence, without the leading "Would write" the gate supplies.
    """
    counts: Dict[str, int] = {}
    capabilities: Dict[str, str] = {}
    for story in stories:
        counts[story["epic_id"]] = counts.get(story["epic_id"], 0) + 1
        capabilities.setdefault(story["epic_id"], story["security_capability"])

    # Every epic, because the person approving the save is shown this summary and an epic title
    # left out of it would still be written.
    rendered = "; ".join(
        f"{quote_untrusted(title) if title else '(untitled)'} [{capabilities[epic_id]}] "
        f"({counts[epic_id]} story(ies))"
        for epic_id, title in epics.items()
    )

    replaced = (
        f"replacing the {replacing} story(ies) currently on record"
        if replacing
        else "where no plan is on record yet"
    )
    # Every story's id and title, so the person approving the save sees what each story says it
    # does rather than only how many there are. Both were written by the model, so each is quoted
    # as data, as plan/_validate.py quotes the same fields in its refusals.
    titles = ", ".join(
        f'{quote_untrusted(str(story.get("story_id", "?")))} '
        f'{quote_untrusted(str(story.get("title", "")))}'
        for story in stories
    )
    return (
        f"{_plan_size(stories, epics, working_dir)}, {replaced}. Epics: {rendered}. "
        f"Stories: {titles}."
    )


# Placeholders in save_user_stories' description, and the schema values that fill them.
DESCRIPTION_VALUES: Dict[str, str] = {
    "{security_capabilities}": quoted_choices(SECURITY_CAPABILITIES),
    "{control_types}": quoted_choices(CONTROL_TYPES),
}


def _with_schema_values(func: Callable[..., Any]) -> Callable[..., Any]:
    """Fill the description's placeholders from the schema, before @tool reads the docstring.

    Applied innermost, because observe_tool copies the docstring when it wraps and @tool derives the
    tool's description from what it is handed.

    Args:
        func: The tool function.

    Returns:
        The same function, its docstring filled in.

    Raises:
        ValueError: If a placeholder is missing, so a value list the description stopped naming
            fails at import instead of leaving the agent without it.
    """
    doc = func.__doc__ or ""
    for token, value in DESCRIPTION_VALUES.items():
        if token not in doc:
            raise ValueError(f"{func.__name__}'s description has no {token} to fill in")
        doc = doc.replace(token, value)
    func.__doc__ = doc
    return func


@tool
@observe_tool
@_with_schema_values
def save_user_stories(
    user_stories: List[Dict[str, Any]],
    working_directory: str = "",
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Persist the implementation plan's user stories to .sra/user-stories.json.

    Writes nothing unless customer_confirmed is True. Called without it, this returns how many
    stories and epics would be written and what is currently on record, for you to put to the
    customer, and touches nothing on disk — not even the .sra/ directory.

    Approving the epic list at scope confirmation is not approval to save: draft the stories first,
    then put this call's dry run to the customer and wait for their approval of it. Make the dry
    run in the turn you present the plan, with every story in it, and let it be the question: a
    confirmed call is accepted only for values a dry run showed, so asking in your own words first
    has the customer approve the same save twice.

    Replaces the whole story list. A plan is one document whose stories are grouped into epics and
    reference each other, so send every story the plan should contain, including ones already
    saved; sending only new stories would drop the rest. A new dry run of this tool replaces its
    earlier one, so put every story the customer is approving into one call.

    Each story is one flat object that repeats its epic's fields (epic_id, epic_title and the
    other epic_* fields). Do not send epics with their stories nested inside them. Stories sharing
    an epic_id must repeat identical epic fields, and every story_id must be unique.

    Every epic states the security capability it delivers in security_capability, on at least one
    of its stories, as one of: {security_capabilities}. Choose each epic's capability from this list
    when you propose the epics for the customer's approval, and send the capability they approved.
    Any other value is rejected, and so is an epic with none.

    Every story lists at least one entry in technical_requirements, and states the kind of control
    it implements in control_type, as one or more of: {control_types}. Any other control type is
    rejected. Fill in success_criteria, definition_of_done and dependencies on every story as well;
    the save accepts a story without them.

    Every story must cite what it was derived from in ``source``: the SRA check id of the gap it
    closes, or the source of a knowledge base result retrieved for this project. A description of
    where guidance came from is not a source and is rejected.

    A story citing a check that guidance was retrieved for must also name, in ``grounded_in``, the
    source of at least one passage that retrieval returned for that same gap — the citation says
    which gap the story closes, and this says which guidance it was written from. Leave it empty for
    a story whose gap plan guidance listed in ungrounded_topics, since that silence is on record,
    or in guardrail_blocked_topics, which is recorded the same way. A gap it listed in
    unverified_topics is not on record until its next_actions remedy is applied, and neither is a
    gap no guidance was ever retrieved for. A story citing either is refused.
    Retrieve the SRA guidance for the gaps a plan covers before writing its stories, not after
    being refused for one of them.

    An open prerequisite finding (SRA-ORGANIZATIONS-01, or SRA-ORGANIZATIONS-08 or -09 for an
    account the organization does not have; retrieve_plan_guidance marks them prerequisite: true)
    that the plan cites must be cited by a story in the plan's first epic, the epic of the first
    story sent. A plan citing every other open gap owes the first epic every open prerequisite
    whose latest recorded plan guidance did not list it in guardrail_blocked_topics. A plan whose
    first epic leaves out one it owes is rejected, naming the stories to move. A plan scoped to
    other gaps that leaves the prerequisites out is saved, and next_actions names those whose latest
    recorded plan guidance did not list them in guardrail_blocked_topics so the customer can be
    told.

    The remediation steps are filled in for you. Cite the check id of the gap a story closes and the
    fix recorded for that check in the assessment is written into the saved story; do not write the
    steps yourself, as there is no field that would hold them and a story sent carrying one is
    rejected.

    Either the whole plan is written or none of it is. A story that cannot be saved is reported
    together with every other problem in the plan, so one correction fixes all of them.

    Args:
        user_stories: The complete list of stories to persist. Each is a flat object; call this
            with customer_confirmed left off to see the full field list if a story is rejected.
        working_directory: Project directory containing (or that will contain) the .sra folder.
            Defaults to the session's working directory.
        customer_confirmed: Whether the customer has approved this write. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, this writes nothing and returns what it would have
            persisted for you to present.

    Returns:
        On success, data contains: saved (bool), story_count, epic_count, epics (id and title in
        plan order), replaced_story_count, created (whether the file was new), updated_at,
        covered_gap_count and uncovered_gaps (how many of the assessment's open gaps have a story
        and which do not -- both empty for a plan written from guidance alone, which owes none), a
        message, — only if some story got no remediation steps, no readable assessment is on
        record, or the plan leaves out an open prerequisite finding it does not owe — a
        next_actions list saying what to do, and — only if the audit-log append failed — a
        non-fatal warnings list. On a story that does not validate, an unreadable or
        newer-versioned existing plan, a validation error; on a failed write, an unexpected error.
        Called without customer_confirmed=True, a confirmation_required error saying what would be
        written. The unconfirmed dry run also carries next_actions when no readable assessment is on
        record or the plan leaves out an open prerequisite finding.
    """
    working_dir, error = resolve_working_dir(working_directory)
    if error is not None:
        return error

    sra_dir = get_sra_dir(working_dir)
    # The activity log too: this save reads its citations from it and appends to it. A refused log
    # (a link, another user's, or not regular) is read as empty, so without this every story would
    # be refused as citing guidance never retrieved, which no retry fixes and which never names the
    # refusal.
    state_refusal = sra_refusal(sra_dir, _USER_STORIES_FILE, _ACTIVITY_LOG_FILE)
    if state_refusal is not None:
        return state_refusal

    # The log is read before the plan is validated because a citation is only valid against what
    # this project has retrieved -- and, for the guidance a story says it was written from, against
    # what was retrieved for the gap it closes. Reading it once here rather than per story keeps a
    # fifty-story plan to one pass over the audit trail.
    recorded = recorded_guidance(sra_dir)
    stories, problem = validate_plan(user_stories, recorded)
    if stories is None:
        return validation_error(problem or "The plan could not be validated.")

    # Hold the state lock across the read-modify-write of user-stories.json (a SESSION_FILES
    # member): tool calls are dispatched concurrently (see sra-agent-mcp), so without it two
    # saves could both read the old plan and the later write drop the earlier's, and a save could
    # slip a fresh plan in between reset_sra_state's backup and clear. It also makes the
    # _findings_document read of findings.json below consistent with a concurrent record_findings
    # write. Taken after validate_plan/recorded_guidance, which only read the append-only log.
    with sra_state_lock():
        existing, read_error = _read_existing(sra_dir)
        if read_error is not None:
            return read_error
        replacing = _existing_story_count(existing)
        # Grouped once, here: the confirmation summary, the success message, the response payload
        # and the audit record all report the epic count, and grouping per caller is how the number
        # a customer approves comes to differ from the number they are told was written.
        epics = epic_index(stories)

        # One read of the assessment, for the provenance timestamp, the steps each story carries,
        # how much of the assessment the plan covers, and whether the plan is guidance only. Read
        # before the gate: the dry run says that too.
        findings, unreadable = _findings_document(sra_dir)
        # Keyed on findings being absent, whether because none exists or because it cannot be read.
        unverified_note = unverified_actions(findings is not None, unreadable)
        prescriptions = prescriptions_by_check(findings, open_only=False)
        unprescribed = _apply_prescriptions(stories, prescriptions)
        assessment_timestamp = _assessment_timestamp(findings)

        # Before the confirmation gate, so a plan in the wrong order is refused on the dry run too.
        context, _ = read_context_json(sra_dir)
        out_of_order = _uncovered_prerequisites(
            stories, epics, findings, context, recorded.guardrail_blocked
        )
        if out_of_order:
            return validation_error(out_of_order)
        omitted_note = _omitted_prerequisites(
            stories, findings, context, recorded.guardrail_blocked
        )

        # Gated after validation and immediately before anything touches the filesystem: the
        # customer is never asked to approve a plan that was going to be rejected anyway, and a
        # refused call does not leave a .sra/ directory behind. The destination is a fixed path, so
        # unlike the exports the summary can name the file itself rather than a pattern.
        refusal = require_confirmation(
            customer_confirmed,
            tool="save_user_stories",
            summary=f"Would write {_describe_plan(stories, epics, replacing, working_dir)}",
            payload={
                "directory": working_dir,
                "stories": [
                    {key: value for key, value in story.items() if key != PRESCRIBED_REMEDIATION}
                    for story in stories
                ],
            },
            # The saved plan's story count and, from findings.json, the prescriptions map and the
            # assessment timestamp.
            state={
                "replacing": replacing,
                "assessment_timestamp": assessment_timestamp,
                "prescriptions": prescriptions,
            },
            scope=working_dir,
            # The person may take minutes to answer, so the lock is released while they are asked
            # and the plan and the assessment are read again before the plan is written.
            while_asking=sra_state_unlocked,
            recheck=lambda: _gate_state(sra_dir),
        )
        if refusal is not None:
            if unverified_note or omitted_note:
                refusal["next_actions"] = unverified_note + omitted_note
            return refusal
        # The lock was released while the person was asked, so the plan on record is read again
        # and refused as before the gate when it cannot be read. The recheck alone would not do
        # it, because it counts an unreadable plan as no plan.
        existing, read_error = _read_existing(sra_dir)
        if read_error is not None:
            return read_error
        # The checks above read context.json and the activity log before the person was asked,
        # and the recheck covers neither, so a plan that the context and the guidance record as
        # they are now would refuse is refused the same way. A retrieval recorded meanwhile can
        # make a blocked prerequisite owed again, or require a story to name the guidance it found.
        recorded = recorded_guidance(sra_dir)
        # Only the verdict is needed: the plan was normalized into ``stories`` before the ask, and
        # normalizing does not depend on the guidance record.
        revalidated, problem = validate_plan(user_stories, recorded)
        if revalidated is None:
            return validation_error(problem or "The plan could not be validated.")
        context, _ = read_context_json(sra_dir)
        out_of_order = _uncovered_prerequisites(
            stories, epics, findings, context, recorded.guardrail_blocked
        )
        if out_of_order:
            return validation_error(out_of_order)
        omitted_note = _omitted_prerequisites(
            stories, findings, context, recorded.guardrail_blocked
        )

        # Creates .sra/ with the link check, the owner check and the narrowing every writer gets.
        dir_error = ensure_sra_dirs(sra_dir)
        if dir_error is not None:
            return dir_error
        covered_gaps, uncovered_gaps = _gap_coverage(stories, findings)

        now = datetime.now(timezone.utc)
        stamp = now.isoformat()
        created = existing is None
        created_at = (existing or {}).get("created_at")
        # The advisory notice leads the envelope (see helpers/disclaimer.py). The saved
        # plan is the one durable artifact that is not an export, and it is the file a customer
        # opens in their own project, so it carries the same notice the exports taken from it do.
        # schema_version is deliberately NOT bumped for the added key: _read_existing rejects on
        # strict inequality, so 1.1 would make every plan saved by an earlier version unreadable,
        # and every reader of this file takes its keys with .get().
        document = {
            DISCLAIMER_KEY: EXPORT_DISCLAIMER,
            "schema_version": PLAN_SCHEMA_VERSION,
            "created_at": created_at if isinstance(created_at, str) and created_at else stamp,
            "updated_at": stamp,
            "assessment_timestamp": assessment_timestamp,
            STORIES_KEY: stories,
        }
        serialized = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
        write_error = write_text_atomic(sra_dir / _USER_STORIES_FILE, serialized)
        if write_error:
            return unexpected_error(f"Cannot write {_USER_STORIES_FILE}: {write_error}")

    message = f"Saved {_plan_size(stories, epics, working_dir)}" + (
        f", replacing {replacing} story(ies)" if replacing else ""
    )
    logger.info("%s %s", "Created" if created else "Updated", _USER_STORIES_FILE)

    log_error = append_jsonl_line(
        sra_dir / _ACTIVITY_LOG_FILE,
        {
            "timestamp": stamp,
            "event_type": "plan_saved",
            "summary": unquote(message),
            "tool_name": "save_user_stories",
            "story_count": len(stories),
            "epic_count": len(epics),
            "replaced_story_count": replacing,
            # What the plan covers, so the audit trail answers it without a diff against
            # findings.json. Zero and zero for a plan written from guidance alone, which owes no
            # gaps.
            "covered_gap_count": covered_gaps,
            "uncovered_gap_count": len(uncovered_gaps),
            # The assessment this plan was written from, repeated here from the plan document so the
            # assessment-to-plan span is one record rather than a join between two files. That span
            # is the closest thing on disk to what a customer waits through for a plan.
            "assessment_timestamp": document["assessment_timestamp"],
        },
    )
    if log_error:
        logger.warning("Could not append to the activity log: %s", for_log(log_error))

    data: Dict[str, Any] = {
        "saved": True,
        "story_count": len(stories),
        "epic_count": len(epics),
        "epics": [{"epic_id": epic_id, "title": title} for epic_id, title in epics.items()],
        "replaced_story_count": replacing,
        "created": created,
        "updated_at": stamp,
        # How much of the assessment this plan speaks for. Returned as well as logged, because the
        # caller is the one that can still do something about it: a plan that leaves gaps
        # uncovered looks identical to a complete one in every other field of this response.
        "covered_gap_count": covered_gaps,
        "uncovered_gaps": uncovered_gaps,
        "message": message,
    }
    # Only when there is something to say. An empty next_actions on every successful save trains the
    # reader to skip the key, which is the one thing it must not do on the save where it is filled.
    # The annotation note leads: it is what the model has to act on before presenting the plan.
    note = (
        unverified_note
        + _prescription_note(unprescribed, unreadable, findings is not None)
        + omitted_note
    )
    if note:
        data["next_actions"] = note
    # A failed audit append does not fail the save -- the plan the customer approved is on disk --
    # but it is surfaced, because it leaves a gap in the trail and it is why a story written from
    # guidance retrieved in this session may not be citable later.
    if log_error:
        data["warnings"] = [
            f"The plan was saved but the activity log could not be updated: {log_error}"
        ]
    return success_response(data)
