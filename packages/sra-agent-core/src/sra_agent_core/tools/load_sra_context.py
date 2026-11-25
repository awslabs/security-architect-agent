# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Session context loader tool for Security Architect Agent for AWS.

Reads .sra/context.json, .sra/findings.json, and .sra/user-stories.json
at session start and returns parsed context with metadata summary.
Identifies missing required interview fields to drive the onboarding flow.

It also says what to do next, in ``next_actions``. What that list holds and why it names no tool
is ``tools._next_actions``; this module only reads the files it is derived from.
"""

import functools
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

from strands import tool

from sra_agent_core.helpers import (
    ToolResponse,
    load_json_safe,
    resolve_region,
    resolve_working_dir,
    success_response,
    validation_error,
)
from sra_agent_core.helpers.credentials import ambient_session
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools import _approved_regions
from sra_agent_core.tools._approved_regions import (
    REGION_REVIEW_KEY,
    RegionsProposal,
    region_drift,
    remember_reported,
)
from sra_agent_core.tools._context_io import (
    _CONTEXT_FILE,
    _FINDINGS_FILE,
    _SCHEMA_VERSION,
    _USER_STORIES_FILE,
    APPROVED_REGIONS_PATH,
    FIELDS_BY_PATH,
    INTERVIEW_GUIDANCE,
    MAX_APPROVED_REGIONS,
    REQUIRED_INTERVIEW_FIELDS,
    SESSION_FILES,
    get_sra_dir,
    normalise_regions,
)
from sra_agent_core.tools._deadline import within_deadline
from sra_agent_core.tools._designated_accounts import (
    AUDIT_ACCOUNT_PATH,
    LOG_ARCHIVE_ACCOUNT_PATH,
    LOG_ARCHIVE_LATE_REASON,
    AccountProposal,
)
from sra_agent_core.tools._next_actions import next_actions
from sra_agent_core.tools._proposals import proposal_for
from sra_agent_core.tools.findings import count_open_findings, read_findings
from sra_agent_core.tools.plan import STORIES_KEY, epic_index

logger = logging.getLogger(__name__)

# Added to the proposal deadline for the derivations a load runs together: each is bounded by
# the deadline itself and only needs a moment past it to return what it kept.
_DERIVE_GRACE_SECONDS = 0.5

# Reasons put in an entry's "proposal_unavailable" when nothing could be suggested.
_NO_REGION_REASON = (
    "No AWS region was set (the region argument, AWS_REGION, AWS_DEFAULT_REGION or the AWS "
    "profile's region), so AWS was not read for a value to suggest."
)
_REGIONS_LATE_REASON = (
    "The region lookups (the agent's own account and organization, then Control Tower and "
    "billing) did not finish in time, so no regions could be suggested."
)
_AUDIT_ACCOUNT_LATE_REASON = (
    "The organization's delegated-administrator registrations were not read in time, so no "
    "account could be suggested."
)
_AUDIT_ACCOUNT_NOTHING_FOUND_REASON = (
    "No delegated-administrator registration for GuardDuty, Security Hub, Config or CloudTrail "
    "named an account: none is registered, or the lookups were refused or did not answer in time."
)
# The log archive derivation gives its own reason whenever it answers, so this is for one that
# raised, which says nothing about what either source would have found.
_LOG_ARCHIVE_NOTHING_FOUND_REASON = (
    "No Control Tower landing zone or account name pointed to a log archive account, or the "
    "lookups failed, so no account could be suggested."
)


@dataclass(frozen=True)
class _AccountQuestion:
    """How the interview puts a proposed designated account to the customer, or says why not."""

    # The account's name in the question: "Is 111111111111 your <role> account?"
    role: str
    # Put before a conflict's own description in the question.
    conflict_lead: str
    # Why nothing was suggested when the derivation was still running at the deadline.
    late_reason: str
    # Why nothing was suggested when the derivation answered with nothing and no reason of its own.
    nothing_found_reason: str


_ACCOUNT_QUESTIONS: Mapping[str, _AccountQuestion] = {
    AUDIT_ACCOUNT_PATH: _AccountQuestion(
        role="security tooling (delegated admin)",
        conflict_lead="The organization's registrations disagree: ",
        late_reason=_AUDIT_ACCOUNT_LATE_REASON,
        nothing_found_reason=_AUDIT_ACCOUNT_NOTHING_FOUND_REASON,
    ),
    LOG_ARCHIVE_ACCOUNT_PATH: _AccountQuestion(
        role="log archive",
        # The derivation's conflict is already a sentence saying what disagrees.
        conflict_lead="",
        late_reason=LOG_ARCHIVE_LATE_REASON,
        nothing_found_reason=_LOG_ARCHIVE_NOTHING_FOUND_REASON,
    ),
}

# Single source of truth for schema version lives in _context_io.
_SUPPORTED_SCHEMA_VERSION = _SCHEMA_VERSION

# This loader reads exactly the session files, and reset_sra_state clears exactly the same set:
# both are SESSION_FILES. Deliberately NOT a for-loop over SESSION_FILES: each session file has its
# own reader below, and hiding that behind a loop is what would silently absorb a new file with no
# reader. This import-time tripwire is the choice instead: it makes drift a hard failure at import
# rather than something to be caught by a shared iteration. A raise, not an assert (which
# -O/PYTHONOPTIMIZE strips), so the guard still fires in an optimized run; the branch is unreachable
# in a consistent tree, hence pragma'd out of coverage.
if set(SESSION_FILES) != {_CONTEXT_FILE, _FINDINGS_FILE, _USER_STORIES_FILE}:
    raise RuntimeError(  # pragma: no cover - drift tripwire, unreachable unless SESSION_FILES edits
        "SESSION_FILES drifted from the files load_sra_context reads; add a reader for it."
    )


class _Absent:
    """The type of ``_ABSENT``, declared only so the sentinel names itself.

    A bare ``object()`` works for the identity comparison but prints as
    ``<object object at 0x7f...>`` in a traceback or a debugger, which says nothing about what is
    being compared or why. One class with one instance is cheaper to read than that.

    No ``__bool__``: every comparison against the sentinel is by identity, on purpose, and making
    it falsy would let a truthiness test pass for it and for a recorded null alike -- collapsing
    the one distinction the sentinel exists to draw.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        """Return what the sentinel means, for whoever finds it in a traceback."""
        return "<absent: nothing recorded at this path>"


# Returned by _resolve when nothing is recorded at a field's path at all, which is a different
# fact from a recorded null. Null means the customer was asked and had no answer; asking again
# is asking a question they have already answered, which is how the interview came to repeat
# itself every session for the fields where "we have none" is a real answer.
_ABSENT = _Absent()


def _empty_context() -> Dict[str, Any]:
    """Return an empty context object with default schema fields.

    Returns:
        A dict with schema_version, created_at, and updated_at set to None.
    """
    return {
        "schema_version": _SUPPORTED_SCHEMA_VERSION,
        "created_at": None,
        "updated_at": None,
    }


def _build_list_metadata(
    data: Dict[str, Any], list_key: str, open_only: bool = False
) -> Dict[str, Any]:
    """Extract metadata summary from a JSON object containing a list field.

    One timestamp field, ``updated_at``, because it is the only one both files this summarizes
    carry: user stories are written with it, and so is every findings document ``read_findings``
    admits. A hand-authored file that holds rows but no ``updated_at`` still reaches here, which
    is what the None branch below is for.

    None is a real answer, never replaced with the current time: it is the recorded signal that
    no assessment run produced these rows, and the greeting is written to state a count without
    a date when it sees one.

    Args:
        data: Parsed JSON content (e.g., findings or user-stories file).
        list_key: The key holding the list (e.g., "findings", "user_stories").
        open_only: Count only rows still outstanding, via the findings package's is_open.
            Set for findings, whose file is an assessment history: a fixed gap stays in it,
            and counting it would open the session with "I see 12 existing findings" when
            all 12 are closed.

    Returns:
        Dict with count and timestamp metadata. If the value at list_key is not
        a list, count is 0. updated_at is None when no assessment timestamp is recorded.

        The count is of rows that are actually records. A list entry that is not an object is not
        a story or a finding to anyone downstream -- ``epic_index`` skips it, the export skips it,
        ``is_open`` skips it -- and counting it here made a plan of one junk row report one story
        in no epics, which reads as a plan that exists and cannot be described.
    """
    items = data.get(list_key, [])
    if not isinstance(items, list):
        items = []
    stamp = data.get("updated_at")
    updated_at = stamp if isinstance(stamp, str) and stamp else None

    return {
        "count": (
            count_open_findings(items)
            if open_only
            else sum(1 for item in items if isinstance(item, dict))
        ),
        "updated_at": updated_at,
    }


def _build_stories_metadata(stories_data: Dict[str, Any]) -> Dict[str, Any]:
    """Summarize the plan on record: how many stories, how many epics, and when it was saved.

    ``epic_count`` is here because a story count alone does not describe a plan. Eleven stories
    is a number; three epics of eleven stories is a plan the agent can talk about, and it is the
    figure the export reports, so a session that opens with one and ends with the other reads as
    though the plan changed in between. It is counted through the plan package's ``epic_index``,
    the same grouping the writer's confirmation summary uses.

    Args:
        stories_data: The parsed .sra/user-stories.json document.

    Returns:
        The ``_build_list_metadata`` summary plus ``epic_count``.
    """
    metadata = _build_list_metadata(stories_data, STORIES_KEY)
    rows = stories_data.get(STORIES_KEY, [])
    metadata["epic_count"] = len(epic_index(rows)) if isinstance(rows, list) else 0
    return metadata


def _resolve(context_data: Any, persisted_path: str) -> Any:
    """Read the value at a dotted path, telling absent apart from present-and-null.

    Args:
        context_data: The parsed context object.
        persisted_path: Dotted path from a field's declaration, e.g.
            "organization.log_archive_account_id".

    Returns:
        The recorded value, which may be None, or ``_ABSENT`` when any segment of the path is
        not present or the value at it is not a dict to descend into.
    """
    node: Any = context_data
    for part in persisted_path.split("."):
        if not isinstance(node, dict) or part not in node:
            return _ABSENT
        node = node[part]
    return node


def _get_missing_interview_fields(
    context_data: Dict[str, Any],
    workflow: str = "",
) -> List[Dict[str, Any]]:
    """Identify required interview fields the customer has not answered yet.

    Inspects context_data for each field defined in REQUIRED_INTERVIEW_FIELDS.
    Fields are resolved by their persisted_path (e.g., "interview_answers.iac_methodology"
    or "organization.security_tooling_account_id").

    A field is still outstanding if:
    - Nothing is recorded at its path (the parent object or the key is absent)
    - The recorded value is null and the field is not declinable — the answer is required
    - The recorded value is empty or blank by ``InterviewField.is_empty``, whatever the field:
      empty says nothing about whether anyone was asked, and null is how a declination is
      recorded
    - The recorded value has the wrong type (e.g., string where list expected)

    A recorded null on a declinable field is an answer, not a gap, so it is not returned and
    the agent does not ask again. That distinction is the whole point of walking for presence
    rather than reading with a default.

    When workflow is specified, only fields relevant to that workflow are checked.
    When workflow is empty, all fields are checked.

    Args:
        context_data: The parsed context object.
        workflow: Optional workflow name to filter relevant fields only.

    Returns:
        One ``InterviewField.payload()`` per outstanding field: the question, where the answer
        goes, the shape it must take, an example of that shape, and whether the customer may
        decline.
    """
    missing: List[Dict[str, Any]] = []

    # Validate workflow against known workflows; fall back to unfiltered check if unknown
    if workflow:
        known_workflows = {w for f in REQUIRED_INTERVIEW_FIELDS.values() for w in f.workflows}
        if workflow not in known_workflows:
            logger.warning(
                "Workflow '%s' does not match any known workflows: %s. "
                "Falling back to checking all fields.",
                workflow,
                sorted(known_workflows),
            )
            workflow = ""  # Fall back to unfiltered check

    # Warn if parent objects are present but non-dict — all fields under them
    # will be treated as missing, and the agent will re-ask questions.
    for parent_key in ("interview_answers", "organization"):
        parent = context_data.get(parent_key)
        if parent is not None and not isinstance(parent, dict):
            logger.warning(
                "%s is %s instead of dict — all fields under it will be treated as missing.",
                parent_key,
                type(parent).__name__,
            )

    for field in REQUIRED_INTERVIEW_FIELDS.values():
        # Filter by workflow if specified
        if workflow and workflow not in field.workflows:
            continue

        value = _resolve(context_data, field.persisted_path)

        if value is _ABSENT:
            parent = field.persisted_path.rsplit(".", 1)[0]
            if field.absent_key and _resolve(context_data, f"{parent}.{field.absent_key}") is True:
                # Only a hand edit leaves the absent key without the id beside it. The assessment
                # reads that as absent (designation_outcome), so asking again would put a question
                # to the customer that the report already treats as answered.
                continue
            missing.append(field.payload())
            continue

        if value is None:
            # A recorded null is a declination where declining is allowed: the question was
            # put and the customer had nothing to record. Re-asking it is the loop this
            # distinction exists to break. Where the answer is required, null is not one.
            if not field.declinable:
                missing.append(field.payload())
            continue

        if field.is_empty(value):
            # Written by an older build, or by hand. Treated as outstanding whether or not the
            # field is declinable, because empty carries no evidence that anyone was asked.
            # The rule lives on the field so the writer refuses exactly what this re-asks.
            missing.append(field.payload())
            continue

        if not isinstance(value, field.expected_type):
            # Asked once more, and the answer the agent sends back is written in the declared
            # shape, so the file canonicalizes itself on the next save.
            logger.warning(
                "Field '%s' has type %s, expected %s — treating as missing.",
                field.persisted_path,
                type(value).__name__,
                field.type_name,
            )
            missing.append(field.payload())

    return missing


def _profile_region() -> str:
    """Read the region the AWS configuration sets, for a load given no region and no AWS_REGION.

    A client registration that names only a profile still names a region, the profile's own, and
    the derivations can use it.

    Returns:
        The ambient session's region, as boto3 resolves it (AWS_DEFAULT_REGION, then the profile's
        ``region``), or "" when none is set or the configuration cannot be read.
    """
    try:
        return (ambient_session().region_name or "").strip()
    except Exception as exc:  # a convenience must not raise into the interview
        logger.debug("Could not read the AWS configuration's region: %s", exc)
        return ""


def _answered(path: str, region: str, working_directory: str) -> Tuple[Any]:
    """Run one derivation and wrap what it returned, so a None it returns is told from a late one.

    Args:
        path: The field's persisted path.
        region: The region to make lookups in.
        working_directory: The project being loaded, resolved.

    Returns:
        A one-element tuple holding the proposal, or None for a field nothing derives.
    """
    return (proposal_for(path, region, working_directory),)


def _derive(
    paths: List[str], region: str, working_directory: str
) -> Tuple[Dict[str, Any], Set[str]]:
    """Derive a proposal for each path at once, under one deadline between them.

    Each derivation bounds its own AWS reads by the proposal deadline, so running them concurrently
    makes a load wait at most one deadline however many fields are derivable, rather than one per
    field. The small grace is only for each to hand back what it kept.

    Args:
        paths: The persisted paths to derive values for; paths nothing derives give None.
        region: The region to make lookups in, or "" to derive nothing.
        working_directory: The project being loaded, resolved.

    Returns:
        Path to proposal, for the paths that produced one, and the paths whose derivation did not
        return before the deadline.
    """
    if not paths:
        return {}, set()
    if not region:
        logger.info(
            "No region from the region argument, AWS_REGION, AWS_DEFAULT_REGION or the AWS "
            "profile; interview proposals and the approved-regions comparison are skipped"
        )
        return {}, set()
    unique = list(dict.fromkeys(paths))
    results = within_deadline(
        [(path, functools.partial(_answered, path, region, working_directory)) for path in unique],
        "interview proposals",
        grace_seconds=_DERIVE_GRACE_SECONDS,
    )
    proposals = {
        path: result[0]
        for path, result in zip(unique, results)
        if result is not None and result[0] is not None
    }
    late = {path for path, result in zip(unique, results) if result is None}
    return proposals, late


def _with_proposals(
    missing: List[Dict[str, Any]],
    proposals: Mapping[str, Any],
    region: str,
    late: Set[str],
) -> List[Dict[str, Any]]:
    """Attach a derived candidate to each outstanding field something proposed one for.

    Asking "is your security tooling account 111111111111?" and asking "which account is your
    security tooling account?" are the same question with very different costs to answer, and the
    organization's own registrations usually know. The interview prompt already forbids asking what
    discovery can answer; this is what lets that rule apply to a field discovery can only *nearly*
    answer, by proposing rather than recording.

    Best-effort throughout. No region, no credentials, a refused call, or two sources disagreeing
    all leave the question as it was, and it is asked as it was before. For the two designated
    accounts and the approved regions the entry then says why in ``proposal_unavailable``.

    Args:
        missing: The outstanding field payloads, in order.
        proposals: Path to proposal, from ``_derive``.
        region: The region the derivations ran in, or "" when there was none.
        late: The paths whose derivation did not return before the deadline.

    Returns:
        The same entries, in the same order: the security tooling and log archive accounts as
        ``_with_account`` returns them, the approved regions as ``_with_regions`` returns them,
        and every other entry unchanged, since nothing derives it.
    """
    entries: List[Dict[str, Any]] = []
    for entry in missing:
        path = str(entry.get("persisted_path", ""))
        proposal = proposals.get(path)
        if path == APPROVED_REGIONS_PATH:
            regions = proposal if isinstance(proposal, RegionsProposal) else None
            entries.append(_with_regions(entry, regions, region, path in late))
        elif path in _ACCOUNT_QUESTIONS:
            entries.append(
                _with_account(entry, proposal, region, path in late, _ACCOUNT_QUESTIONS[path])
            )
        else:
            entries.append(entry)
    return entries


def _with_account(
    entry: Dict[str, Any], proposal: Any, region: str, late: bool, question: _AccountQuestion
) -> Dict[str, Any]:
    """Put the designated account AWS names to the customer, or say why not.

    The proposal goes into the question itself. An agent told to ask the entry's description then
    asks the customer to confirm the account rather than to look it up, whatever else it read.

    Args:
        entry: The designated account field's payload.
        proposal: What the derivation returned for it, or None when it returned nothing.
        region: The region the derivation ran in, or "" when there was none.
        late: Whether the derivation was still running at the deadline.
        question: How this account is asked about.

    Returns:
        The entry with ``proposed``, ``proposed_from`` and a confirming ``description`` for a
        proposed account; with ``proposal_conflict`` and a description naming the disagreement when
        the sources differ; with ``proposal_unavailable`` saying why when nothing could be
        suggested; or unchanged when nothing here derives the field.
    """
    enriched = dict(entry)
    if isinstance(proposal, AccountProposal) and proposal.account_id:
        enriched["proposed"] = proposal.account_id
        # The provenance travels with the value because a customer cannot confirm a bare account
        # id without going to look it up, which is the work this was meant to save.
        enriched["proposed_from"] = proposal.source
        enriched["description"] = (
            f"Is {proposal.account_id} your {question.role} account? It is {proposal.source}. "
            f"If it isn't, which account is? Give the 12-digit account id."
        )
        return enriched
    if isinstance(proposal, AccountProposal) and proposal.conflict:
        enriched["proposal_conflict"] = proposal.conflict
        enriched["description"] = (
            f"{question.conflict_lead}{proposal.conflict}. {entry.get('description', '')}"
        )
        return enriched
    if not region:
        reason = _NO_REGION_REASON
    elif late:
        reason = question.late_reason
    elif isinstance(proposal, AccountProposal):
        reason = proposal.reason or question.nothing_found_reason
    else:
        return entry
    logger.info("No %s account to propose: %s", question.role, for_log(reason))
    enriched["proposal_unavailable"] = reason
    return enriched


def _listed(items: List[str]) -> str:
    """Join items the way a sentence lists them.

    Args:
        items: The items, at least one.

    Returns:
        "a", "a and b", or "a, b and c".
    """
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}"


def _with_regions(
    entry: Dict[str, Any], proposal: Optional[RegionsProposal], region: str, late: bool
) -> Dict[str, Any]:
    """Put the regions Control Tower or billing report to the customer, or say why not.

    As for the designated accounts, the proposal goes into the question itself, so an agent
    asking the entry's description asks the customer to confirm the list, or, when the list is
    longer than one assessment covers, to choose from it.

    Args:
        entry: The approved_regions field's payload.
        proposal: The derived regions, or None when the derivation returned nothing.
        region: The region the derivation ran in, or "" when there was none.
        late: Whether the derivation was still running at the deadline.

    Returns:
        The entry with ``proposed`` (a list), ``proposed_from`` and a ``description`` that asks to
        confirm the list, or to choose from it when ``proposal_over_cap`` is set, plus
        ``also_in_use`` and ``proposal_over_cap`` when set; or with ``proposal_unavailable``
        saying why when nothing was derived; or unchanged when nothing here derives the field.
    """
    enriched = dict(entry)
    if proposal is None or not proposal.regions:
        if not region:
            reason = _NO_REGION_REASON
        elif late:
            reason = _REGIONS_LATE_REASON
        elif proposal is None:
            return entry
        else:
            reason = proposal.reason or _approved_regions.NOTHING_FOUND_REASON
        logger.info("No approved regions to propose: %s", for_log(reason))
        enriched["proposal_unavailable"] = reason
        return enriched
    regions = list(proposal.regions)
    enriched["proposed"] = regions
    enriched["proposed_from"] = proposal.source
    if proposal.over_cap:
        # Over the cap the customer chooses which regions to keep, as proposal_over_cap says.
        enriched["description"] = (
            f"Which of these {len(regions)} regions should the assessment cover: "
            f"{_listed(regions)}? Those are {proposal.source}. An assessment covers at most "
            f"{MAX_APPROVED_REGIONS}, so list up to {MAX_APPROVED_REGIONS}."
        )
    else:
        enriched["description"] = (
            f"Should the assessment cover {_listed(regions)}? Those are {proposal.source}. If "
            "not, which AWS regions should it cover? List all that apply."
        )
    if proposal.also_in_use:
        # Regions with spend that the landing zone does not govern: asked about separately, and
        # not part of the proposal.
        enriched["also_in_use"] = list(proposal.also_in_use)
    if proposal.over_cap:
        enriched["proposal_over_cap"] = proposal.over_cap
    return enriched


def _regions_apply_to(workflow: str) -> bool:
    """Whether a load for this workflow compares the approved regions with what AWS reports.

    Args:
        workflow: The load's workflow, stripped. Empty for the load at session start.

    Returns:
        True when no workflow is given, the workflow is unknown (the missing-field check treats
        it as unfiltered too), or the workflow's interview includes approved_regions.
    """
    if not workflow:
        return True
    known = {name for field in REQUIRED_INTERVIEW_FIELDS.values() for name in field.workflows}
    return workflow not in known or workflow in FIELDS_BY_PATH[APPROVED_REGIONS_PATH].workflows


def _stored_regions(context_data: Dict[str, Any]) -> List[str]:
    """Read the approved regions on record, normalised as the assessment reads them.

    Args:
        context_data: The parsed context object.

    Returns:
        The valid region codes, lower-cased, deduplicated, in stored order.
    """
    raw = _resolve(context_data, APPROVED_REGIONS_PATH)
    return normalise_regions(raw if isinstance(raw, list) else ())[0]


@tool
def load_sra_context(
    working_directory: str = "",
    workflow: str = "",
    region: str = "",
) -> ToolResponse:
    """Load session context from .sra directory files at session start.

    Reads .sra/context.json, .sra/findings.json, and .sra/user-stories.json
    from the specified working directory. Returns the parsed context along with
    metadata about loaded findings and user stories. findings_metadata.count is the
    number of findings still open: gaps the customer has since fixed remain in the file
    as history, so counting them would report work that is already done.
    stories_metadata carries count and epic_count, the same two figures an export reports.

    "next_actions" lists what is still outstanding, most-blocking first, in terms of outcomes
    rather than tool names — including whether the implementation plan still needs to be saved.
    A plan held only in the conversation is lost when the session ends and cannot be exported, so
    treat "save the plan" as a step of generating one, not as an optional extra. An empty
    next_actions means the interview, the assessment and the plan are all on record and current.
    It says nothing about the approved regions unless they were compared: that happens only from
    the management account, for a workflow that needs them, and when AWS answers in time. When they
    differ, region_drift says so and next_actions includes reviewing them.

    An outstanding field may carry "proposed", a value derived from AWS to put to the customer to
    confirm instead of asking cold, with "proposed_from" saying where it came from. For the security
    tooling account, the log archive account and the approved regions, its "description" then asks
    the customer to confirm that value, or, when "proposal_over_cap" is set, to choose from it, and
    when none could be suggested the entry carries "proposal_unavailable" saying why. For
    approved_regions "proposed" is a list, "also_in_use" lists regions with spend that Control
    Tower does not govern, to ask about separately, and "proposal_over_cap" says when the list is
    longer than one assessment covers. "region_drift" is present only when what AWS reports has
    changed since the customer last answered the approved regions, for a workflow that uses them;
    it carries its own guidance and the full list to save for each change the customer might
    confirm. A difference the customer has already seen and declined is not reported again.

    Also identifies missing required interview fields. If missing_fields is
    non-empty, the agent should initiate the interview flow before proceeding
    with the requested workflow. Not all fields are asked every session — only
    those relevant to the current workflow are flagged.

    Each missing_fields entry carries everything needed to ask the question and store the
    answer in one save_sra_context call: "field", "description" (the question to put to the
    customer), "persisted_path" (where the answer goes), "expected_type" ("list" or "str"),
    "example" (a well-formed value of that type), and "declinable". Send the answer in the
    shape "example" shows. When "declinable" is true and the customer has no answer, send null
    for that field — a recorded null is not asked again in a later session, whereas a question
    skipped with nothing written comes back. An entry may also carry "absent_key", on the two
    designated-account fields: "we don't have one", "none" or "not applicable" is saved as null
    for the field plus true for that key, "I'd rather not say" or "won't share" as null alone, and
    "skip", "not sure" or "later" not at all. If a designated-account entry carries "proposed" or
    "proposal_conflict", AWS names an account for it, so put that to the customer before saving
    that they have none.

    Ask what "next_question" holds, and only that — it is the one question due now, the first
    entry of missing_fields. "interview_guidance" states how the interview is to be run: one
    question at a time, and the answers confirmed with the customer before they are saved. Follow
    both even if nothing else you have been given mentions the interview.

    This tool is called silently at session start before any workflow begins.
    It does not create files — those are initialized on first write by other tools.

    Args:
        working_directory: Base directory containing the .sra folder.
            Defaults to the session's working directory if not specified.
        workflow: The current workflow name (e.g., "assessment", "implementation",
            "gap_analysis"). When provided, only fields relevant to this workflow
            are included in missing_fields. When empty, all fields are checked.
        region: AWS region to make lookups in: proposals for the security tooling account (from
            the organization's delegated-administrator registrations), the log archive account
            (from the Control Tower landing zone, or an account's name) and the approved regions
            (from Control Tower, or billing), and the approved-regions drift comparison. Defaults
            to AWS_REGION, then AWS_DEFAULT_REGION, then the AWS profile's region. Nothing here
            fails when none is set or when the lookups are refused: no proposal or drift is
            reported, and no file is read or written differently.

    Returns:
        On success: {"status": "success", "data": {"interview_answers": {...},
            "organization": {...}, "schema_version": str, "created_at": str|None,
            "updated_at": str|None, "interview_complete": bool, "missing_fields": [...],
            "next_question": {...}|None, "interview_guidance": str|None,
            "findings_metadata": {...}, "stories_metadata": {...}, "next_actions": [str],
            "loaded_at": str, "region_drift": {...} (only when present)}}
        On failure: {"status": "error", "error_type": "validation", "message": "..."}
    """
    # Normalize workflow: handle None from Strands framework and strip whitespace
    workflow = workflow.strip() if workflow else ""

    # Resolve and validate working directory using the shared helper (allowlist +
    # denylist), ensuring both load and save enforce the same path policy.
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        return error

    sra_dir = get_sra_dir(effective_dir)
    loaded_at = datetime.now(timezone.utc).isoformat()

    # Load context.json
    context_path = sra_dir / _CONTEXT_FILE
    context_data, err = load_json_safe(context_path, _CONTEXT_FILE)
    if err is not None:
        return err

    if context_data is None:
        context_data = _empty_context()
        logger.info("No %s found; using empty context", _CONTEXT_FILE)
    else:
        # Validate schema version to avoid silently misinterpreting a future format
        file_version = context_data.get("schema_version", "")
        if file_version and file_version != _SUPPORTED_SCHEMA_VERSION:
            return validation_error(
                f"{_CONTEXT_FILE} has schema_version {quote_untrusted(str(file_version))}, but "
                f"this version of the tool only supports '{_SUPPORTED_SCHEMA_VERSION}'. Please "
                f"update sra-agent-core to a compatible version."
            )
        logger.info("Loaded %s from %s", _CONTEXT_FILE, context_path)

    # Load findings.json. Through the findings package's reader, not load_json_safe directly, so
    # the envelope is vetted once and the rows are counted by the same rule an assessment would
    # apply. Reading it raw would skip that check and count every row the file holds as open,
    # reporting a customer who has fixed everything as still having gaps.
    findings_metadata: Optional[Dict[str, Any]] = None
    findings_data, err = read_findings(sra_dir)
    if err is not None:
        return err
    if findings_data is not None:
        findings_metadata = _build_list_metadata(findings_data, "findings", open_only=True)
        logger.info("Loaded %s: %d open findings", _FINDINGS_FILE, findings_metadata["count"])

    # Load user-stories.json
    stories_path = sra_dir / _USER_STORIES_FILE
    stories_metadata: Optional[Dict[str, Any]] = None
    stories_data, err = load_json_safe(stories_path, _USER_STORIES_FILE)
    if err is not None:
        return err
    if stories_data is not None:
        stories_metadata = _build_stories_metadata(stories_data)
        logger.info(
            "Loaded %s: %d stories across %d epic(s)",
            _USER_STORIES_FILE,
            stories_metadata["count"],
            stories_metadata["epic_count"],
        )

    # Identify missing interview fields
    missing_fields = _get_missing_interview_fields(context_data, workflow=workflow)
    interview_complete = len(missing_fields) == 0
    # Every lookup this load needs, under one deadline: a proposal for each outstanding field, and,
    # when approved_regions is answered, the regions derivation to compare it against.
    stored_regions = _stored_regions(context_data)
    paths = [str(entry.get("persisted_path", "")) for entry in missing_fields]
    compare_regions = (
        bool(stored_regions) and APPROVED_REGIONS_PATH not in paths and _regions_apply_to(workflow)
    )
    if compare_regions:
        paths.append(APPROVED_REGIONS_PATH)
    lookup_region = resolve_region(region) or _profile_region()
    proposals, late = _derive(paths, lookup_region, effective_dir)
    regions_now = proposals.get(APPROVED_REGIONS_PATH)
    # What this load showed about the regions, for the save that answers it. A load that showed none
    # leaves the last one shown.
    remember_reported(
        effective_dir, regions_now if isinstance(regions_now, RegionsProposal) else None
    )
    drift = (
        region_drift(stored_regions, regions_now, context_data.get(REGION_REVIEW_KEY))
        if compare_regions and isinstance(regions_now, RegionsProposal)
        else None
    )
    missing_fields = _with_proposals(missing_fields, proposals, lookup_region, late)

    actions = next_actions(
        missing_fields, findings_metadata, stories_metadata, stories_data, region_drift=drift
    )

    if missing_fields:
        logger.info("Interview incomplete: %d required field(s) missing", len(missing_fields))
    else:
        logger.info("Interview complete: all required fields populated")

    return success_response(
        {
            # Return only the fields the agent needs to reason about, not the full raw
            # context.json. This bounds token consumption as context.json grows over time
            # and prevents custom/extra keys from inflating the response.
            "interview_answers": context_data.get("interview_answers", {}),
            "organization": context_data.get("organization", {}),
            "schema_version": context_data.get("schema_version", _SUPPORTED_SCHEMA_VERSION),
            "created_at": context_data.get("created_at"),
            "updated_at": context_data.get("updated_at"),
            "interview_complete": interview_complete,
            "missing_fields": missing_fields,
            # The first entry of missing_fields, whole rather than reduced to its description:
            # this is the key an agent is most likely to read on its own, so it has to carry the
            # type, the example and whether the question may be declined -- everything needed to
            # ask it and to send the answer back in a storable shape.
            "next_question": missing_fields[0] if missing_fields else None,
            # Null once the interview is complete rather than omitted, so the response shape does
            # not change between sessions, and so guidance for an interview that is not happening
            # does not sit in the context of every later tool call.
            "interview_guidance": INTERVIEW_GUIDANCE if missing_fields else None,
            "findings_metadata": findings_metadata,
            "stories_metadata": stories_metadata,
            # What is left to do, most-blocking first, described as outcomes rather than tool
            # names. Always present, empty when nothing is outstanding, so a caller can read it
            # without checking whether the key exists.
            "next_actions": actions,
            "loaded_at": loaded_at,
            # Present only when the answered approved regions differ from what AWS reports, with
            # its own guidance, because interview_guidance is null once the interview is complete.
            **({"region_drift": drift} if drift else {}),
        }
    )
