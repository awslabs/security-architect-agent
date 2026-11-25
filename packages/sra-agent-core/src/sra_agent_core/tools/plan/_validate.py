# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strict validation of an incoming implementation plan.

The refusing half of the story schema. ``_schema`` declares what a story is; the export's reader
coerces whatever it finds against that declaration, and this refuses anything that does not match
it. Same table, opposite defaults, and the reasoning for each is in ``_schema``.

Two properties matter more than the individual rules.

**All or nothing.** A rejected plan is rejected entirely, and every defect in it is reported in
one message -- every defect, not the first one per story or per field, which is why the validators
below accumulate over the elements of a list instead of returning at the first bad one.
``record_findings`` takes the other approach -- it writes the good rows and returns
a ``rejected`` list -- because a finding is an independent observation and a partial assessment
is still an assessment. A plan is not: stories cross-reference each other and are grouped into
epics, so writing the half that validated leaves a document whose epics are missing stories and
whose dependencies point at nothing. Reporting every defect at once matters for the same reason
the export's refusal quotes what it would write: an agent that gets one error per attempt spends
a turn per bad field in front of the customer, and can give up and write the file with its
client's own filesystem tool instead.

Reported once each, though. Stories come out of one template, so they are wrong in the same way:
stories that all carry the same stray keys and all write their acceptance criteria as strings
share a few mistakes, and reported story by story those fill the message with the first few
stories' worth. So defects with identical wording are
grouped and the stories carrying them named together, which is both shorter and the truer account
of what there is to fix.

**The message is the whole contract.** ``validation_error`` carries a string and nothing else, so
there is no structured field to put a machine-readable rejection in -- and even if there were, the
reader that has to act on it is a model reading prose. So the message names each defect against
the index and story_id the agent sent, then states the schema and shows a worked example, both
generated from the table so neither can describe a shape this module no longer accepts.
"""

import json
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Set, Tuple

from sra_agent_core.checks import known_check_ids
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools.plan._citations import (
    RecordedGuidance,
    citation_hint,
    unresolved_citations,
)
from sra_agent_core.tools.plan._schema import (
    GROUNDED_IN,
    KIND_CRITERIA,
    KIND_SCALAR,
    KIND_STR_LIST,
    RESOLVED_FIELDS,
    STORY_FIELD_NAMES,
    STORY_FIELDS,
    StoryField,
    example_story,
    expected_shape,
    quoted_choices,
)

# The three keys one acceptance criterion may carry. Every one of them is required: a criterion
# missing its THEN states no outcome, so it cannot be checked off, which is the only thing a
# criterion is for.
_CRITERION_KEYS = ("given", "when", "then")

# The fields a caller may send, which is every field the writer does not resolve itself. Listed in
# the stray-key refusal, where naming a resolved field would invite the agent to send it next time.
_SENDABLE_FIELD_NAMES: List[str] = [e.name for e in STORY_FIELDS if not e.resolved]

# How many *distinct* defects the refusal quotes before summarizing the rest. Distinct, because
# stories are generated from one template and so tend to be wrong in one way: the same stray keys
# in every story are one mistake to fix, and counting them per story spends this budget on the
# first few stories and sends the rest into the "not listed" tail. Past this the message stops
# being something a model can act on and starts crowding out the schema block underneath it. The
# count of what was elided is still reported, so nothing is silently dropped.
_MAX_REPORTED = 20

# How many defects one field of one story contributes before they are summarized. A field whose
# every element is malformed says the same thing about the generator that produced it however many
# times it is repeated, and without this a single story of thirty broken criteria fills the whole
# _MAX_REPORTED budget above and the other stories' defects are the ones elided. Still needed
# alongside the grouping below, which cannot collapse these: the element index is part of the
# message, so dependencies[0] and dependencies[7] are two distinct defects by that measure.
_MAX_PER_FIELD = 5

# How many stories a shared defect names before the rest are counted rather than listed. What the
# agent has to act on is the defect; the labels only say where to look, and a defect carried by
# twelve stories is located well enough by three of them and a count.
_MAX_LABELS_LISTED = 3

# How many source URIs the grounding refusal offers before it counts the rest. The refusal has to
# quote real URIs -- they are not values a model can compose, which is the whole reason the citation
# is checkable -- but a story closing five gaps has fifteen of them behind it, and the list stops
# being an instruction well before that.
_MAX_LISTED_SOURCES = 6


def _capped(entry: StoryField, problems: List[str]) -> List[str]:
    """Trim one field's defects to a readable sample, counting what was left out.

    Args:
        entry: The field the defects came from, named in the summary line.
        problems: Every defect found in it, in element order.

    Returns:
        The problems unchanged when there are few enough, otherwise the first ``_MAX_PER_FIELD``
        followed by a line stating how many more there are, so nothing is silently dropped.
    """
    if len(problems) <= _MAX_PER_FIELD:
        return problems
    return problems[:_MAX_PER_FIELD] + [
        f"...and {len(problems) - _MAX_PER_FIELD} further problem(s) in {entry.name}"
    ]


def _describe(value: Any) -> str:
    """Name the type of a wrongly-typed value for an error message.

    Args:
        value: The offending value.

    Returns:
        Its type name, with ``null`` for None -- the vocabulary the caller sent it in, since JSON
        has no ``NoneType``.
    """
    return "null" if value is None else type(value).__name__


def _example_of(entry: StoryField) -> str:
    """Render one field's declared example as the JSON an agent would send.

    Args:
        entry: The field being explained.

    Returns:
        The example as compact JSON.
    """
    return json.dumps(entry.example, ensure_ascii=False)


def _off_list(entry: StoryField, label: str, value: str) -> str:
    """Refuse a value a field with fixed choices does not accept.

    Quotes the value as sent and lists every allowed value. Close matches are refused, not mapped.

    Args:
        entry: The field, whose ``choices`` are listed.
        label: Where the value was found: the field name, or ``name[i]`` for a list element.
        value: The value as sent.

    Returns:
        The problem line.
    """
    return (
        f"{label} {quote_untrusted(json.dumps(value, ensure_ascii=False))} is not one of the "
        f"allowed values; use one of {quoted_choices(entry.choices)}"
    )


def _validate_scalar(entry: StoryField, raw: Any) -> Tuple[str, List[str]]:
    """Validate one string field.

    A blank optional value is stored as empty rather than refused: blank and absent mean the same
    thing for a field nothing depends on, and refusing it would fail a plan over a trailing space.
    A blank *required* value is refused, because a story titled ``" "`` is indistinguishable on
    disk from one whose title was lost.

    A field with fixed choices stores the canonical spelling of the value sent, and refuses one
    that matches none of them.

    Args:
        entry: The field being validated.
        raw: What the caller sent, or None when the key was absent.

    Returns:
        ``(stored, problems)``, with ``stored`` empty whenever there are problems.
    """
    if raw is None:
        if entry.required:
            return "", [
                f"{entry.name} is required ({entry.description}); send a non-empty string, "
                f"for example {_example_of(entry)}"
            ]
        return "", []
    if not isinstance(raw, str):
        return "", [
            f"{entry.name} must be a string, got {_describe(raw)}. Example: {_example_of(entry)}"
        ]
    if not raw.strip():
        if entry.required:
            return "", [f"{entry.name} cannot be blank ({entry.description})"]
        return "", []
    canonical = entry.canonical(raw)
    if not canonical:
        return "", [_off_list(entry, entry.name, raw)]
    return canonical, []


def _validate_str_list(entry: StoryField, raw: Any) -> Tuple[List[str], List[str]]:
    """Validate one list-of-strings field.

    A bare string is accepted and stored as a one-element list, the same leniency the interview
    applies to its list answers: an agent sending one citation as ``"SRA-GUARDDUTY-01"`` means the
    single-item list and nothing else. It is never split on punctuation -- ``"a, b"`` is stored as
    one item -- because guessing a delimiter inside a value the customer wrote is how one answer
    becomes two wrong ones.

    A blank element is refused rather than dropped. Unlike a blank scalar, it is not equivalent to
    absence: ``[""]`` has a length, so it reads downstream as one criterion, one dependency or one
    citation that happens to say nothing.

    A field with fixed choices stores each element's canonical spelling once, in the order first
    sent, and refuses an element that matches none of them.

    Args:
        entry: The field being validated.
        raw: What the caller sent, or None when the key was absent.

    Returns:
        ``(stored, problems)``, with ``stored`` empty whenever there are problems. Every bad
        element is reported, not just the first: a list where three entries are null takes three
        round trips to fix if each attempt only names one of them.
    """
    if raw is None:
        if entry.required:
            return [], [
                f"{entry.name} is required ({entry.description}); send a non-empty list of "
                f"strings, for example {_example_of(entry)}"
            ]
        return [], []
    values = [raw] if isinstance(raw, str) else raw
    if not isinstance(values, list):
        return [], [
            f"{entry.name} must be a list of strings, got {_describe(raw)}. "
            f"Example: {_example_of(entry)}"
        ]
    if entry.required and not values:
        return [], [
            f"{entry.name} is required ({entry.description}) and cannot be an empty list. "
            f"Example: {_example_of(entry)}"
        ]

    problems: List[str] = []
    stored: List[str] = []
    for position, item in enumerate(values):
        if not isinstance(item, str):
            problems.append(
                f"{entry.name}[{position}] must be a string, got {_describe(item)}. "
                f"Example: {_example_of(entry)}"
            )
        elif not item.strip():
            problems.append(f"{entry.name}[{position}] is blank; remove it or fill it in")
        else:
            canonical = entry.canonical(item)
            if not canonical:
                problems.append(_off_list(entry, f"{entry.name}[{position}]", item))
            else:
                stored.append(canonical)
    if problems:
        return [], _capped(entry, problems)
    return (list(dict.fromkeys(stored)) if entry.choices else stored), []


def _validate_criteria(entry: StoryField, raw: Any) -> Tuple[List[Dict[str, str]], List[str]]:
    """Validate the acceptance_criteria field.

    Args:
        entry: The field being validated.
        raw: What the caller sent, or None when the key was absent.

    Returns:
        ``(stored, problems)`` with each criterion reduced to exactly given/when/then, and
        ``stored`` empty whenever there are problems. Stored as plain dicts rather than
        AcceptanceCriterion objects because this is on its way to ``json.dumps``; the dataclass is
        the reader's view of the same shape.

        Every malformed criterion is reported, and every malformed key within one. A story whose
        criteria are all missing their THEN is the common failure here, and naming one of them per
        attempt is how an agent spends a turn per criterion in front of the customer.
    """
    if raw is None:
        if entry.required:
            return [], [
                f"{entry.name} is required: a story with no acceptance criteria cannot be "
                f"verified, so there is no way to tell when it is done. Example: "
                f"{_example_of(entry)}"
            ]
        return [], []
    if not isinstance(raw, list):
        return [], [
            f"{entry.name} must be a list of objects with given, when and then, got "
            f"{_describe(raw)}. Example: {_example_of(entry)}"
        ]
    if entry.required and not raw:
        return [], [
            f"{entry.name} cannot be empty: a story with no acceptance criteria cannot be "
            f"verified. Example: {_example_of(entry)}"
        ]

    stored: List[Dict[str, str]] = []
    problems: List[str] = []
    for position, item in enumerate(raw):
        label = f"{entry.name}[{position}]"
        if not isinstance(item, dict):
            problems.append(
                f"{label} must be an object with given, when and then, got {_describe(item)}"
            )
            continue

        criterion_problems: List[str] = []
        unknown = sorted(set(item) - set(_CRITERION_KEYS))
        if unknown:
            criterion_problems.append(
                f"{label} has unexpected key(s) {quote_untrusted(repr(unknown))}; a criterion "
                f"carries exactly {list(_CRITERION_KEYS)}"
            )
        criterion: Dict[str, str] = {}
        for key in _CRITERION_KEYS:
            value = item.get(key)
            if not isinstance(value, str):
                criterion_problems.append(
                    f"{label}.{key} must be a string, got {_describe(value)}. "
                    f"Example: {_example_of(entry)}"
                )
            elif not value.strip():
                criterion_problems.append(f"{label}.{key} cannot be blank")
            else:
                criterion[key] = value

        if criterion_problems:
            problems.extend(criterion_problems)
        else:
            stored.append(criterion)
    if problems:
        return [], _capped(entry, problems)
    return stored, []


# Annotated rather than inferred: the three validators return different stored types, so an
# inferred mapping loses the shared second element and the caller cannot extend its problem list.
_VALIDATORS: Dict[str, Callable[[StoryField, Any], Tuple[Any, List[str]]]] = {
    KIND_SCALAR: _validate_scalar,
    KIND_STR_LIST: _validate_str_list,
    KIND_CRITERIA: _validate_criteria,
}


def _validate_story(story: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Validate one story object against every field of the schema.

    Collects the problems of all its fields rather than returning the first, so one round trip
    fixes the story rather than one field of it.

    Args:
        story: One entry of the caller's user_stories list, already known to be a dict.

    Returns:
        ``(normalized, problems)``. The normalized story carries every schema field, so a story on
        disk always has the same keys whether or not the caller sent them all -- which is what lets
        a later reader tell an omitted field from a field that has not been added to the schema yet.
        A resolved field comes back empty for its kind; the writer fills it in afterwards.
    """
    problems: List[str] = []
    normalized: Dict[str, Any] = {}

    unknown = sorted(set(story) - set(STORY_FIELD_NAMES))
    if unknown:
        problems.append(
            f"unexpected key(s) {quote_untrusted(repr(unknown))}; a story carries only "
            f"{_SENDABLE_FIELD_NAMES}"
        )
    for entry in RESOLVED_FIELDS:
        if entry.name in story:
            # Not folded into the unknown-key message above, which would be both wrong -- the field
            # does exist, and will be on the story that gets written -- and unactionable, since an
            # agent told a field does not exist deletes what it put there.
            problems.append(
                f"remove {entry.name}: it is filled in from the cited check's recorded "
                f"remediation when the plan is saved, so anything sent here is discarded. "
                f"Cite the check in source and the steps are added for you"
            )
    if isinstance(story.get("stories"), list):
        # The exact shape the plan file was found holding: epics at the top level, each with its
        # own nested stories list. Called out by name because the generic unknown-key message
        # above does not tell an agent what to do with a document it has already built.
        problems.append(
            "this looks like an epic with its stories nested inside it. Epics are not sent "
            "separately: send one flat entry per story, each repeating its epic's fields"
        )

    for entry in STORY_FIELDS:
        if entry.resolved:
            # Normalized to the empty value for its kind rather than validated: what the caller
            # sent has already been refused above, and running the type checks over it too would
            # report the same field twice and describe it as though a right answer existed.
            normalized[entry.name] = entry.coerce(None)
            continue
        stored, field_problems = _VALIDATORS[entry.kind](entry, story.get(entry.name))
        normalized[entry.name] = stored
        problems.extend(field_problems)

    return normalized, problems


# Epic identity as the reconciler sees it: every epic-level field except the id, which is the key
# the grouping is by and so cannot disagree with itself.
_SHARED_EPIC_FIELDS: Tuple[StoryField, ...] = tuple(
    entry for entry in STORY_FIELDS if entry.epic_level and entry.name != "epic_id"
)


def _reconcile_epic_fields(stories: List[Dict[str, Any]]) -> List[str]:
    """Fill each epic's fields in from its own stories, and report where they disagree.

    Epic fields are denormalized onto every story, and every reader takes them from the first
    story of the group -- so a second story claiming a different epic_title does not conflict
    loudly, it is discarded silently, and the customer sees an epic they did not write. Refusing
    is the only outcome that does not lose one of the two values.

    Blank is not a disagreement. A model that fills the epic's optional fields on the first story
    of the group and leaves them off the rest has stated the epic once, which is all the file
    needs; refusing that is a refusal whose message reads like a defect in the tool, since the
    field it names is documented as optional. So a blank field is taken as "not stated" and filled
    from whatever its epic does state -- written into every story of the epic, not just resolved
    for the reader, because the CSV export has one row per story and rows of the same epic
    disagreeing about the epic is the same silent wrongness in the customer's file.

    Args:
        stories: The normalized stories. Mutated in place: blank epic fields are filled.

    Returns:
        One problem per (epic, field) whose stories state two different non-blank values, naming
        the first two that disagreed. Only one, however many stories join the disagreement -- a
        third value is the same defect, and repeating the line costs the report space that another
        story's defects need.
    """
    stated: Dict[str, Dict[str, str]] = {}
    reported: Set[Tuple[str, str]] = set()
    problems: List[str] = []

    for story in stories:
        epic_id = story["epic_id"]
        first = stated.setdefault(epic_id, {})
        for entry in _SHARED_EPIC_FIELDS:
            # Every epic-level field is a scalar, so normalization has already reduced an absent,
            # null or whitespace-only value to exactly "".
            value = story[entry.name]
            if not value:
                continue
            if entry.name not in first:
                first[entry.name] = value
            elif first[entry.name] != value and (epic_id, entry.name) not in reported:
                reported.add((epic_id, entry.name))
                problems.append(
                    f"epic {quote_untrusted(str(epic_id))} has conflicting {entry.name}: "
                    f"{quote_untrusted(json.dumps(first[entry.name]))} and "
                    f"{quote_untrusted(json.dumps(value))}. Every story in an epic must repeat the "
                    f"same epic fields, or leave them off entirely and state them once"
                )

    for story in stories:
        for entry in _SHARED_EPIC_FIELDS:
            if not story[entry.name]:
                story[entry.name] = stated[story["epic_id"]].get(entry.name, "")
    return problems


# The epic fields every epic must state on one of its stories. See StoryField.epic_required.
_EPIC_REQUIRED_FIELDS: Tuple[StoryField, ...] = tuple(
    entry for entry in STORY_FIELDS if entry.epic_required
)


def _sent(value: Any) -> bool:
    """Whether a story sent a value for a field at all, valid or not.

    Args:
        value: What the caller sent, or None when the key was absent.

    Returns:
        False for an absent, null or whitespace-only value, which the writer reads as not stated;
        True for anything else, including a value it is about to refuse.
    """
    return value is not None and not (isinstance(value, str) and not value.strip())


def _unstated_epic_fields(
    stories: List[Dict[str, Any]], attempted: Set[Tuple[str, str]]
) -> List[str]:
    """Report each epic that states no value for a field every epic must state.

    Run after ``_reconcile_epic_fields``, so a value stated on any one story of the epic has been
    filled into the rest and only an epic none of whose stories stated it is still blank.

    Args:
        stories: The normalized, reconciled stories.
        attempted: The ``(epic_id, field)`` pairs some story sent a value for. That value was not
            stored, so it has already been refused for what was wrong with it, and reporting the
            epic as stating nothing as well would give one mistake two remedies.

    Returns:
        One problem per (epic, field), in the order the epics first appear. An epic with no id is
        skipped: its stories have already been refused for that, and the epic cannot be named.
    """
    problems: List[str] = []
    reported: Set[Tuple[str, str]] = set()
    for story in stories:
        epic_id = story["epic_id"]
        for entry in _EPIC_REQUIRED_FIELDS:
            key = (epic_id, entry.name)
            if not epic_id or story[entry.name] or key in attempted or key in reported:
                continue
            reported.add(key)
            problems.append(
                f"epic {quote_untrusted(str(epic_id))} states no {entry.name}. Every epic needs "
                f"one, stated on at least one of its stories: {entry.description}"
            )
    return problems


def _duplicate_story_ids(stories: List[Dict[str, Any]]) -> List[str]:
    """Report story ids used more than once.

    A story_id is how a plan refers to itself, so a repeated one makes the plan ambiguous to
    every reader of it, including the customer's own tracker after a CSV import.

    Args:
        stories: The normalized stories.

    Returns:
        One problem per repeated id, in first-seen order.
    """
    counts: Dict[str, int] = {}
    for story in stories:
        story_id = story["story_id"]
        if story_id:
            counts[story_id] = counts.get(story_id, 0) + 1
    return [
        f"story_id {quote_untrusted(str(story_id))} is used by {count} stories; each story needs "
        f"its own id"
        for story_id, count in counts.items()
        if count > 1
    ]


def _cited(citations: List[str], allowed: FrozenSet[str]) -> str:
    """List the gaps a story cites for a refusal: a registry check id as is, anything else as data.

    Args:
        citations: The values the story's ``source`` named.
        allowed: The registry's check ids.

    Returns:
        The values joined with commas.
    """
    return ", ".join(name if name in allowed else quote_untrusted(name) for name in citations)


def _grounding_problems(
    story: Dict[str, Any], recorded: RecordedGuidance, allowed: FrozenSet[str]
) -> List[str]:
    """Check what a story says it was written from against what the project retrieved.

    Four faults, reported separately because they have different remedies. A value that names
    nothing retrieved is invented, and the remedy is to name the real ones. Citing a gap no
    retrieval was ever run for means the story was written before the guidance behind it was read,
    and the remedy is to read it. Naming nothing retrieved *for the gap this story closes* is the
    failure the field exists for: the check id in ``source`` is cheap and true and says nothing
    about whether the guidance beside it was read, so a plan can cite every gap correctly and still
    be written entirely from a model's recollection. The fourth is that same failure in the one
    state that used to skip the check: every cited gap recorded as a silence, with the field naming
    a passage retrieved for some other gap.

    The second is checkable only because the retriever records a gap it found nothing for as
    well as one it found passages for. A gap the knowledge base was genuinely silent on leaves the
    field empty and saves -- there is nothing to name, and a refusal an agent cannot clear is how it
    ends up arguing with the writer instead of grounding the story. Without that record, silence
    and "nobody looked" are one empty answer, and an exemption granted to both lets a plan with
    zero retrievals behind it save clean.

    What that exemption is exemption from is naming a source, and only that. A story citing gaps
    that all came back empty may name nothing; it may not name whatever else the project retrieved,
    which is the fourth fault above and the likeliest shape of the mistake -- a model that asked,
    got nothing, and cited what it had. A story citing a silent gap and a source URI is refused
    too, and deliberately: exempting that pair would let a passage retrieved for an unrelated gap
    back in beside it, and the URI it was written from is already stated in ``source``.

    Args:
        story: One normalized story.
        recorded: What the project has retrieved, from ``recorded_guidance``.
        allowed: The registry's check ids. Only a citation naming one of them asserts that a gap was
            assessed, and only that kind can be checked against what was retrieved for the gap -- a
            story citing a source URI is a capability's story and cites the passage itself.

    Returns:
        The defects found, in the order they are worth acting on.
    """
    problems: List[str] = []
    named = story[GROUNDED_IN]
    stray = [value for value in named if value not in recorded.sources]
    if stray:
        problems.append(
            f"{GROUNDED_IN} {quote_untrusted(json.dumps(stray))} names no guidance retrieved for "
            f"this project. Name the sources of the retrieved passages this story was written "
            f"from, exactly as the retrieval returned them -- a description of the guidance is "
            f"not a source"
        )

    # A cited gap the record says nothing about at all: not one the knowledge base was silent on,
    # one no retrieval was ever run for. Faulted rather than exempted, and it is the earlier mistake
    # of the three -- the story was written before the guidance behind it was read, so no value in
    # any field can put it right. Deduplicated because these are named in a remedy sentence rather
    # than quoted back like the citations above.
    unretrieved = list(
        dict.fromkeys(
            citation
            for citation in story["source"]
            if citation in allowed and citation not in recorded.by_check
        )
    )
    if unretrieved:
        problems.append(
            f"no SRA guidance has been retrieved for {_cited(unretrieved, allowed)}, which this "
            f"story cites, so nothing is on record for this story to have been written from. "
            f"Retrieve the guidance for that gap first, then name in {GROUNDED_IN} a source it "
            f"returned -- or leave {GROUNDED_IN} empty if the retrieval returns nothing for it, "
            f"which is a different answer from not having asked. If plan guidance listed the gap "
            f"in unverified_topics, apply the remedy in its next_actions first, because until "
            f"then an empty retrieval records nothing. If it listed the gap in "
            f"guardrail_blocked_topics, retrieve its plan guidance again, so the block is on "
            f"record, and leave {GROUNDED_IN} empty"
        )

    wanted: Dict[str, FrozenSet[str]] = {}
    silent: List[str] = []
    for citation in story["source"]:
        retrieved = recorded.by_check.get(citation)
        if retrieved:
            wanted[citation] = retrieved
        elif retrieved is not None:
            # A recorded silence: the retrieval ran for this gap and returned nothing. Told apart
            # from a gap with no record at all -- the fault above -- by the empty set being on
            # record, which is the distinction the per-gap record exists to make.
            silent.append(citation)
    if not wanted:
        # Every cited gap came back empty, so there is no passage this story could name. That
        # exempts it from naming one; it does not license naming a passage retrieved for something
        # else. Only recorded values are faulted here: an unrecorded one is the stray above, and
        # reporting the same value twice would give one mistake two remedies.
        misattributed = list(dict.fromkeys(value for value in named if value in recorded.sources))
        if silent and misattributed:
            problems.append(
                f"the knowledge base returned nothing for "
                f"{_cited(list(dict.fromkeys(silent)), allowed)}, which this story cites, so no "
                f"passage was retrieved for it -- but {GROUNDED_IN} names "
                f"{quote_untrusted(json.dumps(misattributed, ensure_ascii=False))}, which was "
                f"retrieved for other gaps. Leave {GROUNDED_IN} empty: a recorded silence says the "
                f"guidance was asked for and the SRA had none, which is not a licence to cite the "
                f"nearest source to hand"
            )
        return problems
    # A gap retrieved and then blocked has sources on record, but the guidance now says to leave
    # grounded_in empty for it, so a story that cites only such gaps and names nothing is accepted.
    if not named and recorded.guardrail_blocked.issuperset(wanted):
        return problems
    if any(value in retrieved for retrieved in wanted.values() for value in named):
        return problems

    offered = sorted({source for retrieved in wanted.values() for source in retrieved})
    listed = quote_untrusted(json.dumps(offered[:_MAX_LISTED_SOURCES], ensure_ascii=False))
    if len(offered) > _MAX_LISTED_SOURCES:
        listed += f" and {len(offered) - _MAX_LISTED_SOURCES} other source(s) retrieved for it"
    problems.append(
        f"{GROUNDED_IN} names none of the guidance retrieved for {_cited(list(wanted), allowed)}, "
        f"which this story cites. Guidance was retrieved for that gap, so the story closing it "
        f"says which passage it was written from: name one of {listed}"
    )
    return problems


def _label(index: int, story: Any) -> str:
    """Build the prefix that locates a defect in the caller's own list.

    Args:
        index: Position in the user_stories list as sent.
        story: The entry at that position.

    Returns:
        ``user_stories[i]``, with the story_id appended when there is a usable one -- the index
        alone is enough to find the entry, and the id is what the agent recognizes it by.
    """
    story_id = story.get("story_id") if isinstance(story, dict) else None
    if isinstance(story_id, str) and story_id.strip():
        return f"user_stories[{index}] ({quote_untrusted(story_id)})"
    return f"user_stories[{index}]"


def _group(problems: List[Tuple[str, str]]) -> List[Tuple[List[str], str]]:
    """Collapse defects with identical wording into one entry naming every story that carries it.

    The defects are grouped on their text rather than on the field they came from, because the text
    is what distinguishes one mistake from another: ``acceptance_criteria[0]`` and
    ``acceptance_criteria[1]`` are two positions to fix in the same field, while the same
    ``acceptance_criteria[0]`` message on sixteen stories is one mistake repeated. Grouping by field
    would merge the first pair and hide a position; grouping by text merges only the second.

    Args:
        problems: ``(label, body)`` pairs in the order they were found, with an empty label for a
            defect about the plan as a whole rather than about one story.

    Returns:
        One ``(labels, body)`` per distinct body, in first-seen order, so the report still reads in
        the order the plan was validated. ``labels`` is empty for a plan-level defect.
    """
    order: List[str] = []
    labels_by_body: Dict[str, List[str]] = {}
    for label, body in problems:
        if body not in labels_by_body:
            order.append(body)
            labels_by_body[body] = []
        labels = labels_by_body[body]
        # A label is dropped when it repeats, so a story that somehow states one defect twice is
        # not reported as two stories having it.
        if label and label not in labels:
            labels.append(label)
    return [(labels_by_body[body], body) for body in order]


def _locate(labels: List[str], count: int) -> str:
    """Say where a defect was found, collapsing one that every story shares.

    Args:
        labels: The labels of the stories carrying this defect, in submission order.
        count: How many stories were submitted, so a defect in all of them can say so.

    Returns:
        The empty string for a plan-level defect, the label itself for one found once, "all N
        stories" for one every story carries, otherwise the first few labels and a count of the
        rest.
    """
    if not labels:
        return ""
    if len(labels) == 1:
        return labels[0]
    if len(labels) == count:
        return f"all {count} stories"
    if len(labels) <= _MAX_LABELS_LISTED:
        return ", ".join(labels)
    listed = ", ".join(labels[:_MAX_LABELS_LISTED])
    return f"{listed} and {len(labels) - _MAX_LABELS_LISTED} more"


def _refusal(problems: List[Tuple[str, str]], count: int) -> str:
    """Assemble the rejection message: what is wrong, then what right looks like.

    Args:
        problems: ``(label, body)`` pairs, the label from ``_label`` and empty for a defect about
            the plan rather than one story.
        count: How many stories were submitted, so the message can say that none of them saved.

    Returns:
        The full message for ``validation_error``.
    """
    grouped = _group(problems)
    shown = grouped[:_MAX_REPORTED]
    elided = len(grouped) - len(shown)
    lines = [
        f"No stories were saved. The plan is written as one document, so none of the {count} "
        f"stories sent were written and the existing plan file is unchanged. Fix all of the "
        f"following and send the whole plan again:"
    ]
    for labels, body in shown:
        where = _locate(labels, count)
        lines.append(f"  - {where}: {body}" if where else f"  - {body}")
    if elided:
        # Distinct, and said so: the listed defects may each stand for several stories, so a bare
        # count here would read as "five stories left over" rather than five more things to fix.
        lines.append(f"  - ...and {elided} more distinct problem(s) not listed.")
    lines.append("")
    lines.append("Each entry in user_stories is one flat story object with these fields:")
    lines.append(expected_shape())
    lines.append("")
    lines.append(
        f"A complete, valid story: {json.dumps(example_story(), ensure_ascii=False, indent=2)}"
    )
    return "\n".join(lines)


def validate_plan(
    raw_stories: Any, recorded: RecordedGuidance
) -> Tuple[Optional[List[Dict[str, Any]]], Optional[str]]:
    """Validate a whole incoming plan, accepting all of it or none of it.

    Args:
        raw_stories: The caller's ``user_stories`` argument, of unverified shape.
        recorded: What this project has retrieved, from ``recorded_guidance``. Read once by the
            caller and passed in, so a plan of fifty stories does not re-read the activity log
            fifty times.

    Returns:
        ``(stories, None)`` with every story normalized to the full set of schema fields and its
        epic's fields reconciled across the epic, or ``(None, message)`` naming every defect found.
        Never partially succeeds.
    """
    if not isinstance(raw_stories, list):
        return None, (
            f"user_stories must be a list of story objects, got {_describe(raw_stories)}.\n"
            f"Each entry is one flat story object with these fields:\n{expected_shape()}"
        )
    if not raw_stories:
        return None, (
            "user_stories cannot be empty: saving an empty plan would replace whatever plan is "
            "already on record with nothing. Send the stories to persist."
        )

    # Read once for the whole plan, like recorded_sources: the registry builds a fresh set per
    # call, and a fifty-story plan asking it fifty times rebuilds it fifty times.
    allowed_check_ids = known_check_ids()

    # Held as (label, body) rather than one joined string so identical defects can be recognized
    # across stories and reported once. Joining here is what made sixteen copies of one mistake
    # sixteen unrelated strings.
    problems: List[Tuple[str, str]] = []
    normalized: List[Dict[str, Any]] = []
    # Which epics sent a value for a field every epic must state, so the per-epic check below does
    # not report an epic as stating nothing when what it stated was refused.
    attempted: Set[Tuple[str, str]] = set()
    for index, story in enumerate(raw_stories):
        label = _label(index, story)
        if not isinstance(story, dict):
            problems.append((label, f"must be a story object, got {_describe(story)}"))
            continue
        story_normalized, story_problems = _validate_story(story)
        problems.extend((label, problem) for problem in story_problems)
        normalized.append(story_normalized)
        attempted.update(
            (story_normalized["epic_id"], entry.name)
            for entry in _EPIC_REQUIRED_FIELDS
            if _sent(story.get(entry.name))
        )

        # Citations are checked here rather than in _validate_story so the per-story validators
        # stay independent of the project on disk: they judge shape, and only this judges whether
        # what a story cites is on the record.
        unresolved = unresolved_citations(
            story_normalized["source"], recorded.sources, allowed_check_ids
        )
        if unresolved:
            problems.append(
                (
                    label,
                    f"source {quote_untrusted(json.dumps(unresolved))} names neither an SRA check "
                    f"nor any guidance retrieved for this project. Cite the check id of the gap "
                    f"the story closes, or the source of a knowledge base result retrieved against "
                    f"this project directory -- a description of where guidance came from is not "
                    f"a source.{citation_hint(unresolved)}",
                )
            )
        # Checked even when the citation did not resolve: the two faults are independent, and an
        # agent that has to fix its citations anyway should learn in the same round trip that the
        # story also has to say which retrieved passage it came from.
        problems.extend(
            (label, problem)
            for problem in _grounding_problems(story_normalized, recorded, allowed_check_ids)
        )

    # Both of these fault the plan rather than any one story -- a duplicated id and a disagreeing
    # epic are about a pair of stories, and naming either of the pair as "where" would be half the
    # answer -- so they carry no label and are reported as they always were.
    problems.extend(("", problem) for problem in _duplicate_story_ids(normalized))
    problems.extend(("", problem) for problem in _reconcile_epic_fields(normalized))
    # After the reconciler, which is what fills a field stated once into the rest of its epic.
    problems.extend(("", problem) for problem in _unstated_epic_fields(normalized, attempted))

    if problems:
        return None, _refusal(problems, len(raw_stories))
    return normalized, None
