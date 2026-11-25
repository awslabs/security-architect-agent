# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What a user story is allowed to cite, and how that is checked against the project.

A story's ``source`` is the answer to "why is this in the plan?", and the plans generated before
this module existed answered it with "SRA best practice" -- a phrase that names nothing. A
customer cannot follow it to the gap it closes, and a reviewer cannot tell an assessed finding
from a model's recollection of one. So a citation has to resolve to something on the record, and
there are exactly two things on the record:

* An SRA check id. The registry decides what a check is called, so a story that closes an
  assessed gap cites the check by its id and the reader can look it up.
* A knowledge base source URI that *this project* retrieved. Retrievals are appended to
  ``.sra/activity-log.jsonl`` as they happen, which is what turns "the agent read some guidance
  at some point" into a durable fact a later session can still check.

The log also answers a narrower question, which is what a story's ``grounded_in`` is checked
against: not "was this retrieved" but "was this retrieved *for the gap the story closes*". Citing
the check id alone is cheap and true and says nothing about whether the retrieved passages shaped
anything, which is how a plan comes to look grounded while the guidance beside it went unread. Only
``retrieve_plan_guidance`` can record the per-gap mapping, because only its queries are built from
the check registry -- see ``KB_GUIDANCE_EVENT``.

And it answers the prior question of whether anyone looked, because the retriever records a gap it
found nothing for as well as one it found passages for. Without that record the two are one empty
answer, and an empty ``grounded_in`` has to be accepted from every story, including the ones in a
plan where no retrieval ever ran -- which is the failure this module exists to close.

Checking against the log rather than against the shape of the string is deliberate. Any
``s3://...`` would pass a pattern match, including one invented wholesale, and an invented
citation is worse than none: it reads as provenance. The cost is that a story can only cite
guidance retrieved against this project directory, which is the same directory every other tool
defaults to, and the refusal says so.

The log is read, never written, from here. It is an append-only audit trail, so a malformed line
is skipped rather than repaired: this decides whether a write is allowed and must not become a
second writer of the file it is reading.
"""

import json
import logging
import os
from pathlib import Path
from typing import (
    AbstractSet,
    Any,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Set,
    Tuple,
)

from sra_agent_core.checks import checks_for_service, known_check_ids
from sra_agent_core.helpers import (
    MAX_JSON_FILE_SIZE_BYTES,
    corpus_is_loaded,
    open_state_file,
)
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools._context_io import (
    _ACTIVITY_LOG_FILE,
    KB_GUARDRAIL_BLOCKED_KEY,
    KB_GUIDANCE_EVENT,
    KB_GUIDANCE_SOURCES_KEY,
    KB_RETRIEVAL_EVENT,
    KB_SOURCES_KEY,
)

logger = logging.getLogger(__name__)


def _read_log_tail(log_path: Path) -> Optional[str]:
    """Read the end of the activity log, up to the same ceiling the JSON readers use.

    The end, not the beginning, and the distinction is the whole point of this function. The log
    is append-only, so the retrievals a session is about to cite are its *last* lines; reading the
    first N bytes of a log past the ceiling would freeze the set of citable sources at whatever
    was recorded when the file crossed it. That failure has no way out -- the refusal tells the
    agent to retrieve the guidance again, retrieving appends to the region that is never read, and
    the plan can never be saved. Reading the tail keeps truncation costing only history, which is
    the direction where "cite something older than the ceiling" is a refusal the agent can act on
    by retrieving it again.

    Read as bytes so the window can start at an arbitrary offset: a text handle only seeks to
    cookies it issued itself. A truncated read drops its leading partial record rather than
    parsing it, but only when there is one -- the ceiling can also land exactly on a record
    boundary, and dropping a whole valid record there would cost a citable retrieval for no
    reason.

    Args:
        log_path: The activity log. Need not exist.

    Returns:
        The decoded tail, or None when the log is absent, unreadable, or it or its directory is a
        link or owned by another user, or the log is not a regular file or has a second hard link.
    """
    # The checks every .sra/ reader and writer makes, on the descriptor that is read. The records
    # read here decide whether a story counts as cited, so a log another user owns or links to is
    # not read.
    start = 0
    try:
        fd, refusal = open_state_file(log_path)
        if refusal is not None:
            logger.warning(
                "Cannot read %s to resolve story citations: %s",
                _ACTIVITY_LOG_FILE,
                for_log(refusal),
            )
            return None
        if fd is None:
            return None
        with os.fdopen(fd, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            start = max(0, handle.tell() - MAX_JSON_FILE_SIZE_BYTES)
            # One byte *before* the ceiling when truncating, so the partition below can tell a
            # window that opens mid-record from one that opens exactly on a record boundary.
            handle.seek(start - 1 if start else 0)
            window = handle.read()
    except FileNotFoundError:
        return None
    except OSError as error:
        # Degrades to "nothing is recorded", which refuses citations rather than accepting them.
        logger.warning(
            "Cannot read %s to resolve story citations: %s", _ACTIVITY_LOG_FILE, for_log(error)
        )
        return None

    if start:
        # Discard through the first newline. Reading from start-1 is what makes the one rule right
        # in both cases: a ceiling landing mid-record leaves a leading fragment, which this drops,
        # and a ceiling landing on a record boundary makes that preceding byte the newline itself,
        # so this strips it alone and the first full record survives. Partitioning a window that
        # began at the ceiling would have taken that record with it -- a recorded retrieval made
        # silently non-citable by where the byte count happened to fall.
        _, _, window = window.partition(b"\n")
        logger.warning(
            "%s is larger than %d bytes; only its most recent records were read to resolve story "
            "citations, so guidance retrieved before that point cannot be cited.",
            _ACTIVITY_LOG_FILE,
            MAX_JSON_FILE_SIZE_BYTES,
        )
    # Replace rather than raise: the read runs to EOF, so the only place the window can split a
    # multi-byte character is its own first byte -- which the partition above has already dropped
    # when the ceiling fell mid-record, and which is a newline, not a character, when it fell on a
    # record boundary. Either way no split byte reaches a record that is parsed, and a corrupt byte
    # further in costs one record rather than the whole save.
    return window.decode("utf-8", errors="replace")


class RecordedGuidance(NamedTuple):
    """What a project has retrieved, in the two shapes a story is checked against.

    Attributes:
        sources: Every source URI recorded for the project, whatever it was retrieved for. A
            story's ``source`` and its ``grounded_in`` values must each name one of these, which is
            what keeps an invented URI from reading as provenance.
        by_check: What was retrieved for one SRA check, keyed by check id, from the per-gap records
            only. Three states, and the third is the one worth having. A key mapped to sources means
            guidance was retrieved for that gap, so the story closing it must name some of it. A key
            mapped to nothing means the retrieval ran and the knowledge base was silent, so its
            story is required to name none. An absent key means no retrieval was ever run for the
            gap, which is not the same fact as silence: nothing is on record for the story to have
            been written from, and a story citing it is refused rather than exempted. Before the
            retriever recorded its silences the second and third were indistinguishable, and that is
            how a plan written entirely from a model's recollection saved clean -- every story
            citing a real check id, which always resolves, and naming no guidance, which nothing
            then required.
        guardrail_blocked: The check ids whose latest recorded plan guidance was blocked, where the
            guardrail intervened and no passage was left. A blocked gap has an empty entry in
            ``by_check``, the same as a silence, so its story is written from the prescribed
            remediation with ``grounded_in`` empty. What this set adds is that the gap is not
            silence, so a whole-assessment plan owes a blocked prerequisite only when it cites
            it. A gap can be blocked and still hold sources in ``by_check`` from an earlier
            retrieval, and a story citing it is then accepted.
    """

    sources: FrozenSet[str]
    by_check: Dict[str, FrozenSet[str]]
    guardrail_blocked: FrozenSet[str] = frozenset()


def _source_list(value: Any) -> List[str]:
    """Read the source URIs out of one log record's field, ignoring anything else.

    A list of non-blank strings or nothing. The type guard is the point: ``sources`` recorded as a
    bare string would otherwise be iterated character by character, licensing a citation of every
    single letter of the URI, which is the kind of accident that makes a provenance check worse than
    no check at all.

    Args:
        value: The raw field value.

    Returns:
        The usable source URIs, in the order recorded.
    """
    # Coerce a bare string to a single-item list with a warning. This is the most likely
    # serialization bug (recording "s3://..." instead of ["s3://..."]), and silently returning []
    # would refuse citations that name guidance genuinely retrieved — a confusing failure with no
    # clue why. The warning surfaces the write-side bug so it can be fixed.
    if isinstance(value, str):
        if value:
            logger.warning(
                "Activity log record has sources as a string instead of a list; coercing to [%r]",
                value,
            )
            return [value]
        return []
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str) and item]


def _blocked_now(latest_blocked: Mapping[str, bool]) -> FrozenSet[str]:
    """Return the check ids whose most recent plan-guidance record blocked them.

    Args:
        latest_blocked: Check id -> whether its most recent record blocked it.

    Returns:
        The check ids still blocked.
    """
    return frozenset(check_id for check_id, is_blocked in latest_blocked.items() if is_blocked)


def recorded_guidance(sra_dir: Path) -> RecordedGuidance:
    """Collect what this project has retrieved, both in total and gap by gap.

    Reads the activity log once and gathers both shapes from it: the ``sources`` of every
    knowledge_retrieval record, and the per-check mapping the plan-guidance records carry. One pass,
    because a save needs both and reading the log twice would let the two describe different tails
    of a file being appended to.

    A per-gap record's sources count towards the total as well. They were retrieved, so a citation
    naming one is true, and a failed append of the retrieval record must not make guidance that
    another record proves was retrieved uncitable.

    Args:
        sra_dir: The project's .sra directory. It need not exist -- a project with no retrievals
            and a project with no .sra at all are the same answer here.

    Returns:
        The recorded guidance. Both halves are empty when the log is absent, unreadable or holds no
        retrievals.
    """
    raw = _read_log_tail(sra_dir / _ACTIVITY_LOG_FILE)
    if raw is None:
        return RecordedGuidance(frozenset(), {})

    sources: Set[str] = set()
    # Assumes single-writer: no concurrent appends between read and validation. Strands tools are
    # synchronous within a turn, so this holds in practice, but a future async caller would need
    # to ensure the log is not appended to while this snapshot is being used for validation.
    #
    # Both halves span the log's whole lifetime, with no cutoff at the latest assessment. What that
    # decides is which retrievals count as having happened at all, since an absent key refuses a
    # story rather than exempting it: cutting the log at the last assessment would have every
    # re-assessment demand a fresh retrieval of the same passages for the same gaps before the plan
    # could be amended -- up to twelve round trips to arrive back where the record already was.
    # Whether the *plan* still matches the findings is the separate question that does want a
    # timestamp, and load_sra_context's next_actions answers it by comparing the two.
    by_check: Dict[str, Set[str]] = {}
    # Whether the most recent plan-guidance record for a check blocked it, in log order. The log is
    # append-only, so its order is the order the records were written in, whichever session
    # wrote them.
    latest_blocked: Dict[str, bool] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            # A partial line is normal for an append-only log read from an offset, and a torn
            # final line is normal for one being appended to, so this is not worth a warning each.
            continue
        if not isinstance(record, dict):
            continue
        event_type = record.get("event_type")
        if event_type == KB_RETRIEVAL_EVENT:
            sources.update(_source_list(record.get(KB_SOURCES_KEY)))
        elif event_type == KB_GUIDANCE_EVENT:
            # A record whose mapping is torn or wrong-shaped is skipped whole, its blocked list
            # included, since a block it records would excuse a prerequisite on a record that says
            # nothing about what was retrieved.
            mapping = record.get(KB_GUIDANCE_SOURCES_KEY)
            if not isinstance(mapping, dict):
                continue
            blocked_ids = record.get(KB_GUARDRAIL_BLOCKED_KEY)
            blocked_here: Set[str] = set()
            if isinstance(blocked_ids, list):
                blocked_here = {c for c in blocked_ids if isinstance(c, str) and c}
                latest_blocked.update((c, True) for c in blocked_here)
            for check_id, entries in mapping.items():
                if not isinstance(check_id, str) or not check_id:
                    continue
                # A wrong-typed value is skipped, where an empty list is kept. The two must not read
                # alike: an empty list is the retriever saying "asked, and nothing came back", which
                # is what exempts a story from grounded_in, and granting that exemption off a torn
                # or wrong-shaped value would read an exemption out of a record that says nothing.
                if not isinstance(entries, list):
                    continue
                retrieved = _source_list(entries)
                # setdefault, then update: a gap recorded as silent by one call and answered by a
                # later one ends up grounded, because it was. The reverse cannot happen -- a
                # retrieval that returned sources is never re-recorded as a silence.
                by_check.setdefault(check_id, set()).update(retrieved)
                sources.update(retrieved)
                # A gap the same record lists as blocked is mapped to nothing so that its story can
                # be saved, and stays blocked.
                latest_blocked[check_id] = check_id in blocked_here
    return RecordedGuidance(
        frozenset(sources),
        {check_id: frozenset(retrieved) for check_id, retrieved in by_check.items()},
        # The most recent record for a gap decides whether it is blocked, so guidance recorded
        # after a block makes it owed again, and a block after recorded guidance excuses it. The
        # earlier sources stay in by_check either way, so a story citing the gap is still accepted.
        _blocked_now(latest_blocked),
    )


# The tool names whose responses record guidance, as Strands registers them. Named here for
# recorded_guidance_from_responses; test_plan_guidance binds both to the tools' own tool_name.
RETRIEVE_KNOWLEDGE_TOOL = "retrieve_knowledge"
RETRIEVE_PLAN_GUIDANCE_TOOL = "retrieve_plan_guidance"


def records_guidance(
    has_guidance: bool,
    below_threshold: int,
    corpus: Mapping[str, Any],
    guardrail_intervened: bool,
) -> bool:
    """Say whether a plan-guidance topic's retrieval is recorded as guidance for its gap.

    The rule both writers of the record share, plan guidance itself and the reader of its
    responses. A topic that returned passages always is. An empty one is recorded as a silence only
    when the guardrail did not intervene, nothing was filtered out and a complete corpus answered:
    an intervention is the guardrail talking, filtered matches are the threshold talking, and an
    empty answer from any other corpus is the load state talking. An empty topic the guardrail
    intervened on is not recorded here. Each writer gives it an empty, blocked entry outside this
    rule, so a story for its gap is checkable and the gap is not read as a silence.

    Args:
        has_guidance: Whether the retrieval returned passages for the topic.
        below_threshold: How many matches the relevance threshold filtered out.
        corpus: The provenance of the corpus that answered, from ``kb_provenance``.
        guardrail_intervened: Whether the deployment's guardrail intervened on the retrieval.

    Returns:
        True when the topic's sources, possibly none, are recorded for its gap.
    """
    return has_guidance or (
        not guardrail_intervened and not below_threshold and corpus_is_loaded(corpus)
    )


def recorded_guidance_from_responses(calls: Iterable[Tuple[str, Any]]) -> RecordedGuidance:
    """Collect what a sequence of tool responses would have recorded in the activity log.

    Reads the two facts ``recorded_guidance`` reads from the log:

    * Every source a ``retrieve_knowledge`` response returned.
    * Each ``retrieve_plan_guidance`` item's check id and ``citable_sources``, skipping a
      capability (no check id), a gap whose every passage fell below the threshold (no
      passages, and a nonzero ``below_threshold``), a gap with no passages that the guardrail
      intervened on, and a gap with no passages from a corpus that is not completely loaded. The
      item's sources count towards the total. A gap with no passages that the guardrail
      intervened on is collected as blocked instead, until a later item records guidance for it.

    Args:
        calls: ``(tool_name, response)`` pairs, in call order. Other tools and non-success
            responses are ignored, as the log ignores a failed retrieval.

    Returns:
        The guidance those responses recorded.
    """
    sources: Set[str] = set()
    by_check: Dict[str, Set[str]] = {}
    latest_blocked: Dict[str, bool] = {}
    for tool_name, response in calls:
        if not isinstance(response, dict) or response.get("status") != "success":
            continue
        data = response.get("data")
        if not isinstance(data, dict):
            continue
        if tool_name == RETRIEVE_KNOWLEDGE_TOOL:
            results = data.get("results")
            if isinstance(results, list):
                sources.update(
                    result["source"]
                    for result in results
                    if isinstance(result, dict)
                    and isinstance(result.get("source"), str)
                    and result["source"]
                )
        elif tool_name == RETRIEVE_PLAN_GUIDANCE_TOOL:
            corpus = data.get("corpus")
            corpus_dict = corpus if isinstance(corpus, dict) else {}
            items = data.get("items")
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict) or not isinstance(item.get("citable_sources"), list):
                    continue
                retrieved = _source_list(item["citable_sources"])
                sources.update(retrieved)
                check_id = item.get("check_id")
                if not isinstance(check_id, str) or not check_id:
                    continue
                intervened = item.get("guardrail_intervened") is True
                if records_guidance(
                    bool(item.get("guidance")),
                    item.get("below_threshold") or 0,
                    corpus_dict,
                    intervened,
                ):
                    by_check.setdefault(check_id, set()).update(retrieved)
                    latest_blocked[check_id] = False
                elif intervened:
                    # Not recorded with the guardrail intervening means no passage came back. It is
                    # recorded as an empty entry that is blocked, as plan guidance writes it.
                    by_check.setdefault(check_id, set())
                    latest_blocked[check_id] = True
    return RecordedGuidance(
        frozenset(sources),
        {check_id: frozenset(retrieved) for check_id, retrieved in by_check.items()},
        _blocked_now(latest_blocked),
    )


def unresolved_citations(
    citations: List[str], recorded: AbstractSet[str], allowed: Optional[FrozenSet[str]] = None
) -> List[str]:
    """Return the citations that name neither an SRA check nor a recorded retrieval.

    Args:
        citations: One story's ``source`` values, already known to be non-blank strings.
        recorded: The project's recorded knowledge base sources, from ``recorded_guidance``.
            Passed in rather than read here so one save reads the log once, not once per story.
        allowed: The registry's check ids, for the same reason. ``known_check_ids`` builds its set
            per call, so a fifty-story plan rebuilds it fifty times unless the caller hoists it.
            Defaults to reading the registry, which is what a single-story caller wants.

    Returns:
        The offending values, in the order given, with duplicates preserved -- the caller is
        quoting them back at the agent, so it should see them as it sent them.
    """
    ids = known_check_ids() if allowed is None else allowed
    return [value for value in citations if value not in ids and value not in recorded]


def citation_hint(unresolved: List[str]) -> str:
    """Build the "here is how to resolve it" tail of a rejected-citation message.

    Without this the refusal states the rule and leaves the agent to guess which half it broke.
    The two halves have different remedies, and which one applies is legible from the value: a
    misremembered check id is fixed by naming a real one, and a source URI is fixed by retrieving
    the guidance against the directory this save is writing to. Named after ``_known_ids_hint`` in
    the findings validator, which does the same job for a finding's check_id.

    Args:
        unresolved: The citations that did not resolve, as sent.

    Returns:
        A sentence with a leading space, ready to append to the refusal.
    """
    for value in unresolved:
        parts = value.upper().split("-")
        if parts[0] != "SRA" or len(parts) < 2:
            continue
        # "SRA-CONFIG-99" -> "CONFIG": enough to list the right service's ids when only the
        # number is wrong, which is the common case for a recalled id.
        candidates = checks_for_service(parts[1])
        if candidates:
            return " Valid check ids for that service: " + ", ".join(
                check.check_id for check in candidates
            )
        return " Call list_sra_checks to see the available check ids."
    return (
        " A knowledge base source only resolves once it has been retrieved against this same "
        "working_directory: retrieve the guidance for this project and cite the source URI the "
        "retrieval returned, or cite the SRA check id of the gap the story closes."
    )
