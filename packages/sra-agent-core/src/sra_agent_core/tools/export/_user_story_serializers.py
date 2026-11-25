# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Serialization for the user-story export: epic grouping, JSON, and CSV.

Kept separate from ``_export`` (which orchestrates read → validate → serialize → write) so these
are pure, filesystem-free transforms: grouping, JSON/CSV rendering, and cell sanitization take
plain objects and return strings, with no I/O, and are unit-tested directly (see
``TestSerializers``) without a tmp_path round-trip. The story field list lives in one place — the
schema table in ``tools.plan._schema`` — and everything here derives from it: the CSV's columns and
their order, which fields are hoisted to the epic in the JSON, and what those fields are called
once hoisted. Nothing restates a field name, so a field the writer accepts cannot be missing from
an output without the derivation itself breaking.
"""

import csv
import io
import json
from collections import OrderedDict
from dataclasses import asdict
from typing import Any, Dict, List

from sra_agent_core.helpers import (
    CSV_DISCLAIMER_COMMENT,
    DISCLAIMER_KEY,
    EXPORT_DISCLAIMER,
)
from sra_agent_core.helpers import UTF8_BOM as _UTF8_BOM
from sra_agent_core.helpers import (
    neutralize_csv_formula,
)
from sra_agent_core.tools.export._user_story_models import ExportMetadata, StoryExport
from sra_agent_core.tools.plan._schema import EPIC_FIELD_NAMES, STORY_FIELD_NAMES, STORY_FIELDS

# CSV columns: one row per story, epic identity denormalized onto each row so the file imports
# cleanly into Jira/Azure DevOps/Excel. Derived from the schema table in
# its declared order rather than listed again here, so a field added to the plan cannot be written
# to disk and then silently omitted from the file the customer opens. Reordering the table
# reorders these columns, which is why that table's row order is documented as the CSV's.
_CSV_COLUMNS = list(STORY_FIELD_NAMES)

# Array fields are joined with this separator in CSV cells.
_CSV_LIST_SEPARATOR = "; "

# StoryExport fields that describe the parent epic rather than the story. They are hoisted to the
# epic object in the JSON output (and so excluded from the per-story JSON object) but kept as
# denormalized columns in the flat CSV. Read off the schema table's own epic_level flag, so which
# fields belong to the epic is answered in one place for the writer and both renderers.
_EPIC_FIELDS = EPIC_FIELD_NAMES


def group_by_epic(stories: List[StoryExport]) -> "OrderedDict[str, List[StoryExport]]":
    """Group stories by their epic_id, preserving first-seen order.

    The single source of epic grouping: ``epic_count`` is ``len(group_by_epic(...))`` and the
    JSON output iterates the same grouping, so the count can never disagree with the number of
    epics actually emitted. A story with an empty epic_id forms its own group like any other.

    Args:
        stories: The flattened stories to group.

    Returns:
        An ordered mapping of epic_id to the stories under it.
    """
    groups: "OrderedDict[str, List[StoryExport]]" = OrderedDict()
    for story in stories:
        groups.setdefault(story.epic_id, []).append(story)
    return groups


def _story_json(story: StoryExport) -> Dict[str, Any]:
    """Serialize one story to its JSON object, excluding the hoisted epic fields.

    Derived from the dataclass via ``asdict`` (acceptance criteria become given/when/then dicts
    automatically), so a new StoryExport field reaches the JSON output without a second edit here.

    Args:
        story: The story to serialize.

    Returns:
        The story as a JSON-serializable dict (epic-identity fields removed).
    """
    return {key: value for key, value in asdict(story).items() if key not in _EPIC_FIELDS}


def render_json(metadata: ExportMetadata, groups: "OrderedDict[str, List[StoryExport]]") -> str:
    """Render the export as JSON, grouping stories under their epics.

    Args:
        metadata: The export metadata block.
        groups: Stories already grouped by epic (from group_by_epic), so the emitted epics match
            the epic_count in metadata exactly.

    Returns:
        The pretty-printed JSON document.
    """
    epics: List[Dict[str, Any]] = []
    for epic_stories in groups.values():
        # Epic-level fields are denormalized onto every story, so read them from the first story
        # in the group. Divergent epic_title/priority across stories sharing an epic_id is a plan
        # inconsistency the plan generator owns, not something the export reconciles.
        #
        # Built from the schema table via export_key, which is where an epic field's persisted
        # name and its hoisted name are reconciled (epic_title becomes title under its epic). A
        # hand-written block here is the copy that goes stale: an epic field added to the plan
        # would be validated, written, and then absent from the JSON with nothing failing.
        first = epic_stories[0]
        epic = {
            entry.export_key: getattr(first, entry.name)
            for entry in STORY_FIELDS
            if entry.epic_level
        }
        epic["stories"] = [_story_json(story) for story in epic_stories]
        epics.append(epic)

    # Disclaimer first, so a reader opening the file meets the advisory notice before the plan
    # rather than below it (see helpers/disclaimer.py).
    document = {
        DISCLAIMER_KEY: EXPORT_DISCLAIMER,
        "export_metadata": {
            "exported_at": metadata.exported_at,
            "format": metadata.export_format,
            "assessment_timestamp": metadata.assessment_timestamp,
            "schema_version": metadata.schema_version,
            "epic_count": metadata.epic_count,
            "story_count": metadata.story_count,
        },
        "epics": epics,
    }
    return json.dumps(document, indent=2)


def _csv_row(story: StoryExport) -> Dict[str, str]:
    """Build one CSV row for a story, keyed by _CSV_COLUMNS, with list fields joined and sanitized.

    Iterates _CSV_COLUMNS against the dataclass (via ``asdict``) so the row can't silently omit a
    column; acceptance criteria render as human-readable given/when/then lines, other list fields
    join on the separator, and every cell is neutralized against CSV formula injection.

    Args:
        story: The story to render.

    Returns:
        A dict from column name to sanitized cell text.
    """
    raw = asdict(story)
    row: Dict[str, str] = {}
    for column in _CSV_COLUMNS:
        if column == "acceptance_criteria":
            value = _CSV_LIST_SEPARATOR.join(c.as_text() for c in story.acceptance_criteria)
        elif isinstance(raw[column], list):
            value = _CSV_LIST_SEPARATOR.join(raw[column])
        else:
            value = raw[column]
        row[column] = neutralize_csv_formula(value)
    return row


def render_csv(stories: List[StoryExport]) -> str:
    """Render the stories as CSV, one row per story with list fields joined by ';'.

    Args:
        stories: The flattened stories to serialize.

    Returns:
        The CSV document: a UTF-8 BOM, the advisory notice as a ``#`` comment line, then the
        header row (always present, even with zero stories) and one row per story. The BOM leads,
        and why it has to is argued once at ``UTF8_BOM`` -- the findings CSV opens the same way.
    """
    # lineterminator="\n" (not csv's default "\r\n"): write_new_export opens in text mode, which
    # translates each "\n" to os.linesep on write. With the default the row would end "\r\n" and
    # text mode would turn it into "\r\r\n" on Windows — a blank line between every row, defeating
    # the very Excel/Windows compatibility UTF8_BOM exists for. Emitting bare "\n" lets the text
    # layer produce exactly one platform terminator per row.
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=_CSV_COLUMNS, lineterminator="\n")
    writer.writeheader()
    for story in stories:
        writer.writerow(_csv_row(story))
    return _UTF8_BOM + CSV_DISCLAIMER_COMMENT + buffer.getvalue()
