# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses for the user-story export shapes.

Normalizes the persisted ``.sra/user-stories.json`` records into the export schema. Each
persisted story is flat and carries its parent
epic's identity, so ``StoryExport`` flattens epic + story fields into one row for CSV and one
object for JSON; the tool groups them by epic for the JSON output.

What a story's fields *are* is not decided here -- it is declared once in ``tools.plan._schema``
and read by both the writer that validates them and this reader that coerces them. This module
holds only the export-side view: the flattened dataclass, and the metadata block the exported
document carries. ``from_persisted`` walks the schema table rather than naming fields, so a field
added to the plan reaches the export without a second edit, which is how ``source`` came to be
written by the plan and silently dropped from every export of it.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from sra_agent_core.tools.plan._schema import (
    PLAN_SCHEMA_VERSION,
    STORY_FIELDS,
    AcceptanceCriterion,
)

# Re-exported so the export package's own modules and tests keep importing the story shapes from
# one place. The definition lives with the schema because the writer validates the same three
# keys this parses; a second copy here is how the two came to disagree.
__all__ = ["AcceptanceCriterion", "ExportMetadata", "StoryExport"]


@dataclass(frozen=True)
class StoryExport:
    """A single user story flattened with its parent epic's identity for export.

    The field list must match ``STORY_FIELDS`` name for name, since ``from_persisted`` builds
    this by keyword from that table; ``test_the_table_matches_the_export_model`` asserts it.
    """

    epic_id: str
    epic_title: str
    security_capability: str
    epic_business_value: str
    epic_priority: str
    story_id: str
    title: str
    priority: str
    business_value: str
    acceptance_criteria: List[AcceptanceCriterion] = field(default_factory=list)
    success_criteria: List[str] = field(default_factory=list)
    technical_requirements: List[str] = field(default_factory=list)
    control_type: List[str] = field(default_factory=list)
    definition_of_done: List[str] = field(default_factory=list)
    dependencies: List[str] = field(default_factory=list)
    prescribed_remediation: List[str] = field(default_factory=list)
    source: List[str] = field(default_factory=list)
    grounded_in: List[str] = field(default_factory=list)

    @classmethod
    def from_persisted(cls, story: Dict[str, Any]) -> "StoryExport":
        """Build a StoryExport from a persisted user_stories entry.

        The persisted record is flat (each story carries its epic_id/epic_title); missing
        optional fields default to empty so a partial plan still exports cleanly.

        Every field goes through its schema entry's ``coerce``, which guards the *type* and not
        just ``None``: a persisted null yields None -- which a ``.get`` default only covers when
        the key is *absent* -- and a wrong-typed value (``title=42``) would survive ``or ""`` and
        later crash the CSV formula guard's ``.startswith``. Coercing keeps a malformed plan
        exportable, which is the reader's job; refusing one is the writer's.

        Args:
            story: A raw entry from .sra/user-stories.json's user_stories list.

        Returns:
            A StoryExport.
        """
        return cls(**{entry.name: entry.coerce(story.get(entry.name)) for entry in STORY_FIELDS})


@dataclass(frozen=True)
class ExportMetadata:
    """The export_metadata block shared by all exports."""

    exported_at: str
    export_format: str
    story_count: int
    epic_count: int
    assessment_timestamp: Optional[str]
    schema_version: str

    @classmethod
    def build(
        cls,
        export_format: str,
        story_count: int,
        epic_count: int,
        source: Dict[str, Any],
        now: datetime,
    ) -> "ExportMetadata":
        """Build the export metadata from the requested format and the source file.

        assessment_timestamp is null for assessment-less plans; it
        is carried through from the persisted plan when present, but only when it is a string —
        a corrupt non-string value (int, list) degrades to null rather than landing in the
        metadata verbatim, matching the type-guarding applied to every other source field.

        Args:
            export_format: The requested output format ('json' or 'csv').
            story_count: Number of stories exported.
            epic_count: Number of distinct epics exported.
            source: The parsed .sra/user-stories.json object (for schema_version /
                assessment_timestamp passthrough).
            now: The single UTC timestamp for this export operation, stamped as exported_at so
                the metadata correlates with the filename, updated_at, and activity-log entry.

        Returns:
            An ExportMetadata.
        """
        raw_assessment_ts = source.get("assessment_timestamp")
        assessment_timestamp = raw_assessment_ts if isinstance(raw_assessment_ts, str) else None
        # isinstance guard (not ``or``), matching assessment_timestamp above: the tool already
        # rejects a non-matching version upstream, but keeping build() self-consistent means a
        # non-string value degrades to the default here rather than passing through under refactor.
        raw_version = source.get("schema_version")
        schema_version = raw_version if isinstance(raw_version, str) else PLAN_SCHEMA_VERSION
        return cls(
            # Microsecond precision so exported_at matches the activity-log timestamp exactly:
            # the log record (build_activity_record) uses timespec="microseconds", and for a
            # zero-microsecond instant a plain isoformat() would drop the fraction and diverge
            # (...:01+00:00 vs ...:01.000000+00:00), breaking correlation. ``now`` is always a
            # real datetime here, so fmt_ts's None-handling isn't needed. Not changing shared
            # fmt_ts, which many AWS-timestamp tools depend on.
            exported_at=now.isoformat(timespec="microseconds"),
            export_format=export_format,
            story_count=story_count,
            epic_count=epic_count,
            assessment_timestamp=assessment_timestamp,
            schema_version=schema_version,
        )
