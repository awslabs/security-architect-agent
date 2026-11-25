# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The export document: its shapes, the CSV column order, and the two renderers.

NOT exposed as @tool functions. This is the customer-facing view of ``.sra/findings.json``,
kept separate from the tool orchestration in ``_tools.py`` so it stays directly testable, and
separate from ``_store.py`` because the two files answer different questions. ``_store`` owns
the record: what a finding is, when it was first seen, whether it is still open. This owns the
snapshot a customer takes of it, which is flat, filtered, and dated by the export.

The export document is derived, never authoritative. Its ``export_metadata`` block is computed
from the stored envelope's ``created_at`` / ``updated_at`` / ``checks_version`` at export time;
nothing here is written back to ``.sra/findings.json``, so a filtered export cannot narrow the
record it was taken from.

The format-level machinery these build on (the CSV writer's settings, formula neutralization, the
``;``-join for array fields) lives in ``helpers.export_io``, which is generic across export types.
"""

import io
import json
from typing import Any, Dict, List, Optional

from typing_extensions import TypedDict

from sra_agent_core.helpers import (
    CSV_DISCLAIMER_COMMENT,
    EXPORT_DISCLAIMER,
    UTF8_BOM,
    join_csv_list,
    make_csv_writer,
    neutralize_csv_formula,
)

# Consumers import this into a spreadsheet, so the order is a contract rather than a preference:
# identity first, then attribution, then the three prose fields in the order a reader triages
# them (what the check requires, what this account looked like, why that is a gap).
#
# Every column names a field a stored row actually holds, so the header and the record share one
# vocabulary. `severity_rationale` is not among them because the registry publishes one severity
# and there is no adjustment to explain, so the column was empty in every export it appeared in.
# A column present but always empty is the hollow field the check registry exists to prevent -- it
# reads to a customer as "this was assessed and found to be nothing" rather than "this is not
# recorded".
#
# Five record fields are JSON-only, the format for a consumer that wants the whole record:
# - base_severity equals severity until an account-criticality weighting exists (see
#   ``Finding.from_check`` in _models.py), so its column would repeat severity in every row.
# - status would hold the same value in every row, because the export carries only open findings.
# - first_seen_at, last_seen_at and resolved_at describe the record's history, not the gap a
#   spreadsheet reader is triaging.
CSV_COLUMNS = (
    "check_id",
    "title",
    "severity",
    "service",
    "account_id",
    "account_name",
    "region",
    "check_logic",
    "existing_value",
    "gap_description",
    "remediation_steps",
)


class ExportFilters(TypedDict):
    """The four filter dimensions recorded in export metadata; null when unfiltered."""

    account: Optional[str]
    service: Optional[str]
    region: Optional[str]
    severity: Optional[str]


class ExportMetadata(TypedDict):
    """The ``export_metadata`` block prepended to every exported findings document.

    Derived at export time from the stored envelope. ``exported_at`` is when this file was
    written; ``assessment_timestamp`` is the stored ``updated_at``, i.e. when the assessment
    that produced these rows last ran. The two are distinct on purpose: an export taken months
    later must not date the findings to the day it was requested.

    ``assessment_timestamp`` is nullable, and null is a real answer — a hand-authored file
    records no run — never back-filled with the current time, because that would make an
    assessment that never happened indistinguishable from one that did.

    ``checks_version`` is the opaque pin carried through from the stored envelope, so an export
    can be told apart from one assessed against a different check set — a check whose logic or
    severity later changes does not silently reinterpret an export already in the customer's
    hands. Opaque on purpose: it identifies the check set, and says nothing about where the
    definitions came from.
    """

    exported_at: str
    assessment_timestamp: Optional[str]
    first_assessed_at: Optional[str]
    checks_version: str
    total_findings: int
    export_filters: ExportFilters


class ExportDocument(TypedDict):
    """One canonical shape for the JSON export and the CSV's source rows.

    ``findings`` holds rows as stored — plain dicts read back from the file, not ``Finding``
    instances. The export renders whatever the record holds, including a row a customer
    hand-edited, so the rows are typed as mappings and every reader defaults its fields.

    ``disclaimer`` is declared because this TypedDict is total: the advisory notice is
    part of the document's shape rather than something the renderer adds on the way out.
    """

    disclaimer: str
    export_metadata: ExportMetadata
    findings: List[Dict[str, Any]]


def build_document(
    findings: List[Dict[str, Any]],
    exported_at: str,
    assessment_timestamp: Optional[str],
    first_assessed_at: Optional[str],
    checks_version: str,
    export_filters: ExportFilters,
) -> ExportDocument:
    """Assemble the export document: the derived metadata block plus the findings rows.

    ``total_findings`` counts the rows passed in — i.e. post-filter — so it always matches the
    rows actually emitted rather than the size of the stored history.

    Args:
        findings: The rows to include, already filtered.
        exported_at: ISO timestamp of when this file was generated.
        assessment_timestamp: The stored ``updated_at``: when the assessment that produced
            these rows last ran, or None when the file records no run.
        first_assessed_at: The stored ``created_at``: when this project was first assessed,
            or None when the file records none.
        checks_version: The opaque check-set pin read off the stored envelope, "" when absent.
        export_filters: The applied filters, each None when that dimension is unfiltered.

    Returns:
        An ``ExportDocument`` ready to render.
    """
    metadata: ExportMetadata = {
        "exported_at": exported_at,
        "assessment_timestamp": assessment_timestamp,
        "first_assessed_at": first_assessed_at,
        "checks_version": checks_version,
        "total_findings": len(findings),
        "export_filters": export_filters,
    }
    # Disclaimer first, so a reader opening the file meets the advisory notice before the
    # findings rather than below them (see helpers/disclaimer.py).
    #
    # The key is spelled literally rather than as DISCLAIMER_KEY because mypy requires a string
    # literal for a TypedDict key. test_export_disclaimer.py asserts the emitted document's first
    # key *is* DISCLAIMER_KEY, which is what keeps this literal and the constant from drifting.
    return {
        "disclaimer": EXPORT_DISCLAIMER,
        "export_metadata": metadata,
        "findings": findings,
    }


def render_json(document: ExportDocument) -> str:
    """Render an export document as pretty-printed JSON with a trailing newline.

    Values are serialized verbatim — the CSV formula mitigation is deliberately not applied
    here, since it is spreadsheet-specific and JSON consumers must receive the finding as
    stored.

    Args:
        document: The document to serialize.

    Returns:
        The JSON text (2-space indent, non-ASCII preserved, trailing newline).
    """
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def render_csv(document: ExportDocument) -> str:
    """Render an export document as CSV: a header row plus one row per finding.

    Uses ``CSV_COLUMNS`` order, and omits base_severity and the lifecycle fields (JSON-only,
    see the constant). The csv module quotes values containing commas, quotes, or newlines, and
    every cell is passed through the shared formula neutralizer, because this file is meant for
    spreadsheet import.

    ``remediation_steps`` is stored as one string, so a list there is a hand-edited row rather
    than one this package wrote; it is ``;``-joined and anything else stringified, because
    ``str()`` on a list would export Python's repr into a spreadsheet cell. Neutralization runs
    after that join, which is the order that matters: a spreadsheet evaluates a cell only when
    the cell itself opens with a trigger, so guarding the joined value guards the cell. With no
    findings the output is BOM plus comment plus header only.

    A UTF-8 BOM leads, as it does in the user-story CSV, so Excel on Windows decodes non-ASCII
    cells rather than reading them through the system locale -- findings carry account names,
    resource names and customer wording. The reasoning for it being at offset 0 rather than before
    the header row is argued once at ``UTF8_BOM``, which both CSV renderers share so the two files
    cannot open differently.

    The advisory notice follows as a ``#`` comment line. It is not neutralized and does
    not need to be: ``#`` is not a formula trigger, and the sentence carries no comma, so a
    reader that ignores ``#`` sees one field rather than a row of fragments.

    Args:
        document: The document to serialize.

    Returns:
        The CSV text: BOM, disclaimer comment, then the header row, then one row per finding.
    """
    buffer = io.StringIO()
    buffer.write(UTF8_BOM)
    buffer.write(CSV_DISCLAIMER_COMMENT)
    writer = make_csv_writer(buffer, CSV_COLUMNS)
    writer.writeheader()
    for finding in document["findings"]:
        # get with a default throughout: this renders rows read back from .sra/findings.json,
        # which a customer may have hand-edited, and an absent column must export empty rather
        # than aborting the export the customer asked for.
        row = {column: str(finding.get(column, "")) for column in CSV_COLUMNS}
        steps = finding.get("remediation_steps", "")
        row["remediation_steps"] = join_csv_list(steps) if isinstance(steps, list) else str(steps)
        writer.writerow({column: neutralize_csv_formula(value) for column, value in row.items()})
    return buffer.getvalue()
