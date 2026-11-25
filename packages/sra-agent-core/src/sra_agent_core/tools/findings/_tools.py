# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The export_findings @tool: reading the record, filtering it, and writing a customer's file.

``export_findings`` reads ``.sra/findings.json``, keeps the rows still open, applies optional
filters, and writes a timestamped ``./sra-findings-<ts>.{json,csv}`` to the project directory. The
customer asks for this, so the model calls it. The export is a customer-owned artifact the agent
does not protect, and the only writer of ``.sra/findings.json`` is ``record_findings`` — this path
never writes back to the record, so no filter a customer applies to an export can narrow it.

Only open findings are exported. The record is an assessment history: a gap the customer has since
fixed stays in it, marked resolved, and exporting it would hand the customer a list of work that is
already done. ``is_open`` decides, the same function the session greeting counts with, so the
number the agent reports and the rows the file holds cannot disagree.

No AWS call is involved, so errors are constructed directly (``validation`` for bad input or a
missing findings file, ``unexpected`` for an unwritable one) and returned, never raised. Holding
that contract takes two guards a boto3-backed tool does not need: the ``str`` annotations are
checked at runtime (``require_strings``), because these values arrive from model-generated JSON,
and a finding carrying a lone surrogate parses as ``str`` but cannot be UTF-8 encoded, so the write
catches ``ValueError`` alongside ``OSError``.
"""

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from strands import tool
from typing_extensions import TypeIs

from sra_agent_core.checks import VALID_SEVERITIES
from sra_agent_core.helpers import (
    ErrorResponse,
    ToolResponse,
    export_directory_refusal,
    export_filename,
    export_filename_pattern,
    require_confirmation,
    require_strings,
    resolve_working_dir,
    success_response,
    unexpected_error,
    utc_now,
    validation_error,
    write_new_export,
)
from sra_agent_core.helpers.untrusted import quote_untrusted

# _SRA_DIR and get_sra_dir stay in _context_io, the .sra state-store contract module; the sibling
# export tool (tools/export/_diagrams.py) reaches for them the same way.
from sra_agent_core.tools._context_io import _FINDINGS_FILE, _SRA_DIR, get_sra_dir
from sra_agent_core.tools.findings._models import canonical_region, is_open
from sra_agent_core.tools.findings._render import (
    ExportFilters,
    build_document,
    render_csv,
    render_json,
)
from sra_agent_core.tools.findings._store import _existing_rows, checks_version_of, read_findings

logger = logging.getLogger(__name__)

_VALID_FORMATS = frozenset({"json", "csv"})


def _is_error(result: Union[Dict[str, Any], ErrorResponse]) -> TypeIs[ErrorResponse]:
    """Narrow a load result to its error case.

    ``status`` is the discriminant: only an ``ErrorResponse`` carries it, and a findings document
    never does at the top level. As a ``TypeIs`` this lets a caller return the error and then use
    the document without re-testing for None, which is what keeps the "one or the other" contract
    checkable rather than merely documented.

    Args:
        result: What ``_load_findings_document`` returned.

    Returns:
        True when *result* is an error response.
    """
    return result.get("status") == "error"


def _load_findings_document(sra_dir: Path) -> Union[Dict[str, Any], ErrorResponse]:
    """Read and parse the findings document from ``.sra/findings.json``.

    Returns the whole document, not just the findings list, so the export can derive its
    metadata block from the stored envelope's timestamps and check-set pin.

    Reads through ``_store.read_findings``, so the export, ``record_findings`` and the session
    loader all go through one bounded reader and a corrupt or oversized findings file is
    classified identically no matter which tool opened it. Two findings-specific outcomes layer
    on top of that shared read:

    - A missing file is a ``validation`` error naming the remedy (run an assessment), not the
      ``(None, None)`` the reader returns for an absent file.
    - Valid JSON that is not a findings document (no ``findings`` list) is a ``validation``
      error. The shared reader already rejects a non-object top level; this adds the one
      findings-schema check it cannot know about.

    Args:
        sra_dir: Path to the ``.sra`` directory.

    Returns:
        The parsed document, or an ErrorResponse. A document and an error are mutually
        exclusive by construction, so a caller tests ``_is_error`` and then uses the value.
    """
    data, error = read_findings(sra_dir)
    if error is not None:
        return error

    if data is None:
        return validation_error(
            f"No assessment findings found ({_SRA_DIR}/{_FINDINGS_FILE} does not exist). "
            f"Run an assessment first, then export."
        )

    # read_findings guarantees a dict, so only the findings-list check remains.
    if not isinstance(data.get("findings"), list):
        return validation_error(
            f"{_SRA_DIR}/{_FINDINGS_FILE} does not match the findings schema "
            f"(expected an object with a 'findings' list). Re-run the assessment to regenerate it."
        )

    return data


def _envelope_stamp(document: Dict[str, Any], key: str) -> Optional[str]:
    """Read one ISO timestamp off the stored envelope, tolerating a hand-edited file.

    Args:
        document: The parsed .sra/findings.json document.
        key: ``created_at`` or ``updated_at``.

    Returns:
        The timestamp, or None when it is absent, empty or not a string. None is carried into
        the export as null rather than replaced with the current time: null is the recorded
        signal that no assessment run produced these rows, and substituting "now" would date an
        assessment that never happened.
    """
    value = document.get(key)
    return value if isinstance(value, str) and value else None


def _apply_filters(
    findings: List[Dict[str, Any]],
    account: str,
    service: str,
    region: str,
    severity: str,
) -> List[Dict[str, Any]]:
    """Filter findings by the four dimensions. Empty arguments mean "no filter".

    ``account`` and ``severity`` match exactly; ``region`` matches the whole id but folds case, so
    the caller's spelling need not match the stored one; ``service`` is a case-insensitive
    substring, because the registry writes display names like "AWS Config" while customers say
    "config".

    Every field is read with a default: these are rows off disk, which a customer may have
    hand-edited, and a row missing the filtered field is excluded rather than raising.

    Args:
        findings: The open findings rows to filter.
        account: Exact account_id filter, or "" for all.
        service: Case-insensitive substring service filter, or "" for all.
        region: Region id filter, matched case-insensitively, or "" for all.
        severity: Exact severity filter, or "" for all.

    Returns:
        The rows matching every supplied filter.
    """
    result = findings
    if account:
        result = [f for f in result if str(f.get("account_id", "")) == account]
    if service:
        needle = service.lower()
        result = [f for f in result if needle in str(f.get("service", "")).lower()]
    if region:
        # The caller's spelling is folded; a written row's region already is, by _validate. The
        # customer says "us-east-1" and the model may pass "US-East-1", and neither should miss
        # the other's rows.
        result = [f for f in result if canonical_region(str(f.get("region", ""))) == region]
    if severity:
        result = [f for f in result if str(f.get("severity", "")).upper() == severity]
    return result


def _describe_filters(filters: ExportFilters) -> str:
    """Name the scope of an export for the confirmation summary.

    The count alone does not describe what is being exported: "3 open findings" reads as the
    whole assessment, and findings_export.txt requires the confirmation to state the scope --
    including which regions -- because the customer is approving a file they will treat as the
    record. Sorted, so the same filters always read the same way.

    Args:
        filters: The export's recorded filters, each None when unset.

    Returns:
        A parenthetical-ready clause, or "no filters" when the export covers every open finding.
    """
    # The account and service filters are call input, so each value is quoted as data.
    clauses = [
        f"{name} {quote_untrusted(str(value))}" for name, value in sorted(filters.items()) if value
    ]
    return ", ".join(clauses) if clauses else "no filters"


@tool
def export_findings(
    export_format: str,
    account: str = "",
    service: str = "",
    region: str = "",
    severity: str = "",
    working_directory: str = "",
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Export, download, save or share assessment findings as a JSON or CSV file.

    Call this whenever the customer wants findings as a JSON or CSV file — to export, download,
    save, send, share, or import them into Jira, Excel, or a ticket. This is the only way to
    produce one: do not assemble it from findings already in the conversation, and do not write it
    with a shell command, which bypasses the schema, the CSV formula neutralization, and the
    collision guard. A markdown file is a different request — this tool cannot produce one, so
    compose that yourself under a name that will not be mistaken for an export.

    Exports the gaps that are still open, applies any filters, and writes a timestamped
    ``./sra-findings-<timestamp>.<format>``. Findings already resolved stay in the record as
    history and are not exported, so the file is outstanding work rather than everything ever
    assessed. Findings are exported verbatim — no redaction — and the file is customer-owned, so
    the tool applies no protection to it.

    Args:
        export_format: ``json`` or ``csv``.
        account: Exact 12-digit AWS account ID, or "" for all.
        service: Case-insensitive substring — "config" matches "AWS Config". "" for all.
        region: Whole region id, matched case-insensitively; "global" for account-level
            findings. "" for all.
        severity: HIGH, MEDIUM or LOW. "" for all.
        working_directory: Base directory holding .sra and receiving the export. Defaults to the
            session's working directory. A directory inside an agent configuration folder such as
            .kiro or .claude is refused.
        customer_confirmed: Whether the customer has approved this export. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, this writes nothing and returns the finding count and
            destination for you to present.

    Returns:
        On success: {"status": "success", "data": {"file_path": str, "file_name": str,
            "export_format": str, "total_findings": int, "filters_applied": {...}, "message": str}}
        On failure: {"status": "error", "error_type": "validation"|"unexpected", "message": "..."}
        Unconfirmed: {"status": "error", "error_type": "confirmation_required", "message": "..."}
    """
    # Type-check before any .strip(): the str annotations are not enforced at runtime and these
    # values arrive from model-generated JSON, so a number here would raise out of the tool
    # instead of returning the envelope this module promises.
    type_error = require_strings(
        export_format=export_format,
        account=account,
        service=service,
        region=region,
        severity=severity,
        working_directory=working_directory,
    )
    if type_error:
        return type_error

    fmt = export_format.strip().lower()
    if fmt not in _VALID_FORMATS:
        return validation_error(
            f"export_format must be one of {sorted(_VALID_FORMATS)}, got "
            f"{quote_untrusted(export_format)}."
        )

    sev = severity.strip().upper()
    if sev and sev not in VALID_SEVERITIES:
        return validation_error(
            f"severity filter must be one of {sorted(VALID_SEVERITIES)}, got "
            f"{quote_untrusted(severity)}."
        )

    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        return error
    directory_refusal = export_directory_refusal(effective_dir)
    if directory_refusal is not None:
        return validation_error(directory_refusal)

    sra_dir = get_sra_dir(effective_dir)

    source_document = _load_findings_document(sra_dir)
    if _is_error(source_document):
        return source_document

    account = account.strip()
    service = service.strip()
    # Canonical, so the recorded export_filters.region matches the spelling the rows are stored
    # under rather than however the caller typed it.
    region = canonical_region(region)

    open_rows = [row for row in _existing_rows(source_document) if is_open(row)]
    findings = _apply_filters(open_rows, account, service, region, sev)

    filters: ExportFilters = {
        "account": account or None,
        "service": service or None,
        "region": region or None,
        "severity": sev or None,
    }
    now = utc_now()
    document = build_document(
        findings=findings,
        exported_at=now.isoformat(),
        # The record's own timestamps, not this export's: an export taken months after the
        # assessment must date the findings to the run that produced them. A filter narrows the
        # rows, never the provenance -- the same assessment produced all of them.
        assessment_timestamp=_envelope_stamp(source_document, "updated_at"),
        first_assessed_at=_envelope_stamp(source_document, "created_at"),
        checks_version=checks_version_of(source_document),
        export_filters=filters,
    )

    # Export to the project directory (sra_dir.parent), NOT .sra/ — the export is a
    # customer-owned artifact, while .sra/ holds the agent's protected state.
    requested = sra_dir.parent / export_filename("findings", fmt, now)

    # Gated here rather than on entry, so the refusal can name the count and the scope the
    # customer is being asked to approve. Everything above this point is a read of .sra, some
    # filtering and assembling the envelope, all discarded on a refusal; rendering the file to
    # JSON or CSV is not, and happens below.
    #
    # The destination is named as a pattern, not as `requested.name`: this call's timestamp is
    # not the confirmed call's, and write_new_export may add a -N suffix, so an exact name here
    # would be a file the customer never sees.
    refusal = require_confirmation(
        customer_confirmed,
        tool="export_findings",
        summary=(
            f"Would write {len(findings)} open findings ({_describe_filters(filters)}) as "
            f"{fmt.upper()} to a new file in {quote_untrusted(str(sra_dir.parent))}, named "
            f"{export_filename_pattern('findings', fmt)}."
        ),
        payload={"directory": effective_dir, "format": fmt, "filters": filters},
        state={"findings": findings},
        scope=effective_dir,
    )
    if refusal is not None:
        return refusal

    content = render_json(document) if fmt == "json" else render_csv(document)

    try:
        # write_new_export claims the name and creates the file in one O_EXCL operation, so a
        # concurrent export cannot land in the same file. It may return a -N variant, so the
        # response must report the path it wrote rather than the one requested.
        destination = write_new_export(requested, content)
    except (OSError, ValueError) as e:
        return unexpected_error(
            f"Cannot write export file {requested.name}: {quote_untrusted(str(e))}"
        )

    file_name = destination.name
    total = len(findings)
    logger.info("Exported %d open findings to %s", total, file_name)

    return success_response(
        {
            "file_path": str(destination),
            "file_name": file_name,
            "export_format": fmt,
            "total_findings": total,
            "filters_applied": filters,
            "message": f"Exported {total} findings to ./{file_name}.",
        }
    )
