# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reading and rewriting .sra/findings.json.

NOT exposed as @tool functions. Owns the file's envelope and the merge rules, so
record_findings decides what a finding is and this module decides how the file changes.

Two rules matter here. Findings are upserted on ``(check_id, account_id, region)``, so
re-running an assessment updates a gap rather than listing it twice. And a finding the
latest assessment of a scope no longer reports is marked resolved, not deleted: the scope
is declared by the caller, an over-declared scope is a mistake the tool cannot detect, and
marking is recoverable where deleting the customer's assessment history is not.

The second rule has one exception, and it is the reason ``exempt`` exists. Resolution reads
"inside the assessed scope and absent from the batch" as "the gap is gone", which is only
sound for a check that was actually evaluated. A check the assessment skipped is absent for
the opposite reason, so its identity is exempted and its row keeps whatever status it had.

The identity is a key, so it must be unique in the file. Both sides of the merge are
deduplicated against it: two rows for one gap would make every later count double, and no
consumer could say which of the two is current.

This is also the only reader of findings.json. has_open_findings and count_open_findings
are here rather than in the modules that ask them because a second reader is a second set
of shape guards and a second opinion on what "open" means, and both had already drifted
once. read_findings is where the envelope's version is checked, for the same reason: one
place decides whether a document is readable, so every consumer downstream agrees.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from sra_agent_core.checks import REGISTRY_SOURCE
from sra_agent_core.helpers import (
    ErrorResponse,
    load_json_safe,
    validation_error,
    write_text_atomic,
)
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._context_io import _FINDINGS_FILE
from sra_agent_core.tools.findings._models import (
    STATUS_RESOLVED,
    Finding,
    identity_of,
    is_open,
)

logger = logging.getLogger(__name__)

# Envelope version of findings.json. Independent of the context.json schema version: the
# two files evolve separately, and a consumer must not infer one from the other.
FINDINGS_SCHEMA_VERSION = "1.0"

_FINDINGS_KEY = "findings"

# What merge_findings counts, and therefore what the response's counts block carries. Named here,
# where the counting happens, because three modules read these keys back: _record puts them in the
# response, assess._runner sums them across its per-region write calls, and gap_analysis copies them
# into its own summary. A fifth outcome added to the merge and spelled again in each of them is a
# count that silently reads zero everywhere it was not spelled.
COUNT_KEYS: Tuple[str, ...] = ("recorded", "updated", "resolved", "unassessed")


def zero_counts() -> Dict[str, int]:
    """Build a fresh counts block with every outcome at zero.

    Returns:
        One entry per COUNT_KEYS. A function rather than a shared constant because callers
        accumulate into it.
    """
    return {key: 0 for key in COUNT_KEYS}


def _identity_of(row: Dict[str, Any]) -> str:
    """Read the upsert key off an already-written finding row.

    Defers to identity_of so a raw row and the dataclass it was written from cannot key
    differently. Missing fields default to "" rather than raising: a row written by an older
    version still needs a stable key, and one that keys oddly is recoverable where a merge
    that throws loses the whole assessment.

    Args:
        row: One entry from the file's findings list.

    Returns:
        "check_id|account_id|region".
    """
    return identity_of(
        str(row.get("check_id", "")),
        str(row.get("account_id", "")),
        str(row.get("region", "")),
    )


def checks_version_of(document: Optional[Dict[str, Any]]) -> str:
    """Read the check-set pin off a stored document, tolerating a hand-edited file.

    The one reader of that value, so the export and any later consumer agree on what an absent
    or malformed pin means: "", not the check set the *current* process happens to have loaded.
    Filling it in from REGISTRY_SOURCE would claim these findings were graded by a check set
    that may post-date them, which is the opposite of what the pin is for.

    Args:
        document: The parsed findings.json, or None when absent.

    Returns:
        The opaque check-set identifier, or "" when not recorded as a string.
    """
    value = (document or {}).get("checks_version")
    return value if isinstance(value, str) else ""


def read_findings(sra_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[ErrorResponse]]:
    """Read .sra/findings.json through the shared bounded reader, refusing a version it cannot read.

    A document carrying some other schema_version is refused rather than interpreted: a row here
    is read by 1.0's rules, so a shape that renamed or nested any of check_id, account_id or
    region would key every row identically through ``_identity_of``, and merge_findings'
    duplicate pass would then drop all but the first -- losing the customer's history rather than
    mislabelling it.

    Compared for exact equality, like context.json, not by major version: no versioning policy
    promises a "1.1" would be additive, and inventing one here to read a shape that does not
    exist yet would be a guess. An absent or empty schema_version is left alone -- too malformed
    to classify, and better left to the shape guards downstream than rejected on a guess about
    what it was.

    Args:
        sra_dir: Path to the .sra directory.

    Returns:
        A ``(document, error)`` pair. ``(None, None)`` when the file does not exist yet,
        which is the normal first-assessment case rather than a failure.
    """
    document, error = load_json_safe(sra_dir / _FINDINGS_FILE, _FINDINGS_FILE)
    if error is not None or document is None:
        return document, error

    file_version = document.get("schema_version")
    if isinstance(file_version, str) and file_version and file_version != FINDINGS_SCHEMA_VERSION:
        # No overwrite escape hatch, for the same reason record_findings offers none for a
        # corrupt file: this is an assessment history, and the remedy for a file written by a
        # newer version is to run that version, not to have this one discard it.
        return None, validation_error(
            f"{_FINDINGS_FILE} has schema_version {quote_untrusted(file_version)}, but this "
            f"version of the tool only supports '{FINDINGS_SCHEMA_VERSION}'. It was written by a "
            f"newer sra-agent-core; update the package rather than re-running the assessment, "
            f"which would overwrite findings this version cannot read."
        )
    return document, None


def _existing_rows(document: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract the findings list from a parsed document, tolerating a bad shape.

    Args:
        document: The parsed findings.json, or None when absent.

    Returns:
        The findings rows; empty when the file is absent or its findings key is not a list
        of objects. A malformed list is dropped rather than raising, because refusing to
        record a new assessment would be a worse outcome than losing an unreadable history.
    """
    if not document:
        return []
    rows = document.get(_FINDINGS_KEY)
    if not isinstance(rows, list):
        logger.warning(
            "%s has a non-list %s key; treating the history as empty",
            _FINDINGS_FILE,
            _FINDINGS_KEY,
        )
        return []
    return [row for row in rows if isinstance(row, dict)]


def has_open_findings(sra_dir: Path) -> bool:
    """Whether findings.json holds at least one gap that is still outstanding.

    A Current State diagram claims to depict the environment as assessed, so it is only
    trustworthy when an assessment produced gaps that still exist; a customer who has fixed
    everything keeps the history, and drawing from it would show gaps that are gone.

    An absent, unreadable or malformed file all read as "no open findings". This backs a
    display decision, so a bad file degrades rather than failing the caller, which is why
    the read error is logged and dropped here instead of being returned.

    Args:
        sra_dir: Path to the .sra directory.

    Returns:
        True when the file parses and holds a row is_open accepts.
    """
    document, error = read_findings(sra_dir)
    if error:
        logger.warning(
            "Cannot read %s (%s); treating the session as having no assessment data",
            _FINDINGS_FILE,
            for_log(error.get("message", "")),
        )
        return False
    return any(is_open(row) for row in _existing_rows(document))


def count_open_findings(rows: List[Any]) -> int:
    """Count the rows of a findings list that are still outstanding.

    Separate from has_open_findings because the caller already holds the parsed document:
    load_sra_context reads all three state files in one pass and reports a count, not a
    boolean. Both go through is_open, so the greeting's number and the export's decision
    cannot disagree about which rows are open.

    Args:
        rows: The findings list as read from the file, entries of unverified shape.

    Returns:
        How many rows are not marked resolved.
    """
    return sum(1 for row in rows if is_open(row))


def _in_scope(row: Dict[str, Any], scope: Set[Tuple[str, str]]) -> bool:
    """Whether a previously written finding falls inside the assessed scope.

    Args:
        row: An existing finding row.
        scope: The (account_id, region) pairs the caller declared it assessed.

    Returns:
        True when this row's account and region were re-assessed, so its absence from the
        new batch is evidence the gap was fixed rather than evidence it was not looked at.
    """
    return (str(row.get("account_id", "")), str(row.get("region", ""))) in scope


def merge_findings(
    existing: List[Dict[str, Any]],
    incoming: List[Finding],
    scope: Set[Tuple[str, str]],
    observed_at: str,
    exempt: Optional[Set[str]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Merge a new batch into the existing rows, resolving what the batch omits.

    Four outcomes per row. An incoming finding whose identity already exists replaces it,
    inheriting its first_seen_at so the age of the gap survives. An incoming finding with a
    new identity is appended. An existing open finding inside the assessed scope that the
    batch does not mention is flipped to resolved, because the assessment looked and did
    not find it. And an existing open finding whose identity the caller declared unassessed
    is left alone -- see ``exempt``. Open is decided by is_open, so a row written before the
    status field existed resolves like any other rather than staying open with no way to
    close it.

    Rows outside the scope are passed through untouched, including their status: an
    assessment of one account says nothing about another account's gaps.

    Duplicate identities are collapsed on both sides. ``incoming`` is deduplicated by the
    caller, which reports the dropped entries, so the pass here is a backstop; ``existing``
    is deduplicated because a file written before that check existed can hold two rows for
    one gap, and leaving them would double every subsequent count.

    Args:
        existing: Rows read from the file.
        incoming: The validated findings from this call.
        scope: The (account_id, region) pairs this assessment covered.
        observed_at: ISO 8601 timestamp of this assessment.
        exempt: Identities the assessment declared it could not evaluate. Their rows keep
            their status even though the scope covers them, because resolution reads "absent
            from the batch" as "the gap is gone" and for these it means "we did not look".
            Reporting a gap as fixed when nobody checked is worse than leaving it open: a
            customer acts on resolved.

    Returns:
        A ``(rows, counts)`` pair, where counts carries ``recorded``, ``updated``,
        ``resolved`` and ``unassessed`` for the tool's response.
    """
    incoming_by_identity = {finding.identity: finding for finding in incoming}
    exempt_identities = exempt or set()
    counts = zero_counts()
    merged: List[Dict[str, Any]] = []
    seen: Set[str] = set()

    for row in existing:
        identity = _identity_of(row)
        if identity in seen:
            # An earlier row in this same file already claimed the identity. Dropped rather
            # than carried, so the row count converges instead of every re-run reporting the
            # same gap twice.
            logger.warning(
                "Dropping a duplicate row for %s while merging; findings.json held more "
                "than one entry for a single (check_id, account_id, region)",
                identity,
            )
            continue
        seen.add(identity)

        replacement = incoming_by_identity.get(identity)
        if replacement is not None:
            # Preserve how long this gap has been known; the new record is otherwise
            # authoritative, since the registry row or the observation may both have moved.
            # resolved_at is cleared by from_check's default, which is what reopens a
            # regressed finding rather than leaving it stamped with an old resolution.
            first_seen = str(row.get("first_seen_at") or observed_at)
            merged.append({**replacement.to_json(), "first_seen_at": first_seen})
            counts["updated"] += 1
            continue

        if is_open(row) and _in_scope(row, scope):
            if identity in exempt_identities:
                # The check went unevaluated this run, so its absence from the batch is not
                # evidence of anything. Counted so the response can say how many previously
                # open gaps this run could not re-check.
                merged.append(row)
                counts["unassessed"] += 1
                continue
            # last_seen_at is deliberately left alone: this assessment did not observe the
            # gap, so moving it would claim an observation that never happened.
            merged.append({**row, "status": STATUS_RESOLVED, "resolved_at": observed_at})
            counts["resolved"] += 1
            continue

        merged.append(row)

    for finding in incoming:
        if finding.identity in seen:
            continue
        seen.add(finding.identity)
        merged.append(finding.to_json())
        counts["recorded"] += 1

    return merged, counts


def write_findings(
    sra_dir: Path,
    rows: List[Dict[str, Any]],
    observed_at: str,
    created_at: Optional[str],
) -> Optional[str]:
    """Write the merged findings list atomically, pinning the check set it was assessed by.

    ``checks_version`` records which check set produced these findings, so a later reader can
    tell "this gap predates the re-port" from "this check changed". It is an opaque identifier,
    not a location: what upstream project the definitions came from is a property of the package
    and is documented there, not restated in every customer's findings file.

    Args:
        sra_dir: Path to the .sra directory.
        rows: The merged findings rows.
        observed_at: ISO 8601 timestamp to record as updated_at.
        created_at: The file's original created_at, or None for a new file.

    Returns:
        None on success, or an error message string describing the OS failure.
    """
    document = {
        "schema_version": FINDINGS_SCHEMA_VERSION,
        "created_at": created_at or observed_at,
        "updated_at": observed_at,
        "checks_version": str(REGISTRY_SOURCE.get("commit", "")),
        _FINDINGS_KEY: rows,
    }
    serialized = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    return write_text_atomic(sra_dir / _FINDINGS_FILE, serialized)


def now_iso() -> str:
    """Return the current UTC time as an ISO 8601 string.

    Returns:
        The timestamp every finding in one call shares, so a batch's records agree.
    """
    return datetime.now(timezone.utc).isoformat()
