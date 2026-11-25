# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared machinery for writing a timestamped export artifact to the project root.

NOT exposed as @tool functions. Holds the timestamp source, the filename convention, the
collision guard (``write_new_export``), and the CSV pieces (formula neutralization, list joining,
writer config), so an export tool supplies only its own renderer.

This module owns export I/O and the shared UTC timestamp source. An export is a uniquely named,
regenerable artifact, so ``write_new_export`` writes it plainly with a collision guard and no
durability machinery. Writing protected ``.sra`` state is a different concern owned by
``helpers.local_io.write_text_atomic``, which replaces atomically, fsyncs and sets owner-only
permissions. The findings save path calls that directly.
"""

import csv
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Sequence, TextIO

from sra_agent_core.helpers.local_io import O_BINARY
from sra_agent_core.helpers.untrusted import quote_untrusted

# Leading characters that make a spreadsheet treat a cell as a formula rather than text. Includes
# tab and CR, which lead-trigger formula parsing in some spreadsheet versions, and "|" for
# LibreOffice's DDE pipe vector (e.g. |cmd'!A0), per the OWASP CSV-injection cheat sheet.
_CSV_FORMULA_TRIGGERS = ("=", "+", "-", "@", "|", "\t", "\r")
# Excel's DDE( prefix, a formula-injection vector the single characters do not cover. Matched
# case-insensitively.
_CSV_DDE_PREFIX = "dde("

# Row terminator for rendered CSV. The csv module defaults to "\r\n"; a plain "\n" matches the
# JSON renderers and avoids a "\r\r\n" double-translation (blank row per record) when the text
# is later written through a text-mode open() on Windows. Private: renderers get it by calling
# make_csv_writer, which is the point of that helper.
_CSV_LINE_TERMINATOR = "\n"

# Prepended to every exported CSV so Excel on Windows detects UTF-8 rather than falling back to the
# system locale, which mojibakes non-ASCII cell text (account names, resource names, customer
# wording). Sheets and LibreOffice ignore it.
#
# It stays at offset 0, ahead of the disclaimer comment line, for two reasons. A byte-order mark is
# only read as one at the very start of the file, so anything in front of it costs the encoding
# detection this exists for -- and placing it immediately before the header row instead makes the
# first column "\ufeffstory_id" for every reader, including the ones that honour "#". Leading also
# means the mark rides on the line that comment-aware readers and the documented "drop line 1"
# recipe discard, so a plain utf-8 decode of the remainder is clean.
#
# The cost, measured rather than assumed: pandas' default C parser strips this before applying
# comment="#", but engine="python" does not, and reads the disclaimer as the header unless the
# caller also passes encoding="utf-8-sig". That recipe is in the customer README.
#
# Public and shared, because both CSV exports carry it. Held here rather than in either renderer so
# the findings CSV and the user-story CSV cannot diverge byte-for-byte at the head of the file --
# an asymmetry costs any future reader of either renderer the same investigation twice.
UTF8_BOM = "\ufeff"


def utc_now() -> datetime:
    """Return the current UTC time.

    The single time source for the export tools, so one call can stamp every correlated output
    of a logical export (the filename, the metadata block, and any audit entry) identically.

    Returns:
        A timezone-aware ``datetime`` in UTC.
    """
    return datetime.now(timezone.utc)


def filename_stamp(moment: datetime) -> str:
    """A filesystem-safe timestamp for embedding in a filename.

    ``<date>T<time>`` with a hyphenated time, because colons are not filename-safe on every
    platform. Second granularity; callers that could collide in one second write collision-safe
    (see ``write_new_export``). Shared so every timestamped artifact -- exports and .sra backups --
    uses one convention rather than each inventing its own.

    Args:
        moment: The timestamp to embed.

    Returns:
        A stamp like ``2026-07-30T14-30-22``.
    """
    return moment.strftime("%Y-%m-%dT%H-%M-%S")


def export_filename(export_type: str, export_format: str, moment: datetime) -> str:
    """Build a timestamped export filename.

    The convention is ``sra-<type>-<date>T<time>.<format>`` with a hyphenated time, because
    colons are not filename-safe on every platform.

    Args:
        export_type: The artifact kind, e.g. 'findings' or 'user-stories'.
        export_format: The output format, used as the extension ('json' or 'csv').
        moment: The timestamp to embed.

    Returns:
        A name like ``sra-findings-2026-07-30T14-30-22.csv``.
    """
    return f"sra-{export_type}-{filename_stamp(moment)}.{export_format}"


def export_filename_pattern(export_type: str, export_format: str) -> str:
    """The name an export will take, with the timestamp left as a placeholder.

    For the confirmation gate, which runs before the write and cannot know the final name: the
    stamp is taken when the write happens, and ``write_new_export`` may add a ``-N`` suffix, so
    quoting one exact filename in the summary would put a file to the customer that never
    appears. Beside ``export_filename`` so the two cannot drift into describing different
    conventions.

    Args:
        export_type: The artifact kind, e.g. 'findings' or 'user-stories'.
        export_format: The output format, used as the extension ('json' or 'csv').

    Returns:
        A name like ``sra-findings-<timestamp>.csv``.
    """
    return f"sra-{export_type}-<timestamp>.{export_format}"


# Directories that coding agents and editors load as configuration or standing instructions, for
# example Kiro's .kiro/steering/*.md. An export there could be read as instructions in a later
# session, so none is a destination, however the working directory was chosen. Matched by name
# anywhere in the path, case-insensitively, as Windows and macOS file systems are.
_AGENT_CONFIG_DIRS = frozenset(
    {
        ".amazonq",
        ".claude",
        ".clinerules",
        ".codex",
        ".continue",
        ".cursor",
        ".gemini",
        ".github",
        ".kiro",
        ".roo",
        ".vscode",
        ".windsurf",
    }
)


def export_directory_refusal(directory: str) -> Optional[str]:
    """Say why an export must not be written into a directory, or None when it may.

    Args:
        directory: The resolved directory the export would be written to.

    Returns:
        A message naming the agent-configuration directory in the path, or None.
    """
    hit = next((part for part in Path(directory).parts if part.lower() in _AGENT_CONFIG_DIRS), None)
    if hit is None:
        return None
    return (
        f"Refusing to export into {quote_untrusted(str(directory))}: {quote_untrusted(hit)} holds "
        f"configuration or instructions that coding agents load, so a file written there could "
        f"change how they behave. Export into the project directory instead."
    )


# Bound on the -N search. Two exports in one second is the case this exists for; hundreds means
# something is looping, and failing beats scanning forever while holding up the caller.
_MAX_EXPORT_SUFFIX = 100


def write_new_export(destination: Path, content: str) -> Path:
    """Write *content* to *destination*, or to the next free ``-N`` name, without ever overwriting.

    ``export_filename`` has second granularity and the filters are not part of the name, so two
    same-format exports in one second resolve to the same path. An export is customer-owned and
    unprotected, so overwriting one is unrecoverable.

    Claiming the name and creating the file is a single ``O_CREAT|O_EXCL`` operation, which is what
    makes this safe: checking ``exists()`` and then writing leaves a window in which two callers
    both see the same name free, and both write to it. That is not hypothetical here — Strands runs
    tools through a concurrent executor and the MCP server dispatches requests concurrently, so two
    exports in one turn genuinely overlap. Interleaved writes to one handle produced a file holding
    a row count neither caller reported, while both returned success.

    Args:
        destination: The desired path, from ``export_filename``.
        content: The text to write (UTF-8).

    Returns:
        The path actually written — ``destination``, or the same stem with the lowest ``-N``
        suffix that was free at the moment of creation.

    Raises:
        OSError: If the file cannot be created or written. ``FileExistsError`` after
            ``_MAX_EXPORT_SUFFIX`` attempts means no name was available.
        ValueError: If *content* cannot be UTF-8 encoded (a ``UnicodeEncodeError``). The
            partially created file is removed first, so no empty artifact is left behind.
    """
    stem, suffix, parent = destination.stem, destination.suffix, destination.parent

    for counter in range(1, _MAX_EXPORT_SUFFIX + 1):
        candidate = destination if counter == 1 else parent / f"{stem}-{counter}{suffix}"
        try:
            # O_EXCL fails if the path exists, so the winner of a race is decided by the kernel.
            # 0o600 keeps the export owner-only whatever the umask.
            # O_BINARY: the text wrapper below already writes "\r\n" on Windows, so a text-mode fd
            # ends every line "\r\r\n" -- the blank-row-per-record failure _CSV_LINE_TERMINATOR
            # guards against.
            fd = os.open(candidate, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
        except FileExistsError:
            continue
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
        except BaseException:
            # Includes UnicodeEncodeError: the file exists but holds nothing usable, and leaving a
            # 0-byte export the customer could mistake for a real one is worse than none.
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return candidate

    raise FileExistsError(
        f"Could not find a free export filename after {_MAX_EXPORT_SUFFIX} attempts "
        f"(tried {destination.name} through {stem}-{_MAX_EXPORT_SUFFIX}{suffix})."
    )


def neutralize_csv_formula(value: str) -> str:
    """Prefix a cell a spreadsheet would evaluate as a formula with a single quote.

    Excel and Google Sheets evaluate a cell beginning with ``=``, ``+``, ``-``, ``@`` (or, in
    some versions, a leading tab or CR). Exported text is model-generated from customer
    environment data and the CSV's purpose is spreadsheet import, so such a value must be
    rendered inert. A leading apostrophe is the conventional mitigation: the remainder is
    treated as literal text and the apostrophe itself is not displayed.

    Note that csv quoting does *not* prevent this — quoting makes the file well-formed, not
    the cell inert. Two checks, because they cover different vectors: the raw value, for a cell
    literally starting with tab or CR, which ``lstrip()`` would remove and hide; and the
    lstripped value, for a visible trigger or ``DDE(`` behind leading spaces, which LibreOffice
    and Sheets trim before evaluating. Values that trigger neither are returned unchanged. The
    one rule for every CSV export.

    Args:
        value: The cell value to render.

    Returns:
        The value, apostrophe-prefixed when it would otherwise be parsed as a formula.
    """
    stripped = value.lstrip()
    if (
        value.startswith(_CSV_FORMULA_TRIGGERS)
        or stripped.startswith(_CSV_FORMULA_TRIGGERS)
        or stripped.lower().startswith(_CSV_DDE_PREFIX)
    ):
        return f"'{value}"
    return value


def join_csv_list(values: Sequence[str], separator: str = ";") -> str:
    """Join a list-valued field into one CSV cell.

    The export schemas render array fields as a single delimited cell. Callers pass the
    already-stringified values.

    Args:
        values: The list values to join.
        separator: The delimiter, semicolon per the schema.

    Returns:
        The joined cell text.
    """
    return separator.join(values)


def make_csv_writer(buffer: TextIO, columns: Sequence[str]) -> "csv.DictWriter[str]":
    """Build a DictWriter configured for this package's export CSVs.

    Centralizes the two settings every export CSV needs. The LF row terminator is the reason this
    helper exists; ``extrasaction="ignore"`` is a guard rather than a feature. Today's renderer
    projects each row onto ``columns``, so it cannot produce an extra key — but rendering happens
    outside the caller's try block, and ``DictWriter``'s default would raise ``ValueError`` there,
    escaping a tool that promises to return an error envelope. Ignoring an unexpected key drops a
    column instead, which the CSV's own header makes visible.

    Args:
        buffer: The text buffer to write into (typically an ``io.StringIO``).
        columns: The column order for the header and every row.

    Returns:
        A configured ``csv.DictWriter``.
    """
    return csv.DictWriter(
        buffer,
        fieldnames=list(columns),
        extrasaction="ignore",
        lineterminator=_CSV_LINE_TERMINATOR,
    )
