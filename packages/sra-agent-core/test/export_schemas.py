# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The export contract: what the four export files look like, recorded from their emitted shape.

NOT a test module -- imported by test_export_schema_conformance.py, which is the only consumer.
Sits beside the tests rather than in src/ because this is a statement *about* the package's
output, not part of producing it.

Two rules govern this file:

**1. The schemas are written out literally. They are never derived from the renderers'
constants.** Do not "simplify" them into references to ``CSV_COLUMNS``, ``STORY_FIELDS`` or
``export_key``.

**2. The literal statement is bound to the code by one test class**
(``TestTheSchemaMatchesTheCodesDeclarations``). A column added to ``CSV_COLUMNS`` and not here
fails there, with a message naming which side moved.

Two details of the recorded shapes: the user-story metadata key is ``format``, not
``export_format`` as the dataclass field is named, and the two CSVs join arrays on different
separators (``;`` vs ``;<space>``).
"""

import copy
import csv
import io
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError, best_match

# --- Findings export ---------------------------------------------------

# The severity taxonomy, written out rather than imported from checks._constants for rule 1
# above; TestTheSchemaMatchesTheCodesDeclarations binds the two.
SEVERITIES: Tuple[str, ...] = ("HIGH", "MEDIUM", "LOW")

# Finding lifecycle values. The record holds both; only "open" reaches an export, which
# TestFindingsJsonSchema pins rather than this schema.
STATUSES: Tuple[str, ...] = ("open", "resolved")

# The CSV's columns, in order. Order is part of the contract, so a reordering fails these tests
# even when every column is still present.
FINDINGS_CSV_COLUMNS: Tuple[str, ...] = (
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

# The separator array-valued cells are joined on in the findings CSV. Bare semicolon, unlike the
# user-story CSV's "; ".
FINDINGS_CSV_LIST_SEPARATOR = ";"

_FINDING_PROPERTIES: Dict[str, Any] = {
    "check_id": {"type": "string", "minLength": 1},
    "account_id": {"type": "string", "pattern": "^[0-9]{12}$"},
    "region": {"type": "string", "minLength": 1},
    "title": {"type": "string", "minLength": 1},
    "service": {"type": "string", "minLength": 1},
    "account_type": {"type": "string"},
    "base_severity": {"enum": list(SEVERITIES)},
    "severity": {"enum": list(SEVERITIES)},
    "check_logic": {"type": "string"},
    "remediation_steps": {"type": "string"},
    "account_name": {"type": "string", "minLength": 1},
    "existing_value": {"type": "string"},
    "gap_description": {"type": "string"},
    "status": {"enum": list(STATUSES)},
    "first_seen_at": {"type": "string", "minLength": 1},
    "last_seen_at": {"type": "string", "minLength": 1},
    # Empty on an open row. Typed rather than pinned to "" so the schema also describes a
    # resolved row.
    "resolved_at": {"type": "string"},
}

# Named separately from the schema so the negative tests parametrize over it, which drop-tests a
# field added to the schema without a second edit here.
FINDING_REQUIRED: Tuple[str, ...] = tuple(_FINDING_PROPERTIES)

FINDINGS_METADATA_REQUIRED: Tuple[str, ...] = (
    "exported_at",
    "assessment_timestamp",
    "first_assessed_at",
    "checks_version",
    "total_findings",
    "export_filters",
)

FINDINGS_FILTER_KEYS: Tuple[str, ...] = ("account", "service", "region", "severity")

# Nullable, where null carries meaning rather than marking an absent key: on a timestamp it means
# the file records no assessment run, and on an export filter that the dimension was not filtered.
_NULLABLE_STRING: Dict[str, Any] = {"type": ["string", "null"]}

FINDINGS_EXPORT_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "SRA findings export",
    "type": "object",
    "required": ["disclaimer", "export_metadata", "findings"],
    "additionalProperties": False,
    "properties": {
        "disclaimer": {"type": "string", "minLength": 1},
        "export_metadata": {
            "type": "object",
            "required": list(FINDINGS_METADATA_REQUIRED),
            "additionalProperties": False,
            "properties": {
                "exported_at": {"type": "string", "minLength": 1},
                "assessment_timestamp": _NULLABLE_STRING,
                "first_assessed_at": _NULLABLE_STRING,
                "checks_version": {"type": "string"},
                "total_findings": {"type": "integer", "minimum": 0},
                "export_filters": {
                    "type": "object",
                    # All four keys are always present; an unfiltered dimension is null rather
                    # than absent.
                    "required": list(FINDINGS_FILTER_KEYS),
                    "additionalProperties": False,
                    "properties": {key: _NULLABLE_STRING for key in FINDINGS_FILTER_KEYS},
                },
            },
        },
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "required": list(FINDING_REQUIRED),
                # False, so a field added to Finding without a matching schema update fails
                # here.
                "additionalProperties": False,
                "properties": _FINDING_PROPERTIES,
            },
        },
    },
}

# --- User story export -------------------------------------------------

USER_STORY_CSV_COLUMNS: Tuple[str, ...] = (
    "epic_id",
    "epic_title",
    "security_capability",
    "epic_priority",
    "epic_business_value",
    "story_id",
    "title",
    "priority",
    "business_value",
    "acceptance_criteria",
    "success_criteria",
    "technical_requirements",
    "control_type",
    "definition_of_done",
    "dependencies",
    "prescribed_remediation",
    "source",
    "grounded_in",
)

# Semicolon *and a space*, unlike the findings CSV. Recorded as emitted rather than normalized.
USER_STORY_CSV_LIST_SEPARATOR = "; "

# Prepended so Excel on Windows detects UTF-8 instead of the system locale. Spelled as the
# escape rather than the literal character, so it stays visible in a diff.
UTF8_BOM = "\ufeff"

# How the epic-level fields are named once hoisted out of a story into its epic object. Three of
# the five are renamed.
EPIC_FIELD_JSON_KEYS: Dict[str, str] = {
    "epic_id": "epic_id",
    "epic_title": "title",
    "security_capability": "security_capability",
    "epic_priority": "priority",
    "epic_business_value": "business_value",
}

USER_STORY_METADATA_REQUIRED: Tuple[str, ...] = (
    "exported_at",
    "format",
    "assessment_timestamp",
    "schema_version",
    "epic_count",
    "story_count",
)

_STRING_LIST: Dict[str, Any] = {"type": "array", "items": {"type": "string"}}

_ACCEPTANCE_CRITERION: Dict[str, Any] = {
    "type": "object",
    "required": ["given", "when", "then"],
    "additionalProperties": False,
    "properties": {
        "given": {"type": "string"},
        "when": {"type": "string"},
        "then": {"type": "string"},
    },
}

_STORY_PROPERTIES: Dict[str, Any] = {
    "story_id": {"type": "string", "minLength": 1},
    "title": {"type": "string", "minLength": 1},
    # A free-form scalar rather than an enum. plan._schema leaves priority unconstrained and
    # validates nothing on write, so "High" and "" are both legitimate output.
    "priority": {"type": "string"},
    "business_value": {"type": "string"},
    "acceptance_criteria": {"type": "array", "items": _ACCEPTANCE_CRITERION},
    "success_criteria": _STRING_LIST,
    "technical_requirements": _STRING_LIST,
    "control_type": _STRING_LIST,
    "definition_of_done": _STRING_LIST,
    "dependencies": _STRING_LIST,
    "prescribed_remediation": _STRING_LIST,
    "source": _STRING_LIST,
    "grounded_in": _STRING_LIST,
}

# Derived from the properties above, as FINDING_REQUIRED is, so the negative tests parametrize
# over it. TestTheSchemaMatchesTheCodesDeclarations binds the list to plan._schema's STORY_FIELDS.
STORY_REQUIRED: Tuple[str, ...] = tuple(_STORY_PROPERTIES)

USER_STORY_EXPORT_SCHEMA: Dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "SRA user story export",
    "type": "object",
    "required": ["disclaimer", "export_metadata", "epics"],
    "additionalProperties": False,
    "properties": {
        "disclaimer": {"type": "string", "minLength": 1},
        "export_metadata": {
            "type": "object",
            "required": list(USER_STORY_METADATA_REQUIRED),
            "additionalProperties": False,
            "properties": {
                "exported_at": {"type": "string", "minLength": 1},
                "format": {"enum": ["json", "csv"]},
                "assessment_timestamp": _NULLABLE_STRING,
                "schema_version": {"type": "string", "minLength": 1},
                "epic_count": {"type": "integer", "minimum": 0},
                "story_count": {"type": "integer", "minimum": 0},
            },
        },
        "epics": {
            "type": "array",
            "items": {
                "type": "object",
                "required": list(EPIC_FIELD_JSON_KEYS.values()) + ["stories"],
                "additionalProperties": False,
                # Keyed off the rename map rather than typed out a third time: all five epic
                # fields are plain strings, so the only thing worth stating here is which names
                # they land under, and the map above already says that.
                "properties": {
                    **{key: {"type": "string"} for key in EPIC_FIELD_JSON_KEYS.values()},
                    "stories": {
                        "type": "array",
                        # An epic exists only because a story named it, so an epic with no
                        # stories is not a thin export, it is a broken grouping.
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "required": list(STORY_REQUIRED),
                            "additionalProperties": False,
                            "properties": _STORY_PROPERTIES,
                        },
                    },
                },
            },
        },
    },
}

# --- Assertion helpers ---------------------------------------------------------------------


def _best_error(document: Any, schema: Mapping[str, Any]):
    """Validate a document and return the single most relevant failure, or None if it passes.

    Reports through ``best_match`` rather than ``Draft202012Validator.validate``, which raises on
    the first error and can surface an ``anyOf`` branch failure instead of the bad field.

    Args:
        document: The parsed export document.
        schema: One of the module's schema constants.

    Returns:
        The best-matching ValidationError, or None when the document validates.
    """
    return best_match(Draft202012Validator(schema).iter_errors(document))


def assert_valid(document: Any, schema: Mapping[str, Any]) -> None:
    """Assert a document satisfies a schema, reporting the single most relevant failure.

    Args:
        document: The parsed export document.
        schema: One of the module's schema constants.

    Raises:
        AssertionError: If the document does not validate, quoting the JSON path and message.
    """
    worst = _best_error(document, schema)
    if worst is None:
        return
    raise AssertionError(
        f"{schema.get('title', 'document')} failed validation at "
        f"{worst.json_path}: {worst.message}"
    )


def assert_invalid(document: Any, schema: Mapping[str, Any]) -> ValidationError:
    """Assert a document does NOT satisfy a schema, and return the error it raised.

    The other half of ``assert_valid``: a mutation that fails to make the document invalid fails
    here rather than reading as a passing test.

    Args:
        document: The mutated export document.
        schema: One of the module's schema constants.

    Returns:
        The best-matching ValidationError, so a caller can assert on which field failed.

    Raises:
        AssertionError: If the document validates.
    """
    worst = _best_error(document, schema)
    assert (
        worst is not None
    ), f"expected {schema.get('title', 'document')} to reject this document, but it validated"
    return worst


def _reader(text: str) -> "csv.DictReader":
    """Open an export CSV for reading, tolerating the BOM and disclaimer comment.

    The single place BOM stripping and comment-line skipping happen, so the three readers below
    agree about both. Every exported CSV opens with the UTF-8 BOM and, on the line that follows,
    a ``#`` comment carrying the required advisory notice (see helpers/disclaimer.py).
    Python's ``csv`` module has no comment support, so both have to be stripped before parsing —
    mirroring the ``csv_body`` helper in conftest.py that the rest of the suite uses.

    Args:
        text: The CSV file's full text, BOM included if it carries one.

    Returns:
        A DictReader positioned after the header, i.e. past the BOM, the disclaimer comment, and
        the header row.
    """
    body = text.removeprefix(UTF8_BOM)
    if body.startswith("#"):
        _, separator, body = body.partition("\n")
        assert separator, "exported CSV is a single line with no header row"
    return csv.DictReader(io.StringIO(body))


def csv_cells(text: str, column: str) -> List[str]:
    """Read one column out of an export CSV, BOM-tolerant.

    Args:
        text: The CSV file's full text, BOM included if it carries one.
        column: The column to read.

    Returns:
        That column's value for every data row, in file order.
    """
    return [row[column] for row in _reader(text)]


def csv_header(text: str) -> Tuple[str, ...]:
    """Read an export CSV's header row, BOM-tolerant.

    Args:
        text: The CSV file's full text, BOM included if it carries one.

    Returns:
        The column names in file order.
    """
    return tuple(_reader(text).fieldnames or ())


def csv_row_count(text: str) -> int:
    """Count an export CSV's data rows, excluding the header.

    Args:
        text: The CSV file's full text, BOM included if it carries one.

    Returns:
        The number of data rows.
    """
    return sum(1 for _ in _reader(text))


def _copy_to_parent(document: Mapping[str, Any], path: Sequence[Any]) -> Tuple[Dict[str, Any], Any]:
    """Deep-copy a document and walk to the container holding ``path``'s last element.

    Shared by ``without`` and ``replacing``, which differ only in what they then do to that
    container. Deep rather than shallow, so mutating the copy leaves the original intact.

    Args:
        document: The document to copy.
        path: Keys and list indices naming a value. Everything before the last element must
            exist; the last is not dereferenced here.

    Returns:
        (the copy, the container the last path element indexes into).
    """
    mutated = copy.deepcopy(dict(document))
    parent: Any = mutated
    for part in path[:-1]:
        parent = parent[part]
    return mutated, parent


def without(document: Mapping[str, Any], *path: Any) -> Dict[str, Any]:
    """Deep-copy a document with the value at ``path`` removed.

    Leaves the original untouched, so a parametrized run's cases stay independent.

    Args:
        document: The document to copy.
        *path: Keys and list indices naming the value to drop. The final element is removed
            from its parent; everything before it must exist.

    Returns:
        The mutated copy.
    """
    mutated, parent = _copy_to_parent(document, path)
    del parent[path[-1]]
    return mutated


def replacing(document: Mapping[str, Any], path: Sequence[Any], value: Any) -> Dict[str, Any]:
    """Deep-copy a document with the value at ``path`` replaced.

    Args:
        document: The document to copy.
        path: Keys and list indices naming the value to replace.
        value: The replacement.

    Returns:
        The mutated copy.
    """
    mutated, parent = _copy_to_parent(document, path)
    parent[path[-1]] = value
    return mutated
