# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The dataclass returned by the check registry.

A frozen dataclass with a ``from_json`` classmethod, mirroring the ``from_boto3`` pattern the
service tool models use: one place normalizes a raw row into the shape callers see, so a
consumer never reaches into the JSON's key names itself.
"""

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from sra_agent_core.checks._constants import ORIGIN_SRAVERIFY, SCOPE_REGIONAL

# Fields every consumer reads as a non-empty string: check_id keys the index, service is
# lowercased, scope and origin are compared to sentinels, and title and account_type reach a
# finding verbatim. A row missing one fails the same guard, since the absent value is None.
_REQUIRED_STRINGS = ("check_id", "title", "service", "account_type", "scope", "origin")

# Fields that may be absent but must be a string when present. severity is the one that would
# otherwise reach ``is_complete`` and pass on truthiness alone.
_OPTIONAL_STRINGS = ("severity", "resource_type", "description", "check_logic")

# Keys no registry row may carry, because this package fills them in after the row is read and a
# value in the file would be discarded. Only a hand edit can put one here, the extraction script
# does not write them and the edit would look like it had taken effect, which is worse than a
# missing field. The singular spelling is listed alongside the real field name because it is the
# one a hand edit is likely to reach for: it is how the requirement is worded, and a row carrying
# it would otherwise be accepted and ignored.
_OVERLAID_FIELDS = frozenset({"evidence_source", "evidence_sources"})
_OVERLAY_HOME = "checks/_evidence_sources.py"


@dataclass(frozen=True)
class CheckDefinition:
    """One SRA check's identity and metadata, as ported from upstream.

    Frozen because these are reference data read by many callers: a finding builder must not
    be able to mutate the shared definition it looked up.
    """

    check_id: str
    title: str
    service: str
    account_type: str
    severity: Optional[str]
    scope: str
    resource_type: Optional[str]
    description: str
    check_logic: str
    remediation_variants: Tuple[str, ...]
    origin: str
    # Which sources can ground this check, cheapest first per ``EVIDENCE_SOURCE_RANK``. Defaults
    # empty because it is not in checks.json and ``from_json`` therefore cannot populate it: the
    # declaration lives in ``checks/_evidence_sources.py`` and is applied by ``_registry`` after the
    # row is read. Every check the registry hands out has a non-empty tuple, the loader refuses to
    # import otherwise, so the default is only ever seen by a definition built by hand, which is
    # a test fixture or a caller that has stepped around the registry.
    evidence_sources: Tuple[str, ...] = ()

    @classmethod
    def from_json(cls, row: Dict[str, Any]) -> "CheckDefinition":
        """Build a CheckDefinition from one raw ``checks`` row of checks.json.

        The extraction script validates what it writes, but this loader is the other producer
        of CheckDefinitions and holds the same contract, so it does not take the file's word
        for the types. A wrong-typed value is the case a presence check cannot see: severity
        3 is as truthy as "HIGH", so it satisfies ``is_complete`` and then fails in whichever
        consumer first does something string-shaped with it, far from the row that caused it.

        Args:
            row: A single entry from the registry's ``checks`` list.

        Returns:
            A CheckDefinition.

        Raises:
            ValueError: If a field every consumer reads as a string is missing, empty, or of
                another type, or if the row carries a field this package overlays after loading.
                Raised at load, so a bad row fails the import that reads checks.json rather than
                the finding that later cites it.
        """
        for key in sorted(_OVERLAID_FIELDS & set(row)):
            raise ValueError(
                f"check registry row {row.get('check_id')!r} carries {key!r}, which this "
                f"package overlays at load and would discard; declare it in {_OVERLAY_HOME} instead"
            )
        for key in _REQUIRED_STRINGS:
            value = row.get(key)
            if not isinstance(value, str) or not value:
                raise ValueError(
                    f"check registry row has a missing, empty or non-string {key}: {value!r} "
                    f"(row: {row!r})"
                )
        for key in _OPTIONAL_STRINGS:
            value = row.get(key)
            if value is not None and not isinstance(value, str):
                raise ValueError(
                    f"check registry row {row.get('check_id')!r} has a non-string {key}: "
                    f"{value!r}"
                )
        variants = row.get("remediation_variants") or ()
        # Checked as a sequence before its members: a bare string is iterable, so a row
        # writing one variant unwrapped would otherwise become one variant per character.
        if not isinstance(variants, (list, tuple)) or not all(isinstance(v, str) for v in variants):
            raise ValueError(
                f"check registry row {row['check_id']!r} has remediation_variants that are "
                f"not a list of strings: {variants!r}"
            )
        return cls(
            check_id=row["check_id"],
            title=row["title"],
            service=row["service"],
            account_type=row["account_type"],
            severity=row.get("severity"),
            scope=row["scope"],
            resource_type=row.get("resource_type"),
            description=row.get("description", ""),
            check_logic=row.get("check_logic", ""),
            remediation_variants=tuple(variants),
            origin=row["origin"],
        )

    @property
    def is_complete(self) -> bool:
        """Whether this check carries everything a finding needs.

        False for docs-origin rows, whose severity and remediation are unknown because the
        check has no upstream implementation to extract them from.

        Returns:
            True when the row can back a fully populated finding.
        """
        return self.origin == ORIGIN_SRAVERIFY and bool(self.severity)

    @property
    def is_regional(self) -> bool:
        """Whether this check reports per region rather than once per account.

        Returns:
            True for regional checks; False for checks whose findings use region="global".
        """
        return self.scope == SCOPE_REGIONAL
