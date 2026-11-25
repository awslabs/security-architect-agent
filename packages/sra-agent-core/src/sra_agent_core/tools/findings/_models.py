# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The finding record written to .sra/findings.json, and the vocabulary for reading one.

A frozen dataclass built by ``from_check``, which is where the split between the two
sources of a finding's fields is enforced: the registry supplies identity (check id,
title, service, severity, remediation), the caller supplies observation (which account,
which region, what was found). Nothing in this module lets a caller pass a title or a
severity, so a model cannot author one.

``identity_of``, ``canonical_region`` and ``is_open`` live here too, because they define what
the record *means*: which rows are the same finding, how a region is spelled in one, and which
rows still count. Every consumer goes through them.
"""

from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional

from sra_agent_core.checks import CheckDefinition

# Sentinel region for a finding against a check that reports once per account rather than
# per region, matching the registry's SCOPE_GLOBAL convention. A caller must not supply a
# concrete region for a global check, and _record rejects one that does.
REGION_GLOBAL = "global"

# Finding lifecycle. "open" is a gap observed on the most recent assessment of its scope;
# "resolved" is one that a later assessment of the same scope no longer reported, which is
# how a remediated gap stops counting without its history being deleted.
STATUS_OPEN = "open"
STATUS_RESOLVED = "resolved"


def canonical_region(region: str) -> str:
    """Fold a region to the form used for matching and storage: trimmed and lowercased.

    AWS region ids are canonically lowercase, but a region also arrives here from
    model-generated JSON, where ``US-East-1`` is as likely as ``us-east-1``. Without folding,
    two spellings would be two regions: the region is part of a finding's identity, so a
    re-assessment spelled differently would append a second row rather than update the first,
    and an export filter would reach only rows spelled the way the caller happened to type it.

    Lives beside ``identity_of`` because that is what it protects. ``_validate`` folds a
    caller-supplied region on the way in, so every written row is already canonical; callers
    still fold their own *arguments* — an export filter is not a finding.

    Args:
        region: A region as supplied by a caller or carried on a finding.

    Returns:
        The canonical form, or "" when nothing usable was supplied.
    """
    return region.strip().lower()


def identity_of(check_id: str, account_id: str, region: str) -> str:
    """Build the composite key one assessed gap is upserted on.

    Args:
        check_id: The registry check this finding came from.
        account_id: The account the gap was observed in.
        region: The region assessed, or REGION_GLOBAL for a non-regional check.

    Returns:
        "check_id|account_id|region". Pipe-joined because none of the three can contain a
        pipe. One function rather than a format string per caller: the key decides what
        counts as the same finding, so a second spelling of it would make a re-assessment
        append a duplicate row instead of updating the one already there.
    """
    return f"{check_id}|{account_id}|{region}"


def is_open(row: Dict[str, Any]) -> bool:
    """Whether a written finding row still represents an outstanding gap.

    This is used in three places: the merge deciding what to resolve,
    the session greeting counting outstanding work, and the export deciding
    whether a Current State diagram has anything to depict.

    Args:
        row: One entry from findings.json, of unverified shape.

    Returns:
        True when the row is not marked resolved. A non-dict entry counts as open: a
        hand-edited file can hold a bare string, and silently discarding it would hide the
        damage rather than surface it.
    """
    if not isinstance(row, dict):
        return True
    return row.get("status", STATUS_OPEN) != STATUS_RESOLVED


@dataclass(frozen=True)
class Finding:
    """One assessed gap: a check, an account, a region, and what was observed.

    Frozen for the same reason CheckDefinition is: the store reads and rewrites these
    records, and a caller holding one must not be able to edit the copy that was written.
    """

    # --- Identity: the composite key a re-run matches on ---------------------------
    check_id: str
    account_id: str
    region: str

    # --- From the registry, never caller-supplied -----------------------------------
    title: str
    service: str
    account_type: str
    base_severity: str
    severity: str
    check_logic: str
    remediation_steps: str

    # --- From the caller: what this account actually looked like ---------------------
    account_name: str
    existing_value: str
    gap_description: str

    # --- Lifecycle ------------------------------------------------------------------
    status: str
    first_seen_at: str
    last_seen_at: str
    # When a later assessment of this scope stopped reporting the gap. Empty while the
    # finding is open, and the only field on a written row that legitimately is: it records
    # an event that has not happened yet. Separate from last_seen_at because the resolving
    # assessment did not observe the gap, so folding the two would make "last observed" and
    # "no longer observed" the same timestamp and leave "how long has this been fixed"
    # unanswerable.
    resolved_at: str = ""

    @classmethod
    def from_check(
        cls,
        check: CheckDefinition,
        *,
        account_id: str,
        account_name: str,
        region: str,
        existing_value: str,
        gap_description: str,
        remediation_steps: str,
        observed_at: str,
        first_seen_at: Optional[str] = None,
    ) -> "Finding":
        """Assemble a finding from a registry row plus one account's observation.

        Keyword-only after ``check`` so a caller cannot transpose account_id and region,
        which are both opaque strings a positional call would silently swap.

        Args:
            check: The registry row supplying identity, severity and remediation.
            account_id: The 12-digit account the gap was observed in.
            account_name: Display name for that account; falls back to the id upstream in
                _identity, so this is never empty.
            region: The region assessed, or REGION_GLOBAL for a non-regional check.
            existing_value: What the assessment actually found.
            gap_description: Why that differs from the SRA recommendation.
            remediation_steps: The selected remediation variant from the registry row.
            observed_at: ISO 8601 timestamp of this assessment.
            first_seen_at: When this gap was first recorded, when replacing an existing
                finding; defaults to observed_at for a newly seen gap.

        Returns:
            A Finding ready to write.
        """
        return cls(
            check_id=check.check_id,
            account_id=account_id,
            region=region,
            title=check.title,
            service=check.service,
            account_type=check.account_type,
            # base_severity is the registry value as published; severity is the copy an
            # account-criticality weighting would adjust. Equal until that exists, and
            # kept as two fields so a consumer reading severity keeps working when it does.
            base_severity=check.severity or "",
            severity=check.severity or "",
            check_logic=check.check_logic,
            remediation_steps=remediation_steps,
            account_name=account_name,
            existing_value=existing_value,
            gap_description=gap_description,
            status=STATUS_OPEN,
            first_seen_at=first_seen_at or observed_at,
            last_seen_at=observed_at,
        )

    @property
    def identity(self) -> str:
        """The composite key a re-assessment matches this finding on.

        Returns:
            The key from identity_of, which the store also uses to read the key off a raw
            row, so a dataclass and the JSON it was written as always agree.
        """
        return identity_of(self.check_id, self.account_id, self.region)

    def to_json(self) -> Dict[str, Any]:
        """Render the finding as the dict written to findings.json.

        Returns:
            A plain dict of every field, in declaration order.
        """
        return asdict(self)
