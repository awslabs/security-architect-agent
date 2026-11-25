# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Recording assessed security gaps against the SRA check registry, and exporting them.

Three ``@tool`` functions over one file. ``list_sra_checks`` is how the agent learns which check
ids it may cite. ``record_findings`` turns a verdict into a durable record in
``.sra/findings.json``: the agent decides whether a gap exists and describes what it observed, and
the registry supplies everything else, so a finding cannot reach the file with an empty check_id,
title, severity or remediation. ``export_findings`` writes the customer their own copy of what is
still open, as JSON or CSV, into the project directory.

Why the split matters: a finding's identity and severity are facts about the check, not judgements
about an account. A model handed a check id never has to invent one, and code that looks the id up
in the registry cannot emit a hollow field. The tool therefore rejects any attempt to pass a
registry-owned field rather than silently ignoring it.

Account attribution is resolved, not asked for: the account id comes from sts:GetCallerIdentity and
the display name from organizations:ListAccounts, both cached per credential set. account_name
falls back to the account id and is never empty.

The record and the export are deliberately asymmetric. ``record_findings`` is the only writer of
``.sra/findings.json`` and writes the whole history, resolved rows included; the export is a
filtered, flattened snapshot of the rows still open, dated by the assessment that produced them
rather than by the request. So no filter a customer applies to an export can narrow the record, and
an export never hands back work already done.

Response contract
=================
Every tool returns a ToolResponse (see helpers). No AWS call is involved in the export, so its
errors are constructed directly — ``validation`` for bad input or a missing findings file,
``unexpected`` for an unwritable one — and returned, never raised. On success ``export_findings``
carries ``file_path``, ``file_name``, ``export_format``, ``total_findings``, ``filters_applied``
and a human-readable ``message``; ``record_findings`` carries the merge's ``recorded`` /
``updated`` / ``resolved`` counts plus the per-item ``rejected`` list.

The implementation is split across ._record (record_findings and list_sra_checks), ._tools
(export_findings), ._validate (per-item rejection rules), ._remediation (filling the registry's
remediation placeholders from what the caller observed), ._store (the findings.json envelope and
the merge), ._render (the export document and its two renderers),
._identity (account resolution) and ._models (the Finding dataclass and the vocabulary for reading
a written row). This module is the public shim; import from here.

Usage::

    from sra_agent_core.tools.findings import record_findings

    record_findings(
        findings=[{"check_id": "SRA-CONFIG-01", "region": "us-east-1",
                   "existing_value": "No recorder in us-east-1",
                   "gap_description": "SRA requires a recorder in every enabled region"}],
        assessed=[{"account_id": "111111111111", "region": "us-east-1"}],
    )
"""

from sra_agent_core.tools.findings._identity import clear_identity_cache
from sra_agent_core.tools.findings._models import (
    REGION_GLOBAL,
    STATUS_OPEN,
    STATUS_RESOLVED,
    Finding,
    canonical_region,
    identity_of,
    is_open,
)
from sra_agent_core.tools.findings._record import (
    list_sra_checks,
    record_assessment_findings,
    record_findings,
    resolving_rows,
)
from sra_agent_core.tools.findings._remediation import for_display
from sra_agent_core.tools.findings._store import (
    COUNT_KEYS,
    FINDINGS_SCHEMA_VERSION,
    count_open_findings,
    has_open_findings,
    read_findings,
    zero_counts,
)
from sra_agent_core.tools.findings._tools import export_findings

__all__ = [
    # Tools
    "record_findings",
    "record_assessment_findings",
    "list_sra_checks",
    "export_findings",
    # Data
    "Finding",
    "FINDINGS_SCHEMA_VERSION",
    # Vocabulary
    "REGION_GLOBAL",
    "STATUS_OPEN",
    "STATUS_RESOLVED",
    # Reading a written findings file. Exported so no consumer re-implements "is this row
    # open" or re-parses findings.json: three copies of that rule had already drifted into
    # disagreeing about a row with no status field. read_findings is exported for the same
    # reason -- it vets the envelope, so a caller reaching for load_json_safe instead would
    # read a file this version cannot interpret as a pile of permanently-open findings.
    "read_findings",
    "is_open",
    "identity_of",
    "canonical_region",
    "has_open_findings",
    "count_open_findings",
    # Showing a registry template to a reader when there is no finding to fill it. Exported
    # because the plan's guidance retrieval shows the same templates this package's
    # list_sra_checks does, and the naming of a leaked f-string fragment has to be one rule:
    # ``substitute``'s alias table is what it reads, so a fragment recognised for filling a
    # finding is the same fragment recognised for display.
    "for_display",
    # What the response's counts block carries, so a caller summing counts across several calls
    # reads the outcomes off the merge that produced them instead of spelling them again.
    "COUNT_KEYS",
    "zero_counts",
    # What a record_findings call would resolve, which is what decides whether it asks. Exported so
    # a caller that stands in for the tool asks exactly when the tool would, by running the tool's
    # own checks and merge rather than a copy of them.
    "resolving_rows",
    # Cache control, for tests and deliberate credential rotation
    "clear_identity_cache",
]
