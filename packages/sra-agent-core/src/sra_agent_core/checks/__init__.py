# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The SRA check registry: authoritative identity and metadata for every SRA check.

Loaded from ``checks.json`` in this directory, which is generated from the upstream
awslabs/sra-verify checks by ``bin/extract_check_registry.py`` and pinned to the commit
recorded in ``REGISTRY_SOURCE``. Do not hand-edit the JSON: regenerate it, because upstream
check ids have renumbered before and the registry has to stay cheap to re-derive.

Why this exists: a finding's ``check_id``, ``title``, ``severity`` and remediation text are
facts about the check, not judgements about an account, so they must be attached from data
rather than authored by a model. A model that is handed a check id never has to invent one,
and code that looks the id up here cannot emit an empty title or severity.

One field is this package's own rather than upstream's: ``evidence_sources``, which says where a
check's evidence can be read from and therefore whether grading it costs one credential set or one
per member account. It is declared in ``_evidence_sources.py`` and applied when the registry loads,
deliberately not stored in the JSON, since regenerating the file would drop it. Every check the
registry hands out carries a non-empty tuple; the loader refuses to import otherwise.

Every row currently has ``origin`` "sraverify", meaning it was extracted from upstream code
and is fully populated. ``ORIGIN_DOCS`` and ``CheckDefinition.is_complete`` exist for the case
where an id is documented upstream but has no implementation to extract severity and
remediation from: such a row is listed so the id is reserved and coverage reporting can tell
"upstream defines no check" from "we have not ported this check yet", but a caller must refuse
to emit a finding against it.
"""

from sra_agent_core.checks._constants import (
    EVIDENCE_SOURCE_ACCOUNT_LOCAL,
    EVIDENCE_SOURCE_AGGREGATOR,
    EVIDENCE_SOURCE_ORG_ADMIN,
    EVIDENCE_SOURCE_RANK,
    ORIGIN_DOCS,
    ORIGIN_SRAVERIFY,
    SCOPE_GLOBAL,
    SCOPE_REGIONAL,
    SUPPORTED_SCHEMA_VERSION,
    VALID_ACCOUNT_TYPES,
    VALID_EVIDENCE_SOURCES,
    VALID_SEVERITIES,
)
from sra_agent_core.checks._models import CheckDefinition
from sra_agent_core.checks._registry import (
    REGISTRY_SOURCE,
    VARIANT_ACCOUNT_ABSENT,
    added_variant,
    all_checks,
    checks_for_service,
    get_check,
    known_check_ids,
)

__all__ = [
    # Lookups
    "get_check",
    "all_checks",
    "checks_for_service",
    "known_check_ids",
    "added_variant",
    # Data
    "CheckDefinition",
    "REGISTRY_SOURCE",
    # Vocabulary
    "VARIANT_ACCOUNT_ABSENT",
    "SUPPORTED_SCHEMA_VERSION",
    "ORIGIN_SRAVERIFY",
    "ORIGIN_DOCS",
    "SCOPE_REGIONAL",
    "SCOPE_GLOBAL",
    "VALID_SEVERITIES",
    "VALID_ACCOUNT_TYPES",
    "VALID_EVIDENCE_SOURCES",
    "EVIDENCE_SOURCE_ORG_ADMIN",
    "EVIDENCE_SOURCE_AGGREGATOR",
    "EVIDENCE_SOURCE_ACCOUNT_LOCAL",
    "EVIDENCE_SOURCE_RANK",
]
