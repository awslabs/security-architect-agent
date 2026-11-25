# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Enums and sentinel values for the check registry.

Not exposed as @tool functions. Central home for the registry's vocabulary: the row
origins, the finding scopes, and the severity/account-type enums. So ._models and
._registry share one definition rather than each carrying its own literals.

bin/extract_check_registry.py deliberately duplicates these values: it runs under a bare
interpreter holding only sraverify's dependencies, so it cannot import this package. A test
asserts the two sets agree, which is what keeps that duplication honest.
"""

from types import MappingProxyType
from typing import Mapping

# Schema version of checks.json this package understands. Bumped together with the writer in
# bin/extract_check_registry.py whenever the row shape changes.
SUPPORTED_SCHEMA_VERSION = "1.0"

# Row origins. "sraverify" means the row was extracted from upstream code and is fully
# populated; "docs" means the id is documented upstream but has no implementation to extract
# severity and remediation from, so it reserves the id without being able to back a finding.
ORIGIN_SRAVERIFY = "sraverify"
ORIGIN_DOCS = "docs"

# A check whose findings are per-region ("regional") or one per account ("global"). A global
# check's findings carry region="global" rather than a real region name, matching the
# upstream convention -- so a global check reporting a concrete region is a bug.
SCOPE_REGIONAL = "regional"
SCOPE_GLOBAL = "global"

# The severities upstream assigns, and the four SRA account roles. Frozen because callers
# validate against them; a caller checking a row it did not load from this package -- a
# hand-written fixture, say -- needs the same enums.
VALID_SEVERITIES = frozenset({"HIGH", "MEDIUM", "LOW"})
VALID_ACCOUNT_TYPES = frozenset({"application", "audit", "management", "log-archive"})

# Where a check's evidence can be read from, which is a statement about how the cost of reading
# it scales with the size of the organization, not about which account the verdict belongs to.
# ``account_type`` already answers that second question, and the two are independent: an
# ``application``-typed check may be gradeable from an org-level source, and a ``management``-typed
# one still needs exactly one credential set however large the organization is.
#
# * ``org_admin``: one credential set in a designated org-level account answers for many
#   accounts, or for the organization as a whole. O(1) credentials, O(pages) calls.
# * ``aggregator``: the same, read through the Config organization aggregator. Distinguished
#   from ``org_admin`` because the aggregator reports whether data is *arriving* rather than how
#   the recorder is configured. Every verdict carries the source it was read through, the engine
#   stamps it from the routing decision, so "this came through the aggregator" is on the record;
#   where that arrival is being read as a proxy for something else, saying which is the check's own
#   job, in the text beside its evidence.
# * ``account_local``: needs credentials inside the very account the verdict is about, so the
#   cost is one role deployment and one assessment pass per member account. O(N) credentials.
#
# This is the distinction ``MAX_ACCOUNTS_PER_RUN`` is really about: it bounds the number of
# accounts a run can reach into, which constrains ``account_local`` evidence and nothing else.
EVIDENCE_SOURCE_ORG_ADMIN = "org_admin"
EVIDENCE_SOURCE_AGGREGATOR = "aggregator"
EVIDENCE_SOURCE_ACCOUNT_LOCAL = "account_local"

VALID_EVIDENCE_SOURCES = frozenset(
    {EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_AGGREGATOR, EVIDENCE_SOURCE_ACCOUNT_LOCAL}
)

# What "cheapest" means when a check declares more than one source, lowest first. The ordering
# that matters is that both org-level sources outrank ``account_local``, because that is the
# O(1)-against-O(N) difference; ``org_admin`` before ``aggregator`` is a convention rather than a
# measurement, and no check declares both, so their relative order is never exercised. Kept as a
# rank rather than a sorted tuple so a declaration can be validated as ordered.
#
# Read-only, because it is re-exported from the package and a caller that reordered it would move
# every check's cost class at once without touching a declaration.
EVIDENCE_SOURCE_RANK: Mapping[str, int] = MappingProxyType(
    {
        EVIDENCE_SOURCE_ORG_ADMIN: 0,
        EVIDENCE_SOURCE_AGGREGATOR: 1,
        EVIDENCE_SOURCE_ACCOUNT_LOCAL: 2,
    }
)
