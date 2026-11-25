# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deciding whether an environment satisfies SRA-CLOUDTRAIL.

The implementation is split across ._evidence (what the predicates read, and the tool calls that
produce it) and ._checks (what a verdict concludes from it). This module is the internal shim the
runner and the tests import from.

The service contract the engine reads is ``SERVICE``, ``PREDICATES``, ``gather`` and the optional
``UNASSESSABLE``; the evidence types are re-exported for the tests, which build bundles by hand.
"""

from sra_agent_core.assess._cloudtrail._checks import PREDICATES, SERVICE, UNASSESSABLE
from sra_agent_core.assess._cloudtrail._evidence import (
    DELIVERY_FRESHNESS,
    CloudTrailEvidence,
    gather_cloudtrail_evidence,
    within_freshness_window,
)

__all__ = [
    "PREDICATES",
    "SERVICE",
    "UNASSESSABLE",
    "CloudTrailEvidence",
    "DELIVERY_FRESHNESS",
    "gather_cloudtrail_evidence",
    "within_freshness_window",
]
