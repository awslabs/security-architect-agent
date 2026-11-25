# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deciding whether an environment satisfies SRA-SECURITYHUBs.

The implementation is split across ._evidence (what the predicates read, and the tool calls that
produce it) and ._checks (what a verdict concludes from it). This module is the internal shim the
runner and the tests import from.

The service contract the engine reads is ``SERVICE``, ``PREDICATES``, ``gather`` and the optional
``UNASSESSABLE``; the evidence type and the status constants are re-exported for the tests, which
build bundles by hand.
"""

from sra_agent_core.assess._securityhub._checks import PREDICATES, SERVICE, UNASSESSABLE
from sra_agent_core.assess._securityhub._evidence import (
    ACCOUNT_ACTIVE,
    AUTO_ENABLE_STANDARDS_DEFAULT,
    CONFIGURATION_CENTRAL,
    CONFIGURATION_ENABLED,
    MEMBER_ENABLED,
    SECURITYHUB,
    STANDARD_READY,
    SecurityHubEvidence,
    gather_securityhub_evidence,
)

__all__ = [
    "PREDICATES",
    "SERVICE",
    "UNASSESSABLE",
    "ACCOUNT_ACTIVE",
    "AUTO_ENABLE_STANDARDS_DEFAULT",
    "CONFIGURATION_CENTRAL",
    "CONFIGURATION_ENABLED",
    "MEMBER_ENABLED",
    "SECURITYHUB",
    "STANDARD_READY",
    "SecurityHubEvidence",
    "gather_securityhub_evidence",
]
