# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deciding whether an environment satisfies SRA-ORGANIZATIONSs.

The implementation is split across ._evidence (what the predicates read, and the tool calls that
produce it) and ._checks (what a verdict concludes from it). This module is the internal shim the
runner and the tests import from.

The service contract the engine reads is ``SERVICE``, ``PREDICATES``, ``gather`` and the optional
``UNASSESSABLE``; the evidence types are re-exported for the tests, which build bundles by hand.
``absent_placement_checks`` and ``gather_absent_placement_evidence`` are what the runner evaluates
when a run leaves Organizations out.
"""

from sra_agent_core.assess._organizations._checks import (
    PREDICATES,
    SERVICE,
    UNASSESSABLE,
    absent_placement_checks,
)
from sra_agent_core.assess._organizations._evidence import (
    INFRASTRUCTURE_OU,
    SECURITY_OU,
    WORKLOADS_OU,
    OrganizationalUnit,
    OrganizationsEvidence,
    OuTree,
    gather_absent_placement_evidence,
    gather_organizations_evidence,
)

__all__ = [
    "PREDICATES",
    "SERVICE",
    "UNASSESSABLE",
    "INFRASTRUCTURE_OU",
    "OrganizationalUnit",
    "OrganizationsEvidence",
    "OuTree",
    "SECURITY_OU",
    "WORKLOADS_OU",
    "absent_placement_checks",
    "gather_absent_placement_evidence",
    "gather_organizations_evidence",
]
