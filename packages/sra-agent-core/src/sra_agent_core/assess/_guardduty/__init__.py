# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deciding whether an environment satisfies SRA-GUARDDUTYs.

The implementation is split across ._evidence (what the predicates read, and the tool calls that
produce it) and ._checks (what a verdict concludes from it). This module is the internal shim the
runner and the tests import from.

The service contract the engine reads is ``SERVICE``, ``PREDICATES``, ``gather`` and the optional
``UNASSESSABLE``; the evidence types and feature names are re-exported for the tests, which build
bundles by hand.
"""

from sra_agent_core.assess._guardduty._checks import PREDICATES, SERVICE, UNASSESSABLE
from sra_agent_core.assess._guardduty._evidence import (
    AI_PROTECTION,
    AUTO_ENABLE_ALL,
    CLOUD_TRAIL,
    DNS_LOGS,
    EBS_MALWARE_PROTECTION,
    EC2_AGENT_MANAGEMENT,
    ECS_FARGATE_AGENT_MANAGEMENT,
    EKS_ADDON_MANAGEMENT,
    EKS_AUDIT_LOGS,
    EKS_RUNTIME_MONITORING,
    ENABLED_STATES,
    FEATURE_ABSENT,
    FLOW_LOGS,
    LAMBDA_NETWORK_LOGS,
    RDS_LOGIN_EVENTS,
    RUNTIME_MONITORING,
    S3_DATA_EVENTS,
    FeatureStates,
    GuardDutyEvidence,
    gather_guardduty_evidence,
)

__all__ = [
    "PREDICATES",
    "SERVICE",
    "UNASSESSABLE",
    "AUTO_ENABLE_ALL",
    "CLOUD_TRAIL",
    "DNS_LOGS",
    "EBS_MALWARE_PROTECTION",
    "EC2_AGENT_MANAGEMENT",
    "ECS_FARGATE_AGENT_MANAGEMENT",
    "EKS_ADDON_MANAGEMENT",
    "EKS_AUDIT_LOGS",
    "EKS_RUNTIME_MONITORING",
    "ENABLED_STATES",
    "FEATURE_ABSENT",
    "FLOW_LOGS",
    "FeatureStates",
    "GuardDutyEvidence",
    "AI_PROTECTION",
    "LAMBDA_NETWORK_LOGS",
    "RDS_LOGIN_EVENTS",
    "RUNTIME_MONITORING",
    "S3_DATA_EVENTS",
    "gather_guardduty_evidence",
]
