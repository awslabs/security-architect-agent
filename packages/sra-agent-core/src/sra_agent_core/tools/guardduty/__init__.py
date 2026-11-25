# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands SDK @tool functions for Amazon GuardDuty.

Provides tools to check GuardDuty detector enablement and configuration, organization
auto-enable, the delegated administrator, the member accounts it manages and their feature
configuration, and the findings publishing destination. Used by agents to identify gaps in
threat-detection coverage and verify GuardDuty prerequisites for SRA solutions.

The two member tools are the organization-level read: from the delegated administrator, they
answer for every member account at once, where get_guardduty_detector_configuration answers for
whichever account the credentials belong to.

Response contract
=================
Every tool returns a ToolResponse (see helpers). On success, ``data`` carries a
``configured`` boolean and a human-readable ``message`` so consumers see one consistent
shape, plus the tool-specific fields.

The implementation is split across ._checks (the check tools) and ._models (the returned
dataclasses). This module is the public shim; import the tools and dataclasses from here.
"""

from sra_agent_core.tools.guardduty._checks import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    check_guardduty_delegated_admin,
    check_guardduty_organization_configuration,
    get_guardduty_detector_configuration,
    get_guardduty_findings,
    get_guardduty_member_detectors,
    get_guardduty_members,
    get_guardduty_publishing_destination,
    get_guardduty_status,
)
from sra_agent_core.tools.guardduty._models import (
    DetectorConfiguration,
    FindingSummary,
    MemberDetectorConfiguration,
    MemberSummary,
    OrganizationConfiguration,
    PublishingDestination,
)

__all__ = [
    # The ceiling a caller needing the whole member list passes, rather than restating the
    # number at the call site.
    "MAX_MEMBERS_FOR_ASSESSMENT",
    # Tools
    "get_guardduty_status",
    "get_guardduty_detector_configuration",
    "get_guardduty_members",
    "get_guardduty_member_detectors",
    "check_guardduty_organization_configuration",
    "check_guardduty_delegated_admin",
    "get_guardduty_publishing_destination",
    "get_guardduty_findings",
    # Dataclasses
    "DetectorConfiguration",
    "MemberSummary",
    "MemberDetectorConfiguration",
    "OrganizationConfiguration",
    "PublishingDestination",
    "FindingSummary",
]
