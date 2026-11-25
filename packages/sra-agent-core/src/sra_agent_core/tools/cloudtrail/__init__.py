# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands SDK @tool functions for AWS CloudTrail.

Provides tools to check CloudTrail trail presence and configuration, logging/delivery
health, event-selector coverage (management/data/network activity events), and Insights.
Used by agents to identify gaps in audit-logging coverage and verify CloudTrail
prerequisites for SRA solutions.

Response contract
=================
Every tool returns a ToolResponse (see helpers). On success, ``data`` carries a
``configured`` boolean and a human-readable ``message`` so consumers see one consistent
shape, plus the tool-specific fields.

The implementation is split across ._checks (the check tools) and ._models (the returned
dataclasses). This module is the public shim; import the tools and dataclasses from here.
"""

from sra_agent_core.tools.cloudtrail._checks import (
    check_cloudtrail_logging_status,
    get_cloudtrail_event_selectors,
    get_cloudtrail_insight_selectors,
    get_cloudtrail_status,
    get_cloudtrail_trail_configuration,
)
from sra_agent_core.tools.cloudtrail._models import (
    EventSelectorSummary,
    InsightSelectorSummary,
    TrailConfiguration,
    TrailLoggingStatus,
)

__all__ = [
    # Tools
    "get_cloudtrail_status",
    "get_cloudtrail_trail_configuration",
    "check_cloudtrail_logging_status",
    "get_cloudtrail_event_selectors",
    "get_cloudtrail_insight_selectors",
    # Dataclasses
    "TrailConfiguration",
    "TrailLoggingStatus",
    "EventSelectorSummary",
    "InsightSelectorSummary",
]
