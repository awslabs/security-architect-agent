# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands SDK @tool functions for AWS Config.

Provides tools to check AWS Config recorder status, delivery channel configuration
and delivery health, aggregator setup, and Config rule compliance. Used by agents to
identify gaps in configuration recording coverage and verify Config prerequisites for
SRA solutions.

Package is named config_service (not config) to avoid colliding with Python's config
module name during imports.

Response contract
=================
Every tool returns a ToolResponse (see helpers). For the individual check tools, on
success ``data`` always carries a ``configured`` boolean and a human-readable ``message``
so consumers see one consistent shape. Secondary lookups that can fail independently
(recorder recording status, rule compliance) are returned as self-contained sub-objects
with an ``available`` flag rather than as top-level error fields, so a partial failure
never contradicts status=success.

The composite tool ``check_config_status`` is the one exception: its ``data`` is keyed by
section (recorder, delivery_channel, delivery_status), and each section is the
corresponding tool's ``data`` (or an error_type/message if that one check failed).

The implementation is split across ._checks (the five individual check tools and their
helpers), ._status (the composite tool), and ._models (the returned dataclasses). This
module is the public shim; import the tools and dataclasses from here.
"""

from sra_agent_core.tools.config_service._checks import (
    check_config_aggregator,
    check_config_aggregator_sources_status,
    check_config_conformance_packs,
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_organization_conformance_packs,
    check_config_organization_rules,
    check_config_recorder_status,
    check_config_rules_compliance,
)
from sra_agent_core.tools.config_service._models import (
    AggregatedSourceStatus,
    AggregatorSummary,
    ComplianceSummary,
    ConfigRuleSummary,
    ConformancePackSummary,
    DeliveryInfo,
    OrganizationConfigRuleSummary,
    OrganizationConformancePackSummary,
    RecordingStatus,
)
from sra_agent_core.tools.config_service._status import check_config_status

__all__ = [
    # Tools
    "check_config_recorder_status",
    "check_config_delivery_channel",
    "check_config_delivery_status",
    "check_config_aggregator",
    "check_config_aggregator_sources_status",
    "check_config_rules_compliance",
    "check_config_conformance_packs",
    "check_config_organization_conformance_packs",
    "check_config_organization_rules",
    "check_config_status",
    # Dataclasses
    "DeliveryInfo",
    "AggregatorSummary",
    "AggregatedSourceStatus",
    "ConfigRuleSummary",
    "RecordingStatus",
    "ComplianceSummary",
    "ConformancePackSummary",
    "OrganizationConformancePackSummary",
    "OrganizationConfigRuleSummary",
]
