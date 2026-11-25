# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Core package tools - Strands SDK @tool functions for AWS security services.

This module is the supported import surface for tools. Consumers import from
``sra_agent_core.tools``, not from the submodules beneath it, so the private module
layout (``guardduty._checks``, ``organizations._flat``, etc.) can be reorganized without
touching consumers. ``agents.gap_analysis`` and sra-agent-mcp's ``server`` both import from here.

Every ``@tool`` function in this package must appear in ``__all__``.
``test_tools_module_exports_every_tool`` discovers the decorated functions by walking the
package and fails on any that is missing, so a new tool that is never exported is caught
here rather than by being silently absent from the agent.

New service modules follow the existing ones: a ``_SERVICE`` constant, calls routed
through ``helpers.safe_call``/``paginate_all``, tools returning ``ToolResponse`` built
via ``ToolResponseBuilder``, and sub-shapes as ``from_boto3`` dataclasses.
"""

from sra_agent_core.helpers import ErrorType, clear_client_cache
from sra_agent_core.tools.cloudtrail import (
    check_cloudtrail_logging_status,
    get_cloudtrail_event_selectors,
    get_cloudtrail_insight_selectors,
    get_cloudtrail_status,
    get_cloudtrail_trail_configuration,
)
from sra_agent_core.tools.config_service import (
    check_config_aggregator,
    check_config_aggregator_sources_status,
    check_config_conformance_packs,
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_organization_conformance_packs,
    check_config_organization_rules,
    check_config_recorder_status,
    check_config_rules_compliance,
    check_config_status,
)
from sra_agent_core.tools.export import export_architecture_diagram, export_user_stories
from sra_agent_core.tools.findings import export_findings, list_sra_checks, record_findings
from sra_agent_core.tools.guardduty import (
    check_guardduty_delegated_admin,
    check_guardduty_organization_configuration,
    get_guardduty_detector_configuration,
    get_guardduty_findings,
    get_guardduty_member_detectors,
    get_guardduty_members,
    get_guardduty_publishing_destination,
    get_guardduty_status,
)
from sra_agent_core.tools.ingest_custom_context import ingest_custom_context
from sra_agent_core.tools.list_custom_context_files import list_custom_context_files
from sra_agent_core.tools.list_ingested_context import list_ingested_context
from sra_agent_core.tools.load_sra_context import load_sra_context
from sra_agent_core.tools.log_activity import log_activity
from sra_agent_core.tools.organizations import (
    check_aws_service_access,
    describe_organization,
    get_effective_policy,
    get_organization_structure,
    list_delegated_administrators,
    list_organization_accounts,
    list_organization_policies,
)
from sra_agent_core.tools.plan import retrieve_plan_guidance, save_user_stories
from sra_agent_core.tools.reset_sra_state import reset_sra_state
from sra_agent_core.tools.retrieve_knowledge import retrieve_knowledge
from sra_agent_core.tools.save_sra_context import save_sra_context
from sra_agent_core.tools.securityhub import (
    check_securityhub_status,
    get_securityhub_administrator_account,
    get_securityhub_configuration_policies,
    get_securityhub_configuration_policy,
    get_securityhub_configuration_policy_associations,
    get_securityhub_finding_aggregators,
    get_securityhub_findings_summary,
    get_securityhub_members,
    get_securityhub_org_configuration,
    get_securityhub_product_integrations,
    get_securityhub_standards,
    get_securityhub_v2_status,
)

__all__ = [
    "ErrorType",
    "clear_client_cache",
    "ingest_custom_context",
    "list_custom_context_files",
    "list_ingested_context",
    "load_sra_context",
    "log_activity",
    "save_sra_context",
    "reset_sra_state",
    "retrieve_knowledge",
    "export_architecture_diagram",
    "export_user_stories",
    # The plan: grounded by retrieve_plan_guidance, written by save_user_stories, read by
    # load_sra_context and export_user_stories
    "retrieve_plan_guidance",
    "save_user_stories",
    # Findings: recorded by the assessment, exported for the customer
    "record_findings",
    "list_sra_checks",
    "export_findings",
    # Config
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
    # Organizations
    "describe_organization",
    "list_organization_accounts",
    "list_delegated_administrators",
    "list_organization_policies",
    "get_effective_policy",
    "check_aws_service_access",
    "get_organization_structure",
    # GuardDuty
    "get_guardduty_status",
    "get_guardduty_detector_configuration",
    "get_guardduty_members",
    "get_guardduty_member_detectors",
    "check_guardduty_organization_configuration",
    "check_guardduty_delegated_admin",
    "get_guardduty_publishing_destination",
    "get_guardduty_findings",
    # CloudTrail
    "get_cloudtrail_status",
    "get_cloudtrail_trail_configuration",
    "check_cloudtrail_logging_status",
    "get_cloudtrail_event_selectors",
    "get_cloudtrail_insight_selectors",
    # Security Hub
    "check_securityhub_status",
    "get_securityhub_standards",
    "get_securityhub_org_configuration",
    "get_securityhub_configuration_policy_associations",
    "get_securityhub_configuration_policy",
    "get_securityhub_administrator_account",
    "get_securityhub_members",
    "get_securityhub_findings_summary",
    "get_securityhub_product_integrations",
    "get_securityhub_finding_aggregators",
    "get_securityhub_configuration_policies",
    "get_securityhub_v2_status",
]

# The entries in __all__ that are not @tool functions -- today, the two helper re-exports.
# The export invariants exempt these names; sra-agent-core's test_sra_agent_core.py and
# sra-agent-mcp's test_server.py import it rather than each keeping its own copy. Listed, not
# computed: deriving it would silently exempt a tool that lost its @tool decorator.
NON_TOOL_EXPORTS = frozenset(
    {
        "ErrorType",
        "clear_client_cache",
    }
)
