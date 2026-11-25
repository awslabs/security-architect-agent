# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands SDK @tool functions for AWS Security Hub.

Provides tools to check Security Hub enablement and enabled standards, organization
auto-enable configuration, central-configuration policies and the targets they cover, the
delegated administrator, member-account enrollment, and active findings. Used by agents to
identify gaps in security-standards coverage and finding trends, and to verify Security Hub
prerequisites for SRA solutions.

The two central-configuration tools are the organization-level read: from the delegated
administrator, an association plus its policy says what standards an account has, where
get_securityhub_standards answers for whichever account the credentials belong to.

Response contract
=================
Every tool returns a ToolResponse (see helpers). On success, ``data`` carries a
``configured`` boolean and a human-readable ``message`` so consumers see one consistent
shape, plus the tool-specific fields. A hub that is not enabled is reported as
configured=false (the gap), not as an error.

The implementation is split across ._checks (the check tools) and ._models (the returned
dataclasses). This module is the public shim; import the tools and dataclasses from here.
"""

from sra_agent_core.tools.securityhub._checks import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    SELF_MANAGED_POLICY_ID,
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
from sra_agent_core.tools.securityhub._models import (
    ConfigurationPolicyDetail,
    FindingSummary,
    HubSummary,
    MemberSummary,
    OrganizationConfiguration,
    PolicyAssociationSummary,
    StandardSubscription,
)

__all__ = [
    # The ceiling a caller needing the whole member list passes, rather than restating the
    # number at the call site.
    "MAX_MEMBERS_FOR_ASSESSMENT",
    # The policy id central configuration reports for a target that configures itself, which a
    # consumer of the associations has to tell apart from an account with nothing enabled.
    "SELF_MANAGED_POLICY_ID",
    # Tools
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
    # Dataclasses
    "HubSummary",
    "StandardSubscription",
    "OrganizationConfiguration",
    "PolicyAssociationSummary",
    "ConfigurationPolicyDetail",
    "MemberSummary",
    "FindingSummary",
]
