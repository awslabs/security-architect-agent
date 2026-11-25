# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Strands SDK @tool functions for AWS Organizations.

Provides tools to query organization details, accounts, delegated administrators,
trusted service access, and the OU structure. Used by agents to understand the
multi-account layout AWS SRA is built around and to verify org-level prerequisites
for SRA solutions.

Response contract
=================
Every tool returns a ToolResponse (see helpers). On success, ``data`` carries a
``configured`` boolean and a human-readable ``message`` so consumers see one consistent
shape. The OU-structure tool walks the tree with bounded recursion; if a nested sub-call
fails partway it still returns the partial tree with ``error_detail`` set, so a partial
failure never contradicts status=success.

The implementation is split across ._flat (the four flat tools), ._structure (the
recursive OU-structure tool and its bounded-walk helpers), and ._models (the returned
dataclasses). This module is the public shim; import the tools and dataclasses from here.
"""

from sra_agent_core.tools.organizations._flat import (
    BEDROCK_POLICY,
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    RESOURCE_CONTROL_POLICY,
    SERVICE_CONTROL_POLICY,
    check_aws_service_access,
    describe_organization,
    get_effective_policy,
    guardrail_identifiers,
    list_delegated_administrators,
    list_organization_accounts,
    list_organization_policies,
)
from sra_agent_core.tools.organizations._models import (
    AccountSummary,
    DelegatedAdmin,
    OuAccount,
    OuWalkState,
    PolicySummary,
    ServiceAccess,
)
from sra_agent_core.tools.organizations._structure import get_organization_structure

__all__ = [
    # The ceiling a caller needing the whole account list passes, rather than restating the
    # number at the call site.
    "MAX_ACCOUNTS_FOR_ASSESSMENT",
    # The two policy types the SRA prescribes, as ListPolicies' Filter spells them.
    "SERVICE_CONTROL_POLICY",
    "RESOURCE_CONTROL_POLICY",
    # The management policy type the Bedrock Guardrail checks read.
    "BEDROCK_POLICY",
    "guardrail_identifiers",
    # Tools
    "describe_organization",
    "list_organization_accounts",
    "list_delegated_administrators",
    "list_organization_policies",
    "check_aws_service_access",
    "get_effective_policy",
    "get_organization_structure",
    # Dataclasses
    "AccountSummary",
    "DelegatedAdmin",
    "OuAccount",
    "PolicySummary",
    "ServiceAccess",
    "OuWalkState",
]
