# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Flat (non-recursive) Organizations @tool functions.

Covers organization details, accounts, delegated administrators, and trusted service
access. The recursive OU-structure tool lives in ._structure. Every tool returns a
ToolResponse whose success ``data`` carries ``configured`` and ``message`` for a
consistent shape.
"""

import json
from dataclasses import asdict
from typing import Any, Dict, List, Tuple

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    SERVICE_ORGANIZATIONS,
    ToolResponse,
    ToolResponseBuilder,
    paginate_all,
    require_non_empty,
    resolve_region,
    safe_call,
    validation_error,
)
from sra_agent_core.tools.organizations._models import (
    AccountSummary,
    DelegatedAdmin,
    PolicySummary,
    ServiceAccess,
)

# How many accounts a caller gets by default, and the ceiling one that needs the whole list may
# ask for. Split because the two callers want different things from the same call, which is what
# paginate_all's docstring means by overriding the cap per expected item size.
#
# An agent calling this through MCP is reading the list, so the default stays at paginate_all's
# 1000: an account row is ~200B, and 10000 of them is a 2MB tool result in a context window.
# ``assess`` is doing set math over the ids -- SRA-SECURITYHUB-08 cross-references them against
# Security Hub's members -- so a prefix gives it a wrong answer rather than a partial one, and it
# passes the ceiling. 10000 is Organizations' default account quota, so the cap stops being what
# truncates a real organization; past it the truncated flag makes the check skip honestly.
_DEFAULT_MAX_ACCOUNTS = 1000
MAX_ACCOUNTS_FOR_ASSESSMENT = 10000

# The two policy types the SRA prescribes, as ListPolicies' Filter spells them. Named here because
# both the tool's caller and the checks reading its answer have to agree on the string, and a typo
# would come back as an InvalidInputException rather than as a wrong verdict.
SERVICE_CONTROL_POLICY = "SERVICE_CONTROL_POLICY"
RESOURCE_CONTROL_POLICY = "RESOURCE_CONTROL_POLICY"
# The management policy type that names the Bedrock Guardrails an account's model invocations are
# held to, which SRA-ORGANIZATIONS-10, -11 and -12 ask about.
BEDROCK_POLICY = "BEDROCK_POLICY"

# What DescribeEffectivePolicy answers for an account no policy of the type reaches. AWS stating
# there is none, so it is an answer and not an unreadable lookup.
_EFFECTIVE_POLICY_NOT_FOUND = "EffectivePolicyNotFoundException"


def _enabled_policy_types(org: Dict[str, Any]) -> List[str]:
    """Flatten AvailablePolicyTypes to the list of ENABLED policy type names.

    The raw API shape is [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}];
    the agent only needs which policy types are usable, so return their names.

    Args:
        org: The Organization dict from describe_organization.

    Returns:
        A list of enabled policy type name strings.
    """
    return [
        pt.get("Type", "")
        for pt in org.get("AvailablePolicyTypes", [])
        if pt.get("Status") == "ENABLED"
    ]


@tool
def describe_organization(region: str = "") -> ToolResponse:
    """Get details about the AWS Organization including the management account and feature set.

    Use this tool to understand the organization and identify the management account. A gap
    exists if the feature set is not ALL (consolidated-billing-only orgs cannot use the
    SCPs and trusted access that SRA relies on).

    Args:
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured, region, message, and the organization details
        (id, arn, master_account_id, feature_set, enabled_policy_types). configured is True
        whenever an organization exists; feature_set lets the agent judge the
        ALL-vs-billing-only gap. The management account's email address is not carried: it is
        personal data the checks have no use for.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = safe_call(
        SERVICE_ORGANIZATIONS, region, "describe_organization", lambda c: c.describe_organization()
    )
    if result["status"] != "success":
        return result

    org = result["data"].get("Organization", {})
    enabled_policy_types = _enabled_policy_types(org)
    scps = "SCPs enabled" if "SERVICE_CONTROL_POLICY" in enabled_policy_types else "SCPs disabled"
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"Organization {org.get('Id')} (feature set {org.get('FeatureSet')}, {scps})",
        )
        .add(
            id=org.get("Id"),
            arn=org.get("Arn"),
            master_account_id=org.get("MasterAccountId"),
            feature_set=org.get("FeatureSet"),
            enabled_policy_types=enabled_policy_types,
        )
        .build()
    )


@tool
def list_organization_accounts(
    region: str = "", max_accounts: int = _DEFAULT_MAX_ACCOUNTS
) -> ToolResponse:
    """List all AWS accounts in the organization with their status.

    Use this tool to enumerate member accounts and check their status (ACTIVE/SUSPENDED).
    active_count reflects the ACTIVE-account notion SRA solutions operate on.

    Args:
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.
        max_accounts: Maximum number of accounts to fetch. Defaults to 1000, which is a bound on
            the response rather than on any real organization; raise it when the whole list is
            needed to decide something, and read ``truncated`` to tell a complete list from a
            prefix of one.

    Returns:
        On success, data has configured, region, message, count, active_count, and the
        list of accounts (account_id, name, status, joined method/timestamp), plus truncated
        when max_accounts was reached. Account email addresses are not carried: they are
        personal data the checks have no use for.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = paginate_all(
        SERVICE_ORGANIZATIONS, region, "list_accounts", "Accounts", max_items=max_accounts
    )
    if result["status"] != "success":
        return result

    accounts = [asdict(AccountSummary.from_boto3(acct)) for acct in result["data"]]
    active_count = sum(1 for acct in accounts if acct["status"] == "ACTIVE")
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"{len(accounts)} account(s), {active_count} active",
        )
        .add(accounts=accounts, count=len(accounts), active_count=active_count)
        .truncated(result["truncated"])
        .build()
    )


@tool
def list_delegated_administrators(service_principal: str = "", region: str = "") -> ToolResponse:
    """List delegated administrator accounts for a specific AWS service.

    Use this tool to find which accounts are delegated administrators for services like
    Security Hub (securityhub.amazonaws.com), GuardDuty (guardduty.amazonaws.com), or
    Config (config.amazonaws.com). SRA expects the security tooling account to be the
    delegated admin; a gap exists if none is registered.

    Args:
        service_principal: The AWS service principal (e.g. 'securityhub.amazonaws.com').
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one admin exists), region,
        message, service_principal, count, and the list of delegated administrators.
        Returns a validation error if service_principal is empty.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)

    # service_principal is agent-supplied; reject the empty case with a clear validation
    # error so the agent self-corrects. The API itself rejects otherwise-malformed values.
    validation = require_non_empty(service_principal=service_principal)
    if validation is not None:
        return validation

    result = paginate_all(
        SERVICE_ORGANIZATIONS,
        region,
        "list_delegated_administrators",
        "DelegatedAdministrators",
        ServicePrincipal=service_principal,
    )
    if result["status"] != "success":
        return result

    admins = [asdict(DelegatedAdmin.from_boto3(admin)) for admin in result["data"]]
    configured = len(admins) > 0
    message = (
        f"{len(admins)} delegated administrator(s) for {service_principal}"
        if configured
        else f"No delegated administrator registered for {service_principal}"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            service_principal=service_principal,
            delegated_administrators=admins,
            count=len(admins),
        )
        .truncated(result["truncated"])
        .build()
    )


@tool
def list_organization_policies(policy_type: str = "", region: str = "") -> ToolResponse:
    """List the organization's policies of one type, and say how many are the customer's own.

    Use this tool to find out whether an organization actually has guardrails of a given type, not
    merely whether the type is switched on. Pass SERVICE_CONTROL_POLICY for permission guardrails or
    RESOURCE_CONTROL_POLICY for data-perimeter controls.

    The distinction that matters is ``aws_managed``. Enabling a policy type makes AWS attach one
    policy of its own that cannot be detached, FullAWSAccess for SCPs, RCPFullAWSAccess for
    RCPs, so every organization with the type enabled has at least one policy, and a count says
    nothing. A gap exists when ``custom_count`` is zero: the type is enabled and nobody has written
    a policy with it.

    Call this only for a policy type the organization has enabled, which
    get_organization_structure reports per root as policy_types. AWS answers
    PolicyTypeNotEnabledException otherwise, and a disabled type is its own finding rather than an
    unreadable one.

    Args:
        policy_type: The policy type to list, e.g. 'SERVICE_CONTROL_POLICY'.
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one custom policy exists), region,
        message, policy_type, count, custom_count, and the policies with their aws_managed flags.
        Returns a validation error if policy_type is empty.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    # policy_type is agent-supplied; reject the empty case with a clear validation error so the
    # agent self-corrects. The API itself rejects otherwise-malformed values.
    validation = require_non_empty(policy_type=policy_type)
    if validation is not None:
        return validation

    result = paginate_all(
        SERVICE_ORGANIZATIONS, region, "list_policies", "Policies", Filter=policy_type
    )
    if result["status"] != "success":
        return result

    policies = [asdict(PolicySummary.from_boto3(policy)) for policy in result["data"]]
    custom = [policy for policy in policies if not policy["aws_managed"]]
    configured = len(custom) > 0
    message = (
        f"{len(custom)} custom {policy_type} policy(ies) of {len(policies)} total"
        if configured
        else f"No custom {policy_type} policy; only AWS-managed default(s) exist"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            policy_type=policy_type,
            policies=policies,
            count=len(policies),
            custom_count=len(custom),
        )
        .truncated(result["truncated"])
        .build()
    )


def guardrail_identifiers(content: Any) -> Tuple[str, ...]:
    """Collect the Guardrail identifiers an effective Bedrock policy names.

    ``EffectivePolicy.PolicyContent`` is a JSON string, and the Guardrails sit at
    ``bedrock.guardrail_inference.<region>.<configuration>.identifier``, the path upstream reads.

    Args:
        content: The raw PolicyContent.

    Returns:
        The identifiers, sorted and de-duplicated. Empty for content that is absent, is not JSON, or
        has no Guardrail at that path, which is what "names no Guardrail" means.
    """
    if not isinstance(content, str):
        return ()
    try:
        document = json.loads(content)
    except ValueError:
        return ()
    inference = (document.get("bedrock") or {}) if isinstance(document, dict) else {}
    inference = inference.get("guardrail_inference") if isinstance(inference, dict) else None
    if not isinstance(inference, dict):
        return ()
    found = set()
    for per_region in inference.values():
        if not isinstance(per_region, dict):
            continue
        for configuration in per_region.values():
            identifier = (
                configuration.get("identifier") if isinstance(configuration, dict) else None
            )
            if isinstance(identifier, str) and identifier.strip():
                found.add(identifier.strip())
    return tuple(sorted(found))


@tool
def get_effective_policy(
    policy_type: str = "", account_id: str = "", region: str = ""
) -> ToolResponse:
    """Get the management policy of one type that is in effect for one account.

    Use this tool from the management account to learn what the organization's policies of a
    management type (e.g. BEDROCK_POLICY, TAG_POLICY) resolve to for an account, after inheritance
    from the root and every OU above it. For BEDROCK_POLICY a gap exists when the effective policy
    names no Guardrail, or when no policy of the type reaches the account at all.

    Args:
        policy_type: The management policy type, e.g. 'BEDROCK_POLICY'.
        account_id: The 12-digit account to read the effective policy for.
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when a policy of the type is in effect), region,
        message, policy_type, account_id, policy_content (the effective policy as a JSON string, ""
        when none), and guardrail_identifiers (for BEDROCK_POLICY, the Guardrails it names).
        Returns a validation error if policy_type or account_id is empty.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    validation = require_non_empty(policy_type=policy_type, account_id=account_id)
    if validation is not None:
        return validation
    result = safe_call(
        SERVICE_ORGANIZATIONS,
        region,
        "describe_effective_policy",
        lambda c: c.describe_effective_policy(PolicyType=policy_type, TargetId=account_id),
    )
    if result["status"] != "success":
        if result.get("code") != _EFFECTIVE_POLICY_NOT_FOUND:
            return result
        return (
            ToolResponseBuilder(
                configured=False,
                region=region,
                message=f"No {policy_type} is in effect for account {account_id}",
            )
            .add(
                policy_type=policy_type,
                account_id=account_id,
                policy_content="",
                guardrail_identifiers=[],
            )
            .build()
        )
    content = (result["data"].get("EffectivePolicy") or {}).get("PolicyContent") or ""
    identifiers = list(guardrail_identifiers(content)) if policy_type == BEDROCK_POLICY else []
    return (
        ToolResponseBuilder(
            configured=True,
            region=region,
            message=f"A {policy_type} is in effect for account {account_id}",
        )
        .add(
            policy_type=policy_type,
            account_id=account_id,
            policy_content=content if isinstance(content, str) else "",
            guardrail_identifiers=identifiers,
        )
        .build()
    )


@tool
def check_aws_service_access(region: str = "") -> ToolResponse:
    """List AWS services that have trusted access enabled in the organization.

    Use this tool to check which services are integrated with AWS Organizations and have
    organization-wide access enabled (e.g. Security Hub, GuardDuty, Config, CloudTrail).
    A gap exists if a security service SRA relies on does not have trusted access enabled.

    Args:
        region: AWS region to use for the API call.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when any service is enabled), region,
        message, count, and the list of enabled service principals with date_enabled.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = paginate_all(
        SERVICE_ORGANIZATIONS,
        region,
        "list_aws_service_access_for_organization",
        "EnabledServicePrincipals",
    )
    if result["status"] != "success":
        return result

    services = [asdict(ServiceAccess.from_boto3(svc)) for svc in result["data"]]
    configured = len(services) > 0
    message = (
        f"{len(services)} service(s) have trusted access enabled"
        if configured
        else "No services have trusted access enabled"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(enabled_services=services, count=len(services))
        .truncated(result["truncated"])
        .build()
    )
