# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The AWS Security Hub check @tool functions.

Each tool checks one Security Hub posture aspect (hub enablement, enabled standards,
organization auto-enable, delegated administrator, member accounts, and active findings)
and returns a ToolResponse whose data carries the common ``configured``/``message`` envelope
so the agent can judge SRA gaps consistently.
"""

from dataclasses import asdict
from typing import Any, Callable, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    SERVICE_SECURITYHUB,
    ErrorType,
    ToolResponse,
    ToolResponseBuilder,
    clamp,
    delegated_admin_response,
    paginate_all,
    require_non_empty,
    resolve_region,
    safe_call,
    validation_error,
)
from sra_agent_core.tools.securityhub._models import (
    ConfigurationPolicyDetail,
    FindingSummary,
    HubSummary,
    MemberSummary,
    OrganizationConfiguration,
    PolicyAssociationSummary,
    StandardSubscription,
    severity_rank,
)

# A serialized finding dict (FindingSummary fields).
_FINDING_DICT = Dict[str, Any]

# Load-bearing status discriminators: a typo silently zeroes the derived counts with no
# error, so they are named constants shared with the tests.
_STATUS_READY = "READY"
_MEMBER_STATUS_ENABLED = "Enabled"

# Under central configuration, Security Hub forces AutoEnable to false even though new
# accounts are still onboarded via configuration policy, so CENTRAL is a valid "configured"
# state that AutoEnable alone would misreport as a gap — but only once central config has
# actually applied (status ENABLED; PENDING/FAILED means accounts are not yet onboarded).
_CONFIG_TYPE_CENTRAL = "CENTRAL"
_CONFIG_STATUS_ENABLED = "ENABLED"

# The ConfigurationPolicyId Security Hub reports for a target central configuration leaves
# self-managed. Such an account sets its own standards and controls, so the administrator's policies
# say nothing about what it has enabled and only a read inside the account can. Public because that
# is a distinction a consumer of these associations has to make: a self-managed target is not an
# account with nothing enabled.
SELF_MANAGED_POLICY_ID = "SELF_MANAGED_SECURITY_HUB"

# The association status that means the policy is in force on the target. FAILED means Security Hub
# could not apply it, so the target has whatever it had before; PENDING means it is still being
# applied.
_ASSOCIATION_STATUS_SUCCESS = "SUCCESS"

# Cap on the association rows read across every page. Central configuration associates one row per
# account, organizational unit and root, so this is sized like the member list rather than like the
# findings list, and a truncated list cannot show that every target is associated. Not exposed as a
# parameter, unlike the member tools' max_members: those are read both by an agent that only wants
# the counts and by a check that needs every row, whereas every consumer of an association needs the
# row for its own target, so there is no smaller answer worth asking for.
_MAX_ASSOCIATIONS = 10000

# Ceiling and default for how many ranked findings a caller may request back (the return cap,
# not the fetch size). Bounds the payload put into the agent's context window.
_MAX_FINDINGS_LIMIT = 100
_DEFAULT_MAX_FINDINGS = 20

# Restricts findings queries to current (non-archived), still-open findings: ARCHIVED ones
# are already triaged and RESOLVED/SUPPRESSED workflow states would inflate the active
# counts. These filter values are the Security Hub string-filter convention.
_ACTIVE_FINDINGS_FILTER = {
    "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
    "WorkflowStatus": [
        {"Value": "NEW", "Comparison": "EQUALS"},
        {"Value": "NOTIFIED", "Comparison": "EQUALS"},
    ],
}

# Max active findings fetched (across pages) before client-side ranking. Beyond this bound the
# ranking is over a subset and truncated=True flags it. Server-side SortCriteria is avoided (its
# Field is free-form/undocumented for sort).
_FINDINGS_RANK_LIMIT = 500

# How many members a caller gets by default, and the ceiling one that needs the whole list may ask
# for. Split for the reason ``list_organization_accounts`` is: an agent reading this through MCP is
# answered by member_count and enabled_count, so it keeps paginate_all's 1000-row bound on the
# response, while SRA-SECURITYHUB-08 and -09 quantify over every member and so pass the ceiling.
# Matches Organizations' default account quota, since a member list cannot exceed the org.
_DEFAULT_MAX_MEMBERS = 1000
MAX_MEMBERS_FOR_ASSESSMENT = 10000


def _fetch(
    region: str, call: Callable[[str], ToolResponse]
) -> Tuple[str, Any, bool, Optional[ToolResponse]]:
    """Resolve the region, run the AWS call, and surface a validation or call error.

    Collapses the shared per-tool preamble (region resolve + blank-region validation + the
    safe_call/paginate_all status-check) into one step, mirroring cloudtrail's _fetch. The
    call receives the resolved region and returns a safe_call or paginate_all result, so this
    serves both the single-call and paginated tools; truncated defaults to False for the
    single-call ones that do not carry it.

    Args:
        region: Caller-supplied region (may be empty; resolved here).
        call: A callable taking the resolved region and returning a safe_call/paginate_all
            result dict.

    Returns:
        A (resolved_region, data, truncated, error) tuple: on success the region, the payload
        (dict for a single call, list for a paginated one), the truncated flag, and None; on a
        blank region or a failed call, the error ToolResponse (data/truncated are then unset).
    """
    region = resolve_region(region)
    if not region:
        return "", None, False, validation_error(REGION_REQUIRED_MSG)
    result = call(region)
    if result["status"] != "success":
        return region, None, False, result
    return region, result["data"], bool(result.get("truncated", False)), None


@tool
def check_securityhub_status(region: str = "") -> ToolResponse:
    """Check whether AWS Security Hub is enabled in a region.

    Use this tool to verify Security Hub is turned on so it can aggregate findings and
    evaluate security standards. A gap exists if Security Hub is not enabled in the region.

    Args:
        region: AWS region to check Security Hub status in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when the hub is enabled), region, message,
        and (when enabled) hub_arn, subscribed_at, auto_enable_controls, and
        control_finding_generator.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)

    # Not via _fetch: hub-not-enabled surfaces as InvalidAccessException (classified
    # not_enabled), which is the gap this tool reports (configured=false) rather than an
    # error to propagate; any other error still propagates.
    result = safe_call(SERVICE_SECURITYHUB, region, "describe_hub", lambda c: c.describe_hub())
    if result["status"] == "success":
        enabled = True
        fields = asdict(HubSummary.from_boto3(result["data"]))
        message = "Security Hub is enabled"
    elif result.get("error_type") == ErrorType.NOT_ENABLED:
        enabled = False
        fields = {}
        message = "Security Hub is not enabled in this region"
    else:
        return result
    return (
        ToolResponseBuilder(configured=enabled, region=region, message=message)
        .add(**fields)
        .build()
    )


@tool
def get_securityhub_standards(region: str = "") -> ToolResponse:
    """List the security standards enabled for Security Hub in a region.

    Use this tool to verify that security standards (e.g. AWS Foundational Security Best
    Practices, CIS) are enabled and actively evaluating the account. A gap exists if no
    standard is in READY status: a standard stuck in PENDING/FAILED exists but is not yet
    evaluating the account, so it does not count as configured.

    Args:
        region: AWS region to check Security Hub standards in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one standard is READY), region,
        message, standard_count, ready_count, and standards (each with standards_arn,
        subscription_arn, status, status_reason).
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "get_enabled_standards", "StandardsSubscriptions"
        ),
    )
    if error is not None:
        return error

    standards = [asdict(StandardSubscription.from_boto3(s)) for s in data]
    ready = sum(1 for s in standards if s["status"] == _STATUS_READY)
    # A standard that merely exists (PENDING/FAILED) is not yet evaluating the account, so
    # configured requires at least one READY standard, not just presence.
    configured = ready > 0
    if not standards:
        message = "No security standards are enabled in this region"
    elif configured:
        message = f"{len(standards)} security standard(s) enabled ({ready} ready)"
    else:
        message = f"{len(standards)} security standard(s) enabled but none are ready yet"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(standards=standards, standard_count=len(standards), ready_count=ready)
        .truncated(truncated)
        .build()
    )


@tool
def get_securityhub_org_configuration(region: str = "") -> ToolResponse:
    """Check Security Hub organization auto-enable configuration for new member accounts.

    Use this tool from the delegated admin account to verify Security Hub onboards new
    organization accounts. A gap exists if accounts are not onboarded automatically: either
    auto_enable is false (LOCAL config) or central configuration is not active, or the member
    account limit has been reached. Central configuration counts as configured even though it
    forces auto_enable false. Also surfaces auto_enable_standards. If Security Hub is not
    enabled, this returns an error (not configured=false); call check_securityhub_status first
    to distinguish a disabled hub from a permissions failure.

    Args:
        region: AWS region where the delegated admin's organization configuration is read.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when accounts are auto-onboarded via auto_enable
        or active central config, and the member limit is not reached), region, message,
        auto_enable, auto_enable_standards, member_account_limit_reached, configuration_type,
        and configuration_status.
    """
    region, data, _, error = _fetch(
        region,
        lambda r: safe_call(
            SERVICE_SECURITYHUB,
            r,
            "describe_organization_configuration",
            lambda c: c.describe_organization_configuration(),
        ),
    )
    if error is not None:
        return error

    config = OrganizationConfiguration.from_boto3(data)
    # Central configuration onboards new accounts via configuration policy, and AWS forces
    # AutoEnable=false in that mode, so treat CENTRAL as configured rather than misreport the
    # SRA-recommended setup as a gap. But only when central config has actually applied
    # (Status ENABLED); PENDING/FAILED means accounts are not yet being onboarded. Outside
    # central config (LOCAL), fall back to the AutoEnable toggle.
    central_active = (
        config.configuration_type == _CONFIG_TYPE_CENTRAL
        and config.configuration_status == _CONFIG_STATUS_ENABLED
    )
    auto_onboards = central_active or config.auto_enable
    # A reached member-account limit means new accounts can't be onboarded even when
    # auto-enable is on, so it is a gap regardless of the auto-enable setting (SRA-SECURITYHUB-11).
    configured = auto_onboards and not config.member_account_limit_reached
    if config.member_account_limit_reached:
        message = "Security Hub member account limit reached; new accounts cannot be onboarded"
    elif central_active:
        message = "Security Hub uses central configuration (accounts onboarded via policy)"
    elif config.auto_enable:
        message = "Security Hub auto-enables new organization accounts"
    elif config.configuration_type == _CONFIG_TYPE_CENTRAL:
        message = (
            "Security Hub central configuration is not active "
            f"(status {config.configuration_status or 'unknown'})"
        )
    else:
        message = "Security Hub does not auto-enable for new organization accounts"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(**asdict(config))
        .build()
    )


@tool
def get_securityhub_configuration_policy_associations(region: str = "") -> ToolResponse:
    """List which accounts and organizational units each Security Hub configuration policy covers.

    Use this tool from the delegated admin account, where central configuration is enabled, to learn
    what Security Hub configuration every organization account has without credentials in any of
    them. Each association names a target: an account, an organizational unit, or the
    organization root and the policy in force on it, whether APPLIED to the target directly or
    INHERITED from a parent. Read the policy itself with get_securityhub_configuration_policy to
    turn an association into the standards and controls that target has.

    A gap exists if an association reports a status other than SUCCESS, since the configuration the
    administrator intends is then not in force, and if no associations exist at all. A target
    associated with the policy id SELF_MANAGED_SECURITY_HUB is a third case and not a gap: that
    account configures its own standards, so nothing the administrator holds describes it and only
    a read inside the account can. This tool answers nothing for an organization using local
    configuration rather than central: check get_securityhub_org_configuration first, which reports
    which of the two is in use.

    Args:
        region: AWS region where the delegated admin's associations are read.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when associations exist and every one reports
        SUCCESS, which says the administrator's intent is in force and not that it configures
        anything, an organization whose every target is self-managed reports configured, so read
        self_managed_count beside it), region, message, association_count, succeeded_count,
        self_managed_count, and associations (each with configuration_policy_id, target_id,
        target_type, association_type, association_status, association_status_message, updated_at),
        plus truncated when more associations exist than were read.
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB,
            r,
            "list_configuration_policy_associations",
            "ConfigurationPolicyAssociationSummaries",
            max_items=_MAX_ASSOCIATIONS,
        ),
    )
    if error is not None:
        return error

    associations = [asdict(PolicyAssociationSummary.from_boto3(a)) for a in data]
    succeeded = sum(
        1 for a in associations if a["association_status"] == _ASSOCIATION_STATUS_SUCCESS
    )
    self_managed = sum(
        1 for a in associations if a["configuration_policy_id"] == SELF_MANAGED_POLICY_ID
    )
    configured = len(associations) > 0 and succeeded == len(associations)
    if not associations:
        message = "No Security Hub configuration policy associations exist"
    elif configured:
        message = f"All {len(associations)} configuration policy association(s) applied"
    else:
        message = (
            f"{succeeded} of {len(associations)} configuration policy association(s) applied "
            f"successfully"
        )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(
            associations=associations,
            association_count=len(associations),
            succeeded_count=succeeded,
            self_managed_count=self_managed,
        )
        .truncated(truncated)
        .build()
    )


@tool
def get_securityhub_configuration_policy(policy_id: str, region: str = "") -> ToolResponse:
    """Get what one Security Hub configuration policy enables for the targets it covers.

    Use this tool from the delegated admin account to turn a policy association into the
    configuration the associated accounts actually have: whether Security Hub is enabled for them
    and which standards and controls it enables. This is the organization-level answer to "which
    standards does this account have", read once for a policy rather than once per account. A gap
    exists if the policy leaves Security Hub disabled, or enables it while enabling no standard, in
    which case every account the policy covers is evaluating nothing.

    Args:
        policy_id: The configuration policy's UUID or ARN, as an association reports it. The id
            SELF_MANAGED_SECURITY_HUB is not a policy and is rejected here rather than sent to AWS:
            an account it names configures itself, so read that account with
            get_securityhub_standards instead.
        region: AWS region where the delegated admin's policies are read.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when the policy enables Security Hub and at least one
        standard), region, message, policy_id, arn, name, service_enabled,
        enabled_standard_identifiers, standard_count, enabled_control_identifiers,
        disabled_control_identifiers, and updated_at. An enabled policy naming neither enabled nor
        disabled controls enables every control of the standards it names.
    """
    validation = require_non_empty(policy_id=policy_id)
    if validation is not None:
        return validation
    if policy_id.strip() == SELF_MANAGED_POLICY_ID:
        # Refused rather than passed to AWS: this is not a policy identifier, so the call would fail
        # on a malformed one and the caller would read that as the policy being unreadable. What it
        # means is that the account configures itself, which is a different answer and a different
        # tool.
        return validation_error(
            f"{SELF_MANAGED_POLICY_ID} is not a configuration policy: it means the target "
            "configures its own standards. Read that account's standards with "
            "get_securityhub_standards instead."
        )

    region, data, _, error = _fetch(
        region,
        lambda r: safe_call(
            SERVICE_SECURITYHUB,
            r,
            "get_configuration_policy",
            lambda c: c.get_configuration_policy(Identifier=policy_id),
        ),
    )
    if error is not None:
        return error

    policy = ConfigurationPolicyDetail.from_boto3(data)
    label = policy.name or policy.policy_id or policy_id
    configured = policy.service_enabled and bool(policy.enabled_standard_identifiers)
    if configured:
        message = (
            f"Configuration policy '{label}' enables Security Hub with "
            f"{len(policy.enabled_standard_identifiers)} standard(s)"
        )
    elif not policy.service_enabled:
        message = f"Configuration policy '{label}' leaves Security Hub disabled"
    else:
        message = f"Configuration policy '{label}' enables Security Hub but no standards"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(**asdict(policy))
        .add(standard_count=len(policy.enabled_standard_identifiers))
        .build()
    )


@tool
def get_securityhub_administrator_account(region: str = "") -> ToolResponse:
    """Check the Security Hub delegated administrator for the organization.

    Use this tool from the management account to verify Security Hub administration is
    delegated to a security account (SRA best practice: the audit account). A gap exists if
    no delegated administrator is configured. From any other account AWS refuses this call;
    use list_delegated_administrators with securityhub.amazonaws.com there instead.

    Args:
        region: AWS region to check in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when a delegated admin exists), region,
        message, admin_account_id (the first admin), admin_count, and admin_accounts (each
        with account_id, status).
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "list_organization_admin_accounts", "AdminAccounts"
        ),
    )
    if error is not None:
        return error

    # Shared builder: Security Hub uses AccountId/Status where GuardDuty uses
    # AdminAccountId/AdminStatus for the same delegated-admin shape.
    return delegated_admin_response(
        region,
        "Security Hub",
        data,
        id_key="AccountId",
        status_key="Status",
        truncated=truncated,
    )


@tool
def get_securityhub_members(
    region: str = "", max_members: int = _DEFAULT_MAX_MEMBERS
) -> ToolResponse:
    """List Security Hub member accounts and summarize their enrollment status.

    Use this tool from the delegated admin account to check the accounts already enrolled as
    Security Hub members. Configured reports whether members exist and all are in Enabled
    status; it does not verify that every organization account is enrolled — cross-reference
    with organizations.list_organization_accounts to confirm full org coverage.

    Args:
        region: AWS region where the delegated admin's members are read.
            Falls back to AWS_REGION env var if omitted.
        max_members: Maximum number of members to fetch. Defaults to 1000, which bounds the
            response rather than any real organization; raise it when every member has to be
            accounted for, and read ``truncated`` to tell a complete list from a prefix of one.

    Returns:
        On success, data has configured (true when members exist and all are Enabled), region,
        message, member_count, enabled_count, and members (each with account_id, member_status,
        administrator_id, invited_at, updated_at), plus truncated when max_members was reached.
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "list_members", "Members", max_items=max_members
        ),
    )
    if error is not None:
        return error

    members = [asdict(MemberSummary.from_boto3(m)) for m in data]
    enabled = sum(1 for m in members if m["member_status"] == _MEMBER_STATUS_ENABLED)
    configured = len(members) > 0 and enabled == len(members)
    if not members:
        message = "No Security Hub member accounts are configured"
    elif configured:
        message = f"All {len(members)} Security Hub member account(s) are enabled"
    else:
        message = f"{enabled} of {len(members)} Security Hub member account(s) are enabled"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(members=members, member_count=len(members), enabled_count=enabled)
        .truncated(truncated)
        .build()
    )


def _product_label(subscription_arn: str) -> str:
    """Shorten a product subscription ARN to the ``company/product`` a reader recognizes.

    Args:
        subscription_arn: An ARN like
            ``arn:aws:securityhub:us-east-1:111122223333:product-subscription/amazon/guardduty``.

    Returns:
        ``amazon/guardduty`` for that ARN, or the whole ARN when it does not have that shape, so
        an unexpected format is shown rather than dropped.
    """
    _, marker, tail = subscription_arn.partition(":product-subscription/")
    return tail if marker and tail else subscription_arn


@tool
def get_securityhub_product_integrations(region: str = "") -> ToolResponse:
    """List the products whose findings Security Hub is subscribed to import in a region.

    Use this tool to verify Security Hub is integrated with the services that generate security
    findings (GuardDuty, Inspector, Macie, and third-party products). A gap exists if no product
    integration is enabled. This reads the subscriptions themselves, so an integration that is
    enabled but has not sent a finding yet is reported as present, unlike an inference from the
    findings a hub currently holds.

    Args:
        region: AWS region to list Security Hub product integrations in.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one integration is enabled), region,
        message, product_count, products (``company/product`` labels), and
        product_subscription_arns.
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "list_enabled_products_for_import", "ProductSubscriptions"
        ),
    )
    if error is not None:
        return error
    arns = [str(arn) for arn in data if arn]
    products = [_product_label(arn) for arn in arns]
    configured = bool(arns)
    message = (
        f"{len(arns)} product integration(s) enabled in this region"
        if configured
        else "No product integration is enabled for import in this region"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(products=products, product_count=len(arns), product_subscription_arns=arns)
        .truncated(truncated)
        .build()
    )


def _region_of_arn(arn: str) -> str:
    """Read the region out of an ARN.

    Args:
        arn: e.g. ``arn:aws:securityhub:us-east-1:111111111111:finding-aggregator/abc``.

    Returns:
        The region field, or "" for a value that is not an ARN.
    """
    parts = arn.split(":")
    return parts[3] if len(parts) > 5 and parts[0] == "arn" else ""


@tool
def get_securityhub_finding_aggregators(region: str = "") -> ToolResponse:
    """List Security Hub's finding aggregators, which is where its home Region is recorded.

    Use this tool from the delegated admin account to find the home Region: the Region the finding
    aggregator lives in, and the one central configuration's configuration policies are managed
    from. A gap exists if there is no aggregator, since central configuration then has no home
    Region to be managed from.

    Args:
        region: Any Region Security Hub is enabled in; the aggregator is listed from each.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when an aggregator exists), region, message,
        aggregator_count, aggregator_arns, and home_region (the first aggregator's Region, "" when
        there is none).
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "list_finding_aggregators", "FindingAggregators"
        ),
    )
    if error is not None:
        return error
    arns = [str(entry.get("FindingAggregatorArn") or "") for entry in data]
    arns = [arn for arn in arns if arn]
    home = _region_of_arn(arns[0]) if arns else ""
    message = (
        f"Security Hub's home Region is {home}" if home else "No Security Hub finding aggregator"
    )
    return (
        ToolResponseBuilder(configured=bool(arns), region=region, message=message)
        .add(aggregator_count=len(arns), aggregator_arns=arns, home_region=home)
        .truncated(truncated)
        .build()
    )


@tool
def get_securityhub_configuration_policies(region: str = "") -> ToolResponse:
    """List the Security Hub configuration policies central configuration manages.

    Use this tool from the delegated admin account, in the home Region, to enumerate the
    configuration policies. Read one with get_securityhub_configuration_policy to learn which
    standards it enables. A gap exists if central configuration is in use and there is no policy.

    Args:
        region: The home Region, where configuration policies are managed.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when at least one policy exists), region, message,
        policy_count, and policies (each with id, arn, name, service_enabled).
    """
    region, data, truncated, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB, r, "list_configuration_policies", "ConfigurationPolicySummaries"
        ),
    )
    if error is not None:
        return error
    policies = [
        {
            "id": str(entry.get("Id") or ""),
            "arn": str(entry.get("Arn") or ""),
            "name": str(entry.get("Name") or ""),
            "service_enabled": bool(entry.get("ServiceEnabled")),
        }
        for entry in data
    ]
    message = (
        f"{len(policies)} configuration policy(ies) in this Region"
        if policies
        else "No Security Hub configuration policy in this Region"
    )
    return (
        ToolResponseBuilder(configured=bool(policies), region=region, message=message)
        .add(policy_count=len(policies), policies=policies)
        .truncated(truncated)
        .build()
    )


# What DescribeSecurityHubV2 answers in a Region where Security Hub V2 is not enabled.
_HUB_V2_NOT_FOUND = "ResourceNotFoundException"


@tool
def get_securityhub_v2_status(region: str = "") -> ToolResponse:
    """Check whether Security Hub V2, the unified Security Hub, is enabled in a region.

    Use this tool to verify the account is subscribed to Security Hub V2 in a Region. It is enabled
    separately from Security Hub CSPM (check_securityhub_status). A gap exists if it is not enabled.

    Args:
        region: AWS region to check.
            Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has configured (true when Security Hub V2 is enabled), region, message,
        and (when enabled) hub_v2_arn and subscribed_at.
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)
    result = safe_call(
        SERVICE_SECURITYHUB,
        region,
        "describe_security_hub_v2",
        lambda c: c.describe_security_hub_v2(),
    )
    if result["status"] != "success":
        if result.get("code") != _HUB_V2_NOT_FOUND:
            return result
        return ToolResponseBuilder(
            configured=False, region=region, message="Security Hub V2 is not enabled in this region"
        ).build()
    arn = str(result["data"].get("HubV2Arn") or "")
    subscribed = result["data"].get("SubscribedAt")
    return (
        ToolResponseBuilder(
            configured=bool(arn),
            region=region,
            message=(
                "Security Hub V2 is enabled"
                if arn
                else "Security Hub V2 reported no hub in this region"
            ),
        )
        .add(hub_v2_arn=arn, subscribed_at=str(subscribed) if subscribed else "")
        .build()
    )


@tool
def get_securityhub_findings_summary(
    region: str = "", max_findings: int = _DEFAULT_MAX_FINDINGS
) -> ToolResponse:
    """List active Security Hub findings for a region, highest-severity first.

    Inspection tool, not a gap check: configured is always True; the agent keys off
    finding_count. Returns current (ACTIVE, NEW/NOTIFIED) findings only, capped at
    max_findings.

    Args:
        region: AWS region to list Security Hub findings in.
            Falls back to AWS_REGION env var if omitted.
        max_findings: Maximum number of findings to return (most severe first). Clamped to
            1-100; a request above 100 is silently reduced to 100.

    Returns:
        On success, data has configured (always True — this is an inspection tool, not a gap
        check), region, message, finding_count (returned), findings (each with finding_id,
        title, severity_label, workflow_status, compliance_status, product_name, generator_id,
        account_id, region, created_at, updated_at), and truncated (true when the returned set
        is smaller than the ranked active findings available).
    """
    region, raw_findings, bound_hit, error = _fetch(
        region,
        lambda r: paginate_all(
            SERVICE_SECURITYHUB,
            r,
            "get_findings",
            "Findings",
            max_items=_FINDINGS_RANK_LIMIT,
            Filters=_ACTIVE_FINDINGS_FILTER,
        ),
    )
    if error is not None:
        return error

    limit = clamp(max_findings, 1, _MAX_FINDINGS_LIMIT)
    ranked = _rank_by_severity(raw_findings)
    summaries = ranked[:limit]
    # Truncated when the caller's limit trims the ranked set, or more active findings exist
    # beyond the rank bound (bound_hit) so the ranking is over a subset.
    truncated = bound_hit or len(ranked) > limit
    if not summaries:
        message = "No active findings"
    else:
        shown = " (showing top severity)" if truncated else ""
        message = f"{len(summaries)} active finding(s) require attention{shown}"
    return (
        ToolResponseBuilder(configured=True, region=region, message=message)
        .add(findings=summaries, finding_count=len(summaries))
        .truncated(truncated)
        .build()
    )


def _rank_by_severity(raw_findings: List[Dict[str, Any]]) -> List[_FINDING_DICT]:
    """Rank raw findings by severity label, most severe first (finding_id as tiebreaker).

    Ranks on SeverityLabel (the canonical, always-present severity field) client-side rather
    than via the free-form, sort-undocumented server-side SortCriteria, so order is
    deterministic and a label-only finding is never mis-ranked.

    Args:
        raw_findings: The raw Findings entries from get_findings.

    Returns:
        The serialized FindingSummary dicts, highest severity first.
    """
    findings = [FindingSummary.from_boto3(f) for f in raw_findings]
    findings.sort(key=lambda f: (severity_rank(f.severity_label), f.finding_id), reverse=True)
    return [asdict(f) for f in findings]
