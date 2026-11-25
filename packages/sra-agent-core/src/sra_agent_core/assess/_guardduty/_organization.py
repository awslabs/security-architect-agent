# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""GuardDuty's organization-level intent: what the delegated administrator will do next.

NOT exposed as @tool functions. Eight checks over ``describe_organization_configuration``, and the
one thing they all have in common: none of them reads a detector's state. They report what GuardDuty
is configured to do for accounts *as they join*, which is a different question from what any account
has switched on today, and the answer lives in a different call.

Keeping that apart from ``_members`` is the point. Auto-enablement governs accounts at the moment
they join the organization, so an account that pre-dates the setting, or that had a feature turned
off after joining, is not covered by it and a check that inferred a member's state from the
organization's intent would report an environment clean on the strength of a policy nobody applied
to it. So these rows report the intent as intent, in ``organization_intent`` text, and ``_members``
reports observed member state separately. Both matter; neither substitutes for the other.

Every predicate needs the same guard, ``GuardDutyEvidence.require_organization``, because AWS
answers this call only for the delegated administrator in the region asked about.
"""

from sra_agent_core.assess._evidence import organization_intent
from sra_agent_core.assess._guardduty._evidence import (
    AI_PROTECTION,
    EBS_MALWARE_PROTECTION,
    EC2_AGENT_MANAGEMENT,
    ECS_FARGATE_AGENT_MANAGEMENT,
    EKS_ADDON_MANAGEMENT,
    EKS_AUDIT_LOGS,
    FEATURE_ABSENT,
    LAMBDA_NETWORK_LOGS,
    RDS_LOGIN_EVENTS,
    RUNTIME_MONITORING,
    S3_DATA_EVENTS,
    GuardDutyEvidence,
)
from sra_agent_core.assess._guardduty._verdicts import label
from sra_agent_core.assess._verdict import Verdict, failed, passed

_GUARDDUTY_15 = "SRA-GUARDDUTY-15"
_GUARDDUTY_16 = "SRA-GUARDDUTY-16"
_GUARDDUTY_20 = "SRA-GUARDDUTY-20"
_GUARDDUTY_21 = "SRA-GUARDDUTY-21"
_GUARDDUTY_22 = "SRA-GUARDDUTY-22"
_GUARDDUTY_23 = "SRA-GUARDDUTY-23"
_GUARDDUTY_24 = "SRA-GUARDDUTY-24"
_GUARDDUTY_25 = "SRA-GUARDDUTY-25"
_GUARDDUTY_26 = "SRA-GUARDDUTY-26"

# The three components Runtime Monitoring needs for -23 to pass, in the order the remediation
# addresses them.
_RUNTIME_COMPONENTS = (EKS_ADDON_MANAGEMENT, ECS_FARGATE_AGENT_MANAGEMENT, EC2_AGENT_MANAGEMENT)


def _feature_auto_enabled(
    ev: GuardDutyEvidence,
    check_id: str,
    feature: str,
    listed_variant: int = 1,
    absent_variant: int = 2,
) -> Verdict:
    """Decide one "this feature auto-enables for every member account" check.

    Args:
        ev: This region's evidence.
        check_id: The check being decided.
        feature: The GuardDuty feature name.
        listed_variant: The remediation for a feature listed but not set to ALL, which only needs
            the setting changed. Variant 1 for 20-25.
        absent_variant: The remediation for a feature the organization configuration does not
            list at all, which enables the feature *and* configures it. Variant 2 for 20-25.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    ev.require_organization()

    name = label(feature)
    state = ev.auto_enable.state(feature)
    if ev.auto_enable.auto_enables_all(feature):
        return passed(
            check_id,
            ev.region,
            organization_intent(
                f"GuardDuty auto-enables {name} for ALL organization accounts in this region"
            ),
        )

    absent = state == FEATURE_ABSENT
    seen = organization_intent(
        f"GuardDuty's organization configuration in this region does not list {name}"
        if absent
        else f"GuardDuty auto-enables {name} for {state} organization accounts, not ALL"
    )
    return failed(
        check_id,
        ev.region,
        seen,
        f"Member accounts that have not turned {name} on themselves will not get it from the "
        f"delegated administrator, so whether that data source is collected depends on each "
        f"account configuring it for itself",
        variant=absent_variant if absent else listed_variant,
        remediation_context=ev.context(),
    )


def auto_enable_members(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-15: GuardDuty auto-enables for all organization members.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    ev.require_organization()

    setting = ev.organization.text("auto_enable_organization_members").upper()
    if setting == "ALL":
        return passed(
            _GUARDDUTY_15,
            ev.region,
            organization_intent(
                "GuardDuty auto-enables for ALL organization accounts in this region"
            ),
        )
    return failed(
        _GUARDDUTY_15,
        ev.region,
        organization_intent(
            f"GuardDuty's AutoEnableOrganizationMembers is {setting or 'not set'} in this region, "
            f"not ALL"
        ),
        "Accounts that do not have GuardDuty enabled will not get it from the delegated "
        "administrator, so whether a member account is monitored at all depends on that account "
        "enabling GuardDuty for itself",
        variant=0,
        remediation_context=ev.context(),
    )


def member_limit_not_reached(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-16: the organization is not at GuardDuty's member account limit.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    ev.require_organization()

    if not ev.member_limit_reached:
        return passed(
            _GUARDDUTY_16,
            ev.region,
            "GuardDuty reports the organization is below its member account limit in this region",
        )
    return failed(
        _GUARDDUTY_16,
        ev.region,
        "GuardDuty reports MemberAccountLimitReached in this region",
        "The delegated administrator cannot enroll further member accounts, so any account added "
        "to the organization from now on is unmonitored in this region until the limit is raised",
        variant=0,
        remediation_context=ev.context(),
    )


def s3_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-20: S3 data events auto-enable for all organization accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(ev, _GUARDDUTY_20, S3_DATA_EVENTS)


def malware_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-21: EBS malware protection auto-enables for all organization accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(ev, _GUARDDUTY_21, EBS_MALWARE_PROTECTION)


def eks_audit_logs_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-22: EKS audit logs auto-enable for all organization accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(ev, _GUARDDUTY_22, EKS_AUDIT_LOGS)


def runtime_monitoring_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-23: Runtime Monitoring and its components auto-enable for all accounts.

    The only auto-enablement check with more than one thing to satisfy, and the only one with five
    remediation branches: the feature has to auto-enable, and so does each of the three
    agent-management components underneath it. The branches are ordered so each names the smallest
    change that closes the gap it reports.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    ev.require_organization()

    state = ev.auto_enable.state(RUNTIME_MONITORING)
    if state == FEATURE_ABSENT:
        return failed(
            _GUARDDUTY_23,
            ev.region,
            organization_intent(
                "GuardDuty's organization configuration in this region does not list Runtime "
                "Monitoring"
            ),
            "Member accounts get no runtime visibility from the delegated administrator, so "
            "process, file and network activity inside their workloads is uninspected unless each "
            "account enables Runtime Monitoring for itself",
            variant=1,
            remediation_context=ev.context(),
        )

    if not ev.auto_enable.auto_enables_all(RUNTIME_MONITORING):
        return failed(
            _GUARDDUTY_23,
            ev.region,
            organization_intent(
                f"GuardDuty auto-enables Runtime Monitoring for {state} organization accounts, "
                f"not ALL"
            ),
            "Member accounts that have not turned Runtime Monitoring on themselves will not get "
            "it from the delegated administrator, so runtime threats in their workloads go "
            "undetected",
            variant=2,
            remediation_context=ev.context(),
        )

    missing = [
        component
        for component in _RUNTIME_COMPONENTS
        if not ev.auto_enable.component_auto_enables_all(RUNTIME_MONITORING, component)
    ]
    if missing:
        # Variant 3 configures components the organization configuration does not list at all;
        # variant 4 is the narrower "listed, but not set to ALL". The same distinction
        # _feature_auto_enabled makes one level up.
        unreported = any(
            ev.auto_enable.component_state(RUNTIME_MONITORING, component) == FEATURE_ABSENT
            for component in missing
        )
        names = ", ".join(label(component) for component in missing)
        return failed(
            _GUARDDUTY_23,
            ev.region,
            organization_intent(
                f"GuardDuty auto-enables Runtime Monitoring for ALL organization accounts in this "
                f"region, but {names} "
                + ("is not configured for all of them" if unreported else "is not set to ALL")
            ),
            "Runtime Monitoring reaches every member account but the agents it needs are not "
            "managed there, so those workloads run without the runtime agent and report no runtime "
            "findings",
            variant=3 if unreported else 4,
            remediation_context=ev.context(),
        )
    return passed(
        _GUARDDUTY_23,
        ev.region,
        organization_intent(
            "GuardDuty auto-enables Runtime Monitoring and all three agent-management components "
            "for ALL organization accounts in this region"
        ),
    )


def lambda_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-24: Lambda network logs auto-enable for all organization accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(ev, _GUARDDUTY_24, LAMBDA_NETWORK_LOGS)


def rds_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-25: RDS login events auto-enable for all organization accounts.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(ev, _GUARDDUTY_25, RDS_LOGIN_EVENTS)


def ai_protection_auto_enabled(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-26: AI Protection auto-enables for all organization accounts.

    Its registry row carries the extractor's added default at 1 and upstream's two branch texts at 3
    (listed, not ALL) and 4 (not listed), so the branches select those rather than 1 and 2.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the organization configuration could not be read.
    """
    return _feature_auto_enabled(
        ev, _GUARDDUTY_26, AI_PROTECTION, listed_variant=3, absent_variant=4
    )
