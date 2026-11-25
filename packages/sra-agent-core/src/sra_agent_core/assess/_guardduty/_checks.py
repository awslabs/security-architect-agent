# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pass/fail logic for SRA-GUARDDUTYs.

NOT exposed as @tool functions. GuardDuty's twenty-five rows, assembled into one ``PREDICATES``
table from the three modules that answer them, plus the three this module answers itself: -02,
and the two delegation checks.

The split is by what a check reads, because that is what decides which credentials can answer it and
how many accounts one call covers.

* ``_members`` -- fourteen rows about what a detector collects, answered for the assessed account
  for every member the delegated administrator describes.
* ``_organization`` -- eight rows about what GuardDuty will do for accounts as they join, which is
  intent rather than observed state and is deliberately never read as a substitute for it.
* here -- -02, which reads a detector property no administrator-side call reports, and -13/-14,
  which read who the administrator *is* rather than anything a detector holds.

Every predicate is a pure function of a ``GuardDutyEvidence``, which is what makes them
table-testable without an AWS mock: no predicate makes a call. Every row is regional, GuardDuty is
enabled, configured and delegated per region, so each verdict reports the region it was handed.

**Variant 0 on -02 is "check GuardDuty permissions and configuration", which is never used here.**
That is upstream's branch for a detector it could not read, and an unreadable detector is a SKIP
in this package rather than a finding: the whole point of ``Lookup.require`` is that AccessDenied
is not evidence about the customer's configuration. So -02 uses variant 1, the one that names the
setting to fix. The organization rows skip their "verify that GuardDuty is the delegated admin"
variant for the same reason -- not being the delegated administrator is what the audit-account gate
skips on, so it never reaches a predicate.
"""

import logging
from types import MappingProxyType
from typing import Mapping

from sra_agent_core.assess._delegation import (
    audit_account_purpose,
    nothing_delegated_gap,
    wrong_account_delegated_gap,
)
from sra_agent_core.assess._guardduty import _members, _organization
from sra_agent_core.assess._guardduty._evidence import GuardDutyEvidence
from sra_agent_core.assess._verdict import (
    MemberPredicateEntry,
    PredicateEntry,
    PredicateTable,
    Verdict,
    failed,
    passed,
)

logger = logging.getLogger(__name__)

# The registry's service string for these checks.
SERVICE = "GuardDuty"

_GUARDDUTY_01 = "SRA-GUARDDUTY-01"
_GUARDDUTY_02 = "SRA-GUARDDUTY-02"
_GUARDDUTY_03 = "SRA-GUARDDUTY-03"
_GUARDDUTY_04 = "SRA-GUARDDUTY-04"
_GUARDDUTY_05 = "SRA-GUARDDUTY-05"
_GUARDDUTY_06 = "SRA-GUARDDUTY-06"
_GUARDDUTY_07 = "SRA-GUARDDUTY-07"
_GUARDDUTY_08 = "SRA-GUARDDUTY-08"
_GUARDDUTY_09 = "SRA-GUARDDUTY-09"
_GUARDDUTY_10 = "SRA-GUARDDUTY-10"
_GUARDDUTY_11 = "SRA-GUARDDUTY-11"
_GUARDDUTY_12 = "SRA-GUARDDUTY-12"
_GUARDDUTY_13 = "SRA-GUARDDUTY-13"
_GUARDDUTY_14 = "SRA-GUARDDUTY-14"
_GUARDDUTY_15 = "SRA-GUARDDUTY-15"
_GUARDDUTY_16 = "SRA-GUARDDUTY-16"
_GUARDDUTY_17 = "SRA-GUARDDUTY-17"
_GUARDDUTY_18 = "SRA-GUARDDUTY-18"
_GUARDDUTY_19 = "SRA-GUARDDUTY-19"
_GUARDDUTY_20 = "SRA-GUARDDUTY-20"
_GUARDDUTY_21 = "SRA-GUARDDUTY-21"
_GUARDDUTY_22 = "SRA-GUARDDUTY-22"
_GUARDDUTY_23 = "SRA-GUARDDUTY-23"
_GUARDDUTY_24 = "SRA-GUARDDUTY-24"
_GUARDDUTY_25 = "SRA-GUARDDUTY-25"
_GUARDDUTY_26 = "SRA-GUARDDUTY-26"


# Nothing is deliberately unassessable here: every GuardDuty check's evidence is retrievable with
# the tools this package already has. Declared and empty because the service contract carries the
# name, and an absent one would read as an omission.
UNASSESSABLE: Mapping[str, str] = MappingProxyType({})


def _admin_delegated(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-13: GuardDuty administration is delegated out of the management account.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When the administrator list could not be read.
    """
    ev.admins.require()

    if not ev.admins.accounts:
        return failed(
            _GUARDDUTY_13,
            ev.region,
            "No GuardDuty delegated administrator is registered in this region",
            "Administering GuardDuty from the management account means everyone who triages "
            "findings needs access to the account that can change the organization itself",
            variant=0,
            remediation_context=ev.context(),
        )

    if ev.admins.admin == ev.scope.management_account_id:
        return failed(
            _GUARDDUTY_13,
            ev.region,
            f"GuardDuty's delegated administrator in this region is the management account "
            f"{ev.admins.admin}",
            "Registering the management account as its own delegated administrator leaves "
            "GuardDuty administration in the account that can change the organization, which is "
            "what delegating it is meant to avoid",
            variant=1,
            remediation_context=ev.context(),
        )

    if not ev.admins.enabled:
        return failed(
            _GUARDDUTY_13,
            ev.region,
            f"GuardDuty's registered administrator(s) in this region are {ev.admins.listed}, none "
            f"of them ENABLED",
            "A registration that has not finished administers nothing, so member accounts are "
            "neither enrolled nor centrally visible even though an administrator is registered",
            variant=2,
            remediation_context=ev.context(),
        )
    return passed(
        _GUARDDUTY_13,
        ev.region,
        f"GuardDuty administration in this region is delegated to {ev.admins.listed}",
    )


def _admin_is_audit_account(ev: GuardDutyEvidence) -> Verdict:
    """SRA-GUARDDUTY-14: GuardDuty's delegated administrator is the audit account.

    Args:
        ev: This region's evidence.

    Returns:
        The verdict.

    Raises:
        Unassessable: When no security tooling account is recorded, or the administrator list could
            not be read.
    """
    audit = ev.scope.require_audit_account(audit_account_purpose(SERVICE))

    ev.admins.require()

    # The first two variants name the audit account through {audit_account_id}, which the run-wide
    # context already carries; nothing extra is passed for it here.
    if not ev.admins.accounts:
        return failed(
            _GUARDDUTY_14,
            ev.region,
            "No GuardDuty delegated administrator is registered in this region",
            nothing_delegated_gap(
                SERVICE,
                audit,
                "so findings for every member account are triaged from the management account or "
                "not at all",
            ),
            variant=0,
            remediation_context=ev.context(),
        )

    status = ev.admins.status_of(audit)
    if not status:
        return failed(
            _GUARDDUTY_14,
            ev.region,
            f"GuardDuty's registered administrator(s) in this region are {ev.admins.listed}, not "
            f"the security tooling account {audit}",
            wrong_account_delegated_gap(
                SERVICE,
                "which spreads security tooling across accounts that are not managed for it",
            ),
            variant=1,
            remediation_context=ev.context(),
        )

    if audit not in ev.admins.enabled:
        return failed(
            _GUARDDUTY_14,
            ev.region,
            f"The security tooling account {audit} is GuardDuty's registered administrator in this "
            f"region but reports status {status}, not ENABLED",
            "A registration that has not finished administers nothing, so the security tooling "
            "account cannot yet enroll member accounts or see their findings",
            variant=2,
            remediation_context=ev.context(),
        )
    return passed(
        _GUARDDUTY_14,
        ev.region,
        f"GuardDuty administration in this region is delegated to the security tooling account "
        f"{audit} (ENABLED)",
    )


# The registration table. A check absent from here is reported as unassessed, never as a pass.
PREDICATES: PredicateTable = (
    MemberPredicateEntry(_GUARDDUTY_01, _members.detector_exists),
    MemberPredicateEntry(_GUARDDUTY_02, _members.finding_frequency_set),
    MemberPredicateEntry(_GUARDDUTY_03, _members.detector_enabled),
    MemberPredicateEntry(_GUARDDUTY_04, _members.dns_logs_enabled),
    MemberPredicateEntry(_GUARDDUTY_05, _members.flow_logs_enabled),
    MemberPredicateEntry(_GUARDDUTY_06, _members.s3_data_events_enabled),
    MemberPredicateEntry(_GUARDDUTY_07, _members.eks_audit_logs_enabled),
    MemberPredicateEntry(_GUARDDUTY_08, _members.cloudtrail_events_enabled),
    MemberPredicateEntry(_GUARDDUTY_09, _members.malware_protection_enabled),
    MemberPredicateEntry(_GUARDDUTY_10, _members.rds_login_events_enabled),
    MemberPredicateEntry(_GUARDDUTY_11, _members.eks_runtime_monitoring_enabled),
    MemberPredicateEntry(_GUARDDUTY_12, _members.lambda_network_logs_enabled),
    PredicateEntry(_GUARDDUTY_13, _admin_delegated),
    PredicateEntry(_GUARDDUTY_14, _admin_is_audit_account),
    PredicateEntry(_GUARDDUTY_15, _organization.auto_enable_members),
    PredicateEntry(_GUARDDUTY_16, _organization.member_limit_not_reached),
    MemberPredicateEntry(_GUARDDUTY_17, _members.eks_addon_management_enabled),
    MemberPredicateEntry(_GUARDDUTY_18, _members.fargate_agent_management_enabled),
    MemberPredicateEntry(_GUARDDUTY_19, _members.ec2_agent_management_enabled),
    PredicateEntry(_GUARDDUTY_20, _organization.s3_auto_enabled),
    PredicateEntry(_GUARDDUTY_21, _organization.malware_auto_enabled),
    PredicateEntry(_GUARDDUTY_22, _organization.eks_audit_logs_auto_enabled),
    PredicateEntry(_GUARDDUTY_23, _organization.runtime_monitoring_auto_enabled),
    PredicateEntry(_GUARDDUTY_24, _organization.lambda_auto_enabled),
    PredicateEntry(_GUARDDUTY_25, _organization.rds_auto_enabled),
    PredicateEntry(_GUARDDUTY_26, _organization.ai_protection_auto_enabled),
)
