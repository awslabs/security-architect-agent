# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which accounts a run assesses, in which SRA roles, and whose credentials each pass uses.

NOT exposed as @tool functions. The plan alone, with no AWS in it: everything here is a function of
ids already resolved, which is what makes it the part of the scope that can be reasoned about --
and tested -- without a credential set.

The plan is where the coverage cap was. The original rule evaluated a check only from the account
whose ``account_type`` it named and skipped it everywhere else, which capped a whole organization at
whatever one credential set reached, however well configured the organization was. What replaces
it is one pass per account, reaching the others by assuming ``SraAgentCustomerRole`` (see
``helpers.credentials``).

Two rules a plan exists to hold, both because attribution is what findings are keyed on:

* **One pass per account, not per role.** An organization may designate the same account twice, and
  every designated account is an application account as well, so the roles are unioned before any
  pass is built. Two passes for one account would each declare it assessed and the second's write
  would resolve the findings the first had just recorded.
* **No pass ever assumes a role into the account it is already in.** The caller's pass routes
  nowhere, which is what makes a single-account run byte-identical to what it was before any of this
  existed.
"""

import logging
import os
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Sequence, Set, Tuple

logger = logging.getLogger(__name__)

# The four account_type values the registry uses, spelled here so a predicate never compares
# against a bare string. VALID_ACCOUNT_TYPES in checks._constants is the enum; these are the
# individual members the plan and the gate work in terms of.
ACCOUNT_TYPE_APPLICATION = "application"
ACCOUNT_TYPE_AUDIT = "audit"
ACCOUNT_TYPE_MANAGEMENT = "management"
ACCOUNT_TYPE_LOG_ARCHIVE = "log-archive"

# Cap on the accounts one run assumes a role in, which since the organization-level sources were
# routed is a much narrower thing than a cap on the accounts it assesses. A check readable from a
# delegated administrator is answered once for every member however many there are, so the accounts
# past this cap are still graded for those checks and reported by name. What they lose is the
# ``account_local`` residue, the handful of checks no organization-level API answers, listed in
# ``checks._evidence_sources``, because those genuinely need a principal inside the account.
#
# So this bounds how much one run_gap_analysis call may cost, not how much of an organization it can
# see, and what one account past it costs is now small enough to say exactly. A member pass is the
# six ``account_local`` checks and nothing else, the gate turns off every organization-wide lookup
# in the gatherers, and CloudTrail and Organizations are not read at all, which is one cached
# AssumeRole for the account and six to eight describe calls per region. The write amplification
# that used to make a large number here painful is gone too: findings are written in batches for the
# whole run, not once per (account, region). Raising the cap even *removes* work, because an account
# a pass ran in skips the per-region exemption fan-out over all sixty-seven checks that an account
# the run merely read about pays.
#
# Which leaves wall clock, and it is regions that dominate it rather than accounts: the cost is
# (accounts x regions x ~7) calls. A hundred accounts in the four regions a typical customer runs in
# is ~2,800 calls, which is minutes; the same hundred across twenty regions is five times that,
# which is why the region cap exists next to this one. How much of that overlaps is the two pools'
# business, and ``_regions.MAX_REGION_WORKERS`` is where their arithmetic is written down.
#
# A hundred rather than a bigger round number because it is a latency budget, and the only timing
# behind it is a synthetic organization's (``_deadline.ASSESSMENT_DEADLINE_SECONDS``). The number
# to revisit it with is throughput against a customer organization, and the cap to raise first is
# whichever of the two the report says was hit. Reported, never silent: the runner names the
# accounts it dropped and says which checks that cost them, and nothing is recorded as assessed for
# a pass that never ran.
MAX_ACCOUNTS_PER_RUN = 100

# Overrides MAX_ACCOUNTS_PER_RUN for a deployment. Configurable rather than raised because the
# default is a latency budget, and the time a larger run takes (see
# ``_deadline.ASSESSMENT_DEADLINE_SECONDS``) is time an operator can choose to spend and a default
# should not choose for them.
MAX_ACCOUNTS_PER_RUN_ENV = "SRA_MAX_ACCOUNTS_PER_RUN"


def resolve_max_accounts_per_run() -> int:
    """Resolve how many accounts one run may assume a role in.

    Returns:
        SRA_MAX_ACCOUNTS_PER_RUN when it is a whole number of at least one, otherwise
        MAX_ACCOUNTS_PER_RUN. Read at call time rather than import time, so a deployment's setting
        and a test's patch of the default both take effect. A value that cannot be read falls back
        to the default rather than to zero or one, either of which would quietly assess a fraction
        of the organization; the warning names what was ignored.
    """
    configured = os.environ.get(MAX_ACCOUNTS_PER_RUN_ENV, "").strip()
    if not configured:
        return MAX_ACCOUNTS_PER_RUN
    try:
        cap = int(configured)
    except ValueError:
        cap = 0
    if cap < 1:
        logger.warning(
            "%s is not a whole number of accounts of at least 1 (%r); using %d",
            MAX_ACCOUNTS_PER_RUN_ENV,
            configured,
            MAX_ACCOUNTS_PER_RUN,
        )
        return MAX_ACCOUNTS_PER_RUN
    return cap


# Services whose evidence the API decides on rather than the caller's identity, so the pass that
# reads them uses the ambient credentials and attributes what it finds to the account whose role
# the checks name.
#
# Organizations is the only one, and the reason is specific to it. Its read-only APIs --
# DescribeOrganization, ListAccounts, ListRoots, ListOrganizationalUnitsForParent -- answer for a
# registered delegated administrator as well as for the management account, and every predicate in
# ``_organizations`` calls ``OuTree.require()`` / ``require_complete()`` / ``Lookup.require()``
# before it can conclude that something is absent, so a refused read raises Unassessable and
# becomes a SKIP. The only FAIL-from-a-failed-lookup path in that module is the literal
# AWSOrganizationsNotInUseException match, which is AWS stating there is no organization rather
# than declining to say. There is consequently no false FAIL to protect against here, and gating
# these checks on the caller's identity cost seven of them for every customer whose delegated
# administrator, not their management account, is where an assessment is run from.
#
# Not the same question as ``checks.evidence_sources``, though both are about reading one account's
# evidence from another. An evidence source says whether an answer for *many member accounts* can
# come from one credential set, which is what decides whether a run costs O(1) or O(N) credentials.
# This says whether one designated account's own evidence can be read from *a different designated
# account*, a delegated administrator instead of the management account, which is a question
# about one API's behaviour and costs nothing either way. Every CloudTrail check declares
# ``org_admin``, because one credential set answers for the whole organization, and CloudTrail is
# nonetheless not listed here: ``DescribeTrails`` answers only for the account it is called in, so
# reaching the management account's trail still means assuming a role there. Folding the two
# together would route every CloudTrail check through ambient credentials from wherever the run
# started and turn them into AccessDenied, which is the false-SKIP this whole module exists to
# avoid.
#
# Spelled rather than imported from ``_organizations._checks.SERVICE``: that module imports the
# scope, and the string is asserted equal in the tests, which is the cheaper of the two ways to keep
# a five-character constant honest.
EVIDENCE_GATED_SERVICES = frozenset({"Organizations"})

# Checks of other services whose only evidence is an Organizations read, so they belong with the
# services above. SRA-CONFIG-07 and -08 ask who is registered as Config's delegated administrator,
# which is ``organizations:ListDelegatedAdministrators``, answered for any delegated administrator
# as well as for the management account. Their predicates read nothing else, and like the
# Organizations checks they SKIP rather than FAIL on a refused read (``DelegatedAdmins.require``).
#
# The same question for GuardDuty and Security Hub (SRA-GUARDDUTY-13/14, SRA-SECURITYHUB-03/06/07)
# is not listed: those predicates read each service's own ListOrganizationAdminAccounts, which only
# the management account may call.
EVIDENCE_GATED_CHECKS = frozenset({"SRA-CONFIG-07", "SRA-CONFIG-08"})

# What a pass is called in a log line and in the error naming a dropped account. Not derived from
# the roles, because the caller's pass keeps its label whichever roles it turns out to play.
_LABEL_CALLER = "the caller"
_LABEL_MANAGEMENT = "the organization management account"
_LABEL_AUDIT = "the security tooling (audit) account"
_LABEL_LOG_ARCHIVE = "the log archive account"
_LABEL_MEMBER = "an organization member account"


@dataclass(frozen=True)
class AccountTarget:
    """One pass over the registry: which account it answers for, and whose credentials it uses.

    Two account ids, and they are not the same question. ``account_id`` is what a verdict from this
    pass is attributed to, and ``route`` is the account whose ``SraAgentCustomerRole`` the calls are
    signed with -- "" meaning the ambient credentials. They differ for the pass that makes the
    evidence-gated reads: organization-wide facts belong to the management account however they
    were read, and a delegated administrator can read them without assuming anything. They also
    differ for an ``unreachable`` pass, which routes nowhere because it makes no call at all.

    Frozen and hashable, so a plan can be compared in a test without a custom equality.
    """

    account_id: str
    roles: FrozenSet[str]
    route: str = ""
    label: str = ""
    is_caller: bool = False
    # Which checks this pass covers, by service and by check id. ``services`` and ``checks`` both
    # empty means every check; otherwise the pass covers the checks of ``services`` plus the checks
    # named in ``checks``. ``excluded_services`` and ``excluded_checks`` remove some. They exist
    # because the management account needs two passes -- one for the evidence-gated reads and one
    # for everything else -- and each has to name its half without enumerating the rest.
    services: FrozenSet[str] = frozenset()
    excluded_services: FrozenSet[str] = frozenset()
    checks: FrozenSet[str] = frozenset()
    excluded_checks: FrozenSet[str] = frozenset()
    # Why this pass cannot be made, or "" when it can. A pass with a reason makes no AWS call: the
    # runner reports every check it covers as unassessed with the reason. Set only for the
    # management account's routed half when the customer has said there is no role to assume there.
    unreachable: str = ""

    def claims(self, service: str, check_id: str) -> bool:
        """Whether one check is this pass's to assess, as far as the split is concerned.

        Args:
            service: The check's registry service string, e.g. "Config".
            check_id: The check's id.

        Returns:
            True when the check is in this pass's half. A check excluded here is assessed by the
            other pass over the same account, never dropped from the run. Says nothing about the
            check's account_type; ``AssessmentScope.covers_check`` asks that as well.
        """
        if check_id in self.excluded_checks or service in self.excluded_services:
            return False
        if not self.services and not self.checks:
            return True
        return service in self.services or check_id in self.checks


def plan_targets(
    caller_id: str,
    caller_roles: FrozenSet[str],
    management_account_id: str,
    audit_account_id: str,
    log_archive_account_id: str,
    member_account_ids: Sequence[str],
    management_unreachable: str = "",
) -> Tuple[Tuple[AccountTarget, ...], List[str]]:
    """Work out which accounts this run assesses, in which SRA roles, and which to leave out.

    Args:
        caller_id: The account the ambient credentials belong to.
        caller_roles: The SRA roles the caller itself plays, including ``application``.
        management_account_id: The organization's management account, or "".
        audit_account_id: The designated security tooling account, or "".
        log_archive_account_id: The designated log archive account, or "".
        member_account_ids: Every active account in the organization, in the order AWS listed them.
        management_unreachable: Why no role can be assumed in the management account, or "" when
            one can. Non-empty only when the customer has said there is no role there. The
            evidence-gated half still runs; the other half becomes a pass that makes no call and
            reports its checks unassessed with this reason. Ignored when the caller is the
            management account, since its pass assumes nothing.

    Returns:
        A ``(targets, dropped_accounts)`` pair. The caller is always the first target and is never
        dropped: it is the one account whose evidence needs no role deployed anywhere, so a run
        that can do nothing else can still do that.
    """
    roles_by_account: Dict[str, Set[str]] = {caller_id: set(caller_roles)}
    labels: Dict[str, str] = {caller_id: _LABEL_CALLER}

    def _claim(account_id: str, role: str, label: str) -> None:
        """Record that one account plays one SRA role in this run.

        Args:
            account_id: The account, or "" to claim nothing.
            role: The account_type it plays.
            label: What to call it, used only if this is the first mention of the account.
        """
        if not account_id:
            return
        if account_id not in roles_by_account:
            # Every account is an application account from the point of view of the checks that
            # read the account they run in, so a designated account is claimed for its own role
            # and for that one. Missing it would grade the audit account's SRA role and leave its
            # Config recorder unassessed.
            roles_by_account[account_id] = {ACCOUNT_TYPE_APPLICATION}
            labels[account_id] = label
        roles_by_account[account_id].add(role)

    # Designated accounts before members, because insertion order is what the cap drops from the
    # end of: losing a member account costs its own local checks, and losing the audit account
    # would cost every audit-typed check in the organization.
    _claim(management_account_id, ACCOUNT_TYPE_MANAGEMENT, _LABEL_MANAGEMENT)
    _claim(audit_account_id, ACCOUNT_TYPE_AUDIT, _LABEL_AUDIT)
    _claim(log_archive_account_id, ACCOUNT_TYPE_LOG_ARCHIVE, _LABEL_LOG_ARCHIVE)
    for member in member_account_ids:
        _claim(member, ACCOUNT_TYPE_APPLICATION, _LABEL_MEMBER)

    planned = list(roles_by_account)
    cap = resolve_max_accounts_per_run()
    dropped = planned[cap:]
    if dropped:
        logger.warning(
            "The organization has %d accounts to assess; assessing the first %d and reporting "
            "the rest as unassessed",
            len(planned),
            cap,
        )

    targets: List[AccountTarget] = []
    for account_id in planned[:cap]:
        roles = frozenset(roles_by_account[account_id])
        label = labels[account_id]
        if account_id == caller_id:
            targets.append(
                AccountTarget(
                    account_id=account_id, roles=roles, route="", label=label, is_caller=True
                )
            )
            continue
        if ACCOUNT_TYPE_MANAGEMENT in roles:
            # Split in two, and only for an account we are not already in. The evidence-gated pass
            # keeps the ambient credentials for the reason ``EVIDENCE_GATED_SERVICES`` gives: these
            # APIs answer for a registered delegated administrator as well as for the management
            # account, so both of the credential sets an assessment is meant to be started from can
            # read the organization without assuming anything.
            #
            # Not because resolving this account id proved it. That took a DescribeOrganization,
            # which any member can make, and ListRoots / ListOrganizationalUnitsForParent /
            # ListAccounts are gated to the management account or a registered delegated
            # administrator. So a caller that is neither gets AccessDenied on every organization
            # read, ``OuTree.require()`` raises Unassessable, and the seven checks in
            # ``_organizations`` become SKIPs.
            #
            # Left that way deliberately. Routing this pass to the management account instead is not
            # a free win -- it needs ``SraAgentCustomerRole`` deployed there and assumable from
            # here, which is the deployment the ambient route exists to avoid depending on -- and
            # such a caller cannot call ListAccounts either, so ``resolve_scope`` already reported
            # the lost fan-out and the run already says it could not see the organization. Turning
            # those SKIPs into verdicts means trying ambient and falling back to the assumed role on
            # AccessDenied, which is a retry across a whole pass and belongs in the runner rather
            # than in a plan built before any evidence is read.
            targets.append(
                AccountTarget(
                    account_id=account_id,
                    roles=roles,
                    route="",
                    label=label,
                    services=EVIDENCE_GATED_SERVICES,
                    checks=EVIDENCE_GATED_CHECKS,
                )
            )
            # The other half reads the management account's own configuration, which needs a
            # principal inside it. When the customer has said there is none, it routes nowhere and
            # runs nothing, and its checks are reported with the reason rather than tried and
            # refused one AssumeRole at a time.
            targets.append(
                AccountTarget(
                    account_id=account_id,
                    roles=roles,
                    route="" if management_unreachable else account_id,
                    label=label,
                    excluded_services=EVIDENCE_GATED_SERVICES,
                    excluded_checks=EVIDENCE_GATED_CHECKS,
                    unreachable=management_unreachable,
                )
            )
            continue
        targets.append(
            AccountTarget(account_id=account_id, roles=roles, route=account_id, label=label)
        )
    return tuple(targets), dropped
