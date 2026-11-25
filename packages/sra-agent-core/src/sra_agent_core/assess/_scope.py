# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which accounts do we assess, in which regions, and which checks may each of them answer.

NOT exposed as @tool functions. Resolved once per assessment and handed to every predicate,
because all three answers are facts about the run rather than about any one check.

The reason this module exists is the failure it prevents. Every registry row carries an
``account_type``: ``application``, ``audit``, ``management`` or ``log-archive``, naming the
SRA role the check is written to run from. Evaluating a management-account check from a member
account does not return "not configured"; it returns AccessDenied, which the check logic reads
as an absent resource and reports as a real gap. That is a false FAIL against an environment
that may be perfectly configured, and it is indistinguishable from a true one in the output.

The original rule was: evaluate a check only from the account whose role it names, and SKIP it
everywhere else. Honest, and it capped a whole organization's coverage at whatever one credential
set happened to reach, with the rest reported as unassessed however well configured the
organization was. So the rule is now one step longer: **go to the account whose role the check
names, and SKIP only when we cannot get there.** A run plans one pass per account, reaches the
others by assuming
``SraAgentCustomerRole`` (see ``helpers.credentials``), and a role that is not deployed produces
the same SKIP the wrong-account gate used to. A false FAIL is still what must never happen.

Where each role's account comes from:

* ``management`` -- ``describe_organization``'s master_account_id, which is authoritative and
  needs no interview answer.
* ``audit`` -- ``organization.security_tooling_account_id`` from context.json. AWS has no API
  for "which account did this customer designate as its audit account", so this is a recorded
  interview answer, and its absence is a SKIP rather than a guess.
* ``log-archive`` -- ``organization.log_archive_account_id``, same reasoning.
* ``application`` -- every account in the organization, one pass each. An application check reads
  a local fact -- this account's Config recorder, this account's GuardDuty detector and no API
  answers it about another account, so a member account's application checks are gradeable only
  from inside that member account.

What this module keeps is the resolution and the gate: the AWS and context.json lookups that turn a
region and a working directory into ids, and the rule that decides what one pass may answer for.
Which passes a run makes out of those ids is ``_plan``, which needs no credentials and so can be
read and tested without any.

Either way, **a verdict is attributed to the account whose role the check names**, not to whichever
credentials read it. That is what keeps one organization-wide gap from being recorded once under the
management account and again under whichever delegated administrator happened to run.
"""

import copy
import logging
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Tuple

from sra_agent_core.assess._buckets import LogArchiveBuckets
from sra_agent_core.assess._plan import (
    ACCOUNT_TYPE_APPLICATION,
    ACCOUNT_TYPE_AUDIT,
    ACCOUNT_TYPE_LOG_ARCHIVE,
    ACCOUNT_TYPE_MANAGEMENT,
    AccountTarget,
    plan_targets,
)
from sra_agent_core.assess._sources import GRADED_IN_EACH_ACCOUNT, is_org_level, select_source
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.checks import CheckDefinition
from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    ErrorResponse,
    is_account_id,
    resolve_region,
    sanitized_call_message,
    validation_error,
)
from sra_agent_core.helpers.role_deployment import (
    MANAGEMENT_ROLE_ENV,
    MANAGEMENT_ROLE_NONE,
    management_role_declared_absent,
)
from sra_agent_core.helpers.untrusted import for_log, quote_untrusted
from sra_agent_core.tools._context_io import (
    AUDIT_ACCOUNT,
    AUDIT_ACCOUNT_SOURCE_KEY,
    CONTEXT_ORG_SECTION,
    DESIGNATED_ACCOUNTS,
    DESIGNATION_ABSENT,
    DESIGNATION_DECLINED,
    DESIGNATION_NOT_RECORDED,
    DESIGNATION_RECORDED,
    LOG_ARCHIVE_ACCOUNT,
    MAX_APPROVED_REGIONS,
    SOURCE_CUSTOMER,
    SOURCE_PROPOSED,
    DesignatedAccount,
    designation_outcome,
    get_sra_dir,
    normalise_regions,
    read_context_json,
)
from sra_agent_core.tools._designated_accounts import PROPOSAL_SERVICES
from sra_agent_core.tools.findings._identity import (
    account_names,
    caller_account_id,
    resolve_account_name,
)
from sra_agent_core.tools.organizations import (
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    describe_organization,
    list_organization_accounts,
)

logger = logging.getLogger(__name__)

# Where in context.json each designated account id is recorded. Kept as tuples rather than the
# dotted "organization.security_tooling_account_id" string so the traversal is a loop over
# keys and not a split; the dotted forms in _context_io.REQUIRED_INTERVIEW_FIELDS are the
# same paths written for a human to read.
_CONTEXT_ORG_SECTION = CONTEXT_ORG_SECTION
_AUDIT_ACCOUNT_KEY = AUDIT_ACCOUNT.id_key
_LOG_ARCHIVE_ACCOUNT_KEY = LOG_ARCHIVE_ACCOUNT.id_key

_CONTEXT_INTERVIEW_SECTION = "interview_answers"
_APPROVED_REGIONS_KEY = "approved_regions"

# The SKIP reasons for a check that needed a designated account the customer said does not exist,
# or would not name. One sentence per account and outcome, whichever check it is and whether it
# needed the account to compare against or to run from, so the gap analysis can report the checks
# it covers as one group (see ``agents.gap_analysis``). The absent ones point at the finding that
# reports the missing account, which is what to act on instead of re-running the interview.
_ABSENT_REASON = (
    "the organization has no {role} account: the customer recorded that none exists, so this "
    "check, which compares against or runs from that account, was not evaluated. {check_id} "
    "reports the missing account as a finding"
)
_DECLINED_REASON = (
    "the customer chose not to identify the {role} account, so this check, which compares "
    "against or runs from that account, was not evaluated"
)
_UNNAMED_REASONS: Dict[Tuple[DesignatedAccount, str], str] = {
    (account, outcome): template.format(role=account.role, check_id=account.placement_check_id)
    for account in DESIGNATED_ACCOUNTS
    for outcome, template in (
        (DESIGNATION_ABSENT, _ABSENT_REASON),
        (DESIGNATION_DECLINED, _DECLINED_REASON),
    )
}
AUDIT_ACCOUNT_ABSENT_REASON = _UNNAMED_REASONS[(AUDIT_ACCOUNT, DESIGNATION_ABSENT)]
AUDIT_ACCOUNT_DECLINED_REASON = _UNNAMED_REASONS[(AUDIT_ACCOUNT, DESIGNATION_DECLINED)]
LOG_ARCHIVE_ACCOUNT_ABSENT_REASON = _UNNAMED_REASONS[(LOG_ARCHIVE_ACCOUNT, DESIGNATION_ABSENT)]
LOG_ARCHIVE_ACCOUNT_DECLINED_REASON = _UNNAMED_REASONS[(LOG_ARCHIVE_ACCOUNT, DESIGNATION_DECLINED)]
DESIGNATED_ACCOUNT_REASONS: Tuple[str, ...] = tuple(_UNNAMED_REASONS.values())


def unnamed_account_reason(account: DesignatedAccount, outcome: str) -> str:
    """The shared SKIP reason for a designated account with this outcome, or "".

    Args:
        account: The designated account.
        outcome: A ``DESIGNATION_*`` value.

    Returns:
        The absent or declined sentence, or "" for an outcome that has none (recorded, not
        recorded), whose callers keep the message they already give.
    """
    return _UNNAMED_REASONS.get((account, outcome), "")


class AssessmentScope:
    """Everything an assessment needs to know about where it is running.

    Every field is resolved by ``resolve_scope`` before the object exists, and nothing here
    mutates: it is built once per run and only read after that. A plain class rather than a
    dataclass because what it mostly carries is the ``gate`` rule and the derived role
    predicates, and none of the generated methods are wanted, two scopes are never compared,
    and a scope is never printed.

    One scope per run, and one *view* of it per account: ``targets`` is the plan and
    ``for_target`` returns the same scope seen from one pass of it, which is what a predicate
    receives. So ``caller_id`` is always the ambient credentials' account, while
    ``assessed_account`` is the account the verdict being computed right now is about, and those
    two are equal only for the caller's own pass.

    Two region lists, for the same reason. ``regions`` is what this run reads and records, which
    ``resolve_scope`` makes one Region, and ``approved_regions`` is every Region context.json
    approves, which the other runs cover. The organization-wide checks belong to one of those runs,
    the home Region's (``assesses_global``), and the searches they make for an organization-wide
    resource go across ``approved_regions``, because the resource can live in any of them.
    """

    def __init__(
        self,
        caller_id: str,
        caller_name: str,
        regions: List[str],
        management_account_id: str = "",
        audit_account_id: str = "",
        log_archive_account_id: str = "",
        management_unresolved: str = "",
        audit_account_unconfirmed: str = "",
        dropped_regions: Optional[List[str]] = None,
        member_account_ids: Optional[List[str]] = None,
        members_unresolved: str = "",
        management_role_absent: bool = False,
        audit_account_outcome: str = "",
        log_archive_account_outcome: str = "",
        approved_regions: Optional[List[str]] = None,
    ) -> None:
        """Build a scope. Callers should use ``resolve_scope`` rather than this directly.

        Args:
            caller_id: The account the current credentials belong to.
            caller_name: Its display name from the organization, falling back to the id.
            regions: The regions to assess, in order. One, from ``resolve_scope``.
            management_account_id: The organization's management account, when resolvable.
            audit_account_id: The designated security tooling account from context.json.
            log_archive_account_id: The designated log archive account from context.json.
            management_unresolved: Why the management account could not be determined, when
                it could not. Carried so a SKIP can report the AWS error rather than
                pretending the caller merely is not the management account.
            audit_account_unconfirmed: Why the recorded audit account cannot be compared against,
                when it cannot, today, that it is this package's own unconfirmed proposal.
                Carried rather than resolved by blanking the id, because the id is still what the
                run routes and gates on: blanking it would turn every audit-typed check into a SKIP,
                where what is actually unusable is the *comparison* the four delegation checks make.
            dropped_regions: Regions past MAX_APPROVED_REGIONS, reported and not assessed.
            member_account_ids: Every active account in the organization, which is what the
                application-typed checks fan out over. Empty for a standalone account, and for
                one that cannot list its organization, in which case the run assesses the caller
                and whichever designated accounts it knows of.
            members_unresolved: Why the organization's accounts could not be listed, when they
                could not. Those two empty cases are the same plan and not the same run: a
                standalone account has nothing to fan out over, while a failed listing means the
                fan-out was lost, so this is what tells them apart in the report.
            management_role_absent: Whether the customer has said the management account has no
                assessment role (``SRA_AGENT_MANAGEMENT_ROLE=none``). Changes the plan only when
                the caller is not the management account.
            audit_account_outcome: ``DESIGNATION_ABSENT`` or ``DESIGNATION_DECLINED`` when that is
                what context.json says instead of an audit account id, otherwise "" and the id
                decides. Only read when there is no id.
            log_archive_account_outcome: The same, for the log archive account.
            approved_regions: Every Region the customer approves for assessment, home Region first,
                capped at MAX_APPROVED_REGIONS. Defaults to ``regions``, which is what a run with no
                approved Regions recorded assesses.
        """
        self.caller_id = caller_id
        self.caller_name = caller_name
        self.regions = regions
        self.approved_regions = list(approved_regions) if approved_regions else list(regions)
        self.management_account_id = management_account_id
        self.audit_account_id = audit_account_id
        self.log_archive_account_id = log_archive_account_id
        self.management_unresolved = management_unresolved
        self.audit_account_unconfirmed = audit_account_unconfirmed
        self.dropped_regions = dropped_regions or []
        self.member_account_ids = member_account_ids or []
        self.members_unresolved = members_unresolved
        self.management_role_absent = management_role_absent
        self.audit_account_outcome = audit_account_outcome
        self.log_archive_account_outcome = log_archive_account_outcome
        self.targets, self.dropped_accounts = plan_targets(
            caller_id=caller_id,
            caller_roles=self._caller_roles(),
            management_account_id=management_account_id,
            audit_account_id=audit_account_id,
            log_archive_account_id=log_archive_account_id,
            member_account_ids=self.member_account_ids,
            management_unreachable=self._management_unreachable(),
        )
        # Which account_types some pass in this plan claims. Read only by ``covers``, to tell "this
        # check belongs to another account in this run" from "this check belongs to nobody we can
        # reach", which are the same absence and want opposite treatment.
        self.covered_types: FrozenSet[str] = frozenset(
            role for target in self.targets for role in target.roles
        )
        # The pass this view is of. The caller's, until ``for_target`` says otherwise, so an
        # AssessmentScope that nobody routed behaves exactly as it did before there were passes.
        self._target = self.targets[0]
        # The log archive account's own bucket list, read once per run by the runner and attached
        # with ``with_log_archive_buckets``. None until then, which the two bucket-ownership checks
        # read as "not looked up" and answer from the bucket name instead; see ``assess._buckets``.
        self.log_archive_buckets: Optional[LogArchiveBuckets] = None

    @property
    def home_region(self) -> str:
        """The Region the organization-wide checks are assessed in.

        Returns:
            The first approved Region, the convention upstream uses for "the Region the
            organization's global resources live in". The first assessed Region when
            nothing is approved, and "" for a scope with no Region at all.
        """
        if self.approved_regions:
            return self.approved_regions[0]
        return self.regions[0] if self.regions else ""

    @property
    def assesses_global(self) -> bool:
        """Whether this run assesses the checks whose finding is recorded against ``global``.

        Only the home Region's run does. An organization-wide check has one finding identity,
        (check, account, ``global``), so every run that graded it would record or resolve the same
        finding from its own Region's reading, and every run that skipped it would declare
        ``global`` with nothing to say about it, resolving it. One run owns it, and the others
        neither grade it nor declare its scope.

        Returns:
            True when the home Region is among the Regions this run assesses.
        """
        return bool(self.home_region) and self.home_region in self.regions

    def home_region_gate(self) -> str:
        """Say why this run makes no organization-wide read, or "" when it does.

        For a gatherer whose organization-wide reads only global checks consume. In any run but the
        home Region's no such check is graded, so the reads would be spent for nothing, and the
        aggregator searches among them cover every approved Region, which is a call per Region in
        every run rather than once.

        Returns:
            "" in the home Region's run, otherwise the reason, for a ``not_looked_up`` that no
            predicate reads.
        """
        if self.assesses_global:
            return ""
        return (
            f"the organization-wide checks are assessed in the run for the home Region, "
            f"{self.home_region}, and this run assesses {', '.join(self.regions)}"
        )

    @property
    def remaining_regions(self) -> List[str]:
        """The approved Regions after this run's, which the runs that follow it cover.

        After, not every other: a run cannot know which Regions earlier runs covered, and a list of
        every other Region names them again, so a caller that follows each run's list would go back
        to Regions already done. A list of the later ones shrinks with each run. The home Region's
        run, the first approved, names every other approved Region, and the last one's names none,
        so following each run's list makes one run per approved Region.

        Returns:
            Those Regions, in approved order. Empty for the last approved Region's run, and when
            nothing else is approved. A scope whose Regions are none of the approved ones, which
            ``resolve_scope`` does not build, gets every approved Region it does not assess.
        """
        covered = [i for i, region in enumerate(self.approved_regions) if region in self.regions]
        later = self.approved_regions[covered[-1] + 1 :] if covered else self.approved_regions
        return [region for region in later if region not in self.regions]

    def _caller_roles(self) -> FrozenSet[str]:
        """Work out which SRA roles the ambient credentials' own account plays.

        Returns:
            ``application`` always, plus every designated role whose account is the caller. A role
            whose account could not be resolved is absent rather than assumed: a check about the
            management account is skipped, or routed, rather than attempted here on the strength
            of not knowing.
        """
        roles = {ACCOUNT_TYPE_APPLICATION}
        if self.management_account_id and self.caller_id == self.management_account_id:
            roles.add(ACCOUNT_TYPE_MANAGEMENT)
        if self.audit_account_id and self.caller_id == self.audit_account_id:
            roles.add(ACCOUNT_TYPE_AUDIT)
        if self.log_archive_account_id and self.caller_id == self.log_archive_account_id:
            roles.add(ACCOUNT_TYPE_LOG_ARCHIVE)
        return frozenset(roles)

    def with_log_archive_buckets(self, listing: Optional[LogArchiveBuckets]) -> "AssessmentScope":
        """Give this scope with the run's reading of the log archive account's buckets attached.

        A copy, like ``for_target``, so the scope stays unmutated after construction. Attached
        before the fan-out, so every view ``for_target`` makes from the result carries it.

        Args:
            listing: What ``assess._buckets.list_log_archive_buckets`` returned.

        Returns:
            The copy.
        """
        attached = copy.copy(self)
        attached.log_archive_buckets = listing
        return attached

    def _management_unreachable(self) -> str:
        """Say why no role will be assumed in the management account, or "" when one will be.

        Returns:
            The SKIP reason for the checks that read the management account's own configuration,
            when the customer has said it has no role. It names the setting, so a customer who made
            it can see the run honoured it, and one who did not can see what to undo. Whether it
            applies is the plan's to decide: a run from the management account, or with no
            organization, has no pass for it to apply to.
        """
        if not self.management_role_absent:
            return ""
        return (
            f"{MANAGEMENT_ROLE_ENV} is set to {MANAGEMENT_ROLE_NONE!r}, so no role is assumed in "
            f"the organization management account ({self.management_account_id}) and this check, "
            f"which reads that account's own configuration, was not evaluated; to assess it, "
            f"deploy SraAgentCustomerRole there and unset {MANAGEMENT_ROLE_ENV}, or run the "
            f"assessment from the management account"
        )

    def for_target(self, target: AccountTarget) -> "AssessmentScope":
        """Give this scope as one account's pass sees it.

        A shallow copy rather than a rebuilt scope, and deliberately: every field but the target is
        a fact about the run, so re-passing them through the constructor would be a list that has
        to be kept in step with it, and the field a future edit forgets to copy is the field a
        predicate then reads from the wrong pass. Nothing in a scope is mutated after construction,
        so sharing the referenced lists between views is safe.

        Args:
            target: One of ``self.targets``.

        Returns:
            A view of this scope whose ``assessed_account``, ``roles`` and ``gate`` answer for that
            target. The original is untouched, so views do not affect each other.
        """
        routed = copy.copy(self)
        routed._target = target
        return routed

    @property
    def assessed_account(self) -> str:
        """The account the verdicts being computed right now are about.

        Returns:
            The target's account id. This, not ``caller_id``, is what a finding is attributed to:
            they are equal for the caller's own pass and differ for every other, and using the
            caller's id throughout is what made a run from the audit account record the management
            account's organization-wide gaps as the audit account's own.
        """
        return self._target.account_id

    @property
    def roles(self) -> FrozenSet[str]:
        """The SRA roles the account being assessed plays.

        Returns:
            The target's roles. For the caller's pass these are derived from its identity, so the
            gate below asks the same question it always did; for any other pass they are what the
            plan claimed that account for.
        """
        return self._target.roles

    def covers(self, account_type: str) -> bool:
        """Whether a check of this account_type is this pass's business.

        The question ``gate`` cannot answer, because the two absences look identical to it. A
        management-typed check is not this member account's business, and its finding identity --
        (check, account, region) -- is not one that can meaningfully exist for a member account, so
        there is nothing to report and nothing to exempt. But a management-typed check that *no*
        pass in this run claims is a gap in the run itself, and saying so is the whole point of the
        gate's message.

        So: a pass evaluates the roles it plays, and the caller's pass additionally reports on
        whatever nobody plays. That second clause is what keeps a single-account run identical to
        what it always produced, and what keeps an account_type the registry grows from vanishing
        silently.

        Args:
            account_type: The registry row's account_type.

        Returns:
            True when this pass should produce a verdict or a SKIP for the check, False when
            another pass in this run owns it.
        """
        if account_type in self.roles:
            return True
        return self._target.is_caller and account_type not in self.covered_types

    def covers_check(self, check: CheckDefinition) -> bool:
        """Whether this pass should grade one check, by role and by what its evidence costs.

        ``covers`` asks whose business the check is. This adds the second question: whether reaching
        its evidence needs credentials in this account at all. A check whose evidence is readable
        from an organization-level source is graded once, from the account holding that source, and
        grading it again in every member account would spend one credential set and one evidence
        pass per account to re-derive an answer already in hand, the O(N)-against-O(1) difference
        that decides whether the account cap bounds what a run can see or only what it assumes
        a role in.

        Excluding it here is safe only because ``select_source`` will not return an
        organization-level source until one is routed end to end, and routed includes a pass that
        attributes the administrator's answer to each member account. So the exclusion cannot
        precede the thing that replaces it: while ``UNROUTED_EVIDENCE_SOURCES`` lists a source, the
        per-account path stays selected and this returns exactly what ``covers`` does.

        A third question comes first: which half of a split account the check belongs to. The
        management account gets two passes when the run is not in it, and each check is graded by
        exactly one of them (``AccountTarget.claims``).

        And before that, which run: a check recorded against ``global`` is graded only in the home
        Region's run (``assesses_global``). Every pass of any other run leaves it out, so it gets
        neither a verdict nor a SKIP there, and nothing declares its scope.

        Args:
            check: A registry check, carrying its declared ``evidence_sources``.

        Returns:
            True when this pass should produce a verdict or a SKIP for the check.
        """
        if not check.is_regional and not self.assesses_global:
            return False
        if not self._target.claims(check.service, check.check_id):
            return False
        if not self.covers(check.account_type):
            return False
        if not self._is_member_only_pass:
            # A designated account's pass is where an organization-level read happens, and the
            # caller's pass is the one that reports on roles nobody plays. Neither is the
            # fan-out-per-account cost this is here to avoid.
            return True
        # Graded from this account's own evidence wherever a pass runs, because the organization-
        # level answer is inconclusive for exactly the accounts the administrator does not manage.
        # The administrator's pass still answers the members it manages, and the runner keeps one of
        # the two rows; see ``_runner._one_row_per_account``.
        if check.check_id in GRADED_IN_EACH_ACCOUNT:
            return True
        return not is_org_level(select_source(check))

    def account_grades(self, account_id: str, check: CheckDefinition) -> bool:
        """Whether any pass over one account grades a check.

        ``covers_check`` answers for one pass. An account with two passes, the management account
        when the run is not in it, grades a check if either does, and asking only one of them would
        read every check in the other half as nobody's.

        Args:
            account_id: The account to ask about.
            check: A registry check.

        Returns:
            True when some pass over the account would produce a verdict or a SKIP for the check.
            False for an account no pass runs in.
        """
        return any(
            self.for_target(target).covers_check(check)
            for target in self.targets
            if target.account_id == account_id
        )

    @property
    def reads_assessed_account(self) -> bool:
        """Whether this pass's calls are signed as the account its verdicts are about.

        Returns:
            False only for the management account's evidence-gated pass, which reads with the
            caller's credentials on that account's behalf. A gatherer running there must not read
            anything account-local: it would be reading the caller's account and filing the answer
            under the management account.
        """
        return self._target.is_caller or self._target.route == self._target.account_id

    @property
    def _is_member_only_pass(self) -> bool:
        """Whether this pass exists solely to read one member account's own local state.

        Returns:
            True for a pass over an account the organization designates for nothing, reached by
            assuming a role in it. These are the passes whose number grows with the organization,
            and so the only ones whose cost an evidence source can decide anything about.
        """
        return not self._target.is_caller and self.roles == frozenset({ACCOUNT_TYPE_APPLICATION})

    @property
    def is_management_account(self) -> bool:
        """Whether the account being assessed is the organization's management account.

        Returns:
            True when this pass plays the management role. False when the management account could
            not be resolved: a check about it is skipped rather than attempted on an unverified
            assumption.
        """
        return ACCOUNT_TYPE_MANAGEMENT in self.roles

    @property
    def is_audit_account(self) -> bool:
        """Whether the account being assessed is the designated security tooling (audit) account.

        Returns:
            True when this pass plays the audit role, which requires context.json to have recorded
            an audit account at all.
        """
        return ACCOUNT_TYPE_AUDIT in self.roles

    @property
    def is_log_archive_account(self) -> bool:
        """Whether the account being assessed is the designated log archive account.

        Returns:
            True when this pass plays the log archive role.
        """
        return ACCOUNT_TYPE_LOG_ARCHIVE in self.roles

    def require_audit_account(self, purpose: str) -> str:
        """Read the designated security tooling account, or say why there is none.

        Called by a predicate that *compares* something against the audit account, which is a
        different situation from the ``audit`` gate: the gate asks "may this check run from
        here", while this asks "is there an account to compare against at all". A management-
        account check comparing a delegated administrator to the audit account passes the gate
        and still has nothing to compare when the interview never recorded one.

        Args:
            purpose: What the account was needed for, as a clause completing "so there is
                <purpose>", i.e. "nothing to compare Config's delegated administrator
                against". The SKIP is only actionable if it says what the missing value was
                for, and the caller is the only one that knows.

        Returns:
            The audit account id.

        Raises:
            Unassessable: When context.json records no security tooling account, or records one
                nobody confirmed. Named as a SKIP rather than a FAIL in both cases because "we do
                not know which account was designated" is ignorance, and failing the check would
                report a correctly delegated organization as a gap. An account the customer said
                does not exist, or would not name, raises the shared reason for that outcome
                instead, with no ``purpose``: SRA-ORGANIZATIONS-08 reports a missing account.
        """
        unnamed = self._unnamed_reason(AUDIT_ACCOUNT)
        if unnamed:
            raise Unassessable(unnamed)
        if not self.audit_account_id:
            raise Unassessable(
                f"no security tooling (audit) account is recorded in .sra/context.json, so "
                f"there is {purpose}; run save_sra_context with "
                f"organization.{_AUDIT_ACCOUNT_KEY} first"
            )
        if self.audit_account_unconfirmed:
            # The one refusal that is about the *quality* of a recorded value rather than its
            # absence, and the only guard between a derived designation and four checks that would
            # pass by construction. Every caller of this method is one of those four, which is why
            # it lives here: a check added later that compares against the audit account inherits
            # the guard by asking for the account the same way its siblings do.
            raise Unassessable(f"{self.audit_account_unconfirmed}, so there is {purpose}")
        return self.audit_account_id

    def require_log_archive_account(self, purpose: str) -> str:
        """Read the designated log archive account, or say why there is none.

        Args:
            purpose: What the account was needed for, as a clause completing "so there is
                <purpose>".

        Returns:
            The log archive account id.

        Raises:
            Unassessable: When context.json records no log archive account, for the reason
                ``require_audit_account`` gives, including the shared reasons for an account the
                customer said does not exist or would not name.
        """
        unnamed = self._unnamed_reason(LOG_ARCHIVE_ACCOUNT)
        if unnamed:
            raise Unassessable(unnamed)
        if not self.log_archive_account_id:
            raise Unassessable(
                f"no log archive account is recorded in .sra/context.json, so there is "
                f"{purpose}; run save_sra_context with organization.{_LOG_ARCHIVE_ACCOUNT_KEY} "
                f"first"
            )
        return self.log_archive_account_id

    def account_absent(self, account: DesignatedAccount) -> bool:
        """Whether the customer recorded that the organization has no such account.

        Args:
            account: The designated account.

        Returns:
            True only with no recorded id and the ABSENT outcome.
        """
        account_id, outcome = self._designation(account)
        return not account_id and outcome == DESIGNATION_ABSENT

    @property
    def audit_account_absent(self) -> bool:
        """Whether the customer recorded that the organization has no security tooling account."""
        return self.account_absent(AUDIT_ACCOUNT)

    @property
    def log_archive_account_absent(self) -> bool:
        """Whether the customer recorded that the organization has no log archive account."""
        return self.account_absent(LOG_ARCHIVE_ACCOUNT)

    def _designation(self, account: DesignatedAccount) -> Tuple[str, str]:
        """This scope's recorded id and outcome for one designated account.

        Args:
            account: The designated account.

        Returns:
            ``(account id or "", outcome or "")``.

        Raises:
            ValueError: For an account this scope has no fields for.
        """
        if account is AUDIT_ACCOUNT:
            return self.audit_account_id, self.audit_account_outcome
        if account is LOG_ARCHIVE_ACCOUNT:
            return self.log_archive_account_id, self.log_archive_account_outcome
        raise ValueError(
            f"the assessment scope holds no id or outcome for the {account.role} account"
        )

    def _unnamed_reason(self, account: DesignatedAccount) -> str:
        """Say why a designated account is missing when the customer said why, or "".

        Args:
            account: The designated account.

        Returns:
            The shared SKIP reason for an absent or declined account, or "" when there is an id or
            nothing was said, which keeps the not-recorded message each caller already gives.
        """
        account_id, outcome = self._designation(account)
        if account_id:
            return ""
        return unnamed_account_reason(account, outcome)

    def remediation_context(self) -> Dict[str, str]:
        """The placeholder values every finding in this run can supply.

        Only facts true of the whole run: which account plays which designated SRA role, and where
        its home region is. Everything a predicate observed, the recorder name, the trail name,
        and every ``{*admin_id}`` naming the administrator currently registered, is supplied by
        that predicate, because those are observations rather than designations.

        Only the canonical spelling of each fact is set. The registry spells several of them more
        than one way; ``_remediation._SYNONYMS`` owns that mapping, so the alternate spellings are
        enumerated once for every caller rather than once per service module.

        Returns:
            A map of registry placeholder name to value, omitting anything unresolved so the
            placeholder is left literal rather than substituted with an empty string.
        """
        # The account being assessed, not the one the credentials belong to: a remediation telling
        # a customer to enable something names the account they have to enable it in, which for a
        # member account's Config recorder is that member account and not whoever ran the tool.
        context: Dict[str, str] = {"self.account_id": self.assessed_account}
        if self.audit_account_id:
            context["audit_account_id"] = self.audit_account_id
        if self.log_archive_account_id:
            context["log_archive_account_id"] = self.log_archive_account_id
        if self.home_region:
            # The first approved Region, whichever Region this run assesses: a remediation naming
            # the home Region names the same one from every run.
            context["home_region"] = self.home_region
        return context

    def gate(self, account_type: str) -> str:
        """Decide whether a check of this account_type may be evaluated in this pass.

        Asked after ``covers``, which has already established that the check is this pass's
        business. What is left for the gate is the case where it is this pass's business precisely
        because nobody else could take it: the caller's pass reporting a role no account in this run
        plays. Every reason below is therefore about a role this run could not reach, which is what
        makes them actionable -- they name the account the check is about, or the interview field
        that would have said which account that is.

        They say which account a check is *about*, never that it must be run *from* there. A run
        reaches a designated account by assuming ``SraAgentCustomerRole`` in it, and the
        management account's organization reads answer a delegated administrator too, so "run
        from the management account" would be advice the customer does not need to take.

        Args:
            account_type: The registry row's account_type.

        Returns:
            "" when the check may be evaluated, otherwise the SKIP reason. The reason always
            names the account the check needs, because "skipped: wrong account" tells a customer
            nothing they can act on.
        """
        if account_type == ACCOUNT_TYPE_APPLICATION:
            return ""

        # Asked before the per-role branches so a routed pass never reads a message about
        # credentials: this pass plays the role the check names, whether because the caller is that
        # account or because the plan reached it.
        if account_type in self.roles:
            return ""

        # Each branch below is reached only when this pass does not play the role, the check having
        # been claimed by the caller's pass precisely because no pass in the run does. So there is
        # no "but we are that account" case left to test for: the roles check above is that test.
        if account_type == ACCOUNT_TYPE_MANAGEMENT:
            if self.management_unresolved:
                return (
                    f"this check is about the organization management account, and which "
                    f"account that is could not be determined: {self.management_unresolved}"
                )
            return (
                f"this check is about the organization management account "
                f"({self.management_account_id}), which this run has no pass over; these "
                f"credentials are for {self.caller_id}"
            )

        if account_type == ACCOUNT_TYPE_AUDIT:
            unnamed = self._unnamed_reason(AUDIT_ACCOUNT)
            if unnamed:
                return unnamed
            if not self.audit_account_id:
                return (
                    f"this check is about the security tooling (audit) account, and no "
                    f"security tooling account is recorded in .sra/context.json; run "
                    f"save_sra_context with organization.{_AUDIT_ACCOUNT_KEY} first"
                )
            return (
                f"this check is about the security tooling (audit) account "
                f"({self.audit_account_id}), which this run has no pass over; these "
                f"credentials are for {self.caller_id}"
            )

        if account_type == ACCOUNT_TYPE_LOG_ARCHIVE:
            unnamed = self._unnamed_reason(LOG_ARCHIVE_ACCOUNT)
            if unnamed:
                return unnamed
            if not self.log_archive_account_id:
                return (
                    f"this check is about the log archive account, and no log archive "
                    f"account is recorded in .sra/context.json; run save_sra_context with "
                    f"organization.{_LOG_ARCHIVE_ACCOUNT_KEY} first"
                )
            return (
                f"this check is about the log archive account "
                f"({self.log_archive_account_id}), which this run has no pass over; these "
                f"credentials are for {self.caller_id}"
            )

        # An account_type the registry has grown that this module does not know. Skipped
        # rather than evaluated: the alternative is running a check from an account it was
        # never written for, which is the exact false FAIL this gate exists to prevent.
        logger.warning(
            "Unknown account_type %r; skipping rather than assuming it runs from anywhere",
            account_type,
        )
        return (
            f"account_type {account_type!r} is not one this assessment knows how to gate, so "
            f"the check was not evaluated"
        )


def _read_context(working_directory: str) -> Mapping[str, Any]:
    """Read context.json once for everything this module takes from it.

    Best-effort: a missing, unreadable or malformed context.json yields an empty document, which
    turns the checks that need a designated account into SKIPs naming the missing field and falls
    the region list back to the region argument. Failing the whole assessment would be worse,
    the application-account checks need none of this and would be lost with it.

    One read rather than one per field: two reads of the same file in one run can disagree if the
    interview writes between them, and a scope half from each is a scope describing no environment
    that ever existed.

    Args:
        working_directory: Validated base directory holding the .sra folder.

    Returns:
        The document, or an empty mapping when there is nothing usable to read.
    """
    document, error = read_context_json(get_sra_dir(working_directory))
    if error:
        logger.info(
            "Cannot read context.json (%s); checks that need the audit or log archive "
            "account will be reported as unassessed",
            for_log(error.get("message", "")),
        )
        return {}
    return document or {}


@dataclass(frozen=True)
class _Designated:
    """The accounts context.json designates, and what is known about how one of them got there."""

    audit_account_id: str = ""
    log_archive_account_id: str = ""
    # Non-empty when the audit account is this package's own proposal, unconfirmed. Carried as the
    # sentence a SKIP should use rather than as a flag, the same way ``management_unresolved`` is:
    # what a reader needs is not "this is unusable" but what to do about it.
    audit_unconfirmed: str = ""
    # Which of the DESIGNATION_* outcomes context.json holds for each account.
    audit_outcome: str = DESIGNATION_NOT_RECORDED
    log_archive_outcome: str = DESIGNATION_NOT_RECORDED


def _designated_accounts(document: Mapping[str, Any]) -> _Designated:
    """Read the audit and log archive accounts the customer designated, or what was said instead.

    Args:
        document: The context.json document, possibly empty.

    Returns:
        What was designated, which ``DESIGNATION_*`` outcome was read for each account, and whether
        the audit account was attested to. A valid id is RECORDED whatever else the file says; an
        absent key set to true beside no valid id is ABSENT; a null id with no absent key is
        DECLINED; a missing key, or a malformed id with no absent key, is NOT_RECORDED.
    """
    organization = document.get(_CONTEXT_ORG_SECTION)
    if not isinstance(organization, dict):
        return _Designated()

    def _designated(key: str) -> str:
        """Read one designated account id, discarding a value that is not an account id.

        Args:
            key: The key under the organization section.

        Returns:
            The 12-digit account id, or "" when absent or malformed.
        """
        value = str(organization.get(key, "") or "").strip()
        if value and not is_account_id(value):
            # A hand-edited or interview-mangled value. Dropped rather than used: gating on a
            # malformed id would compare it against a real caller id, never match, and skip
            # every audit check with a reason blaming the wrong account.
            logger.warning(
                "context.json %s.%s is %r, which is not a 12-digit account id; ignoring it",
                _CONTEXT_ORG_SECTION,
                key,
                value,
            )
            return ""
        return value

    def _outcome(account: DesignatedAccount) -> str:
        """Classify one designated account, through the reading every caller shares.

        Args:
            account: The designated account.

        Returns:
            One of the ``DESIGNATION_*`` values.
        """
        outcome = designation_outcome(organization, account)
        if outcome == DESIGNATION_RECORDED and organization.get(account.absent_key) is True:
            # Only a hand edit gets here, the writer refuses the pair. The id wins: a finding
            # must not be invented for an account the file also names.
            logger.warning(
                "context.json %s records both %s and %s; using the account id",
                _CONTEXT_ORG_SECTION,
                account.id_key,
                account.absent_key,
            )
        return outcome

    audit_account_id = _designated(AUDIT_ACCOUNT.id_key)
    log_archive_account_id = _designated(LOG_ARCHIVE_ACCOUNT.id_key)
    return _Designated(
        audit_account_id=audit_account_id,
        log_archive_account_id=log_archive_account_id,
        audit_unconfirmed=_unconfirmed_reason(organization, audit_account_id),
        audit_outcome=_outcome(AUDIT_ACCOUNT),
        log_archive_outcome=_outcome(LOG_ARCHIVE_ACCOUNT),
    )


def _unconfirmed_reason(organization: Mapping[str, Any], audit_account_id: str) -> str:
    """Say why a recorded audit account cannot be compared against, or "" when it can.

    Absence means the customer's. Every value written before provenance was recorded was an answer,
    and reading a project's history as unattested would skip four checks for customers who did
    nothing wrong. A value is only refused when the file explicitly says it was proposed.

    Args:
        organization: The organization section of context.json.
        audit_account_id: The audit account id already read from it, or "".

    Returns:
        The reason a SKIP should give, or "".
    """
    if not audit_account_id:
        # Nothing recorded is a different problem with a different message, and
        # ``require_audit_account`` already has that one.
        return ""
    source = str(organization.get(AUDIT_ACCOUNT_SOURCE_KEY, "") or "").strip()
    if source != SOURCE_PROPOSED:
        return ""
    return (
        f"the security tooling (audit) account recorded in .sra/context.json is a value this "
        f"package derived from the organization's delegated-administrator registrations "
        f"({', '.join(PROPOSAL_SERVICES)}), which nobody has confirmed "
        f"({AUDIT_ACCOUNT_SOURCE_KEY} is {SOURCE_PROPOSED!r}); comparing a delegated administrator "
        f"against an account read from that same registration would pass whatever the "
        f"organization looks like. Confirm the account with the customer, then save it with "
        f"{AUDIT_ACCOUNT_SOURCE_KEY} set to {SOURCE_CUSTOMER!r}"
    )


def _approved_regions(document: Mapping[str, Any]) -> List[str]:
    """Read the regions the customer said they operate in.

    Args:
        document: The context.json document, possibly empty.

    Returns:
        The recorded regions, lowercased, deduplicated, order preserved, malformed entries
        dropped. Empty when nothing usable is recorded, in which case the caller falls back to
        the single region argument.
    """
    answers = document.get(_CONTEXT_INTERVIEW_SECTION)
    if not isinstance(answers, dict):
        return []
    raw = answers.get(_APPROVED_REGIONS_KEY)
    if not isinstance(raw, list):
        return []

    regions, rejected = normalise_regions(raw)
    for entry in rejected:
        logger.warning(
            "Ignoring approved region %r from context.json: not an AWS region code", entry
        )
    return regions


def _resolve_management_account(region: str) -> Tuple[str, str]:
    """Ask the organization which account is the management account.

    Args:
        region: Region to make the organizations:DescribeOrganization call in.

    Returns:
        A ``(management_account_id, unresolved_reason)`` pair; exactly one is non-empty. The
        reason is the ``sanitized_call_message`` of the error, which names the operation and, on a
        ClientError, the AWS error code, so a standalone account reads as
        AWSOrganizationsNotInUseException rather than as an unexplained skip.
    """
    response = describe_organization(region)
    if response["status"] != "success":
        logger.info(
            "Cannot resolve the management account: %s", for_log(response.get("message", ""))
        )
        return "", sanitized_call_message(response) or "organizations:DescribeOrganization failed"

    master = str(response["data"].get("master_account_id", "") or "").strip()
    if not master:
        return "", "organizations:DescribeOrganization returned no MasterAccountId"
    return master, ""


def _resolve_member_accounts(region: str) -> Tuple[List[str], str]:
    """List the organization's active accounts, which is what the local checks fan out over.

    Best-effort, like every lookup here but the caller's own identity: a member account that cannot
    call organizations:ListAccounts still assesses itself and whichever designated accounts
    context.json named, so a failure costs the fan-out and not the run. There is no try/except
    because there is nothing to catch -- ``list_organization_accounts`` is a ``@tool``, so
    ``safe_call`` has already turned throttling, AccessDenied and AWSOrganizationsNotInUseException
    into an error ToolResponse.

    Called only once the management account has resolved, so a standalone account spends no call
    finding out it has no organization -- DescribeOrganization already said so. Which is also why
    the failure is a warning: an organization is known to exist, so not being able to enumerate it
    means the run is about to assess fewer accounts than the customer has.

    Args:
        region: Region to make the organizations:ListAccounts call in.

    Returns:
        An ``(account_ids, unresolved_reason)`` pair. The ids are the ACTIVE accounts', in the order
        AWS listed them; SUSPENDED and PENDING_CLOSURE accounts are left out, since assessing an
        account that is being closed spends a pass to record gaps in something on its way out of the
        organization, and its credentials may already refuse the role. The reason is non-empty only
        when the listing failed, and reaches ``AssessmentReport.errors`` so that a degraded run says
        so in the report rather than only in the log.
    """
    # The ceiling rather than the tool's default cap, for the reason the Security Hub gatherer
    # passes it: this list decides which accounts get assessed at all, so a truncated prefix is a
    # silently smaller run. What bounds the run is ``_plan.MAX_ACCOUNTS_PER_RUN``, which reports
    # itself.
    response = list_organization_accounts(region=region, max_accounts=MAX_ACCOUNTS_FOR_ASSESSMENT)
    if response["status"] != "success":
        logger.warning(
            "Cannot list the organization's accounts (%s); assessing the caller and the "
            "designated accounts only",
            for_log(response.get("message", "")),
        )
        return [], sanitized_call_message(response) or "organizations:ListAccounts failed"

    members: List[str] = []
    for account in response["data"].get("accounts") or ():
        if not isinstance(account, dict) or account.get("status") != "ACTIVE":
            continue
        account_id = str(account.get("account_id") or "").strip()
        if is_account_id(account_id) and account_id not in members:
            members.append(account_id)
    return members, ""


def _region_to_assess(
    region: str, approved: List[str], dropped: List[str]
) -> Tuple[str, Optional[ErrorResponse]]:
    """Choose the one Region a run assesses.

    One Region per run, because a run is one MCP tool call and the client gives that call a fixed
    time, which several Regions of a large organization exceed and one fits
    (``_deadline.ASSESSMENT_DEADLINE_SECONDS``). A run per Region keeps each one inside it, and the
    result says which approved Regions are still to do.

    Args:
        region: The Region asked for, or "" for the default.
        approved: The approved Regions from context.json, capped at MAX_APPROVED_REGIONS, possibly
            empty.
        dropped: The approved Regions past that cap.

    Returns:
        A ``(region, error)`` pair; exactly one is set. With approved Regions, the Region asked for
        must be one of them, and "" means the first, the home Region. Without any, the Region asked
        for, or AWS_REGION for "". A Region outside the approved list is refused rather than
        assessed, because it is not one the customer agreed to have read.
    """
    requested = region.strip().lower() if region else ""
    if not approved:
        chosen = requested or resolve_region("").lower()
        if not chosen:
            return "", validation_error(REGION_REQUIRED_MSG)
        return chosen, None
    if not requested:
        return approved[0], None
    if requested in approved:
        return requested, None
    if requested in dropped:
        why = (
            f"{quote_untrusted(requested)} is approved in context.json, but past the first "
            f"{MAX_APPROVED_REGIONS} approved Regions, which are the ones an assessment covers"
        )
    else:
        why = (
            f"{quote_untrusted(requested)} is not one of the Regions context.json approves for "
            f"assessment"
        )
    listed = ", ".join(quote_untrusted(name) for name in approved)
    return "", validation_error(
        f"{why}: {listed}. Pass one of them as region, one run per Region, or leave "
        f"region empty to assess the first, {quote_untrusted(approved[0])}, which is also where "
        f"the organization-wide checks are assessed"
    )


def resolve_scope(
    region: str, working_directory: str
) -> Tuple[Optional[AssessmentScope], Optional[ErrorResponse]]:
    """Resolve who is running this assessment, where, which accounts it covers, and in what roles.

    The caller's account id is the only fatal lookup: without it no verdict can be attributed,
    exactly as in record_findings. Everything else degrades into a SKIP reason, or into a smaller
    plan -- an organization that cannot be listed costs the fan-out over its member accounts and
    nothing else. Every such degradation carries its reason out with it, so a smaller run is one the
    report can name: ``management_unresolved`` reaches the SKIPs, ``members_unresolved`` and
    ``dropped_regions`` reach ``AssessmentReport.errors``.

    Args:
        region: The Region to assess, and the region every identity and organization lookup is
            made in; see ``_region_to_assess`` for which are accepted and what "" means.
        working_directory: Validated base directory holding the .sra folder.

    Returns:
        A ``(scope, error)`` pair; exactly one is non-None. The error is a validation error for a
        Region that cannot be assessed, made before any AWS call, or the caller's identity failing.
    """
    # Read first, before any AWS call, because it decides the Region every call is made in.
    document = _read_context(working_directory)
    approved = _approved_regions(document)
    dropped = approved[MAX_APPROVED_REGIONS:]
    if dropped:
        logger.warning(
            "context.json lists %d approved regions; assessing among the first %d and reporting "
            "the rest as not assessed",
            len(approved),
            MAX_APPROVED_REGIONS,
        )
    approved = approved[:MAX_APPROVED_REGIONS]
    region, region_error = _region_to_assess(region, approved, dropped)
    if region_error:
        return None, region_error

    caller_id, identity_error = caller_account_id(region)
    if identity_error:
        return None, identity_error

    caller_name = resolve_account_name(caller_id, account_names(region))
    management_account_id, management_unresolved = _resolve_management_account(region)
    designated = _designated_accounts(document)
    # Not attempted for a standalone account, which is why the unresolved reason defaults to empty
    # rather than to the management account's: no organization to enumerate is not a degraded run.
    members, members_unresolved = (
        _resolve_member_accounts(region) if management_account_id else ([], "")
    )

    return (
        AssessmentScope(
            caller_id=caller_id,
            caller_name=caller_name,
            regions=[region],
            approved_regions=approved or [region],
            management_account_id=management_account_id,
            audit_account_id=designated.audit_account_id,
            log_archive_account_id=designated.log_archive_account_id,
            management_unresolved=management_unresolved,
            audit_account_unconfirmed=designated.audit_unconfirmed,
            dropped_regions=dropped,
            member_account_ids=members,
            members_unresolved=members_unresolved,
            management_role_absent=management_role_declared_absent(),
            audit_account_outcome=designated.audit_outcome,
            log_archive_account_outcome=designated.log_archive_outcome,
        ),
        None,
    )


def merged_context(
    scope: AssessmentScope, region: str, extra: Optional[Mapping[str, Any]] = None
) -> Dict[str, str]:
    """Combine the run-wide remediation facts with one predicate's own.

    Args:
        scope: The resolved assessment scope.
        region: The region the verdict is about, which is what ``{region}`` means in every
            remediation string that carries it, the run's home region is a separate
            placeholder.
        extra: Per-check facts the predicate observed, such as the recorder or trail name.
            Values are stringified; a None value is dropped so the placeholder stays literal
            rather than reading "None".

    Returns:
        The merged map, with the predicate's values winning over the run-wide ones.
    """
    context = scope.remediation_context()
    context["region"] = region
    for key, value in (extra or {}).items():
        if value is None or value == "":
            continue
        context[key] = str(value)
    return context
