# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Running an assessment end to end: resolve the scope, evaluate every service, record the gaps.

NOT exposed as @tool functions. The join between deciding and recording, with the decisions in
``_engine``, the writing in ``_writing``, and the shape of a finding on disk in ``record_findings``.
What is left here is running the passes and accounting for every check, and three rules about it
that are easy to get wrong.

**One pass per account, and the account is not a region.** ``scope.targets`` is the plan: the
caller, the designated SRA accounts, and every member account of the organization, each with the
roles it plays. A pass runs inside ``target_account(target.route)``, so every AWS call it makes is
signed with credentials for that account without any tool being told about it, and each pass's
verdicts are attributed to the account it was about rather than to whoever ran the tool. The passes
are independent, so they run concurrently on a small pool -- with ``copy_context().run`` around each
one, because the account being read is a ContextVar and a worker thread that inherited the wrong
one would read a different account than the one its results are filed under.

**A SKIP is passed as unassessed, not omitted.** A check that could not be evaluated is absent
from the batch for the opposite reason a fixed one is, and resolution cannot tell the two apart on
its own. Every SKIP therefore travels in ``unassessed``, which is what keeps a gap the customer
still has from being reported fixed because this run was not allowed to look at it.

**Every service is accounted for, including the ones this run did not assess.** A service the
caller filtered out is still reported, check by check, as unassessed naming the filter, and a check
with no predicate is reported by the engine as unassessed with "no pass/fail logic has been
ported". Both matter for the same reason the SKIP rule does: declaring an account and region
assessed resolves every open finding there, so a service left out of the batch without being
declared unassessed would have its gaps reported fixed. Per account, too: the exemption is keyed by
(check_id, account_id, region), so a Config-only run over fifty accounts owes forty-nine other
accounts the same CloudTrail exemptions it owes the first.
"""

import contextvars
import logging
import time
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
)

from sra_agent_core.assess import _cloudtrail, _config, _guardduty, _organizations, _securityhub
from sra_agent_core.assess._buckets import list_log_archive_buckets
from sra_agent_core.assess._deadline import (
    ASSESSMENT_DEADLINE_ENV,
    resolve_assessment_deadline_seconds,
)
from sra_agent_core.assess._engine import Gatherer, run_service, unassessed_for
from sra_agent_core.assess._plan import MAX_ACCOUNTS_PER_RUN_ENV, resolve_max_accounts_per_run
from sra_agent_core.assess._role_rollout import RoleDeploymentRead, resolve_role_deployments
from sra_agent_core.assess._scope import AccountTarget, AssessmentScope, resolve_scope
from sra_agent_core.assess._sources import GRADED_IN_EACH_ACCOUNT, account_local_checks
from sra_agent_core.assess._verdict import VERDICT_PASS, PredicateTable, Verdict
from sra_agent_core.assess._writing import record
from sra_agent_core.checks import checks_for_service, get_check
from sra_agent_core.helpers import (
    ErrorResponse,
    ErrorType,
    count_calls,
    resolve_working_dir,
    target_account,
)
from sra_agent_core.helpers.call_deadline import call_deadline, no_call_deadline, seconds_left
from sra_agent_core.helpers.observability import attributed_to
from sra_agent_core.helpers.role_deployment import role_deployments
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools._context_io import MAX_APPROVED_REGIONS
from sra_agent_core.tools._metric_sink import append_run_summary

logger = logging.getLogger(__name__)

# Empty defaults for the frozen result objects below, shared rather than built per instance so a
# dataclass default is never a mutable mapping.
_NO_BY_ACCOUNT: Mapping[str, Tuple[Verdict, ...]] = MappingProxyType({})
_NO_UNASSESSABLE: Mapping[str, str] = MappingProxyType({})
_NO_COUNTS: Mapping[str, int] = MappingProxyType({})
_NO_SECONDS: Mapping[str, float] = MappingProxyType({})
_NO_CALLS_BY_SERVICE: Mapping[str, int] = MappingProxyType({})
_NO_CALLS_BY_ERROR_TYPE: Mapping[str, int] = MappingProxyType({})

# What the assessment's own lookups record as their invoker. The name of the tool an agent calls to
# start one, not this module's function, so a reader filtering the metrics sees the same name they
# would have seen in the transcript.
_ASSESSMENT_ATTRIBUTION = "run_gap_analysis"

# The services whose checks ask whether a bucket is the log archive account's, SRA-CONFIG-06 and
# SRA-CLOUDTRAIL-11, and so the ones that need the log archive account's bucket list read.
_BUCKET_OWNERSHIP_SERVICES = frozenset({"Config", "CloudTrail"})

# The SKIP reason for every check of a pass the deadline left unfinished. Says the findings were
# left as they were, because that is what a SKIP does to them, and what to do next, because the
# deadline is the one cause of a SKIP the customer's environment had nothing to do with.
_PASS_OUT_OF_TIME = (
    "the assessment reached its deadline before this account's pass finished, so this check was "
    "not evaluated in this run and its previously recorded findings were left as they were; re-run "
    "the assessment for this Region, with fewer services if it keeps reaching the deadline"
)

# How many accounts are assessed at once. Bounded rather than sized to the plan: each worker holds
# a full evidence pass for one account, so the pool's width multiplies the AWS calls in flight.
# Eight, and the number that matters is not this one alone but its product with
# ``_regions.MAX_REGION_WORKERS`` -- eight accounts reading four regions each is the fan-out AWS
# sees, and that arithmetic is written down there.
#
# The width is safe because of which throttle buckets the fan-out shares, which is the assumption
# to check before raising it. What runs eight-wide is the per-account evidence -- Config, GuardDuty,
# Security Hub -- and each of those targets carries route=account_id, so its calls count against
# that account's own quota. Disjoint buckets: the workers do not contend, so there is no headroom
# to divide between them. The org-wide reads that do share one bucket, Organizations and
# CloudTrail, are management-typed checks, and a member target plays only the application role, so
# run_service filters them out of every member pass and they are made once, single-threaded, from
# the one pass that covers the management account.
#
# So the number to revisit is not this one on its own but whether that separation still holds. Move
# a service's member reads to an org-wide API called from the delegated admin and every worker
# lands in one bucket, at which point the width needs a shared throttle rather than a lower cap.
# Until then being slightly too wide is cheap: the backoff is botocore's adaptive mode now, not
# safe_call's, so it lands on the client that was throttled rather than on the whole run, and the
# cost is a retried call rather than a lost account.
MAX_ACCOUNT_WORKERS = 8


def _owes_nothing(scope: AssessmentScope) -> FrozenSet[str]:
    """No check of a service is evaluated by a run that leaves the service out.

    Args:
        scope: The resolved assessment scope, unread.

    Returns:
        An empty set.
    """
    return frozenset()


@dataclass(frozen=True)
class ServiceModule:
    """One service's registration: its registry name, its predicates, and its evidence.

    A service may register a table that does not cover every check the registry lists for it, and
    every service covers all of its own today. The engine reports any such check as unassessed
    rather than as a pass, so a table that is short is a statement about what was looked at and
    never a silent omission.
    """

    service: str
    predicates: PredicateTable
    gather: Gatherer
    unassessable: Mapping[str, str] = field(default_factory=lambda: _NO_UNASSESSABLE)
    # The checks of this service a run still evaluates when it leaves the service out, given the
    # scope, and the gatherer that serves them. Only Organizations has any: the placement check of
    # a designated account the customer recorded absent.
    owed_when_unselected: Callable[[AssessmentScope], FrozenSet[str]] = _owes_nothing
    gather_when_unselected: Optional[Gatherer] = None


# Every service the registry carries checks for, in the order they are assessed.
SERVICE_MODULES: Tuple[ServiceModule, ...] = (
    # Read off the module rather than through aliased imports, so registering a service is one
    # entry naming the module and not four more renames of the same four names.
    ServiceModule(
        service=_config.SERVICE,
        predicates=_config.PREDICATES,
        gather=_config.gather_config_evidence,
        unassessable=_config.UNASSESSABLE,
    ),
    ServiceModule(
        service=_cloudtrail.SERVICE,
        predicates=_cloudtrail.PREDICATES,
        gather=_cloudtrail.gather_cloudtrail_evidence,
        unassessable=_cloudtrail.UNASSESSABLE,
    ),
    ServiceModule(
        service=_organizations.SERVICE,
        predicates=_organizations.PREDICATES,
        gather=_organizations.gather_organizations_evidence,
        unassessable=_organizations.UNASSESSABLE,
        owed_when_unselected=_organizations.absent_placement_checks,
        gather_when_unselected=_organizations.gather_absent_placement_evidence,
    ),
    ServiceModule(
        service=_guardduty.SERVICE,
        predicates=_guardduty.PREDICATES,
        gather=_guardduty.gather_guardduty_evidence,
        unassessable=_guardduty.UNASSESSABLE,
    ),
    ServiceModule(
        service=_securityhub.SERVICE,
        predicates=_securityhub.PREDICATES,
        gather=_securityhub.gather_securityhub_evidence,
        unassessable=_securityhub.UNASSESSABLE,
    ),
)


@dataclass(frozen=True)
class AssessmentReport:
    """What one assessment evaluated, what it wrote, and what it could not do.

    Frozen, like every other result object in the package: the runner builds one and the
    adapters above it only read.
    """

    scope: AssessmentScope
    # The services the caller selected, in registration order.
    services: Tuple[str, ...]
    # The check ids this run evaluated although their service is not in ``services``
    # (``ServiceModule.owed_when_unselected``), sorted. Kept apart from ``services`` because only
    # these checks of that service ran: the rest are unassessed, and naming the service would
    # claim them too.
    owed_checks: Tuple[str, ...] = ()
    # Every verdict this run produced, keyed by the account whose pass produced it, in plan order.
    # The one place they are stored: ``verdicts`` below is a flattening of this, because two copies
    # of the same list can disagree, and the copy without the account ids is the one a caller
    # reaches for by habit.
    #
    # Note "produced it" rather than "is about", and the difference is the whole of the
    # organization-level path: a verdict read from a delegated administrator is about a member
    # account and is produced by the administrator's pass. So this key is the *default*
    # attribution and ``Verdict.subject_account`` overrides it; ``_attributed`` applies the
    # precedence, and anything reporting a verdict to a customer must read the account from there
    # rather than from this key. Empty only for a report that assessed nothing at all.
    by_account: Mapping[str, Tuple[Verdict, ...]] = field(default_factory=lambda: _NO_BY_ACCOUNT)
    # recorded / updated / resolved / unassessed, summed over the per-region write calls.
    counts: Mapping[str, int] = field(default_factory=lambda: _NO_COUNTS)
    # Findings record_findings refused, each with its index, check_id and reason. Non-empty
    # means a predicate produced something unrecordable, which is a bug in that predicate
    # rather than a fact about the customer's environment.
    rejected: Tuple[Mapping[str, Any], ...] = ()
    path: str = ""
    total: int = 0
    # Anything that went wrong at the run level rather than at one check's level: a write
    # failure, an unknown service name, regions dropped by the per-run cap.
    errors: Tuple[str, ...] = ()
    # How long the evaluating and recording took, to one decimal place. Measured because the cost
    # of assessing an organization is now a design constraint rather than an incidental: the whole
    # point of reading an organization-level source is that a hundred accounts cost what three do,
    # and a claim like that is worth nothing unless the run says what it actually took. Zero on a
    # report for a run that never got as far as evaluating anything.
    elapsed_seconds: float = 0.0
    # The same measurement per pass, keyed by the account the pass *answers for* and summed for an
    # account answered for by more than one. Not "the account the calls were signed as": the
    # evidence-gated pass over the management account's organization-wide reads is keyed under the
    # management account and made with the caller's own credentials, which is that pass's point.
    #
    # Kept beside the total because they answer different questions and only one of them is
    # actionable: a total says whether the run was slow, and this says whether it was slow because
    # the pool was too narrow for the organization or because one account was. The first is a
    # constant to raise, the second is usually a throttle or an unreachable endpoint in one account,
    # and a total cannot tell them apart. Empty for a run that evaluated nothing.
    #
    # Reported through the run's log rather than in run_gap_analysis's payload, deliberately: this
    # is a number for whoever is tuning the two pool constants, and a hundred-account run would put
    # a hundred timings in front of a model that has no use for them. ``slowest_passes`` is what the
    # log names, and the field is here for a caller measuring a real organization.
    #
    # One caveat on reading it: up to MAX_ACCOUNT_WORKERS passes run at once and share the adaptive
    # rate limiters, so a pass that waited on a throttle another pass provoked looks slow itself.
    pass_seconds: Mapping[str, float] = field(default_factory=lambda: _NO_SECONDS)
    # What the run spent at the AWS API, counted at safe_call. Beside the wall clock because the
    # two answer a question neither can answer alone: a four-minute run that made three hundred
    # calls is a budget, and a four-minute run that made three hundred calls and was throttled on
    # eighty of them is a pool that is too wide. ``elapsed_seconds`` cannot tell those apart, and
    # the whole claim that an organization-level read makes a hundred accounts cost what three do
    # is a claim about this number rather than about the clock.
    #
    # ``throttled`` understates what AWS refused, and by a bounded amount: botocore retries a
    # throttle up to MAX_ATTEMPTS_PER_CALL times inside one call and reports none of it, so each
    # count here stands for a call refused at least that many times. Read it as calls that could
    # not be served.
    # How long resolving the scope took: who the caller is, which account manages the organization,
    # and which accounts it holds. Separate from ``elapsed_seconds`` because the two have different
    # fixes, and reported at all because ListAccounts pages twenty at a time, so this grows with the
    # organization while the evaluation below grows with the plan. A customer's five-minute budget
    # covers their sum, so a report that named only one of them would flatter every large run.
    scope_seconds: float = 0.0
    # The AWS calls both phases made, summed. Totals rather than a split because what a rate limit
    # or a CloudTrail reconciliation cares about is every call the run made; the phase that made
    # them is what the two timings above are for.
    api_calls: int = 0
    throttled_calls: int = 0
    # Calls that went wrong, which is narrower than calls that returned no data: an assessment
    # reads services in order to find out they are not enabled, so a bare organization produces a
    # steady stream of negative answers that are the product rather than a problem. Counting those
    # here reported a fifth of a correct run as failures. What each error type was is in
    # ``calls_by_error_type``, so nothing is lost by keeping this to the ones that mean trouble.
    faulted_calls: int = 0
    # Expired-credential refreshes, which retry a call rather than ending one, so they are not
    # counted in api_calls. Non-zero is the ordinary shape of a run outliving its first credential
    # set, not a fault.
    credential_refreshes: int = 0
    # The same total split by AWS service, which is what turns "the run was slow" into a service to
    # look at. Empty for a run that made no calls.
    #
    # Also where the run's billable unit is, for a reader working out what an assessment costs.
    # Which entry that is, and why no price is applied here, is in the README's run-metrics section
    # rather than in this comment: the services an assessment reads are free to call, the one that
    # is not belongs to the retrieval path, and naming it here would put that path's service string
    # in this module -- which ``test_the_assessment_calls_nothing_that_reads_the_knowledge_base``
    # forbids, because the knowledge base must stay out of the verdict path.
    calls_by_service: Mapping[str, int] = field(default_factory=lambda: _NO_CALLS_BY_SERVICE)
    # Every call that did not return data, split by how it ended, faults and negative answers
    # alike. This is where the calls kept out of ``faulted_calls`` stay visible: ``not_enabled``
    # and ``not_found`` are evidence a check was graded on, and ``access_denied`` and
    # ``role_not_deployed`` are accounts the run could not see into, which is a coverage figure
    # worth reading on its own rather than a defect. Empty for a run whose every call succeeded.
    calls_by_error_type: Mapping[str, int] = field(default_factory=lambda: _NO_CALLS_BY_ERROR_TYPE)
    # The deadline this run read AWS under, in seconds from the start of ``run_assessment``, and how
    # many of its SKIPs it caused: checks a pass did not reach, or whose read was refused, because
    # the time was up (``helpers.call_deadline``). Zero SKIPs is the ordinary case. More is a run
    # that answered on time by grading less, which is why it is counted rather than inferred from
    # ``elapsed_seconds``: a run can pass its deadline and still have made every call it needed.
    deadline_seconds: float = 0.0
    deadline_skips: int = 0

    @property
    def slowest_passes(self) -> Tuple[Tuple[str, float], ...]:
        """The accounts that took the longest, slowest first.

        Returns:
            ``(account_id, seconds)`` pairs, ordered by descending time and then by account id so
            that equal times do not reorder between runs. Empty when nothing was evaluated.
        """
        return tuple(sorted(self.pass_seconds.items(), key=lambda item: (-item[1], item[0])))

    @property
    def verdicts(self) -> Tuple[Verdict, ...]:
        """Every verdict this run produced, with the account each is about dropped.

        Returns:
            The verdicts, grouped by account in plan order. Counting and partitioning read this;
            anything that reports a verdict to a customer must read ``by_account`` or one of the
            ``attributed_*`` properties instead, because a gap labelled with the wrong account
            sends them to the wrong console.
        """
        return tuple(verdict for batch in self.by_account.values() for verdict in batch)

    @property
    def fails(self) -> Tuple[Verdict, ...]:
        """The verdicts that became findings.

        Returns:
            Every FAIL, in evaluation order.
        """
        return tuple(v for v in self.verdicts if v.is_fail)

    @property
    def skips(self) -> Tuple[Verdict, ...]:
        """The checks that were not evaluated.

        Returns:
            Every SKIP, in evaluation order. Each carries the reason it went unevaluated.
        """
        return tuple(v for v in self.verdicts if v.is_skip)

    @property
    def passes(self) -> Tuple[Verdict, ...]:
        """The checks the environment satisfies.

        Returns:
            Every PASS, in evaluation order. These write nothing; they are here so the caller
            can report how much was actually looked at.
        """
        return tuple(v for v in self.verdicts if not v.is_fail and not v.is_skip)

    def _attributed(self, wanted: Callable[[Verdict], bool]) -> Tuple[Tuple[str, Verdict], ...]:
        """Pair each matching verdict with the account it is about.

        Args:
            wanted: Which verdicts to keep.

        Returns:
            ``(account_id, verdict)`` pairs, grouped by the producing account in plan order, with
            each verdict's own ``subject_account`` winning where it names one, so an
            organization-level read is reported against the member it describes and not against the
            administrator that answered. Empty for a report that produced no verdicts.
        """
        return tuple(
            (verdict.account(account_id), verdict)
            for account_id, batch in self.by_account.items()
            for verdict in batch
            if wanted(verdict)
        )

    @property
    def attributed_fails(self) -> Tuple[Tuple[str, Verdict], ...]:
        """Every FAIL, paired with the account it is about.

        Returns:
            ``(account_id, verdict)`` pairs. What anything reporting a gap to a customer must
            read: ``fails`` alone cannot say which account a member-account gap is in, and
            labelling it with the caller's id would send the customer to the wrong console.
        """
        return self._attributed(lambda v: v.is_fail)

    @property
    def attributed_passes(self) -> Tuple[Tuple[str, Verdict], ...]:
        """Every PASS, paired with the account it is about.

        Returns:
            ``(account_id, verdict)`` pairs. Needed for the same reason the other two are: a check
            answered from a delegated administrator passes for many accounts at once, and a report
            that could only count passes could not say which accounts were confirmed clean.
        """
        return self._attributed(lambda v: v.verdict == VERDICT_PASS)

    @property
    def attributed_skips(self) -> Tuple[Tuple[str, Verdict], ...]:
        """Every SKIP, paired with the account it is about.

        Returns:
            ``(account_id, verdict)`` pairs. The same check can be unassessed in one account and
            graded in another, so a coverage report that drops the account id understates and
            overstates coverage at the same time.
        """
        return self._attributed(lambda v: v.is_skip)

    @property
    def accounts(self) -> Tuple[str, ...]:
        """The accounts this run produced verdicts about.

        Returns:
            The account ids, the accounts a pass ran in first and in plan order, then any further
            account an organization-level read answered for, sorted. Those latter are the point of
            the whole path: a run holding credentials in one account can now report on a hundred,
            and a count taken from the passes alone would say it assessed one. Or the caller's id
            alone for a run that produced no verdicts at all, a run scoped to no known service.
            Never empty: "assessed nothing anywhere" and "assessed nothing, and we cannot say
            where" read the same to a caller, and the first is the truthful one.
        """
        ran_in = list(self.by_account)
        # Membership tested against a set: this walks every verdict, and a linear scan of the
        # accounts per verdict would be quadratic on exactly the hundred-account run the
        # organization-level path exists to make affordable.
        seen = set(ran_in)
        answered_for = {
            verdict.subject_account
            for batch in self.by_account.values()
            for verdict in batch
            if verdict.subject_account and verdict.subject_account not in seen
        }
        return tuple(ran_in + sorted(answered_for)) or (self.scope.caller_id,)


def _normalize(service: str) -> str:
    """Reduce a service name to a form a caller's spelling can be matched against.

    Args:
        service: A registry service string or a caller-supplied name.

    Returns:
        Lowercased with every non-alphanumeric character dropped, so "SecurityHub",
        "security hub" and "security_hub" all name the same service. Matching loosely here is
        safe, an unmatched name is reported, never silently ignored, and it is what keeps a
        caller from having to know the registry's internal capitalization.
    """
    return "".join(ch for ch in service.lower() if ch.isalnum())


def _select_services(
    requested: Optional[Sequence[str]],
) -> Tuple[Tuple[ServiceModule, ...], List[str]]:
    """Choose which services this run assesses.

    Args:
        requested: The caller's service names, or None for all of them.

    Returns:
        A ``(modules, errors)`` pair. Errors name any requested service the registry does not
        know, listing the ones it does; the recognised services are still assessed, because
        dropping four good names over one typo would be worse than reporting the typo.
    """
    if not requested:
        return SERVICE_MODULES, []

    by_name = {_normalize(module.service): module for module in SERVICE_MODULES}
    selected: List[ServiceModule] = []
    errors: List[str] = []
    for name in requested:
        module = by_name.get(_normalize(str(name)))
        if module is None:
            errors.append(
                f"{name!r} is not a service this assessment knows; available services are "
                f"{[m.service for m in SERVICE_MODULES]}"
            )
            continue
        if module not in selected:
            selected.append(module)
    # Registration order rather than the caller's, so two runs asking for the same services in
    # different orders produce the same report.
    return tuple(m for m in SERVICE_MODULES if m in selected), errors


def _unevaluated(
    service: str,
    reason: str,
    scope: AssessmentScope,
    skip_type: str = "",
    only: Optional[AbstractSet[str]] = None,
    excluding: AbstractSet[str] = frozenset(),
) -> List[Verdict]:
    """Report every check of one service as unassessed, for the same reason.

    The engine does this per check when it can see why; this is for the cases it cannot, where
    the service never ran at all: a service this run filtered out (``_not_selected``), one that
    broke wholesale (``_evaluate_target``), and a whole pass that broke or could not be made
    (``_unevaluated_target``). Each matters because resolution cannot tell an omitted check from
    a fixed one: declaring a region assessed resolves every open finding in it that the batch
    omits, so a service missing from the batch without being named unassessed has its gaps
    reported fixed.

    The fanout over regions is the engine's ``unassessed_for`` rather than a second copy of the
    rule: an exemption is keyed by (check_id, account_id, region) and _record declares every
    assessed region as scope, so one SKIP where there should have been several exempts the first
    region and leaves the rest resolved. These two paths diverged that way once already.

    Only the checks this pass answers for, per ``scope.covers_check``: a check another account in
    the run owns has no finding identity here to protect, and one nobody owns is handed back to the
    caller's pass. ``covers_check`` rather than ``covers`` because the engine filters on the
    same predicate, and a SKIP emitted here for a check the engine would not have graded
    is this pass claiming a finding identity the pass that does grade it also claims,
    two passes disagreeing about who owns (check, account, region), which is the
    divergence noted above in its other direction.

    Args:
        service: The registry service string.
        reason: Why none of its checks were evaluated.
        scope: The resolved assessment scope, narrowed to one pass, supplying both the regions a
            regional check is reported against and the roles this account plays.
        skip_type: What kind of absence it was, or "" for none.
        only: The check ids to report, or None for every check the registry lists for the service.
        excluding: Check ids not to report, because this run evaluates them anyway.

    Returns:
        One SKIP per assessed region for each regional check the registry lists for the service,
        and one against REGION_GLOBAL for each global one, limited by ``only`` and ``excluding``.
    """
    verdicts: List[Verdict] = []
    for check in checks_for_service(service):
        if not scope.covers_check(check):
            continue
        if (only is not None and check.check_id not in only) or check.check_id in excluding:
            continue
        verdicts.extend(unassessed_for(check, scope, reason, skip_type))
    return verdicts


def _owed_by(module: ServiceModule, scope: AssessmentScope) -> FrozenSet[str]:
    """List the checks an unselected service owes this run, as far as this run grades them.

    ``ServiceModule.owed_when_unselected`` says what a service owes a run that leaves it out. A
    global check among them is owed only by the home Region's run, which is the one that grades
    global checks at all (``AssessmentScope.assesses_global``); elsewhere it is neither evaluated
    nor exempted, and naming it in ``owed_checks`` would claim a verdict the report does not hold.

    Args:
        module: The unselected service.
        scope: The resolved assessment scope, or one pass's view of it.

    Returns:
        The owed check ids this run grades.
    """
    owed = module.owed_when_unselected(scope)
    if scope.assesses_global:
        return owed
    return frozenset(
        check_id
        for check_id in owed
        if (check := get_check(check_id)) is not None and check.is_regional
    )


def _not_selected(modules: Sequence[ServiceModule], scope: AssessmentScope) -> List[Verdict]:
    """Report every check of a service this run was told to leave out as unassessed.

    Filtering a service out is a statement about this run, not about the environment. Without
    this, a Config-only run would report every CloudTrail gap as fixed -- in every account it
    declared it had assessed, not only in the caller's.

    A check this pass does not cover is left to the pass that does, so each account's exemptions
    are emitted exactly once however many passes that account gets. ``_unevaluated`` asks that per
    check, through ``scope.covers_check``. A check the service owes the run anyway
    (``ServiceModule.owed_when_unselected``) is evaluated by ``_evaluate_target`` instead.

    Args:
        modules: The services this run is assessing.
        scope: The resolved assessment scope, narrowed to this pass.

    Returns:
        One SKIP per check of every unselected service, naming the filter as the reason, except
        the checks the service owes the run.
    """
    selected = {module.service for module in modules}
    verdicts: List[Verdict] = []
    for module in SERVICE_MODULES:
        if module.service in selected:
            continue
        owed = _owed_by(module, scope)
        if owed:
            # The owed checks' verdicts are in the same report, so the reason names them.
            plural = "s" if len(owed) > 1 else ""
            reason = (
                f"this run was scoped to {sorted(selected)}, so the only {module.service} "
                f"check{plural} evaluated {'were' if plural else 'was'} {', '.join(sorted(owed))}, "
                f"because context.json records the designated account{plural} absent; this "
                f"check's previously recorded findings were left as they were"
            )
        else:
            reason = (
                f"this run was scoped to {sorted(selected)}, so no {module.service} check was "
                f"evaluated; its previously recorded findings were left as they were"
            )
        verdicts.extend(_unevaluated(module.service, reason, scope, excluding=owed))
    return verdicts


def _owed_checks(modules: Sequence[ServiceModule], scope: AssessmentScope) -> Tuple[str, ...]:
    """List the checks this run evaluates although their service was not selected.

    Args:
        modules: The services this run is assessing.
        scope: The resolved assessment scope.

    Returns:
        The sorted check ids every unselected service owes the run, empty when none does.
    """
    selected = {module.service for module in modules}
    owed: Set[str] = set()
    for module in SERVICE_MODULES:
        if module.service not in selected:
            owed |= _owed_by(module, scope)
    return tuple(sorted(owed))


def _runs(
    modules: Sequence[ServiceModule], scope: AssessmentScope
) -> List[Tuple[ServiceModule, Gatherer, Optional[FrozenSet[str]]]]:
    """List what each service evaluates in this run: its gatherer and the checks, None for all.

    Args:
        modules: The services this run is assessing.
        scope: The resolved assessment scope, narrowed to this pass.

    Returns:
        Each service in registration order: a selected one with its own gatherer and None, and an
        unselected one that owes the run checks with ``gather_when_unselected`` (its own gatherer
        if it has none) and just those checks. An unselected service that owes nothing is left
        out.
    """
    selected = {module.service for module in modules}
    runs: List[Tuple[ServiceModule, Gatherer, Optional[FrozenSet[str]]]] = []
    for module in SERVICE_MODULES:
        if module.service in selected:
            runs.append((module, module.gather, None))
            continue
        owed = _owed_by(module, scope)
        if owed:
            runs.append((module, module.gather_when_unselected or module.gather, owed))
    return runs


def _unevaluated_target(scope: AssessmentScope, reason: str, skip_type: str = "") -> List[Verdict]:
    """Report every check one pass answers for as unassessed, for the same reason.

    The whole-pass counterpart of ``_unevaluated``, reached when a pass broke before any service
    could account for itself, or could not be made at all. Every check this pass covers, not only
    the selected services': nothing ran, so nothing was exempted either, and a check missing from
    the batch without being named unassessed has its existing findings resolved by their absence.

    Args:
        scope: The resolved assessment scope, already narrowed to this target.
        reason: Why none of its checks were evaluated.
        skip_type: What kind of absence it was, or "" for none.

    Returns:
        One SKIP per assessed region for each regional check this pass covers, and one against
        REGION_GLOBAL for each global one.
    """
    verdicts: List[Verdict] = []
    for module in SERVICE_MODULES:
        verdicts.extend(_unevaluated(module.service, reason, scope, skip_type))
    return verdicts


def _evaluate_target(
    modules: Sequence[ServiceModule], scope: AssessmentScope, target: AccountTarget
) -> Tuple[List[Verdict], List[str]]:
    """Assess one pass over one account, inside the routing block the caller opened for it.

    Args:
        modules: The services this run assesses.
        scope: The resolved assessment scope, already narrowed to this target by ``for_target``,
            which decides the checks this pass covers.
        target: The pass being run. Read only to name its account when a service fails; the
            caller does the routing.

    Returns:
        A ``(verdicts, errors)`` pair for this account alone. A service that fails wholesale costs
        only itself: the engine already turns a gather failure and a predicate raise into SKIPs, so
        reaching the handler here means run_service itself broke, and the other four services'
        verdicts are still worth recording.
    """
    verdicts: List[Verdict] = _not_selected(modules, scope)
    errors: List[str] = []
    for module, gather, only in _runs(modules, scope):
        # Every selected service, including one this pass covers none of: ``run_service`` filters
        # on ``scope.covers_check`` and returns before gathering anything when no check is left. A
        # check another pass over the same account covers is neither run nor exempted here. The
        # management account gets two passes because one reads the organization's own structure
        # with the ambient credentials and the other reads the account through the customer role.
        # An unselected service runs only the checks it owes the run, under the same filtering.
        try:
            verdicts.extend(
                run_service(
                    module.service,
                    module.predicates,
                    gather,
                    scope,
                    module.unassessable,
                    only=only,
                )
            )
        except Exception as exc:  # one service, not the assessment
            logger.exception("Assessing %s in %s failed", module.service, target.account_id)
            reason = (
                f"assessing {module.service} raised {type(exc).__name__}, so none of "
                f"its checks were evaluated"
            )
            errors.append(reason)
            # Reported per check as well as once in errors: the error string tells a human what
            # broke, and the SKIPs are what stop the broken service's existing findings being
            # resolved by their absence from the batch.
            verdicts.extend(_unevaluated(module.service, reason, scope, only=only))
    return verdicts, errors


def _one_row_per_account(
    verdicts_by_account: Mapping[str, Sequence[Verdict]],
) -> Dict[str, List[Verdict]]:
    """Keep one row per account for a check graded both in the account and by its administrator.

    For a check in ``GRADED_IN_EACH_ACCOUNT`` an account with a pass of its own can get two rows:
    its own, and the delegated administrator's view of it. Two rows for one identity would leave
    the writer keeping whichever arrived last, so one is chosen here: a verdict over a SKIP, so a
    pass that could not read its account does not hide the administrator's answer, and otherwise
    the account's own row, which reads its own detector.

    Args:
        verdicts_by_account: Every verdict, keyed by the producing account, in plan order.

    Returns:
        The same mapping with the losing rows removed. Every other verdict is untouched.
    """
    best: Dict[Tuple[str, str, str], Tuple[Tuple[bool, bool], int]] = {}
    for pass_account, batch in verdicts_by_account.items():
        for verdict in batch:
            if verdict.check_id not in GRADED_IN_EACH_ACCOUNT:
                continue
            subject = verdict.account(pass_account)
            key = (verdict.check_id, subject, verdict.region)
            rank = (not verdict.is_skip, pass_account == subject)
            if key not in best or rank > best[key][0]:
                best[key] = (rank, id(verdict))
    kept = {winner for _, winner in best.values()}
    return {
        pass_account: [
            v for v in batch if v.check_id not in GRADED_IN_EACH_ACCOUNT or id(v) in kept
        ]
        for pass_account, batch in verdicts_by_account.items()
    }


@dataclass(frozen=True)
class _PassOutcome:
    """What one account's pass produced: its verdicts, what went wrong, and what it cost.

    Named rather than returned as a tuple because these cross a thread-pool boundary and are then
    zipped back against the targets that produced them. Three positional elements in that shape is
    where a fourth one silently goes into the wrong slot, and where a reader has to go and read the
    producer to find out what position two means.
    """

    verdicts: List[Verdict]
    errors: List[str]
    seconds: float


@dataclass(frozen=True)
class _Evaluated:
    """Everything the fan-out produced, merged per account.

    The merging is per account rather than per pass because the management account is assessed by
    two passes, one for the organization-wide reads and one for its own configuration, and two
    write calls declaring the same account and region would see the second resolve what the first
    had just recorded.
    """

    verdicts_by_account: Dict[str, List[Verdict]]
    errors: List[str]
    # Time spent per account, summed over its passes. See ``AssessmentReport.pass_seconds``.
    seconds_by_account: Dict[str, float]


def _evaluate(modules: Sequence[ServiceModule], scope: AssessmentScope) -> _Evaluated:
    """Assess every account in the plan, and account for the services this run left out.

    The passes are concurrent and their results are not: they are collected in plan order, so two
    runs of the same plan produce the same report whatever order the pool finished in.

    Each pass is submitted through ``contextvars.copy_context().run``, which is what makes the
    account being read a property of the task rather than of the thread. Without it the worker would
    read ``target_account`` from whatever context the pool's thread happened to start with, so a
    pass could read one account and have its verdicts filed under another, which is exactly the
    silent misattribution this whole change exists to close. The run's deadline reaches the workers
    the same way.

    Under a deadline (``helpers.call_deadline``) the wait for the passes ends when it does. A pass
    still running or still queued then is reported by ``_out_of_time``: the services this run left
    out as not selected, as for a finished pass, and the rest as SKIPs with the
    ``deadline_exceeded`` type, which exempts their findings rather than resolving them. Whatever
    the pass returns later is discarded. Waiting for it instead is what the deadline is there to
    prevent: one AWS call to an endpoint that does not answer can take minutes on its own, past the
    point where the client has given up on the whole tool call. The interpreter still joins an
    abandoned worker when it exits, so a script that exits straight after an assessment waits for
    that call; the MCP server, which outlives the tool call, does not.

    Args:
        modules: The services to assess.
        scope: The resolved assessment scope.

    Returns:
        The verdicts, errors and per-account timings, merged as ``_Evaluated`` describes.
    """

    def _run(target: AccountTarget) -> _PassOutcome:
        """Assess one account, inside its own routing block, and never raise out of it.

        One pass failing wholesale costs that account and no other. ``_evaluate_target`` already
        isolates each service, so reaching the handler here means something outside any one
        service broke, ``_not_selected``, or the routing block itself, and without the
        handler that exception would come back out of ``future.result()`` below and abort a run
        that has every other account's verdicts in hand. Catching it here rather than at
        ``future.result()`` is what lets the failure be reported as this account's.

        Args:
            target: The pass to run.

        Returns:
            Its outcome. A pass that broke returns SKIPs for every check it answered for, so its
            account's existing findings are exempted rather than resolved by their absence from the
            batch, and it is still timed: a pass that spent a minute before failing is the
            interesting kind of failure.
        """
        # Narrowed outside the try: a shallow copy of a scope that is never mutated cannot fail,
        # and the handler needs the narrowed view to name the checks this pass answered for.
        routed = scope.for_target(target)
        # Timed per pass, not just per run. One slow account is invisible in a single total, and it
        # is the thing worth knowing: whether the run is bounded by the width of the pool or by one
        # account that throttled, which are opposite fixes.
        started = time.perf_counter()
        if target.unreachable:
            # Planned as unreachable, so nothing is attempted. Classified role_not_deployed because
            # that is what the customer said, and the report groups by it: one row per check across
            # the account rather than a sentence each. Not an error, since it is what was asked for.
            return _PassOutcome(
                verdicts=_unevaluated_target(
                    routed, target.unreachable, ErrorType.ROLE_NOT_DEPLOYED.value
                ),
                errors=[],
                seconds=time.perf_counter() - started,
            )
        try:
            with target_account(target.route):
                verdicts, target_errors = _evaluate_target(modules, routed, target)
        except Exception as exc:  # one account, not the assessment
            logger.exception("Assessing account %s failed", target.account_id)
            reason = (
                f"assessing this account raised {type(exc).__name__}, so none of its "
                f"checks were evaluated"
            )
            verdicts, target_errors = _unevaluated_target(routed, reason), [reason]
        return _PassOutcome(
            verdicts=verdicts, errors=target_errors, seconds=time.perf_counter() - started
        )

    def _out_of_time(target: AccountTarget, started: float) -> _PassOutcome:
        """Account for a pass the deadline left unfinished.

        Args:
            target: The pass.
            started: When the wait for the passes began, on the ``perf_counter`` clock.

        Returns:
            SKIPs for every check the pass answers for, timed as the whole wait: the pass was
            queued or running for all of it. Built the way ``_evaluate_target`` accounts for a
            pass that finished, so the two cover the same checks: the services this run left out
            get ``_not_selected``'s SKIPs, with their reason and no skip type, and only what the
            run set out to evaluate, the selected services and any owed checks (``_runs``), is
            typed ``deadline_exceeded``. That keeps ``deadline_skips`` and the next action to what
            the run was asked to assess, so a re-run is narrowed to the services the deadline cut
            off rather than widened to all five.
        """
        routed = scope.for_target(target)
        verdicts: List[Verdict] = _not_selected(modules, routed)
        for module, _, only in _runs(modules, routed):
            verdicts.extend(
                _unevaluated(
                    module.service,
                    _PASS_OUT_OF_TIME,
                    routed,
                    ErrorType.DEADLINE_EXCEEDED.value,
                    only=only,
                )
            )
        return _PassOutcome(
            verdicts=verdicts,
            errors=[],
            seconds=time.perf_counter() - started,
        )

    verdicts_by_account: Dict[str, List[Verdict]] = {}
    seconds_by_account: Dict[str, float] = {}
    errors: List[str] = []
    # Every pass on the pool, a single one too: only a pass on another thread is one the runner can
    # stop waiting for. Not a ``with`` block, whose exit waits for every pass in flight, which is
    # the wait the deadline exists to cut short. Shut down without waiting, after the results are
    # in, so a pass the deadline abandoned finishes or fails on its own and nothing reads it.
    pool = ThreadPoolExecutor(
        max_workers=min(MAX_ACCOUNT_WORKERS, len(scope.targets)),
        thread_name_prefix="sra-assess",
    )
    try:
        waited = time.perf_counter()
        futures = [
            pool.submit(contextvars.copy_context().run, _run, target) for target in scope.targets
        ]
        # ``timeout=None`` when there is no deadline, which waits for every pass.
        wait(futures, timeout=seconds_left())
        results = [
            future.result() if future.done() else _out_of_time(target, waited)
            for future, target in zip(futures, scope.targets)
        ]
    finally:
        # Also the Ctrl+C path. The interrupt is delivered to the main thread, which is parked in
        # ``wait``, so it arrives before the queue has drained; cancelling the queued passes here
        # is what stops every account still queued being assessed on the way out of an aborted
        # run.
        pool.shutdown(wait=False, cancel_futures=True)

    for target, outcome in zip(scope.targets, results):
        verdicts_by_account.setdefault(target.account_id, []).extend(outcome.verdicts)
        errors.extend(
            f"{error} (assessing {target.label}, {target.account_id})" for error in outcome.errors
        )
        # Summed, because the management account is two passes. Time spent on an account, then,
        # rather than that account's contribution to wall clock, its two passes may have
        # overlapped, and the sum is the honest reading of "what this account cost".
        seconds_by_account[target.account_id] = (
            seconds_by_account.get(target.account_id, 0.0) + outcome.seconds
        )
    return _Evaluated(
        verdicts_by_account=_one_row_per_account(verdicts_by_account),
        errors=errors,
        seconds_by_account={
            account_id: round(spent, 1) for account_id, spent in seconds_by_account.items()
        },
    )


def _merge_totals(first: Mapping[str, Any], second: Mapping[str, Any]) -> Mapping[str, Any]:
    """Add two call-counter snapshots together.

    The run is counted in two phases -- resolving the scope, then evaluating and recording -- so
    that a scope resolution returning early still reports what it spent. What a reader wants is the
    sum, because a rate limit and a CloudTrail reconciliation are both about every call the run
    made, so the phases are added here rather than reported apart.

    Args:
        first: The earlier snapshot.
        second: The later snapshot.

    Returns:
        A new snapshot with the scalars summed and both breakdowns merged key-wise.
    """
    by_service: Dict[str, int] = dict(first["by_service"])
    for service, count in second["by_service"].items():
        by_service[service] = by_service.get(service, 0) + count
    by_error_type: Dict[str, int] = dict(first["by_error_type"])
    for error_type, count in second["by_error_type"].items():
        by_error_type[error_type] = by_error_type.get(error_type, 0) + count
    return {
        "calls": first["calls"] + second["calls"],
        "throttled": first["throttled"] + second["throttled"],
        "faulted": first["faulted"] + second["faulted"],
        "credential_refreshes": first["credential_refreshes"] + second["credential_refreshes"],
        "by_service": by_service,
        "by_error_type": by_error_type,
    }


def _call_fields(totals: Mapping[str, Any]) -> Dict[str, Any]:
    """Turn a call-counter snapshot into the AssessmentReport fields that carry it.

    One place rather than two, because the report is built at two points -- the ordinary end of a
    run and the early return for a run that selected no known service -- and both must carry the
    calls the run made. A second hand-written copy is how the early return came to report zero.

    Args:
        totals: A snapshot, or a merge of snapshots, from ``count_calls``.

    Returns:
        Keyword arguments for ``AssessmentReport``.
    """
    return {
        "api_calls": int(totals["calls"]),
        "throttled_calls": int(totals["throttled"]),
        "faulted_calls": int(totals["faulted"]),
        "credential_refreshes": int(totals["credential_refreshes"]),
        "calls_by_service": MappingProxyType(dict(totals["by_service"])),
        "calls_by_error_type": MappingProxyType(dict(totals["by_error_type"])),
    }


def _write_run_summary(report: "AssessmentReport", working_directory: str) -> None:
    """Append this run's totals to .sra/metrics.jsonl, so wall-clock claims are checkable later.

    Written rather than only logged because the questions it answers are asked after the run, often
    by someone who does not have its stderr: whether an assessment finished inside its wall-clock
    budget, and whether it did so at a hundred accounts across many regions. A log line answers
    that for whoever was watching; a record answers it for whoever asks next week.

    Every field here is already on the report -- this adds no measurement, only durability. The
    dropped counts are included because a run that finished quickly by silently assessing less is
    the one way a wall-clock number can be met and mean nothing.

    Never raises and never contributes to the run's errors: the assessment has already succeeded by
    the time this is called, and failing it over an unwritable diagnostic would trade the result for
    the record of it.

    Args:
        report: The completed report.
        working_directory: Base directory holding the .sra folder.
    """
    write_error = append_run_summary(
        working_directory,
        {
            "elapsed_seconds": report.elapsed_seconds,
            "scope_seconds": report.scope_seconds,
            # The number a five-minute budget is actually about: what the customer waited for.
            # Summed here rather than left to the reader so an analysis cannot compare one run's
            # total against another's evaluation-only figure.
            "total_seconds": round(report.scope_seconds + report.elapsed_seconds, 1),
            "accounts_assessed": len(report.accounts),
            "accounts_planned": len(report.scope.targets),
            "accounts_dropped": len(report.scope.dropped_accounts),
            "regions_assessed": len(report.scope.regions),
            "regions_remaining": len(report.scope.remaining_regions),
            "regions_dropped": len(report.scope.dropped_regions),
            "services": list(report.services),
            "checks_evaluated": len(report.verdicts),
            "gaps": len(report.fails),
            "passes": len(report.passes),
            "unassessed": len(report.skips),
            "api_calls": report.api_calls,
            "throttled_calls": report.throttled_calls,
            "faulted_calls": report.faulted_calls,
            "credential_refreshes": report.credential_refreshes,
            "calls_by_service": dict(report.calls_by_service),
            "calls_by_error_type": dict(report.calls_by_error_type),
            "pass_seconds": dict(report.pass_seconds),
            "deadline_seconds": report.deadline_seconds,
            "deadline_skips": report.deadline_skips,
            "counts": dict(report.counts),
        },
    )
    if write_error:
        logger.warning("could not write the run summary: %s", for_log(write_error))


def _members_unresolved_error(scope: AssessmentScope) -> str:
    """Say that the organization's accounts could not be listed, and what would fix it from here.

    The fix depends on where the run is. From the management account a refused ListAccounts is a
    permission on the agent's role. From any other account it is usually that the account is not a
    delegated administrator, since the Organizations read APIs answer only the management account
    and registered delegated administrators.

    Args:
        scope: The resolved scope, whose ``members_unresolved`` is non-empty.

    Returns:
        The error line for the report.
    """
    message = (
        f"the organization's accounts could not be listed ({scope.members_unresolved}), so "
        f"only {scope.caller_id} and the designated accounts were assessed; any other "
        f"account's findings were left untouched"
    )
    if scope.management_account_id and scope.caller_id != scope.management_account_id:
        message += (
            f". {scope.caller_id} is not the management account "
            f"({scope.management_account_id}), so it can read the organization only as a "
            f"registered delegated administrator: register it for a service (in the SRA, the audit "
            f"account administers GuardDuty, Security Hub and Config), or run from the management "
            f"account"
        )
    return message


def run_assessment(
    region: str = "",
    services: Optional[Sequence[str]] = None,
    working_directory: str = "",
) -> Tuple[Optional[AssessmentReport], Optional[ErrorResponse]]:
    """Assess an environment against the SRA check registry and record the gaps it has.

    Deterministic from end to end: which checks run is data, each verdict is code over an AWS
    response, and every field of a recorded finding that is not an observation comes from the
    registry. No model is consulted, and no check is defaulted to a pass.

    One credential set, the whole organization: the accounts the caller is not are read by assuming
    ``SraAgentCustomerRole`` in each, so a check is graded in the account whose SRA role it names
    rather than skipped for being somewhere else. An account the role is not deployed in costs its
    own checks and nothing more -- they are reported unassessed carrying the AWS error -- and a run
    from an account with no role deployed anywhere behaves exactly as it did before.

    One Region per run. A run is one MCP tool call, and one Region of a large organization is what
    fits in the time a client gives a tool call; the approved Regions after this run's are on
    ``scope.remaining_regions``, for one more run each. The organization-wide checks, recorded
    against ``global``, are graded in the home Region's run alone (``scope.assesses_global``).

    And a deadline on the run (``_deadline``), from the start of this function. Past it no AWS call
    is made and no pass is waited for; what was not reached is reported unassessed with the
    ``deadline_exceeded`` type, and what was reached is recorded as usual. Recording is not under
    the deadline, because a write refused for lack of time would throw away every verdict the run
    did reach. So the deadline bounds when this returns, give or take the recording, and not when
    an abandoned pass stops: one already inside an AWS call finishes that call in the background.

    Args:
        region: The Region to assess, and the region every identity and organization lookup is
            made in. With approved Regions in context.json it must be one of them, and "" means
            the first. Without any, "" means AWS_REGION.
        services: Registry service names to restrict the run to, matched case- and
            punctuation-insensitively. None assesses all five. A service left out still evaluates
            the checks it owes (``ServiceModule.owed_when_unselected``), its global ones only in
            the home Region's run.
        working_directory: Base directory holding the .sra folder. Defaults to the session's
            working directory.

    Returns:
        A ``(report, error)`` pair; exactly one is non-None. The error is reserved for the
        failures that make an assessment impossible rather than incomplete: an unusable region
        or working directory, a Region context.json does not approve, and an unresolvable caller
        identity. Everything else, a service that broke, a region that was dropped, a write that
        failed, a deadline that cut the reading short, is reported inside the report, because a
        partial assessment recorded honestly is worth more than none.
    """
    deadline_seconds = resolve_assessment_deadline_seconds()
    with call_deadline(deadline_seconds):
        return _assess(region, services, working_directory, deadline_seconds)


def _deadline_error(report_skips: int, deadline_seconds: float) -> str:
    """Say that the deadline cut the reading short, and what to do about it.

    Args:
        report_skips: How many SKIPs the deadline caused.
        deadline_seconds: The deadline.

    Returns:
        The run-level error.
    """
    return (
        f"the assessment reached its {deadline_seconds:g}-second deadline before it had read "
        f"everything, so {report_skips} check result(s) are unassessed with skip_type "
        f"deadline_exceeded and their previously recorded findings were left as they were. Re-run "
        f"this Region with services narrowed to the ones those checks belong to. "
        f"{ASSESSMENT_DEADLINE_ENV} sets the deadline; raise it only for an MCP client that allows "
        f"a tool call longer than that"
    )


def _assess(
    region: str,
    services: Optional[Sequence[str]],
    working_directory: str,
    deadline_seconds: float,
) -> Tuple[Optional[AssessmentReport], Optional[ErrorResponse]]:
    """Run ``run_assessment``'s body, under the deadline it set.

    Args:
        region: As for ``run_assessment``.
        services: As for ``run_assessment``.
        working_directory: As for ``run_assessment``.
        deadline_seconds: The deadline already set, to report.

    Returns:
        As for ``run_assessment``.
    """
    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error:
        return None, dir_error

    modules, service_errors = _select_services(services)
    # Timed separately from the evaluation below, and counted, because at organization scale this
    # stopped being the cheap part. Resolving the scope is an sts:GetCallerIdentity, a
    # DescribeOrganization and a ListAccounts, and ListAccounts pages twenty at a time -- so a
    # three-hundred-account organization spends fifteen sequential requests here before the
    # evaluation clock starts. A wall-clock budget is measured from when the customer asked, so
    # leaving this outside every reported number would undercount the run by an amount that grows
    # with the organization.
    #
    # Kept as its own field rather than folded into elapsed_seconds: the two phases have different
    # fixes. Slow enumeration is Organizations being slow at a size, slow evaluation is the pools or
    # a throttle, and a single total cannot tell a reader which they are looking at.
    scope_started = time.perf_counter()
    # Attributed like the evaluation below: resolving the scope is the assessment reading AWS on its
    # own behalf, so its GetCallerIdentity, DescribeOrganization and ListAccounts belong to the
    # assessment rather than to whatever asked for one. Attributed separately because this phase can
    # return early, and an attribution that only covered the evaluation would leave the calls of a
    # run that failed here looking agent-initiated.
    with attributed_to(_ASSESSMENT_ATTRIBUTION), count_calls() as scope_counters:
        scope, scope_error = resolve_scope(region, effective_dir)
    scope_seconds = round(time.perf_counter() - scope_started, 1)
    scope_totals = scope_counters.snapshot()
    if scope_error or scope is None:
        return None, scope_error
    # The one Region the scope chose, which is where every identity and organization lookup below
    # is made.
    effective_region = scope.regions[0]

    if not modules:
        # Nothing selected means nothing was assessed, so no finding may be written: a scope
        # declared with an empty batch resolves every open finding in it, which would report
        # the customer's whole backlog as fixed on the strength of a misspelled service name.
        #
        # What *is* carried is the cost. Resolving the scope already made real calls -- the
        # organization was listed, the caller identified -- and a report that left them at zero
        # would be a run that finished quickly by measuring less, which is the blind spot the rest
        # of this accounting exists to close. The run summary is written for the same reason: it is
        # a record of what the run spent, not a finding, so the rule above does not cover it.
        report = AssessmentReport(
            scope=scope,
            services=(),
            errors=tuple(service_errors)
            + ("no known service was selected, so nothing was assessed or recorded",),
            scope_seconds=scope_seconds,
            deadline_seconds=deadline_seconds,
            **_call_fields(scope_totals),
        )
        _write_run_summary(report, effective_dir)
        return report, None

    logger.info(
        "Assessing %s in %s across %d account(s) from %s: %s",
        [m.service for m in modules],
        scope.regions,
        len({target.account_id for target in scope.targets}),
        scope.caller_id,
        [target.account_id for target in scope.targets],
    )
    # Started here rather than at the top of the function: argument validation is not the expensive
    # part and not something a caller can change. Scope resolution is neither of those either, but
    # it is not free at scale, so it is timed into ``scope_seconds`` above rather than left out of
    # every number. perf_counter because it is monotonic, a clock that steps backwards mid-run would
    # report a negative duration.
    started = time.perf_counter()

    # Resolved once, here, and not inside a pass. Two reasons it has to be exactly here: every pass
    # would otherwise make the same call and get the same answer, and a pass runs inside
    # ``target_account(target.route)``, where ``safe_call`` would sign the CloudFormation read by
    # assuming the customer role in the account being read -- asking a member account about the
    # StackSet that was supposed to deploy to it.
    #
    # Scoped to the run rather than published and left, because the MCP server process outlives many
    # runs and a map from a rollout that has since moved on would classify against a state of the
    # world that no longer holds. Resolved only when some pass will actually assume a role: a run
    # entirely on ambient credentials has no customer role in question and no reason to pay the
    # call. The management account is published with it so a refusal there can name both of its
    # remedies; see ``helpers/role_deployment``.
    # Counted over the same window the clock covers, so the two numbers describe one run rather
    # than two overlapping ones. The role-deployment lookup is inside it deliberately: it is two
    # CloudFormation calls this run makes, and a total that left them out would not reconcile with
    # what the customer's CloudTrail shows for the same minutes.
    # Attributed over the same window as the counters, and for a related reason. The assessment's
    # lookups each emit a metric of their own -- deliberately, so a slow run can be traced to a
    # lookup -- and without this they are indistinguishable from calls an agent chose to make, which
    # made "how many tools did the model decide to call" unanswerable. Marks rather than suppresses:
    # both readings survive. Propagates into the account and region fan-outs the same way the
    # counters do, through copy_context().
    with attributed_to(_ASSESSMENT_ATTRIBUTION), count_calls() as counters:
        # Inside the counted window, per the note above; only the shape is split out.
        needs_role_lookup = any(target.route for target in scope.targets)
        rollout = (
            resolve_role_deployments(
                effective_region,
                scope.management_account_id,
                scope.caller_id,
                management_role_absent=scope.management_role_absent,
            )
            if needs_role_lookup
            else RoleDeploymentRead()
        )
        with role_deployments(rollout.deployments, scope.management_account_id):
            if {module.service for module in modules} & _BUCKET_OWNERSHIP_SERVICES:
                # Once per run, like the role deployment record, and for the same two reasons:
                # every pass would ask the same question, and inside a pass the call would be
                # routed to that pass's account. ListBuckets answers only for its caller.
                scope = scope.with_log_archive_buckets(
                    list_log_archive_buckets(
                        scope.log_archive_account_id, scope.caller_id, effective_region
                    )
                )
            evaluated = _evaluate(modules, scope)
        verdicts_by_account = evaluated.verdicts_by_account
        # Lifted for the write: see ``run_assessment``. Its one AWS call, the caller's identity, is
        # normally answered from the cache the scope resolution filled.
        with no_call_deadline():
            counts, rejected, path, total, record_errors = record(
                verdicts_by_account, scope, effective_dir, effective_region
            )
    # Snapshotted rather than kept: the counter is still writable by anything holding a reference,
    # and a frozen report whose numbers can change afterwards is not a report.
    #
    # Merged with the scope phase's tally so the reported total is every call the run made. Two
    # counters rather than one spanning both phases because the scope resolution can return early
    # on an error, and a counter still open at that return would report nothing at all.
    call_totals = _merge_totals(scope_totals, counters.snapshot())
    errors = list(service_errors) + evaluated.errors + record_errors
    deadline_skips = sum(
        1
        for batch in verdicts_by_account.values()
        for verdict in batch
        if verdict.is_skip and verdict.skip_type == ErrorType.DEADLINE_EXCEEDED.value
    )
    if deadline_skips:
        # First, like the lost fan-out below and for the same reason: it explains much of what
        # follows it, here every SKIP of that type.
        errors.insert(0, _deadline_error(deadline_skips, deadline_seconds))
    if scope.members_unresolved:
        # A lost fan-out is a smaller assessment for the same reason a cap is, so it is reported the
        # same way. Without this the run assesses the caller and the designated accounts, says
        # nothing about the members it never reached, and reads as a clean organization-wide pass.
        #
        # First in the list, because it is usually the cause of much of what follows it: the same
        # refusal costs every Organizations check and every member account's pass.
        errors.insert(0, _members_unresolved_error(scope))
    if rollout.note:
        # Once for the run, not once per refused account: it explains why every refusal in the run
        # reads as access_denied.
        errors.append(rollout.note)
    if scope.dropped_regions:
        errors.append(
            f"context.json approves more regions than an assessment covers "
            f"({MAX_APPROVED_REGIONS}); {scope.dropped_regions} cannot be assessed and their "
            f"findings were left untouched"
        )
    if scope.dropped_accounts:
        # A cap that reports itself is a smaller assessment and a cap that does not is a wrong one
        # but what this cap costs is now much narrower than it was, and saying "not assessed"
        # would understate the run rather than overstate it. These accounts were not *assumed into*,
        # so every check readable from a delegated administrator still answered for them; what they
        # lost is the account-local residue, which is the only thing left that needs a principal
        # inside the account. Named so a reader can tell which of the two happened.
        errors.append(
            f"the organization has more accounts than one run assumes a role in "
            f"({resolve_max_accounts_per_run()}); {scope.dropped_accounts} were read only through "
            f"the organization-level sources, so {sorted(account_local_checks())} were not graded "
            f"there and their previously recorded findings for those checks were left untouched. "
            f"Set {MAX_ACCOUNTS_PER_RUN_ENV} to assume a role in more accounts per run"
        )

    report = AssessmentReport(
        scope=scope,
        services=tuple(m.service for m in modules),
        owed_checks=_owed_checks(modules, scope),
        by_account=MappingProxyType(
            {account_id: tuple(batch) for account_id, batch in verdicts_by_account.items()}
        ),
        counts=MappingProxyType(dict(counts)),
        rejected=tuple(rejected),
        path=path,
        total=total,
        errors=tuple(errors),
        elapsed_seconds=round(time.perf_counter() - started, 1),
        scope_seconds=scope_seconds,
        pass_seconds=MappingProxyType(evaluated.seconds_by_account),
        deadline_seconds=deadline_seconds,
        deadline_skips=deadline_skips,
        **_call_fields(call_totals),
    )
    logger.info(
        "Assessment complete across %d account(s) in %.1fs (%.1fs scope + %.1fs evaluate): "
        "%d checks evaluated, %d gaps, %d passes, %d unassessed; "
        "%d recorded, %d updated, %d resolved; %d AWS call(s), %d throttled, %d faulted",
        len(report.accounts),
        report.scope_seconds + report.elapsed_seconds,
        report.scope_seconds,
        report.elapsed_seconds,
        len(report.verdicts),
        len(report.fails),
        len(report.passes),
        len(report.skips),
        counts["recorded"],
        counts["updated"],
        counts["resolved"],
        report.api_calls,
        report.throttled_calls,
        report.faulted_calls,
    )
    _write_run_summary(report, effective_dir)
    if len(report.pass_seconds) > 1:
        # The five slowest, not all of them: a hundred-account run would otherwise put a hundred
        # numbers in a log line, and what a reader is deciding from this is whether the tail is one
        # account or all of them.
        logger.info(
            "Slowest account passes: %s",
            ", ".join(
                f"{account_id} {spent:.1f}s" for account_id, spent in report.slowest_passes[:5]
            ),
        )
    return report, None
