# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Gap analysis (Agent 1): what does this environment fail against the SRA, and why.

Every verdict here is decided by code. The module used to prompt a Strands Agent, parse JSON out
of its reply and forward whatever it said; it now calls ``sra_agent_core.assess``, which evaluates
each catalogued check as a function of an AWS response. ``run_gap_analysis`` keeps its name,
signature and callers -- the MCP endpoint, ``agents/__init__`` and the two ``bin/`` scripts -- and
its body is a thin adapter over the report the runner produces.

The reason for the change is what the old path could not produce. A model describing a gap in
prose gave it no check id, so the finding had no identity to re-match on the next run, no
registry-backed severity or remediation, and nothing to export; six required fields of an exported
finding came out empty. A gap it could not map to a check was reported as ``unmapped`` and written
nowhere. Both problems are gone by construction: a predicate names its check before it runs, so a
finding cannot be unmapped, and every field that is not an observation comes from the registry.

What is deliberately different from the old result shape:

* ``severity`` is read from the check registry, not authored. The old code normalised whatever the
  model said to MEDIUM when it did not recognise it, which graded a gap by accident.
* ``unmapped`` is gone -- a deterministic predicate always names its check.
* ``unassessed`` is new, and is the honest half of the report: a check that was not evaluated is
  named with the reason, so "we looked and it is fine" and "we could not look" are never confused.
  Entries are grouped by (check_id, skip_type, evidence_source) with the accounts and regions
  listed, because a check skipped in twenty regions of fifty accounts for one reason is one fact
  repeated a thousand times. A classified group quotes one account's sentence, and
  ``reason_account`` says whose.
* ``model_id`` is accepted and ignored. Kept in the signature because the two ``bin/`` scripts and
  the MCP endpoint pass through it; there is no model left to point at.
* ``next_actions`` is new, and is the one field that is not a report. The gaps here are the input to
  a plan, and the rule that a plan must be written from retrieved SRA guidance was only ever stated
  in prose the MCP client is free to drop -- so it is stated on the payload instead, beside the
  findings it constrains. It constrains the next step, never a verdict in this one.

Usage::

    from sra_agent_core.agents.gap_analysis import run_gap_analysis

    result = run_gap_analysis(region="us-east-1")

One Region per call: with approved Regions in .sra/context.json, ``region`` must be one of them, ""
means the first, and ``summary.regions_remaining`` with ``next_actions`` name the ones after it.
"""

import logging
from collections import Counter
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from typing_extensions import TypedDict

from sra_agent_core.assess import AssessmentReport, run_assessment
from sra_agent_core.assess._scope import DESIGNATED_ACCOUNT_REASONS
from sra_agent_core.assess._verdict import Verdict
from sra_agent_core.checks import VALID_SEVERITIES, get_check
from sra_agent_core.helpers import (
    ErrorType,
    get_correlation_id,
    sanitized_call_message,
    set_correlation_id,
)
from sra_agent_core.helpers.observability import run_scope
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools.findings import REGION_GLOBAL

logger = logging.getLogger(__name__)

# Severity values the summary counts, in the order a report reads them. The registry's
# VALID_SEVERITIES is the vocabulary; these are the three the summary has a field for, and a row
# graded anything else is still counted in total_gaps rather than being dropped.
# How many of the slowest account passes reach the payload. Five because the question it answers is
# whether the slow tail is one account or the whole organization, and five is enough to tell those
# apart at any size while staying a fixed cost in a payload a model reads. The same five the run's
# log names, deliberately: two different top-N would have a reader reconciling them.
_SLOWEST_PASSES_REPORTED = 5

_SEVERITY_HIGH = "HIGH"
_SEVERITY_MEDIUM = "MEDIUM"
_SEVERITY_LOW = "LOW"

# What has to happen before these gaps become advice, carried on the result itself.
#
# The obligation to consult the knowledge base first cannot live only in prompts/system_prompt.txt,
# which reaches the model as FastMCP(instructions=...) -- optional in MCP, and discarded by Kiro.
# There, a full assessment-to-user-stories flow can complete with zero retrievals: the tool is
# registered and never chosen, because nothing the client delivers says it has to be. A response
# payload is a channel no client can drop, so the directive rides here beside the findings it
# applies to rather than in prose upstream of them.
#
# None of it touches a verdict. Which checks ran, what failed, and how each gap is graded and
# remediated are decided above -- by code over an AWS response, from the registry -- and no
# retrieved passage may revise any of that. These actions are about what the *next* step may claim.
_GROUNDING_ACTION = (
    "Retrieve the SRA guidance for these gaps before recommending anything or writing a plan from "
    "them. Each finding already carries the registry's title, severity and remediation, which is "
    "what to fix; the SRA's reasoning for it is in the knowledge base and is not in this result. "
    "Do not supply that reasoning from your own knowledge of the SRA -- a story saved from this "
    "assessment must cite either the check id of the gap it closes or a source retrieved for this "
    "project, and one citing anything else is refused when the plan is saved."
)

# The clean-run case, which needs its own sentence rather than the one above. "No gaps" invites two
# wrong readings -- that the catalog is fully covered, and that there is nothing left to advise on
# -- and an agent that goes on to advise anyway is exactly the one that must still retrieve first.
_NO_GAPS_ACTION = (
    "No gaps were found in what this run assessed, which is not the same as nothing being left to "
    "do. Read unassessed before reporting a clean result, and retrieve the SRA guidance for any "
    "topic you go on to advise on rather than answering from your own knowledge of the SRA."
)

# Stated as an action and not only as a count, because ``summary.unassessed`` is a number a report
# can round past. The distinction it protects is the one this module exists to keep: "we looked and
# it is fine" is a finding, "we could not look" is not.
_NOT_ASSESSED_ACTION = (
    "{count} check(s) in the catalog were not evaluated and are listed in unassessed with the "
    "reason for each. A check nobody could look at is not a passing one: tell the customer what "
    "went unassessed rather than counting it as covered. An entry covers every account in its "
    "accounts list; where it names a reason_account, the reason is that one account's sentence "
    "quoted for the whole row, so do not report the failure as belonging to the account the "
    "sentence happens to name."
)

# Checks skipped for a missing or unnamed designated account share one reason and are reported as
# one action.
_DESIGNATED_ACCOUNT_ACTION = (
    "{count} check(s) were not evaluated for one shared reason: {reason}. Report them to the "
    "customer as that one reason with this list of checks, not as a row each: {check_ids}."
)

# One Region per run, so a run in an organization approving several is a part of the assessment
# and has to say which part. Stated as an action because ``summary.regions_remaining`` is a list a
# report can leave out, and the failure it prevents is the model describing one Region's result as
# the whole assessment. It names only the Regions after this one (``remaining_regions``), so a model
# following each run's action makes one run per Region rather than going back to one already done.
# A deadline retry of a Region names the same later Regions as its first run, so the action says to
# run only those not already run.
_REMAINING_REGIONS_ACTION = (
    "This run assessed {region} only. context.json approves {count} Region(s) after it: "
    "{regions}. Run the gap analysis once for each of them not already run in this assessment, "
    "in that order, with region set to that Region, before describing the assessment as "
    "complete. A retry of this Region lists the same Regions as its first run did, whether or "
    "not they have run since. Each of those runs names only the Regions after its own, so the "
    "list ends with the last approved Region. Each run records its own Region and leaves the "
    "other Regions' findings as they were. {global_note}"
)
# The last approved Region's run, which has no Regions after it to name. Still an action when it is
# not the home Region's run, since the Regions before it, the home Region's among them, may not
# have been run.
_LAST_REGION_ACTION = (
    "This run assessed {region} only, the last Region context.json approves. {earlier_note}"
)
_GLOBAL_ASSESSED_NOTE = (
    "The organization-wide checks, reported against global, were assessed in this run and are not "
    "repeated in the others."
)
# A run that is not the home Region's: the chain of runs is complete only from the home Region, and
# a run cannot know which approved Regions before it were run (``remaining_regions``), so it names
# them as each needing a run if one has not been made, rather than as done.
_EARLIER_REGIONS_NOTE = (
    "Each approved Region before {region} ({earlier}) needs a run if one has not been made. Only "
    "the run for {home} assesses the organization-wide checks, reported against global, so none "
    "of those checks is in this result."
)

# The deadline cutting a run short. Its own action, apart from _NOT_ASSESSED_ACTION, because this is
# the one SKIP the environment had nothing to do with and the one the caller can clear by running
# again, narrowed: telling a customer "not assessed" for it, and no more, leaves them with a gap in
# coverage nobody is going to close.
_DEADLINE_ACTION = (
    "This run reached its {seconds:g}-second deadline before it had read everything, so {count} "
    "check(s) are in unassessed with skip_type deadline_exceeded, in {services}. They were not "
    "evaluated and their recorded findings were left as they were. Run the gap analysis again for "
    "{region} with services narrowed to {services} to finish them, and report them as not yet "
    "assessed until then."
)

# The run that never started. The findings list is empty here for a reason that has nothing to do
# with the environment, and the failure mode is a model filling that silence from memory -- the
# same substitution an unreachable knowledge base used to invite.
_DID_NOT_RUN_ACTION = (
    "The assessment did not run, so no check was evaluated and nothing was recorded. Do not read "
    "the empty findings list as a clean result, and do not describe this environment's security "
    "posture from your own knowledge in place of an assessment. Report the error to the customer "
    "and what is needed to run it."
)


class GapFinding(TypedDict):
    """One gap between the assessed environment and an SRA recommendation, wherever it was found.

    One entry per *gap*, not per (gap, account, region). A hundred-account organization failing the
    same check in every account is one fact about a hundred accounts, and it used to be a hundred
    entries repeating the same title, service, severity and gap description, two thousand of them
    for twenty failing checks, which is a report no model can read and no human wants to. The
    accounts are listed instead, which is the shape ``UnassessedCheck`` already had.

    ``check_id`` is what makes a gap recordable: it gives the finding an identity, and the
    registry supplies the title, service and severity that appear here. ``current_state`` and
    ``gap_description`` are the only two fields that come from the assessment itself -- what was
    observed, and why it differs from the recommendation.

    Grouped on the gap *and* the remediation variant, not on the check id alone. Two accounts can
    fail one check for different reasons and need different remediations, and merging those would
    hand a reader one instruction for two problems, the same reason ``UnassessedCheck`` groups on
    its reason.

    ``current_state`` and ``states`` are the two halves of one answer, and exactly one is
    populated. When every account observed the same thing, ``current_state`` carries it and
    ``states`` is empty, which is the common case and the one that keeps a hundred-account report
    small. When they differ, ``current_state`` is empty and ``states`` names each account's own
    observation, because a per-account observation is the whole point of recording where an
    observation was read, and summarising it away would undo that.

    ``evidence_source`` says where the observation was read from, which decides how far it
    reaches: an ``org_admin`` or ``aggregator`` answer was read once for the organization, and an
    ``account_local`` one was read inside the account it names. A reader deciding whether a gap
    applies to accounts the run never held credentials for needs that, and it is not recoverable
    from the text.
    """

    check_id: str
    title: str
    service: str
    severity: str
    account_count: int
    accounts: List[str]
    regions: List[str]
    current_state: str
    states: Dict[str, str]
    gap_description: str
    remediation_variant: Optional[int]
    evidence_source: str


class PassedCheck(TypedDict):
    """One check the environment satisfies, and the accounts it was confirmed in.

    Passes had no representation at all before this: the payload carried a single
    ``summary.passed`` integer, so "which accounts are confirmed clean for this check" was
    unanswerable from the report, and a reader could not tell a check that passed everywhere from
    one that passed in the two accounts a run happened to reach.

    No observation is carried. A passing observation is not actionable, there is nothing to fix
    and no remediation to select and the value of listing a pass is knowing where it holds,
    which is the accounts. That is also what keeps this bounded: one entry per check, however many
    accounts.
    """

    check_id: str
    title: str
    service: str
    account_count: int
    accounts: List[str]
    regions: List[str]
    evidence_source: str


class UnassessedCheck(TypedDict):
    """One check this run did not evaluate, and why.

    Reported rather than omitted because an unevaluated check is not a passing one, and the
    difference is what a customer needs to know before treating the report as complete. The
    reason names the missing thing, the account to run from, the AWS error, the tool that does
    not exist yet, so it is actionable rather than merely honest.

    ``accounts`` lists the accounts the check went unassessed in, rather than one entry per
    account: a run over an organization can fail to reach the same check in fifty accounts for one
    reason, and that is one fact about fifty accounts rather than fifty facts.

    ``evidence_source`` says which source the run would have read this check from, so a reader can
    tell a check that needs credentials in every account from one that needed a single delegated
    read that was refused. The two have different answers, deploy the role more widely, or fix
    one delegation, and the reason text alone does not separate them.

    ``skip_type`` is the same argument applied to the failure itself, and it is what a caller other
    than a person branches on. "We were refused here" and "the service is not enabled here" are the
    same missing verdict and opposite next steps, and telling them apart from the reason meant
    matching AWS error codes inside a sentence. It is also what makes the ``accounts`` list above
    true to its promise: the sentences AWS supplies name the account inside them, so grouping on the
    reason produced one entry per account and the classification is what collapses them.

    ``reason_account`` is the consequence of that collapse, made explicit. A classified group quotes
    one account's sentence for a row that covers all of them, and the sentence names that account
    and often the role ARN inside itself, so a reader given the reason and the accounts list and
    nothing else can reasonably write "the role is missing in 111122223333" about fifty accounts
    that are all missing it. Naming which account the quote came from is what stops that, and the
    field is populated only when it is a quote rather than the whole group's own reason -- for an
    unclassified skip the reason *is* the group key, every account in the group has exactly that
    sentence, and naming one would invite the misreading rather than prevent it. So it is non-empty
    exactly when ``skip_type`` is, and its emptiness says "this reason covers every account listed".

    This is a label on the reason, not the per-account detail itself. ``GapFinding`` answers the
    same question for observations by carrying ``states`` when accounts disagree; the equivalent
    here would be every account's sentence, which is the fifty-row report this grouping exists to
    avoid. The authoritative per-account answer is the stack-instance read, not AWS's sentence
    quoted at a reader, which is why this marks the scope of the quote rather than widening it.
    """

    check_id: str
    accounts: List[str]
    regions: List[str]
    reason: str
    reason_account: str
    skip_type: str
    evidence_source: str


class GapSummary(TypedDict):
    """What the run covered and what it concluded.

    ``total_gaps``, ``passed`` and ``unassessed`` together account for every check-and-region the
    run touched, which is the arithmetic that shows how much of the catalog the report actually
    speaks for. All three count *verdicts*, so all three grow with the number of accounts.

    ``distinct_gaps`` is the one count that does not: it is how many rows the ``findings`` list
    holds, one per distinct gap however many accounts have it. Both numbers are worth having and
    reading one as the other is the mistake this pair exists to prevent, a hundred-account
    organization failing twenty checks everywhere reports two thousand gaps against twenty distinct
    ones, and "twenty" is the size of the problem while "two thousand" is the size of the work.

    Neither is a count of check ids, which is what the name it used to carry invited: a row is
    keyed on ``(check, gap, variant, source)``, so one check failing two different ways is two
    rows.

    ``account_id`` is the account the run was made *from* and ``accounts_assessed`` the accounts it
    was *about*. They differ whenever the run reached past its own account, and the counts above
    are sums over all of them, so reading coverage against ``account_id`` alone divides a whole
    organization's checks by one account's catalog.
    """

    total_gaps: int
    distinct_gaps: int
    high: int
    medium: int
    low: int
    passed: int
    unassessed: int
    # The services the caller selected.
    services_checked: List[str]
    # Check ids evaluated although their service is not in ``services_checked``:
    # SRA-ORGANIZATIONS-08 or -09 while context.json records that designated account absent. Their
    # verdicts are in ``findings`` or ``passes`` like any other, and the rest of their service is
    # in ``unassessed``.
    owed_checks: List[str]
    # The one Region this run assessed, as a list for the reader that sums Regions across runs.
    regions_assessed: List[str]
    # The approved Regions after this run's, in approved order (``scope.remaining_regions``). Each
    # needs a run of its own before the assessment is complete; ``next_actions`` says so in words.
    # The home Region's run, the first approved, lists every other approved Region, and each later
    # run fewer. Empty for the last approved Region's run and for a run with no others approved.
    regions_remaining: List[str]
    accounts_assessed: List[str]
    account_id: str
    # The Region this run assessed, which is also where its identity and organization lookups were
    # made: the one asked for, or the first approved Region when none was.
    region: str
    # Wall clock for evaluating and recording, in seconds. Reported because the cost of assessing
    # an organization is a design constraint now: reading a source once for the organization is
    # only worth doing if it is actually cheaper than reaching into each account, and a run that
    # says how long it took is the only thing that can settle that.
    elapsed_seconds: float
    # Resolving the scope -- who the caller is, and which accounts the organization holds -- and the
    # sum of the two, which is what a wall-clock budget is measured against. Reported because
    # ListAccounts pages twenty at a time, so enumeration grows with the organization while
    # evaluation grows with the plan, and a report naming only the second would flatter every large
    # run. ``total_seconds`` is stated rather than left to be added, so two runs are never compared
    # on different halves of the same measurement.
    scope_seconds: float
    total_seconds: float
    # What the run spent at the AWS API. Here beside the clock rather than left to the log because
    # a caller shown only a duration cannot tell a run that was slow from a run that was throttled,
    # and those have opposite responses -- widen nothing versus narrow the pool.
    #
    # Two numbers rather than a rate: ``throttled_calls`` understates what AWS refused by a bounded
    # amount, since botocore retries a throttle several times inside one call and reports none of
    # it, so a ratio computed from these would look better than the truth.
    api_calls: int
    throttled_calls: int
    # The few slowest account passes, each ``{"account_id": ..., "seconds": ...}``, slowest first.
    #
    # The bounded form of ``AssessmentReport.pass_seconds`` rather than the whole mapping, and that
    # is the point: the full per-account timings are deliberately not in this payload, because a
    # hundred-account run would put a hundred numbers in front of a model with no use for them, and
    # they are already on the report and in .sra/metrics.jsonl for whoever is tuning the pools. What
    # a reader of *this* needs is the one thing a total cannot say -- whether the tail was one
    # account or all of them -- and the top few answer that at any organization size.
    slowest_passes: List[Dict[str, Any]]


class RecordedSummary(TypedDict):
    """What reached .sra/findings.json.

    ``unassessed`` counts previously open findings this run could not re-check, which were left
    open rather than resolved. ``rejected`` should always be empty: a rejection means a predicate
    produced something unrecordable, which is a bug in the predicate and not a fact about the
    environment.
    """

    recorded: int
    updated: int
    resolved: int
    unassessed: int
    rejected: List[Dict[str, object]]
    path: str


class GapAnalysisResult(TypedDict):
    """Complete gap analysis result returned by run_gap_analysis.

    ``next_actions`` is the only field that is not a report of what happened: it states what the
    caller may and may not do with the rest, and it is on the payload because that is a channel
    every MCP client delivers. See _GROUNDING_ACTION for why the rule could not stay in prose.
    """

    findings: List[GapFinding]
    passes: List[PassedCheck]
    unassessed: List[UnassessedCheck]
    summary: GapSummary
    recorded: RecordedSummary
    errors: List[str]
    next_actions: List[str]


def _empty_recorded() -> RecordedSummary:
    """Build the recorded block for a run that wrote nothing.

    Returns:
        A RecordedSummary with zero counts, used when the assessment could not start.
    """
    return {
        "recorded": 0,
        "updated": 0,
        "resolved": 0,
        "unassessed": 0,
        "rejected": [],
        "path": "",
    }


def _findings_of(report: AssessmentReport) -> List[GapFinding]:
    """Render every FAIL as a reportable gap, grading it from the registry.

    The account on each gap is the one the verdict is about, which for a run that fanned out over
    an organization is not the account the tool was called from. Taking it from the caller instead
    -- which this used to do, when a run only ever assessed one account -- would point a customer
    at the wrong console for every gap outside it.

    Args:
        report: The assessment report.

    Returns:
        One GapFinding per FAIL, in evaluation order. A verdict naming a check the registry does
        not know is dropped rather than reported ungraded, since there is no title, severity or
        remediation to attach -- but Verdict's constructor rejects such an id outright, so this
        is unreachable short of the registry being reloaded mid-run. Kept because the alternative
        to a guard is an unchecked Optional, and dropping one gap is a better failure than an
        AttributeError that discards the report.
    """
    grouped = _grouped(
        _in_the_registry(report.attributed_fails, "reporting it as a gap"),
        lambda verdict: (
            verdict.check_id,
            verdict.gap,
            verdict.variant,
            verdict.evidence_source,
        ),
        with_observations=True,
    )

    findings: List[GapFinding] = []
    for (check_id, gap, variant, source), entry in grouped.items():
        check = get_check(check_id)
        distinct = set(entry["observed"].values())
        shared = distinct.pop() if len(distinct) == 1 else ""
        findings.append(
            {
                "check_id": check_id,
                "title": check.title if check else "",
                "service": check.service if check else "",
                "severity": (check.severity or "") if check else "",
                "account_count": len(entry["accounts"]),
                "accounts": sorted(entry["accounts"]),
                "regions": sorted(entry["regions"]),
                "current_state": shared,
                "states": {} if shared else dict(sorted(entry["observed"].items())),
                "gap_description": gap,
                "remediation_variant": variant,
                "evidence_source": source,
            }
        )
    return findings


def _skip_group_key(verdict: Verdict) -> Tuple[Any, ...]:
    """Decide what makes two skips one row of the report.

    The check and the evidence source are in the key for the same reason the other report blocks
    put them there: a group spanning two sources would be two facts needing two answers.

    The reason is in the key only for a skip nothing classified, and that asymmetry is the point. An
    unclassified skip's reason *is* the distinguishing fact, "this check must run from the audit
    account" and "no tool retrieves this evidence yet" are different problems with different
    remedies, and collapsing them would report one and hide the other. A classified skip's reason is
    AWS's sentence about one account, which names that account and often the role ARN inside itself,
    so keying on it split one deployment mistake into one row per account: the fifty-account
    organization with no customer role produced fifty rows per check, in a report whose purpose is
    to say the opposite. Every one of those rows called for the same next step, which is exactly
    what the classification names.

    Args:
        verdict: A SKIP verdict.

    Returns:
        The group key.
    """
    return (
        verdict.check_id,
        verdict.skip_type,
        verdict.evidence_source,
        "" if verdict.skip_type else verdict.reason,
    )


def _grouped(
    attributed: Sequence[Tuple[str, Verdict]],
    key: Callable[[Verdict], Tuple[Any, ...]],
    with_observations: bool = False,
) -> Dict[Tuple[Any, ...], Dict[str, Any]]:
    """Collapse attributed verdicts into one entry per key, collecting where each one applies.

    The one loop the three report blocks share. They differ only in what makes two verdicts the same
    row -- a gap groups on ``(check, gap, variant, source)``, a pass on ``(check, source)``, a SKIP
    on ``(check, reason, source)`` and having the keys side by side in three call sites
    makes that difference visible, where three copies of the loop hid it.

    Args:
        attributed: ``(account_id, verdict)`` pairs, already narrowed to one verdict kind.
        key: What makes two verdicts one row.
        with_observations: Whether to keep each account's own evidence text. Only the gaps need it;
            a pass carries no observation worth reporting and a SKIP carries its reason in the key,
            so for those this would build a dict of every verdict in the run and then discard it.

    Returns:
        One entry per key in first-seen order, each with the ``accounts`` and ``regions`` it covers
        as sets, ``observed`` mapping where an observation was made to what was seen, and ``first``
        holding the verdict that opened the group, so a caller can read a field off the verdict
        rather than recover it by destructuring the key, which only works for a key whose every
        element is a field.

        ``first_account`` is which account that opening verdict came from, and it is here because a
        verdict does not carry one: the account is attached outside the verdict, in the pairs this
        walks, so a caller reporting any per-account text off ``first`` has no way to say whose it
        is. Only ``_unassessed_of`` needs it today, to name the account whose sentence a group
        quotes, but the reason it is needed is a property of ``first`` rather than of that caller.
    """
    grouped: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    for account_id, verdict in attributed:
        entry = grouped.setdefault(
            key(verdict),
            {
                "accounts": set(),
                "regions": set(),
                "observed": {},
                "first": verdict,
                "first_account": account_id,
            },
        )
        entry["accounts"].add(account_id)
        entry["regions"].add(verdict.region)
        if with_observations:
            # Keyed by account and region together, because a regional check can be failing for
            # different reasons in two regions of one account and naming only the account would keep
            # one of them. Collapsed to nothing at all by the caller when every observation agrees,
            # which is the case that makes a hundred-account report readable.
            entry["observed"][_observed_at(account_id, verdict.region)] = verdict.evidence
    return grouped


def _in_the_registry(
    attributed: Sequence[Tuple[str, Verdict]], purpose: str
) -> List[Tuple[str, Verdict]]:
    """Drop any verdict naming a check the registry does not know, loudly.

    Unreachable short of the registry being reloaded mid-run, because ``Verdict``'s constructor
    rejects an unknown check id outright. Kept because the alternative to a guard is an unchecked
    Optional on every ``check.title`` below, and dropping one row is a better failure than an
    AttributeError that discards the whole report.

    Args:
        attributed: ``(account_id, verdict)`` pairs.
        purpose: What the caller was about to do with them, for the log line.

    Returns:
        The pairs whose check the registry knows.
    """
    kept = []
    for account_id, verdict in attributed:
        if get_check(verdict.check_id) is None:
            logger.error(
                "A predicate produced a verdict for %s, which is not in the registry; not %s",
                verdict.check_id,
                purpose,
            )
            continue
        kept.append((account_id, verdict))
    return kept


def _observed_at(account_id: str, region: str) -> str:
    """Name where one observation was made, for a per-account state map.

    Args:
        account_id: The account the verdict is about.
        region: The region it reports, or ``REGION_GLOBAL``.

    Returns:
        The account alone for a global check, which has one observation per account and reads worse
        with a region nobody asked about, and the pair otherwise.
    """
    return account_id if region == REGION_GLOBAL else f"{account_id} in {region}"


def _passes_of(report: AssessmentReport) -> List[PassedCheck]:
    """Group every PASS by check, listing the accounts it holds in.

    Reported at all because a count could not answer the question a customer actually has. ``passed:
    412`` says nothing about whether a given check is satisfied everywhere or only in the accounts a
    run reached, and after the organization-level sources landed those two are genuinely different:
    a check answered from a delegated administrator passes for a hundred accounts at once, and one
    still read per account passes only where a role is deployed.

    Args:
        report: The assessment report.

    Returns:
        One entry per (check_id, evidence_source), with the accounts and regions sorted so two runs
        of the same environment produce the same report. A verdict naming a check the registry does
        not know is dropped, for the same reason and with the same unreachability as in
        ``_findings_of``.
    """
    grouped = _grouped(
        _in_the_registry(report.attributed_passes, "reporting it as a pass"),
        lambda verdict: (verdict.check_id, verdict.evidence_source),
    )
    passes: List[PassedCheck] = []
    for (check_id, source), entry in grouped.items():
        check = get_check(check_id)
        passes.append(
            {
                "check_id": check_id,
                "title": check.title if check else "",
                "service": check.service if check else "",
                "account_count": len(entry["accounts"]),
                "accounts": sorted(entry["accounts"]),
                "regions": sorted(entry["regions"]),
                "evidence_source": source,
            }
        )
    return passes


def _unassessed_of(report: AssessmentReport) -> List[UnassessedCheck]:
    """Group every SKIP by what kind of absence it was, listing where it applies.

    A check gated out by account role, or whose service the caller filtered out, is skipped once
    per assessed region and, for a run that fanned out over an organization, once per account as
    well. Reporting each separately would bury the 67-row answer in a thousand lines saying the same
    thing, so the accounts and regions are listed on one entry instead.

    Grouped on ``skip_type`` rather than on the reason, and that is a fix rather than a
    simplification. The reason is a sentence, and the sentences AWS supplies name the account and
    the role ARN inside themselves: an organization whose customer role is missing everywhere
    produced one entry per account per check, fifty facts about one deployment mistake, in a
    report whose whole purpose is the opposite. The kind of absence is the same for all fifty, so
    keying on it collapses them and the accounts list says where.

    What that trades is precision inside a group: two accounts refused for genuinely different
    reasons share one entry, and the first reason seen is the one reported. That is the right way
    round, the classification is what decides the next step, and every reason in a group calls for
    the same one, but a reader chasing a specific account needs the account-level detail, which
    the StackSet stack-instance read supplies (``assess._role_rollout``).

    The quote is labelled rather than left to be misread: ``reason_account`` names the account
    whose sentence the row carries, because a sentence naming one account beside a list of fifty
    reads as a fact about the one it names. ``next_actions`` says the same thing to the model,
    which is the half that matters -- a reader of this report is usually a model composing prose for
    a customer, and it never sees this docstring.

    Args:
        report: The assessment report.

    Returns:
        One entry per (check_id, skip_type, evidence_source), in first-seen order, with the accounts
        and regions sorted so two runs of the same environment produce the same report.
    """
    # Read off the verdict that opened each group rather than out of the key. The other two report
    # blocks destructure their keys, which works because every element of those keys is a field;
    # this key's last element is "the reason, or nothing if the skip was classified", which is a
    # grouping decision and not a value to report. The first verdict carries all four fields
    # directly, and the reason it carries is the first-seen one, so the sentence a group reports is
    # stable between two runs of the same environment.
    return [
        {
            "check_id": entry["first"].check_id,
            "accounts": sorted(entry["accounts"]),
            "regions": sorted(entry["regions"]),
            "reason": entry["first"].reason,
            # Only for a classified skip, whose reason is one account's sentence quoted for the
            # whole group. An unclassified skip's reason is the group key, so every account listed
            # has that same sentence and naming one of them would say the opposite of the truth.
            "reason_account": entry["first_account"] if entry["first"].skip_type else "",
            "skip_type": entry["first"].skip_type,
            "evidence_source": entry["first"].evidence_source,
        }
        for entry in _grouped(report.attributed_skips, _skip_group_key).values()
    ]


def _summary_of(report: AssessmentReport, findings: List[GapFinding], region: str) -> GapSummary:
    """Build the summary counts from the report and the graded findings.

    The three counts are matched case-insensitively against the registry's vocabulary, and a
    severity outside it is logged. It should not happen, the grades come from checks.json, whose
    every row a registry test asserts against VALID_SEVERITIES, but the failure mode if it did is
    a report whose three counts silently sum to less than total_gaps, which reads as a clean bill
    on the checks it dropped.

    Args:
        report: The assessment report.
        findings: The graded gaps, whose severities the high/medium/low counts come from.
        region: The Region this run assessed, which is the region every identity lookup was made
            in.

    Returns:
        The summary.
    """
    # Counted per failing verdict rather than per row of ``findings``, because ``passed`` and
    # ``unassessed`` are verdict counts and three numbers that do not share a unit cannot be read
    # together. Aggregating the findings list was the whole point of doing so one row for a check
    # failing in a hundred accounts and it would have quietly made ``total_gaps: 20`` sit beside
    # ``passed: 4000``. ``distinct_gaps`` is the row count, named for what it is.
    # Graded off the findings rather than the registry a second time, so a check the registry does
    # not know is dropped from both or neither: absent from ``findings`` means absent here.
    severity_of = {
        str(finding["check_id"]): str(finding["severity"]).strip().upper() for finding in findings
    }
    severities = Counter(
        severity_of[verdict.check_id]
        for _, verdict in report.attributed_fails
        if verdict.check_id in severity_of
    )
    ungraded = sorted(set(severities) - VALID_SEVERITIES)
    if ungraded:
        logger.error(
            "The registry graded %d finding(s) with %s, which is outside %s; they are counted in "
            "total_gaps but in none of the high/medium/low counts",
            sum(severities[s] for s in ungraded),
            ungraded,
            sorted(VALID_SEVERITIES),
        )
    return {
        "total_gaps": sum(severities.values()),
        "distinct_gaps": len(findings),
        "high": severities[_SEVERITY_HIGH],
        "medium": severities[_SEVERITY_MEDIUM],
        "low": severities[_SEVERITY_LOW],
        "passed": len(report.passes),
        "unassessed": len(report.skips),
        "services_checked": list(report.services),
        "owed_checks": list(report.owed_checks),
        "regions_assessed": list(report.scope.regions),
        "regions_remaining": list(report.scope.remaining_regions),
        "accounts_assessed": list(report.accounts),
        "account_id": report.scope.caller_id,
        "region": region,
        "elapsed_seconds": report.elapsed_seconds,
        "scope_seconds": report.scope_seconds,
        "total_seconds": round(report.scope_seconds + report.elapsed_seconds, 1),
        "api_calls": report.api_calls,
        "throttled_calls": report.throttled_calls,
        "slowest_passes": [
            {"account_id": account_id, "seconds": spent}
            for account_id, spent in report.slowest_passes[:_SLOWEST_PASSES_REPORTED]
        ],
    }


def _next_actions_of(findings: List[GapFinding], unassessed: List[UnassessedCheck]) -> List[str]:
    """State what the caller must do before turning this report into advice.

    Takes the report artifacts whole, like the sibling builders, rather than the bool and the set
    of ids it reads today. Narrowing to ``unassessed_check_ids`` would hoist the distinct-check-id
    rule below into ``run_gap_analysis``, where there is no room to say why it is distinct ids and
    where ``test_one_check_skipped_for_two_reasons_counts_once``, which asserts that rule through
    this function, could no longer reach it.

    Args:
        findings: The graded gaps, which decide whether the first action is the grounding rule or
            the clean-run wording.
        unassessed: The grouped unevaluated checks, counted by distinct check id -- one check can be
            skipped two ways and so hold two entries, and reporting it as two unassessed checks
            would overstate the catalog.

    Returns:
        The actions, most-binding first. Never empty: even a run that found nothing has something
        to say about what it did not look at and what may not be answered from memory.
    """
    actions = [_GROUNDING_ACTION if findings else _NO_GAPS_ACTION]
    skipped = {entry["check_id"] for entry in unassessed}
    if skipped:
        actions.append(_NOT_ASSESSED_ACTION.format(count=len(skipped)))
    for reason in DESIGNATED_ACCOUNT_REASONS:
        # In first-seen order, which is the order the report lists them in.
        check_ids = list(
            dict.fromkeys(entry["check_id"] for entry in unassessed if entry["reason"] == reason)
        )
        if check_ids:
            actions.append(
                _DESIGNATED_ACCOUNT_ACTION.format(
                    count=len(check_ids), reason=reason, check_ids=", ".join(check_ids)
                )
            )
    return actions


def _coverage_actions_of(report: AssessmentReport) -> List[str]:
    """State what this run left for another run to do: other Regions, and checks past the deadline.

    Apart from ``_next_actions_of`` because it reads the report rather than the grouped artifacts:
    which Regions are approved and which one is home are facts about the scope, and the deadline is
    the run's, and neither is recoverable from the findings or the unassessed list.

    Args:
        report: The assessment report.

    Returns:
        The actions, in the order they should be taken: finish this Region, then run the ones after
        it. Empty for the home Region's run when no other Region is approved and it read everything
        before the deadline.
    """
    actions: List[str] = []
    region = report.scope.regions[0] if report.scope.regions else ""
    deadline_skips = [
        verdict
        for verdict in report.skips
        if verdict.skip_type == ErrorType.DEADLINE_EXCEEDED.value
    ]
    if deadline_skips:
        checks = {verdict.check_id for verdict in deadline_skips}
        services = sorted(
            {check.service for check in (get_check(check_id) for check_id in checks) if check}
        )
        actions.append(
            _DEADLINE_ACTION.format(
                seconds=report.deadline_seconds,
                count=len(checks),
                services=", ".join(services),
                region=region,
            )
        )
    scope = report.scope
    remaining = scope.remaining_regions
    approved = list(scope.approved_regions)
    if region in approved:
        earlier = approved[: approved.index(region)]
    else:
        earlier = [r for r in approved if r not in scope.regions]
    earlier_note = (
        _EARLIER_REGIONS_NOTE.format(
            region=region, earlier=", ".join(earlier), home=scope.home_region
        )
        if earlier
        else ""
    )
    if scope.assesses_global:
        global_note = _GLOBAL_ASSESSED_NOTE
    else:
        global_note = earlier_note
    if remaining:
        actions.append(
            _REMAINING_REGIONS_ACTION.format(
                region=region,
                count=len(remaining),
                regions=", ".join(remaining),
                global_note=global_note,
            )
        )
    elif not scope.assesses_global and scope.approved_regions:
        actions.append(_LAST_REGION_ACTION.format(region=region, earlier_note=earlier_note))
    return actions


def _empty_result(region: str, error_message: str) -> GapAnalysisResult:
    """Build an empty result for an assessment that could not start.

    Args:
        region: The region that was being analyzed.
        error_message: Why the assessment could not run.

    Returns:
        A GapAnalysisResult with no findings and the error recorded. Deliberately not an empty
        *clean* report: an assessment that never ran has no verdicts, and ``unassessed`` is empty
        here because nothing was declared assessed either, so nothing on disk was touched. The
        distinction is also stated in ``next_actions``, since the empty lists alone read as clean.
    """
    return {
        "findings": [],
        "passes": [],
        "unassessed": [],
        "summary": {
            "total_gaps": 0,
            "distinct_gaps": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "passed": 0,
            "unassessed": 0,
            "services_checked": [],
            "owed_checks": [],
            "regions_assessed": [],
            "regions_remaining": [],
            "accounts_assessed": [],
            "account_id": "",
            "region": region,
            "elapsed_seconds": 0.0,
            "scope_seconds": 0.0,
            "total_seconds": 0.0,
            # Zero rather than absent, like every other count here: a run that did not start made
            # no calls, and a reader summing these across runs must not have to treat a missing key
            # as a different thing from none.
            "api_calls": 0,
            "throttled_calls": 0,
            "slowest_passes": [],
        },
        "recorded": _empty_recorded(),
        "errors": [error_message],
        "next_actions": [_DID_NOT_RUN_ACTION],
    }


def run_gap_analysis(
    region: str = "",
    services: Optional[List[str]] = None,
    model_id: Optional[str] = None,
    working_directory: str = "",
) -> GapAnalysisResult:
    """Assess an AWS environment against the SRA check registry and report its gaps.

    Deterministic: which checks run is data, each verdict is code over an AWS response, and
    every field of a recorded finding that is not an observation comes from the registry. Gaps
    are written to .sra/findings.json as they are found, so the analysis leaves a durable record
    rather than only a return value, and a check that could not be evaluated is recorded as
    unassessed so a gap nobody looked at is not reported as fixed.

    Args:
        region: The one AWS Region to analyze, and the region every identity and organization
            lookup is made in. When .sra/context.json records approved Regions it must be one of
            them, and "" means the first, which is also the run that assesses the
            organization-wide checks; ``summary.regions_remaining`` lists the approved Regions
            after this one, for a run each, so the first run's list is the rest of the work. With
            none recorded, "" means AWS_REGION.
        services: Optional list of services to scope the analysis to (e.g. ["config",
            "organizations"]), matched case- and punctuation-insensitively. None assesses every
            service the registry covers. A service left out is reported as unassessed rather
            than silently skipped, except that SRA-ORGANIZATIONS-08 or -09 is evaluated in every
            run while context.json records that designated account absent. Such a check is
            listed in summary.owed_checks, since summary.services_checked names only the
            services selected.
        model_id: Accepted and ignored. No model participates in the analysis any more; the
            parameter is kept because the MCP endpoint and the bin/ scripts pass it through.
        working_directory: Base directory holding the .sra folder that findings are recorded to.
            Defaults to the session's working directory.

    Returns:
        A GapAnalysisResult containing the gaps, the checks that went unevaluated and why, the
        summary, what was recorded, any run-level errors, and the actions that govern what may be
        done with all of it -- chiefly that the SRA guidance for these gaps has to be retrieved
        before they are turned into recommendations or a plan.
    """
    if model_id:
        logger.info(
            "model_id=%s was supplied and is ignored: the gap analysis is deterministic and "
            "calls no model",
            model_id,
        )

    # Keep the session's id so this run's records join the rest of the session; mint one only for a
    # caller that never started a session. run_scope then separates this run from others in it.
    if not get_correlation_id():
        set_correlation_id()

    logger.info("Starting gap analysis: region=%s, services=%s", region, services)

    with run_scope():
        report, error = run_assessment(
            region=region, services=services, working_directory=working_directory
        )
    if error or report is None:
        # ``.get`` rather than a subscript: ``message`` is required on an ErrorResponse, so a
        # missing one is a bug upstream -- but raising KeyError here would replace a reported
        # failure with an unhandled exception, which is the one shape this branch exists to
        # prevent. The fallback says the run did not start, which is true either way.
        raw = error.get("message", "") if error else ""
        reported = sanitized_call_message(error) if error else ""
        message = reported or "the assessment could not be started"
        # The log keeps AWS's full text, and the fallback when there is none.
        logger.error("Gap analysis could not run: %s", for_log(raw or message))
        return _empty_result(region, message)

    findings = _findings_of(report)
    recorded: RecordedSummary = {
        "recorded": report.counts.get("recorded", 0),
        "updated": report.counts.get("updated", 0),
        "resolved": report.counts.get("resolved", 0),
        "unassessed": report.counts.get("unassessed", 0),
        "rejected": [dict(entry) for entry in report.rejected],
        "path": report.path,
    }
    if report.rejected:
        logger.error(
            "record_findings rejected %d finding(s) a predicate produced: %s",
            len(report.rejected),
            [for_log(entry.get("reason")) for entry in report.rejected],
        )

    unassessed = _unassessed_of(report)
    result: GapAnalysisResult = {
        "findings": findings,
        "passes": _passes_of(report),
        "unassessed": unassessed,
        "summary": _summary_of(report, findings, report.scope.regions[0]),
        "recorded": recorded,
        "errors": list(report.errors),
        "next_actions": _next_actions_of(findings, unassessed) + _coverage_actions_of(report),
    }
    logger.info(
        "Gap analysis complete: %d gaps (%d high, %d medium, %d low), %d passed, "
        "%d not evaluated; %d recorded, %d updated, %d resolved",
        result["summary"]["total_gaps"],
        result["summary"]["high"],
        result["summary"]["medium"],
        result["summary"]["low"],
        result["summary"]["passed"],
        result["summary"]["unassessed"],
        recorded["recorded"],
        recorded["updated"],
        recorded["resolved"],
    )
    return result
