# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Turn a run's verdicts into as few findings writes as the writer allows.

NOT exposed as @tool functions. One invariant runs through all of it: **a call may declare only the
scopes it fully accounts for.** ``merge_findings`` resolves every open finding whose
``(account, region)`` a call declares and which that call does not re-report, with no cross-check
against the accounts those findings name, so a declaration is a claim to have looked at everything
in that scope, and an over-broad one reports a customer's real gaps as fixed.

Three things follow from it, and they are the whole module:

* **Group by the account each verdict is *about*.** A delegated administrator's answer for a member
  belongs to the member, which is what makes one pass able to report on a hundred accounts.
* **Never split a group across calls.** Half a group's findings arriving in the next call would let
  the first call resolve the other half.
* **Exempt what nothing answered.** A pass accounts for every check it covers by emitting its own
  SKIPs; an account only *read about* has no pass to do that, so the checks nothing said anything
  about are named here instead.

Batching exists because the alternative does not scale: every ``record_findings`` call reads,
merges, serializes and fsyncs the whole of findings.json, so one call per (account, region) makes
the cost
quadratic in the account count.
"""

import logging
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, List, Mapping, Sequence, Set, Tuple

from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import Verdict
from sra_agent_core.checks import all_checks, get_check
from sra_agent_core.helpers import sanitized_call_message
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools.findings import REGION_GLOBAL, record_assessment_findings, zero_counts
from sra_agent_core.tools.findings._record import MAX_FINDINGS_PER_CALL

logger = logging.getLogger(__name__)


def _group_for_writing(
    verdicts_by_account: Mapping[str, Sequence[Verdict]], regions: Sequence[str]
) -> List[Tuple[Tuple[str, str], List[Verdict]]]:
    """Group every verdict by the scope it will be written under.

    The key is ``(account, region)`` because that is what ``record_findings`` declares and what
    ``merge_findings`` resolves against. The account is the one each verdict is *about*, not the one
    whose pass produced it, so a delegated administrator's answer for a member lands in the member's
    group, which is the whole point of the organization-level path, and the reason this replaced a
    region-only grouping called once per producing account.

    Only groups that actually hold verdicts exist. That is the empty-group invariant, and it is now
    a property of the grouping rather than a decision left to the caller: a group nobody produced a
    verdict in must never be declared assessed, because declaring it resolves every open finding in
    it on the strength of a run that evaluated nothing there. A region assessed and found clean is a
    different thing, it carries PASSes, so its group is non-empty and is declared, and the
    customer's last remaining gap there is resolved as it should be.

    Args:
        verdicts_by_account: Every verdict this run produced, keyed by the producing account.
        regions: The assessed regions, in order.

    Returns:
        ``((account, region), verdicts)`` pairs. Ordered by producing account in plan order, then by
        assessed region in scope order, then any region the scope does not list, then "global",
        deterministic so two runs of the same environment write the same batches in the same order.
    """
    grouped: Dict[Tuple[str, str], List[Verdict]] = {}
    for pass_account, verdicts in verdicts_by_account.items():
        for verdict in verdicts:
            grouped.setdefault((verdict.account(pass_account), verdict.region), []).append(verdict)

    # Precomputed rather than searched per comparison: sorting is O(n log n) calls of the key
    # function, and a linear scan of the accounts inside it would make ordering a hundred accounts'
    # groups quadratic in the very case this whole path exists to make cheap.
    plan_order = {account: index for index, account in enumerate(verdicts_by_account)}
    region_order = {region: index for index, region in enumerate(regions)}

    def rank(key: Tuple[str, str]) -> Tuple[int, int]:
        """Sort one group after the accounts and regions that should precede it.

        Args:
            key: The ``(account, region)`` the group is written under.

        Returns:
            A sort key placing known accounts in plan order and unknown ones after them, and within
            an account the assessed regions in scope order, then strays, then "global" last.
        """
        account, region = key
        by_account = plan_order.get(account, len(plan_order))
        if region == REGION_GLOBAL:
            by_region = len(regions) + 1
        elif region in region_order:
            by_region = region_order[region]
        else:
            # Only reachable from a predicate reporting a region it was not given, which the
            # engine rejects before it gets here. Kept so a verdict that arrives anyway is still
            # written, in its own group, rather than folded into a region it is not about.
            by_region = len(regions)
        return by_account, by_region

    return [(key, grouped[key]) for key in sorted(grouped, key=rank)]


@dataclass(frozen=True)
class _WriteBatch:
    """One ``record_findings`` call: the findings it carries and the scopes it may declare.

    The invariant the whole batching rests on, and the reason this is a type rather than a tuple:
    ``assessed`` names exactly the groups whose findings are in ``findings``. Nothing may declare a
    scope whose findings are in another call, because the writer resolves anything in a declared
    scope that the call does not re-report.
    """

    findings: List[Dict[str, Any]]
    assessed: List[Dict[str, str]]
    unassessed: List[Dict[str, str]]
    # The groups this batch covers, for the message when a write fails. A batch spans many accounts,
    # so an error naming one would send a reader looking in the wrong place for the rest.
    label: str


def _write_batches(
    groups: Sequence[Tuple[Tuple[str, str], List[Verdict]]],
    declarable: Set[str],
    answered_for: Set[str],
    scope: AssessmentScope,
) -> Tuple[List[_WriteBatch], List[str]]:
    """Pack the groups into as few writes as the writer's per-call finding cap allows.

    A group is never split *while its scope is declared*, because a batch declaring a scope must
    carry every finding in it: the writer resolves anything in a declared scope the call does not
    re-report, so half a group's findings arriving in the next call would report the other half as
    fixed. Groups are therefore packed whole. One too large to fit a call on its own forfeits its
    declaration, and is then chunked across calls that declare nothing, a call that declares
    nothing resolves nothing, so the findings all land and that scope's resolution waits for a run
    that can record it in one call.

    Args:
        groups: ``((account, region), verdicts)`` pairs, in the order they should be written.
        declarable: The regions this run may declare it assessed.
        answered_for: The accounts a pass actually ran in, and so accounted for every check they
            were asked to grade. An account outside this set was only read about, and its unanswered
            checks are exempted by name rather than left for the writer to resolve.
        scope: The run's scope, read to find what each pass was *not* asked to grade. The answer is
            per account, not per group, so it is computed once per account and reused across that
            account's regions -- a claim worth keeping true rather than fast: the walk costs a
            fraction of a millisecond, so what memoizing buys is that the code says what it does.

    Returns:
        A ``(batches, errors)`` pair. The errors name any group too large to declare, which the
        registry's size makes unreachable today and which is reported rather than silently dropped
        if the registry ever outgrows the cap.
    """
    batches: List[_WriteBatch] = []
    errors: List[str] = []
    findings: List[Dict[str, Any]] = []
    assessed: List[Dict[str, str]] = []
    unassessed: List[Dict[str, str]] = []
    covered: List[str] = []
    unclaimed_by_account: Dict[str, FrozenSet[str]] = {}

    def flush() -> None:
        """Close the batch under construction, if it would write anything."""
        if findings or assessed:
            batches.append(
                _WriteBatch(
                    findings=list(findings),
                    assessed=list(assessed),
                    unassessed=list(unassessed),
                    label=", ".join(covered),
                )
            )
        findings.clear()
        assessed.clear()
        unassessed.clear()
        covered.clear()

    for (account_id, region), batch in groups:
        # Every group here holds at least one verdict, ``_group_for_writing`` builds no empty ones
        # so the empty-group invariant is upheld by construction and what remains to check is the
        # region: a group the scope does not list is a region no call was made in, so its findings
        # are written and its scope is not declared.
        can_declare = region in declarable
        group_findings = [v.as_finding(account_id) for v in batch if v.is_fail]
        if can_declare:
            # Guarded rather than ``setdefault``, which evaluates its second argument whether or not
            # the key is present and so performed this walk once per group while looking like it
            # cached it. Inside the branch because a group whose scope is not declared exempts
            # nothing, so its walk would fill a cache entry no caller reads.
            if account_id not in unclaimed_by_account:
                unclaimed_by_account[account_id] = _unclaimed_by_own_pass(scope, account_id)
            group_unassessed = _exemptions(
                account_id,
                region,
                batch,
                account_id in answered_for,
                unclaimed_by_account[account_id],
            )
        else:
            # An exemption only has meaning alongside a declared scope, nothing resolves without
            # one, and the writer rejects the pair as a caller error, so a stray group's SKIPs are
            # dropped here rather than passed: there is nothing in that region for them to protect.
            group_unassessed = []
        if not group_findings and not can_declare:
            continue
        if len(findings) + len(group_findings) > MAX_FINDINGS_PER_CALL:
            flush()
        if len(group_findings) > MAX_FINDINGS_PER_CALL:
            # A group larger than a whole call, which the registry's size rules out: one check
            # produces at most one verdict per (account, region), so a group is bounded by the
            # number of checks. Handled anyway, and the only safe handling is to give up the
            # declaration and keep the findings. Splitting a group is normally forbidden because a
            # later call would resolve what an earlier one carried, but that hazard is the
            # declaration's: a call that declares nothing resolves nothing, so once this group's
            # scope is forfeited its findings can be chunked freely. Leaving them in the accumulator
            # instead would send an over-cap payload the writer rejects whole, before writing
            # anything, which loses the findings rather than the declaration.
            flush()
            for start in range(0, len(group_findings), MAX_FINDINGS_PER_CALL):
                batches.append(
                    _WriteBatch(
                        findings=group_findings[start : start + MAX_FINDINGS_PER_CALL],
                        assessed=[],
                        unassessed=[],
                        label=f"{account_id} in {region}",
                    )
                )
            errors.append(
                f"{account_id} in {region} produced {len(group_findings)} findings, more than one "
                f"call records; they were written across several calls and the scope was not "
                f"declared, so findings fixed since the last run stay open there until a run "
                f"records this scope in one call"
            )
            continue

        findings.extend(group_findings)
        unassessed.extend(group_unassessed)
        if can_declare:
            assessed.append({"account_id": account_id, "region": region})
        covered.append(f"{account_id} in {region}")

    flush()
    return batches, errors


def _unclaimed_by_own_pass(scope: AssessmentScope, account_id: str) -> FrozenSet[str]:
    """Name the checks this account's own pass was never responsible for.

    A pass emits a SKIP for every check it was asked to grade and could not, which is what makes its
    own group complete. It is not asked to grade a check whose evidence is readable
    organization-wide: ``run_service`` drops those from the pass entirely rather than skipping
    them, on the
    understanding that the account holding that source answers for them. So the group has a hole
    wherever that understanding did not hold -- the administrator's read failed, or it does not
    cover this account -- and a hole in a declared scope is resolved as fixed.

    Read from ``covers_check`` rather than restated, so this cannot drift from the routing rule
    and a service promoted to an organization-level source needs no change here. A check the pass
    would
    have graded is never named, which is what keeps a real answer from being exempted.

    Args:
        scope: The run's scope, whose ``targets`` say which pass each account got.
        account_id: The account whose group is being written.

    Returns:
        The check ids that account's own passes did not claim, empty for an account no pass ran in
        -- those are handled by the by-name exemption, which covers every unanswered row rather than
        only the routed ones. Asked across every pass over the account, since the management
        account's two passes split its checks between them.
    """
    target = next((entry for entry in scope.targets if entry.account_id == account_id), None)
    if target is None:
        return frozenset()
    # Every pass over one account plays the same roles, so any of them answers ``covers``.
    view = scope.for_target(target)
    return frozenset(
        check.check_id
        for check in all_checks()
        if view.covers(check.account_type) and not scope.account_grades(account_id, check)
    )


def _exemptions(
    account_id: str,
    region: str,
    verdicts: Sequence[Verdict],
    assessed_in_full: bool,
    unclaimed: FrozenSet[str] = frozenset(),
) -> List[Dict[str, str]]:
    """Name every check this group declares a scope for but does not answer about.

    Declaring ``(account, region)`` assessed asks ``merge_findings`` to resolve every open finding
    there that the call does not re-report, so the exemptions are what stand between a gap nobody
    looked at and a gap reported fixed. Two things leave a hole in a group, and this closes both.

    **A check answered by nobody.** A pass emits its own SKIPs, so a group built from one account's
    passes is complete. A group built for an account the run only ever *read about* is not: the
    delegated administrator answers fourteen GuardDuty checks for a member and nothing answers the
    rest of the rows that have an identity in that scope, because no pass ran there to say so. Those
    are exempted here by name, which is also what makes the run's account-local residue,
    SRA-CONFIG-06 and the rest, something a reader sees per account rather than as a footnote.

    **A check a pass left to an organization-level source.** A pass does not account for every
    check it could have graded. ``AssessmentScope.covers_check`` drops the checks routed to an
    organization-level source from a member account's own pass, on the understanding that the pass
    holding that source answers them for the member. When it does not, because the member is not
    enrolled with the administrator or there is no administrator at all, nothing emits a row, and
    trusting the pass to be complete resolved the member's open findings for those checks: a
    recorded "no GuardDuty detector" reported fixed by a run that never looked. So even a
    pass-backed group exempts the organization-routed checks nothing in it answered. A check the
    pass grades itself is still trusted to have been accounted for by that pass.

    **A check answered by somebody and skipped by somebody else.** One account can be reached by two
    passes and by an organization-level read, and they disagree: the audit account's read answers a
    member's detector check while that member's own pass, which never got credentials, skips it.
    Both land in one group, and an exemption alongside a real answer keeps the row open forever,
    the customer fixes the gap, the administrator observes the fix, and the finding never resolves
    because a SKIP from another pass is still protecting it. A verdict beats a SKIP: something did
    look.

    Args:
        account_id: The account the group is written under.
        region: The region the group is written under, or REGION_GLOBAL.
        verdicts: Every verdict in the group, from whichever pass produced it.
        assessed_in_full: Whether a pass ran in this account, and so accounted for every check it
            was asked to grade. False for an account reached only through an organization-level
            read.
        unclaimed: The checks that pass was not asked to grade, from ``_unclaimed_by_own_pass``.
            Exempted when the group leaves them unanswered, because a pass accounts for what it was
            asked for and nothing else: the rows routed to an organization-level source are the
            administrator's to answer, and when its read fails or does not reach this account they
            are answered nowhere.

    Returns:
        The ``unassessed`` entries for this group, deduplicated: two passes skipping one check for
        one account is one hole, not two.
    """
    answered = {verdict.check_id for verdict in verdicts if not verdict.is_skip}
    exempt = {
        verdict.check_id: verdict.as_unassessed(account_id)
        for verdict in verdicts
        if verdict.is_skip and verdict.check_id not in answered
    }
    if assessed_in_full:
        global_scope = region == REGION_GLOBAL
        for check_id in unclaimed:
            check = get_check(check_id)
            if check is None or check.is_regional == global_scope or check_id in answered:
                continue
            exempt.setdefault(
                check_id,
                {"check_id": check_id, "account_id": account_id, "region": region},
            )
        return list(exempt.values())

    global_scope = region == REGION_GLOBAL
    for check in all_checks():
        if check.is_regional == global_scope or check.check_id in answered:
            continue
        exempt.setdefault(
            check.check_id,
            {"check_id": check.check_id, "account_id": account_id, "region": region},
        )
    return list(exempt.values())


def record(
    verdicts_by_account: Mapping[str, Sequence[Verdict]],
    scope: AssessmentScope,
    working_directory: str,
    region: str,
) -> Tuple[Dict[str, int], List[Mapping[str, Any]], str, int, List[str]]:
    """Write every FAIL and exempt every SKIP, in as few calls as the writer's cap allows.

    One call per ``(account, region)`` was what this used to do, and it is what a hundred-account
    organization cannot afford: every call reads, merges, serializes and fsyncs the whole of
    findings.json, so the cost is quadratic in the account count, the two hundredth write
    re-serializes the rows of the hundred and ninety-nine before it. Batching makes it one write for
    a run that fits the cap.

    What batching must not do is declare a scope it has not covered. ``merge_findings`` resolves
    every open finding whose ``(account, region)`` is declared and which the call does not
    re-report, with no cross-check against the accounts the findings actually name, so a batch
    that declared a hundred accounts while carrying one account's findings would report the other
    ninety-nine accounts' real gaps as fixed. That is why the batching unit is the group: a batch
    declares exactly the groups whose findings it carries, and a group is never split across calls.

    A group is not the same thing as a complete assessment of the account it names, and this is
    where the organization-level path changed the arithmetic. An account a pass ran in accounted for
    every check that pass covers, so its group is complete. An account the run only *read about* --
    a member the delegated administrator answered fourteen GuardDuty checks for, has every other
    row in that scope unanswered, with no pass to say so on its behalf. ``_exemptions`` names those,
    so declaring the scope resolves what was re-read and protects what was never looked at.

    Args:
        verdicts_by_account: Every verdict this run produced, keyed by the producing account.
            Complete, not streamed: every pass must have finished before recording begins. The
            management account is assessed by two passes -- the organization-wide reads and its own
            configuration -- which ``_evaluate`` merges under one key before returning. Recording a
            pass at a time instead would write that account twice, and the second write declares the
            account assessed, resolving the findings the first had just recorded.
        scope: The resolved assessment scope.
        working_directory: Validated base directory holding the .sra folder.
        region: The region the identity lookups are made in, which is the run's region and not
            the group's, "global" is not a region an API call can be made in.

    Returns:
        A ``(counts, rejected, path, total, errors)`` tuple, with the counts summed over the
        calls and the path and total taken from the last one to succeed.
    """
    # The writer's own vocabulary, not a second spelling of it: the loop below sums whatever the
    # merge counts, so an outcome added there is summed here rather than silently reading zero.
    counts = zero_counts()
    rejected: List[Mapping[str, Any]] = []
    errors: List[str] = []
    path = ""
    total = 0
    # What this run may declare it assessed: the regions it gathered evidence for, and "global"
    # for the account-level checks when this run is the one that grades them. A group outside this
    # set is a region no API call was made in, so declaring it would resolve every open finding
    # there against a run that never looked. "global" is the same for a run in any Region but the
    # home one: it grades no global check (``AssessmentScope.assesses_global``), so declaring it
    # would resolve every organization-wide finding the home Region's run recorded.
    declarable = set(scope.regions)
    if scope.assesses_global:
        declarable.add(REGION_GLOBAL)
    # The accounts a pass ran in, which is not every account this run has verdicts about. The
    # difference is exactly what the organization-level reads added, and it decides which groups can
    # be trusted to account for every check by themselves.
    answered_for = {target.account_id for target in scope.targets}

    groups = _group_for_writing(verdicts_by_account, scope.regions)
    batches, batch_errors = _write_batches(groups, declarable, answered_for, scope)
    errors.extend(batch_errors)
    for batch in batches:
        # The engine's own entry point, which resolves without a prompt because its verdicts are
        # code over AWS responses. The model-facing tool asks the person before resolving.
        response = record_assessment_findings(
            findings=batch.findings,
            assessed=batch.assessed or None,
            unassessed=batch.unassessed,
            working_directory=working_directory,
            region=region,
        )
        if response["status"] == "error":
            # Not fatal, and not abandoned either: a batch that fails says nothing about the next,
            # and the verdicts already computed are still worth recording where they can be. The
            # message names the scopes lost rather than a single account, since a batch covers many.
            # A safe_call error from the caller lookup carries AWS's own text, which only the log
            # keeps.
            logger.warning(
                "Could not record findings for %s: %s",
                batch.label,
                for_log(response.get("message")),
            )
            errors.append(
                f"Could not record findings for {batch.label}: {sanitized_call_message(response)}"
            )
            continue

        data = response["data"]
        for key in counts:
            counts[key] += int(data.get(key, 0))
        rejected.extend(data.get("rejected") or ())
        path = data.get("path", path)
        total = int(data.get("total", total))

    return counts, rejected, path, total, errors
