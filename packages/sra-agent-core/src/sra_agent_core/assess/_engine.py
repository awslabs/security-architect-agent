# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Running one service's predicate table, and accounting for every check it does not run.

NOT exposed as @tool functions. The service modules own the pass/fail logic; this module owns
everything true of all five of them:

* every check the registry lists for the service and this pass claims is accounted for, either by
  a verdict or by a SKIP naming a reason, a check is never silently absent, and never defaulted to
  a pass;
* a check is evaluated only for an account whose SRA role it names, per ``_scope.covers``, and only
  when this run can reach that account, per ``_scope.gate``;
* a failure gathering evidence skips the checks that needed it rather than failing them;
* a predicate that raises costs its own check and nothing else;
* a verdict whose region contradicts the registry's scope is a predicate bug, and is reported
  as one instead of being written to findings.json;
* every verdict says which evidence source it was read through, stamped here from the same
  ``select_source`` call the scope routed on, so provenance and routing cannot disagree.

The service contract is three names. ``SERVICE`` is the registry's service string, ``PREDICATES``
is the table, and ``gather`` maps each assessed region to an evidence bundle. A fourth,
``UNASSESSABLE``, names the checks that have no predicate on purpose and says why, so
"we have not ported this" and "no tool retrieves this evidence" do not read alike.

One rule is exported rather than kept private: how a check's registry scope fans out over the
assessed regions. ``reported_region``, ``regions_for`` and ``unassessed_for`` are the only three
places ``is_regional`` is read, because the rule has to be identical everywhere, a caller that
fans out differently produces SKIPs in the wrong regions, and an exemption in the wrong region
leaves a real gap resolved.
"""

import logging
from dataclasses import replace
from types import MappingProxyType
from typing import AbstractSet, Any, Callable, Dict, List, Mapping, Optional, Sequence, Set

from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._sources import GRADED_IN_EACH_ACCOUNT, select_source
from sra_agent_core.assess._verdict import (
    AnyPredicateEntry,
    MemberPredicateEntry,
    PredicateEntry,
    PredicateTable,
    Unassessable,
    Verdict,
    skipped,
)
from sra_agent_core.checks import CheckDefinition, checks_for_service
from sra_agent_core.checks._constants import EVIDENCE_SOURCE_ACCOUNT_LOCAL
from sra_agent_core.helpers.untrusted import for_log
from sra_agent_core.tools.findings import REGION_GLOBAL

logger = logging.getLogger(__name__)

# What a service module's ``gather`` is: the scope in, one evidence bundle per assessed region
# out, keyed by region code. The bundle type is the service's own.
Gatherer = Callable[[AssessmentScope], Mapping[str, Any]]

_NO_UNASSESSABLE: Mapping[str, str] = MappingProxyType({})

# Reason for a check the registry lists but whose service module registers no predicate for and
# does not explain. Distinct from an UNASSESSABLE entry, which is a deliberate statement about
# why the evidence cannot be had.
_NOT_PORTED = (
    "no pass/fail logic has been ported for this check yet, so it was not evaluated; "
    "this is not a pass"
)


def _grounded_in(
    check: CheckDefinition, verdicts: List[Verdict], pass_account: str = ""
) -> List[Verdict]:
    """Stamp every verdict for one check with the evidence source the run read it through.

    Here rather than in the three verdict factories because the source is a property of the
    registry row and the routing table, neither of which a predicate is given: leaving it to the
    predicate would let one claim an organization-level read it never made, and the stamp exists
    precisely so a reader can tell an organization-wide answer from a per-account one.

    The value is ``select_source``'s, the same call ``AssessmentScope.covers_check`` made when it
    decided whether this pass grades the check at all. Deriving both from one function is the point:
    a verdict cannot say it was read from an organization-level source while the plan fanned the
    run out per account to get it.

    Private, and reached from ``_runner`` rather than called by it. ``_runner`` produces verdicts
    for three cases the engine never sees -- a service filtered out of the run, one that broke
    wholesale, and a pass that broke or could not be made -- and all three reach this stamp
    through ``unassessed_for``. An unstamped verdict there would read as an unrouted check rather
    than a skipped one, so the path matters even though the call is not direct.

    Args:
        check: The registry row these verdicts are about.
        verdicts: The verdicts to stamp. Not mutated; ``Verdict`` is frozen, so each is copied.
        pass_account: The account the producing pass is about. Read only for a check in
            ``GRADED_IN_EACH_ACCOUNT``, whose verdict about the pass's own account was read from
            that account's own evidence and so is stamped ``account_local``, while its verdicts
            about other accounts came from the organization-level source it is routed to.

    Returns:
        The verdicts, each carrying ``evidence_source``. A row declaring no sources -- which the
        registry's own load gate makes impossible, so in practice a ``CheckDefinition`` built by
        hand in a test -- is left unstamped rather than raising, because a missing declaration is
        already that gate's failure to report and not this function's.
    """
    if not check.evidence_sources:
        # Deliberately not select_source's ValueError on the same input, and the difference is what
        # each return value decides. select_source's is a routing choice, so a missing source must
        # raise rather than fall through to a default that quietly picks the per-account path. This
        # one is a stamp on a verdict already computed: unstamped is less informative, not wrong.
        # A sourceless row cannot reach here in production anyway -- the registry's load gate raises
        # on one at import -- so the only caller that can is a CheckDefinition built by hand in a
        # test, and raising would report this function for that gate's omission.
        return list(verdicts)
    source = select_source(check)
    if check.check_id not in GRADED_IN_EACH_ACCOUNT or not pass_account:
        return [replace(verdict, evidence_source=source) for verdict in verdicts]
    return [
        replace(
            verdict,
            evidence_source=(
                EVIDENCE_SOURCE_ACCOUNT_LOCAL
                if verdict.account(pass_account) == pass_account
                else source
            ),
        )
        for verdict in verdicts
    ]


def reported_region(check: CheckDefinition, region: str) -> str:
    """Give the region a verdict for this check must carry.

    Args:
        check: The registry row.
        region: The region whose evidence was read.

    Returns:
        The region for a regional check, REGION_GLOBAL for a global one.
    """
    return region if check.is_regional else REGION_GLOBAL


def regions_for(check: CheckDefinition, scope: AssessmentScope) -> List[str]:
    """Give the regions whose evidence bundles this check is evaluated against.

    A global check is evaluated once, against the first assessed region's bundle. It still needs a
    bundle, an organization-wide answer is read out of some region's API response, but it
    reports REGION_GLOBAL, so which one is an implementation detail rather than part of the
    finding. A regional check is evaluated in every assessed region.

    Args:
        check: The registry row.
        scope: The resolved assessment scope.

    Returns:
        Every assessed region for a regional check, the first one alone for a global one.
    """
    if check.is_regional:
        return list(scope.regions)
    return [scope.regions[0]] if scope.regions else []


def unassessed_for(
    check: CheckDefinition, scope: AssessmentScope, reason: str, skip_type: str = ""
) -> List[Verdict]:
    """Report one check as unassessed everywhere a run would otherwise resolve it.

    One SKIP per assessed region rather than one for the check, because an exemption is keyed by
    (check_id, account_id, region) and the runner declares every assessed region as scope. A
    single SKIP against the first region would leave a previously recorded gap in the second one
    resolved on the strength of a run that never looked at it.

    Shared with ``_runner``, which needs the same fanout for the cases the engine never sees: a
    service filtered out of the run, a service that broke wholesale, and a pass that could not be
    made, so every path reports an unassessed check the same way: one SKIP where there should have
    been several is invisible in a report.

    Args:
        check: The registry row.
        scope: The resolved assessment scope, supplying the regions.
        reason: Why the check was not evaluated.
        skip_type: What kind of absence it was, from ``VALID_SKIP_TYPES``, or "" for none.

    Returns:
        One SKIP per assessed region for a regional check, or one against REGION_GLOBAL for a
        global one.
    """
    if not check.is_regional:
        return _grounded_in(check, [skipped(check.check_id, REGION_GLOBAL, reason, skip_type)])
    return _grounded_in(
        check,
        [skipped(check.check_id, region, reason, skip_type) for region in scope.regions],
    )


def _region_mismatch(check: CheckDefinition, verdict: Verdict, region: str) -> str:
    """Check a verdict's region against the registry's scope and the region being assessed.

    Two rules, and the second is the one record_findings cannot enforce. A regional check must
    report a region and a global one must report REGION_GLOBAL, the writer rejects that too,
    per item, after the whole assessment has run, naming a check with no way back to the
    predicate. And a regional check must report the region it was handed: a verdict naming some
    other region reads as an assessment of a region no API call was made in, and the runner
    declares whatever region a verdict carries as assessed, resolving that region's open
    findings on the strength of a run that never looked there.

    Args:
        check: The registry row.
        verdict: The verdict the predicate returned.
        region: The region whose evidence bundle the predicate was given.

    Returns:
        "" when the region is consistent, otherwise a description of the inconsistency.
    """
    if check.is_regional:
        if not verdict.region or verdict.region == REGION_GLOBAL:
            return (
                f"the predicate for {check.check_id} returned region {verdict.region!r}, but the "
                f"registry marks the check regional, so it must report the region it assessed"
            )
        if verdict.region != region:
            return (
                f"the predicate for {check.check_id} was given {region} evidence but returned "
                f"region {verdict.region!r}; a verdict must report the region it assessed, or the "
                f"run declares a region it never called as assessed"
            )
        return ""
    if verdict.region != REGION_GLOBAL:
        return (
            f"the predicate for {check.check_id} returned region {verdict.region!r}, but the "
            f'registry marks the check global, so it must report "{REGION_GLOBAL}"'
        )
    return ""


def _subject_mismatch(check: CheckDefinition, verdict: Verdict, answers_for_members: bool) -> str:
    """Check a verdict's subject account against what its registration is allowed to claim.

    The guard that replaced refusing ``subject_account`` outright, and the counterpart to
    ``_region_mismatch``: a verdict naming a member account is filed against that account, so a
    predicate that named one by mistake would record its own account's gap against somebody else's,
    where a customer would act on it. Only a ``MemberPredicateEntry`` may name one, and saying so in
    the table is what makes the claim checkable.

    The reverse is checked too. A member-answering predicate that returns a verdict naming nobody
    has lost the account it was reading about, and that verdict would be filed against the
    administrator, reporting a member's gap as the audit account's, which is exactly the
    confusion this whole path exists to avoid.

    Args:
        check: The registry row.
        verdict: The verdict the predicate returned.
        answers_for_members: Whether the registration says this predicate answers for other
            accounts.

    Returns:
        "" when the subject is consistent with the registration, otherwise a description of the
        inconsistency.
    """
    if verdict.subject_account and not answers_for_members:
        return (
            f"the predicate for {check.check_id} returned a verdict about account "
            f"{verdict.subject_account}, but it is not registered as answering for other accounts; "
            f"register it as a MemberPredicateEntry or leave the subject account unset"
        )
    if answers_for_members and not verdict.subject_account:
        return (
            f"the predicate for {check.check_id} is registered as answering for other accounts but "
            f"returned a verdict naming none, which would be recorded against the account the read "
            f"was made from rather than the member it describes"
        )
    return ""


def _evaluate_one(
    check: CheckDefinition, entry: PredicateEntry, bundle: Any, region: str
) -> Verdict:
    """Run one predicate, converting any way it can misbehave into a SKIP.

    Args:
        check: The registry row.
        entry: The table entry holding the predicate.
        bundle: The evidence bundle for ``region``.
        region: The region the bundle describes.

    Returns:
        The predicate's verdict, or a SKIP explaining why there is none. A raise is caught
        rather than propagated: one broken predicate must not discard the other checks'
        results, and a SKIP records that this check went unevaluated so nothing downstream
        mistakes it for a pass.
    """
    against = reported_region(check, region)
    try:
        verdict = entry.evaluate(bundle)
    except Unassessable as exc:
        # Expected: the predicate found its evidence missing and said so. Its message names the
        # missing thing, so it is the SKIP reason verbatim, with no exception type prefixed, and
        # the kind of absence rides along beside it, this is the last point it is known, since
        # nothing here can tell which of the bundle's lookups the predicate required.
        logger.info("%s not assessed in %s: %s", check.check_id, region, exc)
        return skipped(check.check_id, against, str(exc), exc.skip_type)
    except Exception as exc:  # a predicate bug must cost one check, not the run
        logger.exception("Predicate for %s raised in %s", check.check_id, region)
        return skipped(
            check.check_id,
            against,
            f"evaluating this check raised {type(exc).__name__}",
        )

    if not isinstance(verdict, Verdict):
        return skipped(
            check.check_id,
            against,
            f"the predicate returned {type(verdict).__name__}, not a verdict, so the check "
            f"could not be evaluated",
        )
    if verdict.check_id != check.check_id:
        # A copy-paste between two predicates in the same module. Left as a SKIP against the id
        # that was registered, because writing a finding under the other check's id would
        # attribute a real observation to the wrong check.
        return skipped(
            check.check_id,
            against,
            f"the registered predicate reported {verdict.check_id}, not {check.check_id}, so "
            f"the check could not be evaluated",
        )

    mismatch = _region_mismatch(check, verdict, region) or _subject_mismatch(check, verdict, False)
    if mismatch:
        logger.error("%s", for_log(mismatch))
        return skipped(check.check_id, against, mismatch)

    return verdict


def _evaluate_for_members(
    check: CheckDefinition, entry: MemberPredicateEntry, bundle: Any, region: str
) -> List[Verdict]:
    """Run one member-answering predicate, converting any way it can misbehave into a SKIP.

    The same contract ``_evaluate_one`` enforces, over a sequence: every way the predicate can be
    wrong costs this check and reports why, rather than raising into the run or recording something
    against an account nobody read.

    Args:
        check: The registry row.
        entry: The table entry holding the predicate.
        bundle: The evidence bundle for ``region``.
        region: The region the bundle describes.

    Returns:
        One verdict per member account the predicate answered for, or a single SKIP explaining why
        there are none. A SKIP here names no subject account on purpose: nothing was read about any
        member, so there is no member to file it against, and filing it against the administrator
        declares no scope for the members and leaves their recorded findings open, which is the
        honest outcome.
    """
    against = reported_region(check, region)
    try:
        verdicts = entry.evaluate(bundle)
    except Unassessable as exc:
        logger.info("%s not assessed in %s: %s", check.check_id, region, exc)
        return [skipped(check.check_id, against, str(exc), exc.skip_type)]
    # Broad on purpose, and so is the suppression. The exceptions a buggy predicate can raise are
    # not enumerable, it reads AWS-shaped data through a dozen helpers, so narrowing this would
    # either miss one and abort the whole assessment or become a list nobody keeps complete. The
    # ``Unassessable`` clause above is the one that carries meaning; this one turns a bug into a
    # SKIP a reader can see, which is the same fault boundary ``_verdicts_for_check`` and
    # ``run_service`` keep for the paths they own.
    except Exception as exc:  # a predicate bug must cost one check, not the run
        logger.exception("Member predicate for %s raised in %s", check.check_id, region)
        return [
            skipped(
                check.check_id,
                against,
                f"evaluating this check raised {type(exc).__name__}",
            )
        ]

    if isinstance(verdicts, Verdict) or not isinstance(verdicts, Sequence):
        # The mistake this shape invites: returning the one verdict rather than a sequence of them.
        # Caught rather than iterated, since a Verdict is not a sequence and a string would be.
        return [
            skipped(
                check.check_id,
                against,
                f"the predicate returned {type(verdicts).__name__}, not a sequence of verdicts, so "
                f"the check could not be evaluated",
            )
        ]

    seen: Set[str] = set()
    for verdict in verdicts:
        if not isinstance(verdict, Verdict):
            return [
                skipped(
                    check.check_id,
                    against,
                    f"the predicate returned a {type(verdict).__name__} among its verdicts, so the "
                    f"check could not be evaluated",
                )
            ]
        if verdict.check_id != check.check_id:
            return [
                skipped(
                    check.check_id,
                    against,
                    f"the registered predicate reported {verdict.check_id}, not {check.check_id}, "
                    f"so the check could not be evaluated",
                )
            ]
        mismatch = _region_mismatch(check, verdict, region) or _subject_mismatch(
            check, verdict, True
        )
        if mismatch:
            logger.error("%s", for_log(mismatch))
            return [skipped(check.check_id, against, mismatch)]
        if verdict.subject_account in seen:
            # Two verdicts for one account and one check: the writer would collapse them by
            # identity and keep whichever came last, so the report would silently depend on the
            # order the members were paged in. A predicate that double-counted a member has read
            # something twice, which is a bug about the evidence rather than about the account.
            return [
                skipped(
                    check.check_id,
                    against,
                    f"the predicate returned two verdicts for account "
                    f"{verdict.subject_account}, so which of them describes it could not be "
                    f"established",
                )
            ]
        seen.add(verdict.subject_account)

    if not verdicts:
        # No members described, so no member to answer for but the check still has to be
        # accounted for, because this module's whole contract is that a check is never silently
        # absent. Zero verdicts would be exactly that: no verdict, no SKIP, and a row missing from
        # the report with nothing saying why.
        return [
            skipped(
                check.check_id,
                against,
                "the organization-level read named no member account, so there was nothing to "
                "assess; an administrator with no members reports this rather than a pass",
            )
        ]

    return list(verdicts)


def _verdicts_for_check(
    check: CheckDefinition,
    by_id: Dict[str, AnyPredicateEntry],
    bundles: Mapping[str, Any],
    gather_error: str,
    scope: AssessmentScope,
    unassessable: Mapping[str, str],
) -> List[Verdict]:
    """Produce every verdict one registry check contributes.

    Args:
        check: The registry row.
        by_id: The service's table indexed by check id.
        bundles: The gathered evidence, keyed by region.
        gather_error: Why there is no evidence, when gathering failed wholesale.
        scope: The resolved assessment scope.
        unassessable: check_id to reason for deliberately unevaluated checks.

    Returns:
        One verdict for a global check, and one per assessed region for a regional one,
        including for a check that is not evaluated at all, so every region whose findings this
        run is about to resolve carries the exemption.
    """

    def _not_evaluated(reason: str) -> List[Verdict]:
        """Report this check as unassessed everywhere the run would otherwise resolve it.

        Args:
            reason: Why the check was not evaluated.

        Returns:
            One SKIP per assessed region for a regional check, or one for a global check.
        """
        return unassessed_for(check, scope, reason)

    if not check.is_complete:
        # A docs-origin row reserves the id without carrying severity or remediation, so a FAIL
        # against it could not be recorded even if a predicate existed.
        return _not_evaluated(
            "this check is catalogued but has no upstream implementation to draw severity "
            "and remediation from, so it cannot be assessed"
        )

    reason = unassessable.get(check.check_id)
    if reason:
        return _not_evaluated(reason)

    entry = by_id.get(check.check_id)
    if entry is None:
        return _not_evaluated(_NOT_PORTED)

    gate = scope.gate(check.account_type)
    if gate:
        return _not_evaluated(gate)

    if gather_error:
        return _not_evaluated(gather_error)

    verdicts: List[Verdict] = []
    for region in regions_for(check, scope):
        if region not in bundles:
            verdicts.append(
                skipped(
                    check.check_id,
                    reported_region(check, region),
                    f"no evidence was gathered for {region}, so the check was not evaluated",
                )
            )
            continue
        if isinstance(entry, MemberPredicateEntry):
            # One evaluation, many verdicts: the region fanout is unchanged and the account fanout
            # is the predicate's, because only it knows how many members the administrator
            # described.
            verdicts.extend(_evaluate_for_members(check, entry, bundles[region], region))
            continue
        verdicts.append(_evaluate_one(check, entry, bundles[region], region))
    return _grounded_in(check, verdicts, scope.assessed_account)


def run_service(
    service: str,
    table: PredicateTable,
    gather: Gatherer,
    scope: AssessmentScope,
    unassessable: Mapping[str, str] = _NO_UNASSESSABLE,
    only: Optional[AbstractSet[str]] = None,
) -> List[Verdict]:
    """Evaluate every check the registry lists for one service, or the ones ``only`` names.

    Args:
        service: The registry's service string, e.g. "Config".
        table: The service's predicate table.
        gather: The service's evidence gatherer.
        scope: The resolved assessment scope.
        unassessable: check_id to reason, for checks the service deliberately does not
            evaluate because the evidence cannot be retrieved with the tools that exist.
        only: The check ids to evaluate, or None for every check the registry lists for the
            service. The others get no verdict at all.

    Returns:
        One verdict per (check, evaluated region), covering every check the registry lists for
        the service, or every one ``only`` names. Never empty for a service the registry knows and
        a check it lists: a check with no predicate, a check gated out by account role, and a check
        whose evidence call failed all appear as SKIPs.
    """
    checks = checks_for_service(service)
    if not checks:
        logger.warning("No registry checks for service %r; nothing to assess", service)
        return []
    if only is not None:
        checks = [check for check in checks if check.check_id in only]

    # Only the checks this pass answers for. A check another account in this run owns is left out
    # entirely rather than skipped, because a SKIP is an exemption and an exemption is about a
    # finding identity that could exist: (check, account, region). A management-typed check has no
    # meaning for a member account, so there is nothing there to exempt, and reporting one per
    # account would multiply the run's SKIPs by the size of the organization while saying nothing
    # true. What keeps this from silently dropping a check is ``scope.covers_check``: a check no
    # pass claims by role is handed back to the caller's own pass, and one left out because its
    # evidence is readable organization-wide is claimed by the pass holding that source.
    checks = [check for check in checks if scope.covers_check(check)]
    if not checks:
        logger.debug(
            "No %s check is %s's business in this run; not gathering its evidence",
            service,
            scope.assessed_account,
        )
        return []

    by_id = {entry.check_id: entry for entry in table}
    bundles: Mapping[str, Any] = {}
    gather_error = ""
    if any(check.check_id in by_id and not scope.gate(check.account_type) for check in checks):
        # Not gathered when nothing will read it: spending a dozen API calls on evidence no
        # predicate will read would produce the same list of SKIPs more slowly. Both halves of the
        # condition matter, and both are asked of the checks this pass claims rather than of the
        # whole table. A pass that owns only the unported checks has no predicate to feed; the
        # caller's pass reporting a role no account in the run could reach has predicates but gates
        # every one of them out, and it is that second case that had the caller of a member account
        # gathering five services' evidence to produce nothing but SKIPs.
        #
        # ``scope.gate`` is called again per check below. It is a few string comparisons over
        # already-resolved ids, and the alternative -- computing the verdicts first and gathering
        # in between -- would put the gather in the middle of the loop that consumes it.
        try:
            bundles = gather(scope)
        except Exception as exc:  # one service's evidence, not the assessment's
            logger.exception("Gathering %s evidence failed", service)
            gather_error = (
                f"gathering {service} evidence raised {type(exc).__name__}, so no "
                f"{service} check could be evaluated"
            )

    verdicts: List[Verdict] = []
    for check in checks:
        verdicts.extend(
            _verdicts_for_check(check, by_id, bundles, gather_error, scope, unassessable)
        )
    return verdicts


def duplicate_check_ids(table: PredicateTable) -> List[str]:
    """Find check ids registered more than once in one table.

    Exists for the test that guards the tables: a tuple keeps declaration order but does not
    prevent a copy-pasted entry, and indexing by id in run_service would silently keep only the
    last one -- so the second predicate would never run and its check would look ported.

    Args:
        table: The service's predicate table.

    Returns:
        The duplicated ids, in first-seen order.
    """
    seen: Dict[str, int] = {}
    for entry in table:
        seen[entry.check_id] = seen.get(entry.check_id, 0) + 1
    return [check_id for check_id, count in seen.items() if count > 1]
