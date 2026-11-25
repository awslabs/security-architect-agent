# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Properties every predicate in every service must hold, asserted over a whole table at once.

Not a test module, deliberately not named ``test_*``, so pytest does not collect it. The five
``test_assess_<service>.py`` files import these and call them from their own
``TestVerdictShapeAcrossEveryCheck``, which is where the failure gets attributed and where the
service's evidence factories live.

These are here rather than in each file because they are not facts about Config or GuardDuty. Each
one is the shape a ``Verdict`` has to have for the finding built from it to be usable at all:

* it reports the scope the registry declares, or ``_engine`` rejects it as a predicate bug and
  records nothing, so a real gap goes unreported;
* it selects a remediation variant that exists, or ``remediation_steps`` arrives empty;
* it says both what was observed and why that is a gap;
* the remediation text it selected resolves every placeholder the predicate knew a value for.
"""

import pytest

from sra_agent_core.assess._engine import duplicate_check_ids
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._verdict import VERDICT_FAIL, VERDICT_PASS, Unassessable
from sra_agent_core.checks import checks_for_service, get_check
from sra_agent_core.tools.findings import REGION_GLOBAL
from sra_agent_core.tools.findings._remediation import substitute, unresolved_placeholders


def ok(**data):
    """Build a successful Lookup carrying the given data.

    Args:
        **data: The response's data payload.

    Returns:
        The Lookup.
    """
    return Lookup.of({"status": "success", "data": data})


def denied_for(operation):
    """Build one service's ``denied()``, bound to the operation its lookups fail on.

    A factory rather than a plain ``denied(message)`` because every one of the forty-odd call sites
    across the five files wants its own service's message and none wants to restate it. The
    operation is what makes the resulting SKIP reason readable, so it stays per-service; the
    ToolResponse shape an AccessDenied arrives in does not, so it stays here.

    Args:
        operation: The IAM action the denial names, e.g. "config:Describe".

    Returns:
        A ``denied(message=...)`` defaulting to an AccessDenied for that operation.
    """

    default = f"AccessDenied: not authorized to perform {operation}"

    def denied(message=default):
        """Build a failed Lookup, the way an AccessDenied reaches a predicate.

        Args:
            message: The AWS message, defaulting to this service's.

        Returns:
            The Lookup.
        """
        return Lookup.of({"status": "error", "error_type": "access_denied", "message": message})

    return denied


def assert_the_table_is_well_formed(predicates, by_id, service, unassessable):
    """The registration table's own invariants, before any predicate runs.

    Every one of these is a way the table can be wrong that no predicate test would notice, and
    all five services need all of them:

    * a registered id the registry does not carry produces a verdict nothing can grade;
    * a registered id belonging to another service files the finding under the wrong one;
    * a duplicate registration evaluates one check twice and reports it twice;
    * a registry row in neither the table nor ``UNASSESSABLE`` is reported as unassessed with no
      reason, which reads as an omission rather than a decision;
    * a row in *both* is evaluated while the declaration claims it was not;
    * a mutable table can be appended to at runtime.

    Args:
        predicates: The service's PREDICATES tuple.
        by_id: check_id to predicate, built from it.
        service: The registry's service string for this module.
        unassessable: The service's UNASSESSABLE mapping.

    Raises:
        AssertionError: Naming the check that breaks whichever invariant it is.
    """
    for check_id in by_id:
        assert get_check(check_id) is not None, check_id
        assert get_check(check_id).service == service, check_id

    assert duplicate_check_ids(predicates) == []
    assert isinstance(predicates, tuple)

    for check in checks_for_service(service):
        assert check.check_id in by_id or check.check_id in unassessable, check.check_id

    both = sorted(set(unassessable) & set(by_id))
    assert both == [], f"registered and declared unassessable: {both}"


def assert_the_bundle_is_frozen(bundle):
    """An evidence bundle cannot be edited after it is gathered.

    Predicates share one bundle per region, so a predicate that could write to it would make the
    verdicts order-dependent, and the order is the registration table's, which is not something
    any predicate should be able to depend on.

    Args:
        bundle: The evidence bundle.

    Raises:
        AssertionError: When the bundle accepted the write.
    """
    # Any field would do; region is the one every bundle has.
    with pytest.raises(Exception):
        bundle.region = "eu-west-1"


def verdicts_of(evaluate, bundle):
    """Evaluate a predicate of either kind, flattening what it returns.

    A check graded from an organization-level source answers for every account its administrator
    describes, so its predicate returns a list where a per-account one returns a verdict. Every
    property in this module is about each verdict rather than about how many there are, so they all
    read through here and none of them has to know which kind it is holding.

    Args:
        evaluate: The predicate.
        bundle: The evidence bundle.

    Returns:
        Every verdict the predicate produced, or an empty list when it declared itself unassessable,
        expected for a bundle broken in a way that check does not read.
    """
    try:
        result = evaluate(bundle)
    except Unassessable:
        return []
    return list(result) if isinstance(result, list) else [result]


def evaluate_or_none(evaluate, bundle):
    """Evaluate a single-account predicate, returning None when it declares itself unassessable.

    Args:
        evaluate: The predicate.
        bundle: The evidence bundle.

    Returns:
        The verdict, or None when the predicate raised Unassessable. A member-answering predicate
        yields its first verdict, which is the administrator's own: every service file that calls
        this is asserting something about the account being assessed.
    """
    verdicts = verdicts_of(evaluate, bundle)
    return verdicts[0] if verdicts else None


def fails(by_id, bundles):
    """Every FAIL the table produces over the given bundles.

    Public because the service files iterate it too, for the properties that are theirs alone,
    "every Config remediation names a region", "every CloudTrail one names the trail".

    Args:
        by_id: check_id to predicate.
        bundles: Label to evidence bundle.

    Yields:
        (check_id, label, verdict) for each FAIL. SKIPs and PASSes are dropped: a bundle broken in
        a way a check does not read is not that check's business.
    """
    for check_id, evaluate in by_id.items():
        for label, bundle in bundles.items():
            for result in verdicts_of(evaluate, bundle):
                if result.verdict == VERDICT_FAIL:
                    yield check_id, label, result


def assert_every_verdict_reports_the_registrys_scope(by_id, bundle, region):
    """Every predicate reports the region the registry says its check reports.

    A regional check reporting REGION_GLOBAL, or a global one reporting a region,
    is rejected by ``_engine._region_mismatch`` as a predicate bug, and records no finding at all.
    That is worse than a wrong verdict: the gap is neither reported nor resolved.

    Args:
        by_id: check_id to predicate.
        bundle: A healthy bundle built for ``region``, which should be a region other than the
            one the service's default bundle uses. A global check handed the default region can
            report it by accident and still look correct.
        region: The region that bundle was built for.

    Raises:
        AssertionError: Naming the first check that reports the wrong scope.
    """
    for check_id, evaluate in by_id.items():
        expected = region if get_check(check_id).is_regional else REGION_GLOBAL
        for verdict in verdicts_of(evaluate, bundle):
            assert verdict.region == expected, check_id


def assert_every_fail_selects_a_variant_the_registry_has(by_id, bundles):
    """Every FAIL picks a remediation variant that exists.

    An out-of-range variant leaves the finding's ``remediation_steps`` empty, which is one of the
    six fields every finding is required to carry.

    Args:
        by_id: check_id to predicate.
        bundles: Label to evidence bundle, each broken one way.

    Raises:
        AssertionError: Naming the check and the bundle that produced the bad variant.
    """
    for check_id, label, result in fails(by_id, bundles):
        available = len(get_check(check_id).remediation_variants)
        assert result.variant is not None, f"{check_id} {label}"
        assert 0 <= result.variant < available, f"{check_id} {label} -> {result.variant}"


def assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(by_id, bundles):
    """Every FAIL says what was observed and why that differs from the recommendation.

    These two are the only fields a predicate authors rather than the registry, so an empty one is
    a finding a customer cannot act on.

    Args:
        by_id: check_id to predicate.
        bundles: Label to evidence bundle, each broken one way.

    Raises:
        AssertionError: Naming the check and the bundle whose verdict is missing one.
    """
    for check_id, label, result in fails(by_id, bundles):
        assert result.evidence.strip(), f"{check_id} {label}"
        assert result.gap.strip(), f"{check_id} {label}"


def assert_every_fail_resolves_every_placeholder_it_knew(by_id, bundles, account_id):
    """Every FAIL's remediation text arrives with its placeholders substituted.

    The point of the substitution: a remediation naming ``{region}``, a trail or an administrator
    account has to reach the customer with the value in it rather than the brace.

    Args:
        by_id: check_id to predicate.
        bundles: Label to evidence bundle, each broken one way.
        account_id: The account id the finding would be recorded against, which is what
            ``substitute`` resolves ``{self.account_id}`` and its synonyms from.

    Raises:
        AssertionError: Naming the check, the bundle, and the placeholders left unresolved.
    """
    for check_id, label, result in fails(by_id, bundles):
        text = get_check(check_id).remediation_variants[result.variant]
        rendered = substitute(text, result.remediation_context, account_id=account_id)
        left = unresolved_placeholders(rendered)
        assert left == (), f"{check_id} {label} -> {left}"


def assert_every_check_fails_in_at_least_one_bundle(by_id, bundles):
    """Every check FAILs somewhere in the bundle set.

    The guard the four properties above are worthless without: each of them skips anything that is
    not a FAIL, so a table that never fails passes all four vacuously.

    Args:
        by_id: check_id to predicate.
        bundles: Label to evidence bundle, each broken one way.

    Raises:
        AssertionError: Naming the check no bundle breaks.
    """
    failed = {check_id for check_id, _, _ in fails(by_id, bundles)}
    missing = sorted(set(by_id) - failed)
    assert not missing, f"no broken bundle fails {missing}"


def assert_a_healthy_environment_passes_every_check(by_id, bundle):
    """Every predicate PASSes a bundle with nothing wrong in it.

    The other half of the guard above: a predicate that fails everything would satisfy every
    FAIL-shaped property while reporting a compliant environment as a wall of gaps.

    Args:
        by_id: check_id to predicate.
        bundle: A healthy evidence bundle.

    Raises:
        AssertionError: Naming the first check that does not pass it.
    """
    for check_id, evaluate in by_id.items():
        produced = verdicts_of(evaluate, bundle)
        assert produced, check_id
        for verdict in produced:
            assert verdict.verdict == VERDICT_PASS, f"{check_id} about {verdict.subject_account}"


def assert_no_check_reaches_a_verdict_on_an_unreadable_environment(by_id, bundle):
    """No predicate returns a PASS or a FAIL when every lookup it could read failed.

    The property the whole SKIP rule rests on, asserted over the table rather than per check. Every
    predicate is supposed to guard its lookups, ``Lookup.require`` and the per-record
    ``require``/``require_complete`` beside it, before reading them, because a failed lookup
    carries empty data and ``configured`` is false for "AWS said no" and "we could not ask" alike.
    A predicate that forgets the guard reads ``{}`` and concludes the customer configured nothing,
    which is a FAIL against an environment nobody looked at, or reads a derived property that is
    false-when-unread and concludes everything is fine, which is the worse direction.

    Nothing in the type system enforces the guard, and the existing per-check tests each assert it
    for the branches they exercise, so a newly added predicate that omits it fails no test today.
    This is that missing test: one call per service, and it fails naming the check.

    A SKIP is the only acceptable answer here, and it arrives as ``Unassessable`` from the guard
    rather than as a verdict, so ``evaluate_or_none`` returning None is the pass condition.

    Args:
        by_id: check_id to predicate.
        bundle: An evidence bundle in which every lookup failed, as an account the role was never
            deployed to produces. Built by the service's own test file, since only it knows the
            bundle's shape.

    Raises:
        AssertionError: Naming the first check that graded an environment it could not read, and
            what it claimed.
    """
    for check_id, evaluate in by_id.items():
        result = evaluate_or_none(evaluate, bundle)
        assert result is None, (
            f"{check_id} returned {result.verdict} from a bundle whose every lookup failed: "
            f"{result.evidence or result.reason!r}. A read that failed is not evidence, so this "
            f"check has to raise Unassessable -- guard its lookups with require() before reading "
            f"them."
        )
