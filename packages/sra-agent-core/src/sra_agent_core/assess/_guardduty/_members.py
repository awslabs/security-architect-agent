# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""GuardDuty checks answered for every member account from the delegated administrator.

NOT exposed as @tool functions. Fifteen checks about a detector and what it collects, graded for the
assessed account's own detector *and* for every member's detector as the administrator describes it.
Two calls answer for the whole organization, ``ListMembers`` for who is enrolled and
``GetMemberDetectors`` for what is switched on inside them, where this used to need a role
deployed in each member account and a pass run in each.

The organization half is additive, never a replacement: those two calls only answer from the audit
account, so a pass anywhere else grades the one account it is in, exactly as it did before. What it
must not do is lose that account while reaching for the others, which is what ``_described`` is
careful about.

The per-account path costs one role deployment and one assessment pass per member and is bounded
by ``_plan.MAX_ACCOUNTS_PER_RUN``; this one costs the same two calls whether the organization has
three accounts or three hundred, and it reaches accounts no role was ever deployed to.

Each predicate returns one verdict per member, named for that member through ``Verdict.about``, and
the engine files each against the account it names. What they do not do is guess, and what they no
longer do is stay silent. An organization account the administrator did not describe used to get no
row at all, on the reasoning that its findings would then stay open. They did not: its own pass
dropped these checks as organization-routed, so its (account, region) was still declared assessed
and its open findings for them were resolved, and a customer's GuardDuty gaps in every
non-enrolled account went unreported. So the administrator's pass now writes a row for
every organization account nothing else answers these checks for: SRA-GUARDDUTY-03 fails for an
account a readable, complete member list does not name, since not being enrolled is exactly what
-03 judges, and the rest skip with that reason, because an administrator cannot see a detector in
an account it does not manage.

SRA-GUARDDUTY-01 is the exception to "graded from the administrator". Whether a detector exists is
the one question the administrator cannot answer for an account it does not manage, and the
account's own pass already reads its detector list for SRA-GUARDDUTY-02. So every account with a
pass grades -01 itself, FAIL with no detector and PASS with a standalone one, and the administrator
answers -01 only for accounts no pass reaches: from its member list where it has one, as a SKIP
where it does not.

Two limits worth knowing before reading a verdict from here:

* ``GetMemberDetectors`` reports CLOUD_TRAIL, DNS_LOGS and FLOW_LOGS for a member only through
  GuardDuty's deprecated per-data-source block, which the tool folds in under those names. The
  states are real; the source is one AWS may stop populating.
* ``FindingPublishingFrequency`` is not reported for a member at all. It does not need to be: only
  the administrator can set it, and an enrolled member uses the administrator's. So
  SRA-GUARDDUTY-02 is graded like -01, in every account a pass runs in from that account's own
  detector, and by the administrator from its own detector's frequency for the enrolled members no
  pass reaches.
"""

from functools import wraps
from typing import Callable, FrozenSet, List

from sra_agent_core.assess._guardduty._evidence import (
    CLOUD_TRAIL,
    DNS_LOGS,
    EBS_MALWARE_PROTECTION,
    EC2_AGENT_MANAGEMENT,
    ECS_FARGATE_AGENT_MANAGEMENT,
    EKS_ADDON_MANAGEMENT,
    EKS_AUDIT_LOGS,
    FLOW_LOGS,
    LAMBDA_NETWORK_LOGS,
    RDS_LOGIN_EVENTS,
    S3_DATA_EVENTS,
    GuardDutyEvidence,
    MemberDetector,
)
from sra_agent_core.assess._guardduty._verdicts import (
    DetectorSubject,
    feature_verdict,
    runtime_component_verdict,
    runtime_monitoring_verdict,
)
from sra_agent_core.assess._verdict import (
    SKIP_INCOMPLETE,
    Unassessable,
    Verdict,
    failed,
    passed,
    skipped,
)
from sra_agent_core.checks import get_check
from sra_agent_core.helpers import ErrorType

# What ListMembers reports for a member account the administrator is actually monitoring. Every
# other value means it is not, and AWS documents them as states of the *relationship* rather than of
# the member's detector:
# https://docs.aws.amazon.com/guardduty/latest/ug/administrator_member_relationships.html
_MEMBER_ENABLED = "ENABLED"

# The relationship is over: the administrator removed the member, or the member removed itself, or
# GuardDuty no longer holds it. The account has to be re-invited before anything can monitor it.
_NOT_ASSOCIATED = ("REMOVED", "RESIGNED", "DELETED")

# The relationship never started: added or invited, and waiting on an acceptance or an email
# verification that has not happened. Nothing to un-suspend, because nothing was ever switched on.
_NOT_ONBOARDED = (
    "CREATED",
    "INVITED",
    "EMAILVERIFICATIONINPROGRESS",
    "EMAILVERIFICATIONFAILED",
)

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
_GUARDDUTY_17 = "SRA-GUARDDUTY-17"
_GUARDDUTY_18 = "SRA-GUARDDUTY-18"
_GUARDDUTY_19 = "SRA-GUARDDUTY-19"


def _subject(ev: GuardDutyEvidence, member: MemberDetector) -> DetectorSubject:
    """Describe one member's detector for the shared verdict builders.

    Args:
        ev: This region's evidence.
        member: The member account's detector.

    Returns:
        The subject. The remediation context names the *member's* detector, because the command a
        customer runs to close the gap runs against the account that has it.
    """
    return DetectorSubject(
        detector_id=member.detector_id,
        features=member.features,
        context=ev.context({"detector_id": member.detector_id}),
        account_id=member.account_id,
    )


def _described(ev: GuardDutyEvidence, configuration_needed: bool) -> List[MemberDetector]:
    """Give every account this pass can describe: the administrator's own, and each member's.

    The administrator is in here because it would otherwise fall out of coverage entirely. Its
    member list names members, not itself, so a check graded only from that list would stop
    answering for the very account the credentials belong to the audit account's own detector
    would go from graded to absent, which is a regression dressed up as an optimization.

    Its own detector is already in the bundle, read directly rather than through the administrator
    API, so this costs no extra call. What it does need is translating: for a member, "is it
    monitored" is the membership relationship, and for the administrator it is the detector's own
    status.

    An account nothing is known about is omitted rather than guessed at. If the administrator's
    detector list failed, or its configuration could not be read, it contributes no verdict and its
    recorded findings stay open, the same treatment a member AWS declined to describe gets.

    The two halves are independent, which is the point. An unreadable member list does not take the
    administrator's own detector with it: that detector is in the bundle already, and the member
    list is only readable from the audit account, so requiring it up front would un-grade all
    fourteen of
    these checks for every other pass, including a single-account run, which has no audit account
    recorded and would lose checks it used to answer from its own detector. Callers decide what an
    empty answer means, because they hold the reason: see ``_monitored`` and ``detector_exists``.

    Args:
        ev: This region's evidence.
        configuration_needed: Whether the caller reads the detector's *configuration*. Existence is
            answered by the detector list, so an unreadable configuration removes the administrator
            from the feature checks and not from SRA-GUARDDUTY-01.

    Returns:
        The administrator's detector followed by every member's, and empty when neither could be
        read. Never raises: which of the two was missing is the caller's SKIP to phrase.
    """
    described = list(ev.members.detectors) if ev.members.readable else []
    if not ev.status.ok:
        return described
    if configuration_needed and ev.detector_id and not ev.detector.ok:
        # Kept in the population rather than dropped, carrying features_read=False, because dropping
        # it is silence and silence is destructive for this account specifically. It is one the run
        # holds credentials for, so it is a scope target, so the writer treats its group as assessed
        # in full and exempts only the checks that emitted a SKIP -- a check with no verdict at all
        # is neither answered nor exempted, and merge_findings resolves its open finding as fixed. A
        # member the administrator declined to describe is not a target, and _exemptions names its
        # unanswered rows itself, which is why the two can be dropped and this one cannot.
        return [
            MemberDetector(
                account_id=ev.scope.assessed_account,
                detector_id=ev.detector_id,
                relationship_status=ev.detector_status,
                features_read=False,
                own=True,
            ),
            *described,
        ]
    return [
        MemberDetector(
            account_id=ev.scope.assessed_account,
            detector_id=ev.detector_id,
            relationship_status=(_MEMBER_ENABLED if ev.detector.configured else ev.detector_status),
            features=ev.features,
            own=True,
        ),
        *described,
    ]


def _monitored(ev: GuardDutyEvidence) -> List[MemberDetector]:
    """Give the accounts whose detector configuration can be reasoned about.

    The feature checks are about what a running detector collects, so an account with no detector
    is not an account with everything switched off, SRA-GUARDDUTY-01 reports the missing detector,
    and the rest would only restate it a dozen times. The same rule the per-account path applied
    through its own detector guard, applied per account.

    An account whose configuration the administrator never described is excluded for that same
    reason. ListMembers names who is enrolled and GetMemberDetectors says what is switched on inside
    them, and the second can answer for fewer accounts than the first: AWS returns the ones it
    dropped as UnprocessedAccounts, a batch of fifty can fail while the rest succeed, and every
    batch can fail at once. Those accounts have no configuration to reason about, so reading their
    empty feature list as "everything off" would report twelve gaps against an account nobody looked
    at. ``_skip_unread_configs`` reports them instead, and -01, -02 and -03 still answer for them
    from what the membership read provides.

    Args:
        ev: This region's evidence.

    Returns:
        The accounts AWS named a detector for and reported the features of.

    Raises:
        Unassessable: When nothing could be read for any account.
    """
    monitored = [
        member for member in _described(ev, True) if member.detector_id and member.features_read
    ]
    return monitored or _nothing_to_describe(ev)


def _with_detector(ev: GuardDutyEvidence) -> List[MemberDetector]:
    """Give every account AWS named a detector for, configuration read or not.

    The population for -02 and -03, which for a *member* never touch a feature: -03 asks what the
    membership relationship is, and -02 grades an enrolled member from the administrator's own
    detector. So neither may be gated on the configuration read, or one throttled
    ``GetMemberDetectors`` would un-grade it for every account in the organization while its
    evidence sat in hand. -01 answers from the detector *list* through ``_described(ev, False)``,
    which is narrower still and needs neither read.

    The pass's own record is the exception, and only for the configuration branch. A member's
    ``relationship_status`` is the membership the administrator reported, which the member list
    carries; the own record's is ``ev.detector_status``, read from the *configuration* lookup, so an
    unreadable configuration leaves it ``"unknown"`` and any verdict drawn from it invented -- -03
    would report the account's own detector as suspended on the strength of a read that failed.
    Excluded here rather than reported twice: ``_skip_unread_own`` already answers for that account,
    and a real verdict beside its SKIP is two verdicts for one subject, which the engine's duplicate
    guard turns into a single subject-less SKIP, un-grading the check for every member as well.

    Args:
        ev: This region's evidence.

    Returns:
        The accounts AWS named a detector for, less this pass's own when its configuration could not
        be read.

    Raises:
        Unassessable: When nothing could be read for any account.
    """
    with_detector = [
        member
        for member in _described(ev, True)
        if member.detector_id and (member.features_read or not member.own)
    ]
    return with_detector or _nothing_to_describe(ev)


def _nothing_to_describe(ev: GuardDutyEvidence) -> List[MemberDetector]:
    """Raise the SKIP owed when no account in this region has a detector to describe.

    Shared by the two populations so one rule answers for both, and never returns: the return type
    is what lets a caller write ``population or _nothing_to_describe(ev)``.

    Args:
        ev: This region's evidence.

    Returns:
        Never returns.

    Raises:
        Unassessable: Always, naming whichever reason is closest to this pass.
    """
    # Which of the reasons it is matters more here than anywhere: "we could not read it" and "there
    # is nothing there" are the distinction the whole SKIP rule exists to keep, and collapsing them
    # into one message would tell a customer GuardDuty is off in an account whose detector
    # configuration merely refused to load. Asked in order of how close the reason is to this pass:
    # this account's own detector first, then the organization's.
    #
    # Through require_detector rather than by repeating the detector list and configuration guards,
    # because the case they left out is the commonest one: a region with no detector at all. The
    # member read is not attempted there -- ``_gather_members`` returns ``_NO_DETECTOR`` the moment
    # the detector id is empty -- so ``ev.members.require()`` below would raise first and report
    # thirteen rows as a member list that could not be read from the delegated administrator, which
    # is a read that never happened. require_detector owns the "no detector" branch and names
    # SRA-GUARDDUTY-01 as the row that reports it, which is the promise the other eleven checks
    # reaching it already keep.
    ev.require_detector()
    # Both unreachable as the two populations stand, and kept because they are what makes the
    # "never returns" in this function's contract true. What require_detector leaves is only bundles
    # where ``_described`` puts this pass's own detector into the population: the status readable, a
    # detector id, its configuration readable, and ``features_read`` true by default, which is what
    # both ``_with_detector`` and ``_monitored`` filter on. So neither caller can arrive here with
    # an empty list. A population that later filters the own row on something else could, and
    # falling off the end of this function would return None to a caller expecting a list -- the
    # member guard is the right answer then, and the raise below is the backstop.
    #
    # Marked rather than tested, the way ``safe_call`` marks its exhausted-retry fallthrough: there
    # is no bundle the gatherer can build that reaches either line, so there is nothing to write the
    # test from. Until the fix above they were reached, by the "no detector" case -- which is the
    # defect, because the reason it gave was a member list that had never been read.
    ev.members.require()  # pragma: no cover
    raise Unassessable(  # pragma: no cover
        "GuardDuty is not enabled in any account this region could be read for, so there is no "
        "detector configuration to read; SRA-GUARDDUTY-01 reports the missing detector itself"
    )


def _skip_unread_configs(ev: GuardDutyEvidence, check_id: str) -> List[Verdict]:
    """Give the SKIP owed for every member whose configuration the administrator did not report.

    Reported rather than dropped, which is what these accounts used to get. Dropping was safe for a
    member -- it is not a scope target, so ``_exemptions`` names its unanswered rows itself and its
    findings stay open -- but safe is not the same as informative: a customer reading a report with
    nothing at all about an account cannot tell it from an account that was never in the run. The
    reason distinguishes the two ways the configuration goes missing, because they ask different
    things of the reader: a throttle says run it again, an unprocessed account says nothing is wrong
    that waiting fixes.

    Args:
        ev: This region's evidence.
        check_id: The check being decided.

    Returns:
        One SKIP per member with a detector whose features were not read.
    """
    unread = [
        member
        for member in _described(ev, True)
        if member.detector_id and not member.features_read and not member.own
    ]
    if not unread:
        return []
    if ev.members.config_error:
        kind = " (rate limited)" if ev.members.config_rate_limited else ""
        reason = (
            f"the GuardDuty configuration of this account's detector could not be read from the "
            f"delegated administrator{kind}: {ev.members.config_error}"
        )
    else:
        reason = (
            "the delegated administrator did not report this account's GuardDuty configuration; "
            "AWS returned it as an unprocessed account, so re-run to pick the check up"
        )
    return [skipped(check_id, ev.region, reason).about(member.account_id) for member in unread]


def _skip_unread_own(ev: GuardDutyEvidence, check_id: str) -> List[Verdict]:
    """Give the SKIP owed for this pass's own account when its configuration is unreadable.

    The SKIP the pre-refactor path raised through ``ev.detector.require``, narrowed to the one
    account that needs it: raising took every member's verdict down with it, and returning nothing
    lets the writer resolve this account's open findings.

    Args:
        ev: This region's evidence.
        check_id: The check being decided.

    Returns:
        A one-element list carrying the SKIP, or empty when the configuration was read.
    """
    kind = " (rate limited)" if ev.detector.rate_limited else ""
    return [
        skipped(
            check_id,
            ev.region,
            f"the configuration of GuardDuty detector {member.detector_id} could not be "
            f"read{kind}: {ev.detector.error}",
        ).about(member.account_id)
        for member in _described(ev, True)
        if member.own and member.detector_id and not member.features_read
    ]


def _answered_elsewhere(ev: GuardDutyEvidence, check_id: str) -> FrozenSet[str]:
    """Give the other accounts in this run whose own pass grades this check for itself.

    Decided by the same rule that decided whether those passes grade it at all,
    ``AssessmentScope.covers_check``, asked of each pass's view of the scope, so the two cannot
    disagree about who owns a row. For the thirteen organization-routed checks that is the
    designated accounts and the caller, whose passes are not member-only; for SRA-GUARDDUTY-01,
    graded in each account, it is every account with a pass at all.

    Args:
        ev: This region's evidence, from the administrator's pass.
        check_id: The check being decided.

    Returns:
        Those accounts, excluding this pass's own.
    """
    check = get_check(check_id)
    if check is None:
        # The ids here are this module's own constants, and the registry test pins each to a row,
        # so this only guards a rename that reached the registry and not this file.
        raise ValueError(f"{check_id!r} is not in the check registry")
    return frozenset(
        target.account_id
        for target in ev.scope.targets
        if target.account_id != ev.scope.assessed_account
        and ev.scope.for_target(target).covers_check(check)
    )


def _accounts_left_to_this_pass(ev: GuardDutyEvidence, elsewhere: FrozenSet[str]) -> List[str]:
    """Give the organization accounts only this pass can write a check's rows for.

    The administrator's pass describes its own account and the members it manages. An account whose
    own pass grades the check is excluded to keep one row per identity. What is left is every
    organization account whose own pass, if it had one, dropped the check as organization-routed,
    and every account past the run's account cap, which had no pass: nobody else answers the check
    for them.

    Args:
        ev: This region's evidence, from the administrator's pass.
        elsewhere: The accounts ``_answered_elsewhere`` named for the check.

    Returns:
        Those accounts, in organization order.
    """
    described = {member.account_id for member in ev.members.detectors}
    return [
        account_id
        for account_id in ev.scope.member_account_ids
        if account_id not in described
        and account_id not in elsewhere
        and account_id != ev.scope.assessed_account
    ]


def _undescribed_row(ev: GuardDutyEvidence, check_id: str, account_id: str) -> Verdict:
    """Write one organization account's row for a check the administrator did not describe it for.

    The reason is the most specific thing known, asked in order: the member list itself, whether
    this account is the administrator at all, whether the list is whole, and only then that the
    account is not enrolled. Only that last case is a verdict, and only for SRA-GUARDDUTY-03, which
    in this package judges the membership relationship: an account the administrator has no
    relationship with is not monitored by it. Every other check is about the detector, which the
    administrator cannot see in an account it does not manage, so those skip.

    Args:
        ev: This region's evidence, from the administrator's pass.
        check_id: The check the row is for.
        account_id: The account the row is about.

    Returns:
        The verdict, named for ``account_id``.
    """
    admin = ev.scope.assessed_account
    if not ev.members.readable:
        return skipped(
            check_id,
            ev.region,
            f"GuardDuty's member accounts could not be read from {admin}: {ev.members.error}",
            ev.members.error_type or ErrorType.NOT_ENABLED.value,
        ).about(account_id)
    # Before the member-list branches: only the delegated administrator's ListMembers is evidence
    # of enrollment. Another account lists its own invited members, if any, so a complete list from
    # it proves nothing, and when the organization configuration is unreadable that is unknown.
    if not ev.organization.ok:
        if ev.organization.error_type == ErrorType.NOT_ENABLED.value:
            return skipped(
                check_id,
                ev.region,
                f"no member account can be described from {admin}, which is not GuardDuty's "
                f"delegated administrator in this region; SRA-GUARDDUTY-13 and -14 report the "
                f"delegation",
                ErrorType.NOT_ENABLED.value,
            ).about(account_id)
        return skipped(
            check_id,
            ev.region,
            f"GuardDuty's organization configuration could not be read from {admin}, so it is not "
            f"known whether its member list is the delegated administrator's: "
            f"{ev.organization.error}",
            ev.organization.error_type or ErrorType.UNEXPECTED.value,
        ).about(account_id)
    if ev.members.truncated:
        return skipped(
            check_id,
            ev.region,
            f"the member list read from delegated administrator {admin} was truncated, so this "
            f"account's absence from it is not evidence that it is not enrolled",
            SKIP_INCOMPLETE,
        ).about(account_id)
    if check_id == _GUARDDUTY_03:
        return failed(
            _GUARDDUTY_03,
            ev.region,
            f"The delegated administrator {admin} does not list this account as a GuardDuty member "
            f"in this region",
            "The account is not enrolled with the delegated administrator, so the organization's "
            "GuardDuty configuration does not reach it and nothing the administrator sees reports "
            "on it; enroll it as a member, or turn on auto-enable, so it is monitored centrally",
            variant=1,
            remediation_context=ev.context(),
        ).about(account_id)
    return skipped(
        check_id,
        ev.region,
        f"this account is not a GuardDuty member of delegated administrator {admin} in this "
        f"region, so its detector is not visible from there; SRA-GUARDDUTY-03 reports the missing "
        f"membership",
        ErrorType.NOT_ENABLED.value,
    ).about(account_id)


def _covering_the_organization(
    check_id: str,
) -> Callable[[Callable[[GuardDutyEvidence], List[Verdict]]], Callable[..., List[Verdict]]]:
    """Make a member predicate also answer for the organization accounts it did not describe.

    Args:
        check_id: The check the predicate decides.

    Returns:
        A decorator. The wrapped predicate returns its own verdicts, then one row for each account
        ``_accounts_left_to_this_pass`` names. When it cannot grade anything itself, that becomes a
        SKIP for this pass's account rather than an exception, so the other accounts' rows are not
        lost with it; with no other accounts to answer for it raises exactly as before. For a check
        in ``GRADED_IN_EACH_ACCOUNT`` its verdicts about accounts with a pass of their own are kept,
        and ``_runner._one_row_per_account`` chooses between the two rows. Outside the
        administrator's pass the predicate runs unchanged.
    """

    def decorate(
        predicate: Callable[[GuardDutyEvidence], List[Verdict]],
    ) -> Callable[[GuardDutyEvidence], List[Verdict]]:
        @wraps(predicate)
        def covering(ev: GuardDutyEvidence) -> List[Verdict]:
            if not ev.scope.is_audit_account:
                return predicate(ev)
            elsewhere = _answered_elsewhere(ev, check_id)
            left = _accounts_left_to_this_pass(ev, elsewhere)
            try:
                verdicts = predicate(ev)
            except Unassessable as exc:
                if not left:
                    raise
                verdicts = [
                    skipped(check_id, ev.region, str(exc), exc.skip_type).about(
                        ev.scope.assessed_account
                    )
                ]
            # For a check in GRADED_IN_EACH_ACCOUNT the administrator's view of an account that
            # also has a pass is kept: that pass may skip, unable to assume its role or read
            # ListDetectors, where this one had the answer. The runner keeps one of the two rows.
            return verdicts + [_undescribed_row(ev, check_id, account) for account in left]

        return covering

    return decorate


def _feature_for_members(
    ev: GuardDutyEvidence, check_id: str, feature: str, buys: str
) -> List[Verdict]:
    """Decide one feature check for every member account.

    Args:
        ev: This region's evidence.
        check_id: The check being decided.
        feature: The GuardDuty feature name.
        buys: What enabling it detects, phrased to follow "is not", for the gap text.

    Returns:
        One verdict per member with a detector.

    Raises:
        Unassessable: When the members could not be read.
    """
    return (
        [
            feature_verdict(check_id, ev.region, _subject(ev, member), feature, buys)
            for member in _monitored(ev)
        ]
        + _skip_unread_own(ev, check_id)
        + _skip_unread_configs(ev, check_id)
    )


def _component_for_members(
    ev: GuardDutyEvidence, check_id: str, component: str, buys: str
) -> List[Verdict]:
    """Decide one Runtime Monitoring component check for every member account.

    Args:
        ev: This region's evidence.
        check_id: The check being decided.
        component: The component name.
        buys: What the component does, phrased to follow "does not", for the gap text.

    Returns:
        One verdict per member with a detector.

    Raises:
        Unassessable: When the members could not be read.
    """
    return (
        [
            runtime_component_verdict(check_id, ev.region, _subject(ev, member), component, buys)
            for member in _monitored(ev)
        ]
        + _skip_unread_own(ev, check_id)
        + _skip_unread_configs(ev, check_id)
    )


@_covering_the_organization(_GUARDDUTY_01)
def detector_exists(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-01, for every member account.

    Read from the member list rather than from the member detectors: this is the check that reports
    a member AWS named no detector for, and such a member is absent from the detector configuration
    response entirely.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member account.

    Raises:
        Unassessable: When nothing could be read for any account.
    """
    described = _described(ev, False)
    if not described:
        # Same rule as ``_monitored``: say which reason it is. An unreadable detector list is
        # ignorance about the account this pass is in, and it is this check's own guard, -01 is
        # the row that reports a missing detector, so it is the one that must not report one it
        # could not look for.
        ev.status.require("the GuardDuty detector list")
        ev.members.require()
        raise Unassessable(
            "the delegated administrator described no member account and this account's own "
            "detector could not be placed, so there was nothing to report existence for"
        )

    verdicts: List[Verdict] = []
    for member in described:
        if member.detector_id:
            verdicts.append(
                passed(
                    _GUARDDUTY_01,
                    ev.region,
                    f"GuardDuty detector {member.detector_id} exists in this region",
                ).about(member.account_id)
            )
            continue
        verdicts.append(
            failed(
                _GUARDDUTY_01,
                ev.region,
                "No GuardDuty detector exists in this region",
                "GuardDuty performs no threat detection in a region with no detector, so "
                "credential misuse, cryptomining, reconnaissance and malware in this region go "
                "unreported",
                variant=0,
                remediation_context=ev.context({"detector_id": ""}),
            ).about(member.account_id)
        )
    return verdicts


@_covering_the_organization(_GUARDDUTY_03)
def detector_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-03, for every member account.

    An account can be enrolled and not monitored, which is what distinguishes this from -01. The two
    paths read that from different things and the verdict must not pretend otherwise: for the
    account this pass is in, the detector's own ``status`` says whether it is suspended; for a
    member, the
    administrator reports a *membership relationship*, and only ENABLED means it is actively
    monitoring that account. So a member's verdict names the relationship and what it costs, rather
    than describing the member's detector as suspended, a member that is Removed or Invited may
    have a perfectly healthy detector that this administrator is simply not watching.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member account with a detector.

    Raises:
        Unassessable: When nothing could be read for any account.
    """
    verdicts: List[Verdict] = []
    for member in _with_detector(ev):
        status = member.relationship_status or "unknown"
        if status.upper() == _MEMBER_ENABLED:
            verdicts.append(
                passed(_GUARDDUTY_03, ev.region, _enabled_evidence(member, status)).about(
                    member.account_id
                )
            )
            continue
        verdicts.append(
            failed(
                _GUARDDUTY_03,
                ev.region,
                _unmonitored_evidence(member, status),
                _unmonitored_gap(member, status),
                variant=1,
                remediation_context=_subject(ev, member).context,
            ).about(member.account_id)
        )
    verdicts.extend(_skip_unread_own(ev, _GUARDDUTY_03))
    return verdicts


# The finding-publishing frequencies GuardDuty accepts. Any of the three satisfies -02: the check is
# that the frequency was set at all, not that it was set to the fastest.
_VALID_FREQUENCIES = ("FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS")


@_covering_the_organization(_GUARDDUTY_02)
def finding_frequency_set(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-02, for this pass's account and every enrolled member.

    Only a GuardDuty administrator can set the finding-publishing frequency, and every member it
    manages uses the administrator's value: "if the delegated GuardDuty administrator account
    updates the frequency to one hour, all member accounts will also have one hour notification
    frequency" (https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings_cloudwatch.html).
    So an ENABLED member is graded from the administrator's own detector, which is in the bundle
    already. A member in any other relationship does not inherit it, and its own value is not
    visible from here, so it skips.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per account with a detector.

    Raises:
        Unassessable: When nothing could be read for any account.
    """
    admin = ev.scope.assessed_account
    own_frequency = (
        ev.detector.text("finding_publishing_frequency").upper() if ev.detector.ok else ""
    )
    verdicts: List[Verdict] = []
    for member in _with_detector(ev):
        if member.own:
            verdicts.append(_frequency_verdict(ev, member, own_frequency, inherited_from=""))
            continue
        status = member.relationship_status or "unknown"
        if status.upper() != _MEMBER_ENABLED:
            verdicts.append(
                skipped(
                    _GUARDDUTY_02,
                    ev.region,
                    f"this account's GuardDuty membership is {status}, not {_MEMBER_ENABLED}, so "
                    f"it does not use delegated administrator {admin}'s finding publishing "
                    f"frequency and its own is not visible from there; SRA-GUARDDUTY-03 reports "
                    f"the membership",
                    ErrorType.NOT_ENABLED.value,
                ).about(member.account_id)
            )
            continue
        if not ev.detector_id or not ev.detector.ok:
            verdicts.append(
                skipped(
                    _GUARDDUTY_02,
                    ev.region,
                    f"an enrolled member uses delegated administrator {admin}'s finding publishing "
                    f"frequency, which could not be read from {admin}'s own detector"
                    + (f": {ev.detector.error}" if ev.detector.error else ""),
                    ev.detector.error_type or ErrorType.NOT_ENABLED.value,
                ).about(member.account_id)
            )
            continue
        verdicts.append(_frequency_verdict(ev, member, own_frequency, inherited_from=admin))
    verdicts.extend(_skip_unread_own(ev, _GUARDDUTY_02))
    return verdicts


def _frequency_verdict(
    ev: GuardDutyEvidence, member: MemberDetector, frequency: str, inherited_from: str
) -> Verdict:
    """Grade one account's finding publishing frequency.

    Args:
        ev: This region's evidence.
        member: The account's detector record.
        frequency: The frequency that applies to it, upper-cased, or "" if none was reported.
        inherited_from: The administrator it inherits the frequency from, or "" when the value is
            the account's own detector's.

    Returns:
        The verdict, named for the account.
    """
    source = (
        f"inherits delegated administrator {inherited_from}'s finding publishing frequency"
        if inherited_from
        else f"GuardDuty detector {member.detector_id} reports finding publishing frequency"
    )
    if frequency in _VALID_FREQUENCIES:
        observed = (
            f"This account {source}, every {frequency.replace('_', ' ').lower()}"
            if inherited_from
            else f"GuardDuty detector {member.detector_id} publishes updated findings every "
            f"{frequency.replace('_', ' ').lower()}"
        )
        return passed(_GUARDDUTY_02, ev.region, observed).about(member.account_id)
    return failed(
        _GUARDDUTY_02,
        ev.region,
        f"{'This account ' if inherited_from else ''}{source} '{frequency or 'none'}', which is "
        f"not one of {', '.join(_VALID_FREQUENCIES)}",
        "How often updated findings reach EventBridge and the configured destinations is "
        "unspecified, so downstream alerting cannot be relied on to fire within a known window",
        variant=1,
        # An inherited frequency is set on the administrator's detector, not the member's.
        remediation_context=(
            ev.context({"detector_account_id": inherited_from})
            if inherited_from
            else _subject(ev, member).context
        ),
    ).about(member.account_id)


def _enabled_evidence(member: MemberDetector, status: str) -> str:
    """Say what was observed about an account GuardDuty is monitoring.

    Args:
        member: The account's detector record.
        status: Its status as reported, un-uppercased so the text quotes what AWS sent.

    Returns:
        The evidence text.
    """
    if member.own:
        return f"GuardDuty detector {member.detector_id} is {status}"
    return (
        f"The delegated administrator reports this account as {status}, monitored through "
        f"GuardDuty detector {member.detector_id}"
    )


def _unmonitored_evidence(member: MemberDetector, status: str) -> str:
    """Say what was observed about an account GuardDuty is not monitoring.

    Args:
        member: The account's detector record.
        status: Its status as reported.

    Returns:
        The evidence text, naming a detector status only where the status is one.
    """
    if member.own:
        return f"GuardDuty detector {member.detector_id} is {status}, not {_MEMBER_ENABLED}"
    return (
        f"The delegated administrator reports this account's membership as {status}, "
        f"not {_MEMBER_ENABLED}"
    )


def _unmonitored_gap(member: MemberDetector, status: str) -> str:
    """Say what an account not being monitored costs, and what kind of fix it needs.

    The consequence is the same in every case, nothing in the region is detected, but what a
    customer does about it is not, and the three families need different first steps. Grouped rather
    than enumerated because AWS may add statuses, and an unrecognized one still reports the
    consequence correctly.

    Args:
        member: The account's detector record.
        status: Its status as reported.

    Returns:
        The gap description.
    """
    if member.own:
        return (
            "A suspended detector analyzes no events and produces no findings, so this region "
            "is unmonitored despite GuardDuty appearing to be set up"
        )
    if status.upper() in _NOT_ASSOCIATED:
        return (
            "The account is no longer associated with the delegated administrator, so the "
            "organization's GuardDuty configuration does not reach it and no findings for this "
            "region are produced or centrally visible; it has to be re-invited before it can be "
            "monitored"
        )
    if status.upper() in _NOT_ONBOARDED:
        return (
            "The account was added but never finished joining, so GuardDuty has not started "
            "monitoring it and produces no findings for this region until the association "
            "completes"
        )
    return (
        "GuardDuty is not analyzing events for this account, so credential misuse, cryptomining, "
        "reconnaissance and malware in this region produce no findings"
    )


@_covering_the_organization(_GUARDDUTY_04)
def dns_logs_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-04, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_04,
        DNS_LOGS,
        "inspecting DNS query activity for command-and-control callbacks, domain-generation "
        "algorithms and DNS exfiltration",
    )


@_covering_the_organization(_GUARDDUTY_05)
def flow_logs_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-05, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_05,
        FLOW_LOGS,
        "inspecting VPC network flows for traffic to known-malicious hosts, port scanning and "
        "cryptomining",
    )


@_covering_the_organization(_GUARDDUTY_06)
def s3_data_events_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-06, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_06,
        S3_DATA_EVENTS,
        "monitoring S3 data events for suspicious access to bucket contents",
    )


@_covering_the_organization(_GUARDDUTY_07)
def eks_audit_logs_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-07, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_07,
        EKS_AUDIT_LOGS,
        "monitoring Kubernetes audit logs for suspicious cluster activity",
    )


@_covering_the_organization(_GUARDDUTY_08)
def cloudtrail_events_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-08, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_08,
        CLOUD_TRAIL,
        "inspecting AWS API activity, which is the data source most of its credential-misuse and "
        "reconnaissance findings come from",
    )


@_covering_the_organization(_GUARDDUTY_09)
def malware_protection_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-09, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_09,
        EBS_MALWARE_PROTECTION,
        "scanning EBS volumes for malware when a finding suggests an instance or container "
        "workload is compromised",
    )


@_covering_the_organization(_GUARDDUTY_10)
def rds_login_events_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-10, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_10,
        RDS_LOGIN_EVENTS,
        "monitoring Aurora and RDS for PostgreSQL login activity for credential attacks",
    )


@_covering_the_organization(_GUARDDUTY_11)
def eks_runtime_monitoring_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-11, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return (
        [
            runtime_monitoring_verdict(_GUARDDUTY_11, ev.region, _subject(ev, member))
            for member in _monitored(ev)
        ]
        + _skip_unread_own(ev, _GUARDDUTY_11)
        + _skip_unread_configs(ev, _GUARDDUTY_11)
    )


@_covering_the_organization(_GUARDDUTY_12)
def lambda_network_logs_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-12, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _feature_for_members(
        ev,
        _GUARDDUTY_12,
        LAMBDA_NETWORK_LOGS,
        "monitoring Lambda network activity for threats in function invocations",
    )


@_covering_the_organization(_GUARDDUTY_17)
def eks_addon_management_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-17, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _component_for_members(
        ev,
        _GUARDDUTY_17,
        EKS_ADDON_MANAGEMENT,
        "install and update the runtime agent on EKS clusters for you",
    )


@_covering_the_organization(_GUARDDUTY_18)
def fargate_agent_management_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-18, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _component_for_members(
        ev,
        _GUARDDUTY_18,
        ECS_FARGATE_AGENT_MANAGEMENT,
        "attach the runtime agent to ECS Fargate tasks for you",
    )


@_covering_the_organization(_GUARDDUTY_19)
def ec2_agent_management_enabled(ev: GuardDutyEvidence) -> List[Verdict]:
    """SRA-GUARDDUTY-19, for every member account.

    Args:
        ev: This region's evidence.

    Returns:
        One verdict per member with a detector.
    """
    return _component_for_members(
        ev,
        _GUARDDUTY_19,
        EC2_AGENT_MANAGEMENT,
        "install and update the runtime agent on EC2 instances for you",
    )
