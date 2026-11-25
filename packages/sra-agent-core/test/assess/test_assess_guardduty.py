# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._guardduty the GuardDuty verdicts.

Table-driven over synthetic GuardDutyEvidence bundles, the same style as test_assess_config.
"""

import logging

import pytest
from assess_shape import (
    assert_a_healthy_environment_passes_every_check,
    assert_every_check_fails_in_at_least_one_bundle,
    assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap,
    assert_every_fail_resolves_every_placeholder_it_knew,
    assert_every_fail_selects_a_variant_the_registry_has,
    assert_every_verdict_reports_the_registrys_scope,
    assert_no_check_reaches_a_verdict_on_an_unreadable_environment,
    assert_the_bundle_is_frozen,
    assert_the_table_is_well_formed,
    denied_for,
    evaluate_or_none,
    ok,
)

from sra_agent_core.assess._delegation import ServiceAdmins
from sra_agent_core.assess._evidence import Lookup
from sra_agent_core.assess._guardduty import (
    AI_PROTECTION,
    CLOUD_TRAIL,
    DNS_LOGS,
    EBS_MALWARE_PROTECTION,
    EC2_AGENT_MANAGEMENT,
    ECS_FARGATE_AGENT_MANAGEMENT,
    EKS_ADDON_MANAGEMENT,
    EKS_AUDIT_LOGS,
    EKS_RUNTIME_MONITORING,
    FLOW_LOGS,
    LAMBDA_NETWORK_LOGS,
    PREDICATES,
    RDS_LOGIN_EVENTS,
    RUNTIME_MONITORING,
    S3_DATA_EVENTS,
    SERVICE,
    UNASSESSABLE,
    FeatureStates,
    GuardDutyEvidence,
    gather_guardduty_evidence,
)
from sra_agent_core.assess._guardduty._evidence import (
    _NO_DETECTOR,
    MemberDetector,
    Members,
    _detector_id,
)
from sra_agent_core.assess._plan import MAX_ACCOUNTS_PER_RUN_ENV
from sra_agent_core.assess._scope import AssessmentScope
from sra_agent_core.assess._verdict import (
    SKIP_INCOMPLETE,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SKIP,
    Unassessable,
)
from sra_agent_core.checks import checks_for_service
from sra_agent_core.tools.guardduty import MAX_MEMBERS_FOR_ASSESSMENT

# The module that imports the tool objects, which is where a monkeypatch has to land.
GUARDDUTY_MODULE = "sra_agent_core.assess._guardduty._evidence"

MGMT = "111111111111"
AUDIT = "222222222222"
MEMBER = "333333333333"
OTHER_MEMBER = "444444444444"
# Organization accounts the administrator has no relationship with, for the rows it writes: one
# inside the run's account cap, one past it. Neither has a pass that grades these checks.
NOT_ENROLLED = "555555555555"
PAST_THE_CAP = "666666666666"
# An enrolled member with no pass of its own, which is the only kind of member the administrator
# still answers SRA-GUARDDUTY-01 for: any account with a pass grades that check itself.
NO_PASS = "777777777777"
REGION = "us-east-1"
OTHER_REGION = "us-west-2"
DETECTOR = "12abc34d567e8fa901bc2d34e56789f0"
# A member's detector is a different detector from the administrator's, which is what the
# remediation context has to get right.
MEMBER_DETECTOR = "98fe76d543c2ba109876543210fedcba"

# Every top-level feature the detector checks read, so a bundle can turn one off at a time.
ALL_FEATURES = (
    CLOUD_TRAIL,
    DNS_LOGS,
    FLOW_LOGS,
    S3_DATA_EVENTS,
    EKS_AUDIT_LOGS,
    EBS_MALWARE_PROTECTION,
    RDS_LOGIN_EVENTS,
    RUNTIME_MONITORING,
    LAMBDA_NETWORK_LOGS,
    AI_PROTECTION,
)

# Runtime Monitoring's agent-management components, which sit under it rather than beside it.
ALL_COMPONENTS = (EKS_ADDON_MANAGEMENT, ECS_FARGATE_AGENT_MANAGEMENT, EC2_AGENT_MANAGEMENT)

# The detector checks that are one feature lookup: check id to the feature it must read.
FEATURE_CHECKS = (
    ("SRA-GUARDDUTY-04", DNS_LOGS),
    ("SRA-GUARDDUTY-05", FLOW_LOGS),
    ("SRA-GUARDDUTY-06", S3_DATA_EVENTS),
    ("SRA-GUARDDUTY-07", EKS_AUDIT_LOGS),
    ("SRA-GUARDDUTY-08", CLOUD_TRAIL),
    ("SRA-GUARDDUTY-09", EBS_MALWARE_PROTECTION),
    ("SRA-GUARDDUTY-10", RDS_LOGIN_EVENTS),
    ("SRA-GUARDDUTY-12", LAMBDA_NETWORK_LOGS),
)

# The organization-configuration checks that are one feature lookup. -23 is excluded: it reads the
# same feature as -11 but additionally requires the three components, so it has its own class.
AUTO_ENABLE_CHECKS = (
    ("SRA-GUARDDUTY-20", S3_DATA_EVENTS),
    ("SRA-GUARDDUTY-21", EBS_MALWARE_PROTECTION),
    ("SRA-GUARDDUTY-22", EKS_AUDIT_LOGS),
    ("SRA-GUARDDUTY-24", LAMBDA_NETWORK_LOGS),
    ("SRA-GUARDDUTY-25", RDS_LOGIN_EVENTS),
)

# Upstream's texts for SRA-GUARDDUTY-26's two failure branches sit at 3 and 4, after the default the
# regeneration appended, where 20-25 have theirs at 1 and 2.
AUTO_ENABLE_VARIANTS = {check_id: (1, 2) for check_id, _ in AUTO_ENABLE_CHECKS}
AUTO_ENABLE_CHECKS = AUTO_ENABLE_CHECKS + (("SRA-GUARDDUTY-26", AI_PROTECTION),)
AUTO_ENABLE_VARIANTS["SRA-GUARDDUTY-26"] = (3, 4)

# The runtime agent-management checks, which read a component of RUNTIME_MONITORING.
COMPONENT_CHECKS = (
    ("SRA-GUARDDUTY-17", EKS_ADDON_MANAGEMENT),
    ("SRA-GUARDDUTY-18", ECS_FARGATE_AGENT_MANAGEMENT),
    ("SRA-GUARDDUTY-19", EC2_AGENT_MANAGEMENT),
)

BY_ID = {entry.check_id: entry.evaluate for entry in PREDICATES}
# Every check that reads a described detector's configuration, and so answers only for an account
# whose features were actually reported. -03 and -11 are named separately because neither is one
# feature lookup: -03 reads the membership relationship and -11 the parent of the components above.
MEMBER_FEATURE_CHECKS = (
    *(check_id for check_id, _ in FEATURE_CHECKS),
    *(check_id for check_id, _ in COMPONENT_CHECKS),
    "SRA-GUARDDUTY-11",
)
# The two that read only what ListMembers returns -- a detector id and a membership relationship --
# and so keep answering for an account whose configuration was never described.
MEMBERSHIP_ONLY_CHECKS = ("SRA-GUARDDUTY-01", "SRA-GUARDDUTY-03")


denied = denied_for("guardduty:GetDetector")


def feature_list(states, key="status", components=None):
    """Build a normalized GuardDuty features list.

    Args:
        states: Feature name to its state.
        key: Which field holds the state, ``status`` on a detector configuration,
            ``auto_enable`` on an organization one.
        components: ``(feature, component)`` to state, for Runtime Monitoring's agent management.

    Returns:
        The list, in the order ``states`` names the features.
    """
    listed = []
    for name, state in states.items():
        entry = {"name": name, key: state}
        nested = [
            {"name": component, key: component_state}
            for (parent, component), component_state in (components or {}).items()
            if parent == name
        ]
        if nested:
            entry["additional_configuration"] = nested
        listed.append(entry)
    return listed


def detector(status="ENABLED", frequency="SIX_HOURS", features=None, components=None):
    """Build a detector configuration Lookup with every feature enabled by default.

    Args:
        status: The detector's own status.
        frequency: The finding publishing frequency.
        features: Feature name to state, replacing the all-enabled default.
        components: ``(feature, component)`` to state, replacing the all-enabled default.

    Returns:
        The Lookup.
    """
    states = {name: "ENABLED" for name in ALL_FEATURES} if features is None else dict(features)
    nested = (
        {(RUNTIME_MONITORING, component): "ENABLED" for component in ALL_COMPONENTS}
        if components is None
        else dict(components)
    )
    return ok(
        configured=status == "ENABLED",
        detector_id=DETECTOR,
        status=status,
        finding_publishing_frequency=frequency,
        features=feature_list(states, "status", nested),
    )


def organization(
    auto_enable_organization_members="ALL",
    member_account_limit_reached=False,
    features=None,
    components=None,
):
    """Build an organization configuration Lookup with everything auto-enabling for ALL.

    Args:
        auto_enable_organization_members: Whether GuardDuty itself auto-enables, and for whom.
        member_account_limit_reached: Whether more members may be enrolled.
        features: Feature name to auto-enable value, replacing the all-ALL default.
        components: ``(feature, component)`` to auto-enable value, replacing the all-ALL default.

    Returns:
        The Lookup.
    """
    states = {name: "ALL" for name in ALL_FEATURES} if features is None else dict(features)
    nested = (
        {(RUNTIME_MONITORING, component): "ALL" for component in ALL_COMPONENTS}
        if components is None
        else dict(components)
    )
    return ok(
        auto_enable_organization_members=auto_enable_organization_members,
        member_account_limit_reached=member_account_limit_reached,
        features=feature_list(states, "auto_enable", nested),
    )


def admins(*entries):
    """Build GuardDuty's own administrator record, defaulting to an ENABLED audit account.

    Args:
        *entries: ``(account_id, status)`` pairs. Omit for the healthy default.

    Returns:
        The record.
    """
    listed = entries or ((AUDIT, "ENABLED"),)
    registered = [{"account_id": account, "status": status} for account, status in listed]
    return ServiceAdmins.of("GuardDuty", ok(configured=True, admin_accounts=registered))


def no_admin():
    """Build a readable administrator record reporting no administrator.

    Returns:
        The record. Readable and empty is evidence that nothing is delegated, which is a FAIL;
        unreadable and empty is a SKIP.
    """
    return ServiceAdmins.of("GuardDuty", ok(configured=False, admin_accounts=[]))


def scope(**overrides):
    """Build the scope the predicates read: a healthy org run from the audit account.

    The predicates never consult the gate themselves, the engine does, so the caller here only
    has to satisfy the account ids -13 and -14 compare against, which means the management account
    has to be a *different* account from the administrator or -13 reads it as undelegated.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {
        "caller_id": AUDIT,
        "caller_name": "Audit",
        "regions": [REGION],
        "management_account_id": MGMT,
        "audit_account_id": AUDIT,
        "log_archive_account_id": MEMBER,
    }
    kwargs.update(overrides)
    return AssessmentScope(**kwargs)


def gathering_scope(**overrides):
    """Build a scope whose caller holds every SRA role, so no gate suppresses a lookup.

    Separate from ``scope`` because the two want opposite things: a predicate test needs the
    management account to differ from the administrator, while a gatherer test needs the caller to
    satisfy both gates so the calls are actually attempted.

    Args:
        **overrides: AssessmentScope constructor arguments to replace.

    Returns:
        The scope.
    """
    kwargs = {"management_account_id": AUDIT}
    kwargs.update(overrides)
    return scope(**kwargs)


def evidence(**overrides):
    """Build a healthy evidence bundle, overriding one lookup at a time.

    The two ``FeatureStates`` indexes are derived from the lookups rather than passed, exactly as
    the gatherer derives them, so a test that replaces ``detector`` or ``organization`` gets the
    matching index without restating it.

    Args:
        **overrides: GuardDutyEvidence fields to replace.

    Returns:
        The evidence bundle.
    """
    kwargs = {
        "region": REGION,
        "scope": scope(),
        "status": ok(configured=True, detector_ids=[DETECTOR], detector_count=1),
        "detector_id": DETECTOR,
        "detector": detector(),
        "organization": organization(),
        "admins": admins(),
    }
    kwargs.update(overrides)
    kwargs.setdefault("features", FeatureStates.of(kwargs["detector"].get("features"), "status"))
    kwargs.setdefault(
        "auto_enable", FeatureStates.of(kwargs["organization"].get("features"), "auto_enable")
    )
    return GuardDutyEvidence(**kwargs)


def no_detector():
    """Build a bundle for a region where GuardDuty was never enabled.

    ``members`` carries the same refusal the gatherer puts there, and that is not a detail: an empty
    detector id makes ``_gather_members`` return _NO_DETECTOR on its first branch, before the call,
    so a member read never happens in this region. Left at the default this fixture was readable
    where production is not, and the member rows took a different path here than they do in a real
    run -- which is precisely how a SKIP blaming a member read that never happened stayed invisible
    to this suite.

    Returns:
        The bundle. The detector list succeeded and reported nothing, which is the FAIL
        SRA-GUARDDUTY-01 exists for and the SKIP reason every other check reports.
    """
    return evidence(
        status=ok(configured=False, detector_ids=[], detector_count=0),
        detector_id="",
        detector=Lookup.failed("GuardDuty is not enabled in this region, so there is no detector"),
        organization=Lookup.failed(
            "GuardDuty is not enabled in this region, so there is no detector"
        ),
        members=Members(error=_NO_DETECTOR),
    )


def unreadable():
    """Build a bundle in which every GuardDuty lookup failed.

    Distinct from ``no_detector``, and the distinction is the one the SKIP rule is about: there the
    detector list *succeeded* and reported nothing, which is evidence GuardDuty is off and grounds
    SRA-GUARDDUTY-01's FAIL. Here nothing was readable at all, as in an account the customer role
    was never deployed to, so not even -01 may reach a verdict.

    Returns:
        The bundle.
    """
    return evidence(
        status=denied(),
        detector_id="",
        detector=denied(),
        organization=denied(),
        admins=ServiceAdmins.of("GuardDuty", denied()),
    )


def own(check_id, bundle):
    """Evaluate one check against a bundle, keeping the verdict about the assessed account.

    The same narrowing ``verdict_for`` does, for the tests that build their own bundle rather than
    overriding the healthy one.

    Args:
        check_id: The check to evaluate.
        bundle: The evidence bundle.

    Returns:
        The verdict about the account being assessed.
    """
    result = BY_ID[check_id](bundle)
    if not isinstance(result, list):
        return result
    own_verdicts = [v for v in result if v.subject_account == bundle.scope.assessed_account]
    assert len(own_verdicts) == 1, f"{check_id} produced {len(own_verdicts)}: {result}"
    return own_verdicts[0]


def verdict_for(check_id, **overrides):
    """Evaluate one check against an otherwise-healthy bundle, for the account being assessed.

    Fourteen of these checks are now graded from the delegated administrator and answer for every
    account it describes, so their predicates return a verdict per account rather than one verdict.
    The administrator's own detector is among those accounts -- it would otherwise fall out of
    coverage the moment the check stopped being read per account -- so every assertion about "this
    account's detector" still has exactly one verdict to make, and this picks it out.

    Args:
        check_id: The check to evaluate.
        **overrides: GuardDutyEvidence fields to replace.

    Returns:
        The verdict about the assessed account.
    """
    return own(check_id, evidence(**overrides))


def by_account(check_id, bundle):
    """Evaluate one member-answering check, keeping every account's verdict.

    The counterpart to ``own``: that narrows to the assessed account, for the assertions about what
    a verdict says, and this keeps them all, for the assertions about which account each is about.

    Args:
        check_id: The check to evaluate.
        bundle: The evidence bundle.

    Returns:
        The verdicts, keyed by the account each is about.
    """
    return {v.subject_account: v for v in BY_ID[check_id](bundle)}


def described(
    account_id, detector_id=MEMBER_DETECTOR, status="ENABLED", features=None, features_read=True
):
    """Describe one member account the way the delegated administrator reports it.

    Args:
        account_id: The member account.
        detector_id: Its detector, or "" when AWS named none for it.
        status: Its membership relationship status from ListMembers.
        features: Feature name to state, replacing the all-enabled default.
        features_read: Whether GetMemberDetectors described this account. False for one the
            membership read named and the configuration read dropped.

    Returns:
        The member detector record.
    """
    states = {name: "ENABLED" for name in ALL_FEATURES} if features is None else dict(features)
    nested = {(RUNTIME_MONITORING, component): "ENABLED" for component in ALL_COMPONENTS}
    return MemberDetector(
        account_id=account_id,
        detector_id=detector_id,
        relationship_status=status,
        features=FeatureStates.of(feature_list(states, "status", nested), "status"),
        features_read=features_read,
    )


def with_members(*members, **overrides):
    """Build an otherwise-healthy bundle whose administrator describes the given members.

    Args:
        *members: The member records, from ``described``.
        **overrides: GuardDutyEvidence fields to replace.

    Returns:
        The bundle.
    """
    return evidence(members=Members(detectors=tuple(members)), **overrides)


def with_feature(state, *features):
    """Build a bundle whose named features carry one state and whose others are enabled.

    Args:
        state: The state to give the named features, or None to omit them from the list entirely.
        *features: The features to change.

    Returns:
        The bundle.
    """
    states = {name: "ENABLED" for name in ALL_FEATURES}
    for name in features:
        if state is None:
            states.pop(name, None)
        else:
            states[name] = state
    return evidence(detector=detector(features=states))


def with_auto_enable(state, *features):
    """Build a bundle whose named features auto-enable at one value and whose others are ALL.

    Args:
        state: The value to give the named features, or None to omit them entirely.
        *features: The features to change.

    Returns:
        The bundle.
    """
    states = {name: "ALL" for name in ALL_FEATURES}
    for name in features:
        if state is None:
            states.pop(name, None)
        else:
            states[name] = state
    return evidence(organization=organization(features=states))


class TestTable:
    """The registration table itself, before any predicate runs."""

    def test_the_table_is_well_formed(self):
        assert_the_table_is_well_formed(PREDICATES, BY_ID, SERVICE, UNASSESSABLE)

    def test_nothing_is_declared_unassessable(self):
        # Stronger than the well-formedness property, which accepts an UNASSESSABLE entry as an
        # explanation: all twenty-five GuardDuty checks have a predicate, and demoting one to a
        # declared skip should be a deliberate edit here rather than a quiet way to pass a test.
        assert dict(UNASSESSABLE) == {}

    def test_every_check_is_regional_in_the_registry(self):
        # GuardDuty is enabled, configured and delegated per region, so no row is global.
        for check in checks_for_service(SERVICE):
            assert check.is_regional, check.check_id

    def test_the_parametrized_sweeps_cover_every_formulaic_check(self):
        # Guards the sweeps below from silently losing a row: a check dropped from one of these
        # tables would otherwise just stop being tested.
        swept = {check_id for check_id, _ in FEATURE_CHECKS + AUTO_ENABLE_CHECKS + COMPONENT_CHECKS}
        written_out = {
            "SRA-GUARDDUTY-01",
            "SRA-GUARDDUTY-02",
            "SRA-GUARDDUTY-03",
            "SRA-GUARDDUTY-11",
            "SRA-GUARDDUTY-13",
            "SRA-GUARDDUTY-14",
            "SRA-GUARDDUTY-15",
            "SRA-GUARDDUTY-16",
            "SRA-GUARDDUTY-23",
        }
        assert swept | written_out == set(BY_ID)


class TestDetectorExists:
    """SRA-GUARDDUTY-01."""

    def test_a_detector_passes_and_is_named(self):
        result = verdict_for("SRA-GUARDDUTY-01")
        assert result.verdict == VERDICT_PASS
        assert DETECTOR in result.evidence

    def test_no_detector_fails_on_its_only_variant(self):
        result = own("SRA-GUARDDUTY-01", no_detector())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_detector_list_skips_rather_than_reporting_none(self):
        with pytest.raises(Unassessable, match="detector list"):
            verdict_for("SRA-GUARDDUTY-01", status=denied())

    def test_the_detector_configuration_is_not_read_by_this_check(self):
        # -01 is about existence, so an unreadable configuration must not turn it into a SKIP.
        result = verdict_for("SRA-GUARDDUTY-01", detector=denied())
        assert result.verdict == VERDICT_PASS


class TestFindingFrequency:
    """SRA-GUARDDUTY-02."""

    @pytest.mark.parametrize("frequency", ["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"])
    def test_any_frequency_aws_accepts_passes(self, frequency):
        # The check is that the frequency was set, not that it was set to the fastest.
        result = verdict_for("SRA-GUARDDUTY-02", detector=detector(frequency=frequency))
        assert result.verdict == VERDICT_PASS

    def test_the_frequency_is_read_case_insensitively(self):
        result = verdict_for("SRA-GUARDDUTY-02", detector=detector(frequency="six_hours"))
        assert result.verdict == VERDICT_PASS

    def test_an_unset_frequency_fails_on_the_configure_branch(self):
        # Variant 0 is upstream's "check GuardDuty permissions", which is a SKIP here.
        result = verdict_for("SRA-GUARDDUTY-02", detector=detector(frequency=""))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "none" in result.evidence

    def test_a_frequency_aws_does_not_offer_fails_and_is_quoted(self):
        result = verdict_for("SRA-GUARDDUTY-02", detector=detector(frequency="DAILY"))
        assert result.verdict == VERDICT_FAIL
        assert "DAILY" in result.evidence

    def test_a_region_with_no_detector_skips_and_names_the_check_that_reports_it(self):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID["SRA-GUARDDUTY-02"](no_detector())

    def test_an_unreadable_detector_skips(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-GUARDDUTY-02", detector=denied())


class TestFindingFrequencyIsInheritedByEnrolledMembers:
    """SRA-GUARDDUTY-02 for members, from the administrator's own detector.

    GetMemberDetectors does not report a member's FindingPublishingFrequency, and it does not need
    to: only the administrator can set it, and every enrolled member uses the administrator's.
    The administrator answers for the accounts no pass reaches, so these run capped: five accounts
    covers the caller, MGMT, MEMBER, OTHER_MEMBER and NOT_ENROLLED and leaves NO_PASS and
    PAST_THE_CAP to the administrator.
    """

    @pytest.fixture(autouse=True)
    def capped(self, monkeypatch):
        """Cap the run at five accounts."""
        monkeypatch.setenv(MAX_ACCOUNTS_PER_RUN_ENV, "5")

    @staticmethod
    def run(*members, **overrides):
        """Build the administrator's bundle with two accounts past the cap.

        Args:
            *members: The members the administrator describes, from ``described``.
            **overrides: GuardDutyEvidence fields to replace.

        Returns:
            The bundle.
        """
        accounts = [MEMBER, OTHER_MEMBER, NOT_ENROLLED, NO_PASS, PAST_THE_CAP]
        return evidence(
            scope=scope(member_account_ids=accounts),
            members=Members(detectors=tuple(members)),
            **overrides,
        )

    def test_an_enrolled_member_is_graded_from_the_administrators_frequency(self):
        bundle = self.run(described(NO_PASS), detector=detector(frequency="ONE_HOUR"))
        verdicts = by_account("SRA-GUARDDUTY-02", bundle)
        assert verdicts[NO_PASS].verdict == VERDICT_PASS
        assert f"inherits delegated administrator {AUDIT}" in verdicts[NO_PASS].evidence
        assert "one hour" in verdicts[NO_PASS].evidence
        # And the administrator's own row is still its own detector's.
        assert verdicts[AUDIT].verdict == VERDICT_PASS
        assert "inherits" not in verdicts[AUDIT].evidence

    def test_an_invalid_administrator_frequency_fails_every_enrolled_member(self):
        bundle = self.run(
            described(NO_PASS), described(PAST_THE_CAP), detector=detector(frequency="DAILY")
        )
        verdicts = by_account("SRA-GUARDDUTY-02", bundle)
        for account in (AUDIT, NO_PASS, PAST_THE_CAP):
            assert verdicts[account].verdict == VERDICT_FAIL, account
            assert verdicts[account].variant == 1
        assert "DAILY" in verdicts[NO_PASS].evidence

    def test_an_inherited_frequencys_remediation_names_the_administrators_detector(self):
        # Only the administrator can set the frequency an enrolled member inherits, so the fix is
        # on its detector, in its account, not on the member's.
        bundle = self.run(described(NO_PASS), detector=detector(frequency=""))
        verdict = by_account("SRA-GUARDDUTY-02", bundle)[NO_PASS]
        assert verdict.remediation_context["detector_id"] == DETECTOR
        assert verdict.remediation_context["detector_account_id"] == AUDIT
        assert verdict.remediation_context["detector_id"] != MEMBER_DETECTOR

    def test_the_administrators_own_remediation_names_its_own_detector(self):
        bundle = self.run(described(NO_PASS), detector=detector(frequency=""))
        verdict = by_account("SRA-GUARDDUTY-02", bundle)[AUDIT]
        assert verdict.remediation_context["detector_id"] == DETECTOR
        assert "detector_account_id" not in verdict.remediation_context

    @pytest.mark.parametrize("status", ["INVITED", "REMOVED", "DISABLED"])
    def test_a_member_that_is_not_enabled_does_not_inherit_it_and_skips(self, status):
        verdict = by_account("SRA-GUARDDUTY-02", self.run(described(NO_PASS, status=status)))[
            NO_PASS
        ]
        assert verdict.verdict == VERDICT_SKIP
        assert verdict.skip_type == "not_enabled"
        assert "SRA-GUARDDUTY-03" in verdict.reason

    def test_an_unreadable_administrator_detector_skips_its_members(self):
        verdicts = by_account("SRA-GUARDDUTY-02", self.run(described(NO_PASS), detector=denied()))
        assert verdicts[NO_PASS].verdict == VERDICT_SKIP
        assert "could not be read" in verdicts[NO_PASS].reason

    def test_an_unreadable_own_detector_skips_this_account_beside_its_members(self):
        # This account is a scope target, so a check with no row for it lets merge_findings resolve
        # its open -02 finding as fixed.
        verdicts = by_account("SRA-GUARDDUTY-02", self.run(described(NO_PASS), detector=denied()))
        assert verdicts[AUDIT].is_skip
        assert "could not be read" in verdicts[AUDIT].reason

    def test_an_enrolled_member_whose_configuration_was_not_read_still_inherits_the_frequency(self):
        # -02 reads no member feature, so an unprocessed GetMemberDetectors entry costs it nothing.
        bundle = self.run(
            described(NO_PASS, features_read=False), detector=detector(frequency="ONE_HOUR")
        )
        verdict = by_account("SRA-GUARDDUTY-02", bundle)[NO_PASS]
        assert verdict.verdict == VERDICT_PASS
        assert f"inherits delegated administrator {AUDIT}" in verdict.evidence

    def test_a_member_with_no_detector_is_left_to_guardduty_01(self):
        verdicts = by_account("SRA-GUARDDUTY-02", self.run(described(NO_PASS, detector_id="")))
        assert NO_PASS not in verdicts

    def test_the_administrator_answers_its_members_and_leaves_the_rest_to_their_passes(self):
        # Graded in each account, like -01. The administrator's row for a member with a pass is
        # kept, because that pass may skip; the runner keeps one of the two. An account it does not
        # describe is left to that account's own pass, the only evidence about its detector.
        bundle = self.run(described(OTHER_MEMBER), described(NOT_ENROLLED))
        verdicts = by_account("SRA-GUARDDUTY-02", bundle)
        assert {OTHER_MEMBER, NOT_ENROLLED} <= set(verdicts)
        assert not {MGMT, MEMBER} & set(verdicts)

    def test_past_the_cap_an_account_nothing_describes_skips(self):
        verdicts = by_account("SRA-GUARDDUTY-02", self.run())
        assert verdicts[PAST_THE_CAP].verdict == VERDICT_SKIP
        assert verdicts[PAST_THE_CAP].skip_type == "not_enabled"


class TestDetectorEnabled:
    """SRA-GUARDDUTY-03."""

    def test_an_enabled_detector_passes(self):
        assert verdict_for("SRA-GUARDDUTY-03").verdict == VERDICT_PASS

    def test_a_suspended_detector_fails_even_though_it_exists(self):
        # What distinguishes this row from -01: the region has GuardDuty set up and it is not
        # currently detecting anything.
        result = verdict_for("SRA-GUARDDUTY-03", detector=detector(status="DISABLED"))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "DISABLED" in result.evidence

    def test_a_detector_reporting_no_status_says_unknown(self):
        result = verdict_for("SRA-GUARDDUTY-03", detector=ok(configured=False, status=""))
        assert "unknown" in result.evidence

    def test_a_suspended_detector_still_passes_the_existence_check(self):
        # The two rows must disagree here, or one of them is redundant.
        suspended = detector(status="DISABLED")
        assert verdict_for("SRA-GUARDDUTY-01", detector=suspended).verdict == VERDICT_PASS
        assert verdict_for("SRA-GUARDDUTY-03", detector=suspended).verdict == VERDICT_FAIL


class TestFeatureChecks:
    """SRA-GUARDDUTY-04 through -10 and -12, which are each one detector feature lookup."""

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_an_enabled_feature_passes(self, check_id, feature):
        assert own(check_id, evidence()).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_a_feature_the_administrator_enabled_organization_wide_also_passes(
        self, check_id, feature
    ):
        # ALL_ACCOUNTS_ENABLED means the delegated administrator turned it on, which is the same
        # thing to a check asking whether the data source is collected in this account.
        bundle = with_feature("ALL_ACCOUNTS_ENABLED", feature)
        assert own(check_id, bundle).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_a_disabled_feature_fails_on_the_enable_branch(self, check_id, feature):
        result = own(check_id, with_feature("DISABLED", feature))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_a_feature_aws_never_mentioned_fails_without_quoting_a_status(self, check_id, feature):
        # An absent feature usually means the region does not offer it or the detector predates
        # it. Same remediation, so the same verdict but the evidence must not claim AWS said
        # DISABLED.
        result = own(check_id, with_feature(None, feature))
        assert result.verdict == VERDICT_FAIL
        assert "not present in the detector's feature list" in result.evidence
        assert "DISABLED" not in result.evidence

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_each_check_reads_only_its_own_feature(self, check_id, feature):
        # The property a copy-paste mistake in the predicate table would break: turning off every
        # feature *except* this one must leave this row passing.
        others = [name for name in ALL_FEATURES if name != feature]
        assert own(check_id, with_feature("DISABLED", *others)).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_a_region_with_no_detector_skips(self, check_id, feature):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID[check_id](no_detector())

    @pytest.mark.parametrize("check_id,feature", FEATURE_CHECKS)
    def test_an_unreadable_detector_skips_naming_the_detector(self, check_id, feature):
        with pytest.raises(Unassessable, match=DETECTOR):
            BY_ID[check_id](evidence(detector=denied()))


class TestRuntimeMonitoringEnabled:
    """SRA-GUARDDUTY-11, the one feature check that accepts two names."""

    def test_the_unified_feature_passes(self):
        assert verdict_for("SRA-GUARDDUTY-11").verdict == VERDICT_PASS

    def test_the_predecessor_feature_alone_also_passes(self):
        # A detector that enabled EKS runtime monitoring before the unified feature existed still
        # reports the old name, and is collecting runtime events.
        bundle = evidence(
            detector=detector(
                features={RUNTIME_MONITORING: "DISABLED", EKS_RUNTIME_MONITORING: "ENABLED"}
            )
        )
        result = own("SRA-GUARDDUTY-11", bundle)
        assert result.verdict == VERDICT_PASS
        # Named, so a reader of a passing region can tell which of the two features satisfied it.
        assert "EKS Runtime Monitoring" in result.evidence

    def test_neither_feature_fails_and_the_evidence_names_both(self):
        result = own("SRA-GUARDDUTY-11", with_feature("DISABLED", RUNTIME_MONITORING))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert EKS_RUNTIME_MONITORING in result.evidence

    def test_a_region_with_no_detector_skips(self):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID["SRA-GUARDDUTY-11"](no_detector())


class TestRuntimeComponentChecks:
    """SRA-GUARDDUTY-17, -18 and -19, which read a component of Runtime Monitoring."""

    @pytest.mark.parametrize("check_id,component", COMPONENT_CHECKS)
    def test_an_enabled_component_passes(self, check_id, component):
        assert own(check_id, evidence()).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,component", COMPONENT_CHECKS)
    def test_a_disabled_component_fails_on_the_enable_branch(self, check_id, component):
        bundle = evidence(
            detector=detector(components={(RUNTIME_MONITORING, component): "DISABLED"})
        )
        result = own(check_id, bundle)
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    @pytest.mark.parametrize("check_id,component", COMPONENT_CHECKS)
    def test_each_check_reads_only_its_own_component(self, check_id, component):
        states = {
            (RUNTIME_MONITORING, name): ("ENABLED" if name == component else "DISABLED")
            for name in ALL_COMPONENTS
        }
        assert own(check_id, evidence(detector=detector(components=states))).verdict == (
            VERDICT_PASS
        )

    @pytest.mark.parametrize("check_id,component", COMPONENT_CHECKS)
    def test_runtime_monitoring_being_off_is_reported_as_the_reason_not_skipped(
        self, check_id, component
    ):
        # The component genuinely is not enabled, so this is a FAIL. -11 carries the parent gap;
        # this row says which of the two situations was observed.
        bundle = evidence(
            detector=detector(
                features={name: "ENABLED" for name in ALL_FEATURES if name != RUNTIME_MONITORING},
                components={},
            )
        )
        result = own(check_id, bundle)
        assert result.verdict == VERDICT_FAIL
        assert "Runtime Monitoring" in result.evidence

    @pytest.mark.parametrize("check_id,component", COMPONENT_CHECKS)
    def test_a_region_with_no_detector_skips(self, check_id, component):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID[check_id](no_detector())


class TestAdminDelegated:
    """SRA-GUARDDUTY-13."""

    def test_a_delegated_enabled_administrator_passes(self):
        assert verdict_for("SRA-GUARDDUTY-13").verdict == VERDICT_PASS

    def test_no_administrator_fails_on_the_enable_branch(self):
        result = verdict_for("SRA-GUARDDUTY-13", admins=no_admin())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_the_management_account_administering_itself_fails(self):
        # Registering the management account as its own delegated administrator leaves GuardDuty
        # administration in the account that can change the organization.
        result = verdict_for(
            "SRA-GUARDDUTY-13",
            scope=scope(management_account_id=MGMT),
            admins=admins((MGMT, "ENABLED")),
        )
        assert result.variant == 1
        assert MGMT in result.evidence

    def test_a_registration_that_never_finished_fails_on_its_own_branch(self):
        result = verdict_for("SRA-GUARDDUTY-13", admins=admins((AUDIT, "DISABLE_IN_PROGRESS")))
        assert result.variant == 2
        assert "DISABLE_IN_PROGRESS" in result.evidence

    def test_an_administrator_list_that_was_not_looked_up_skips(self):
        with pytest.raises(Unassessable, match="GuardDuty's delegated administrators"):
            verdict_for(
                "SRA-GUARDDUTY-13",
                admins=ServiceAdmins.not_looked_up("GuardDuty", "not the management account"),
            )

    def test_the_detector_is_not_required_by_this_check(self):
        # Delegation is registered whether or not this region has a detector, so a missing one
        # must not turn the row into a SKIP.
        result = own("SRA-GUARDDUTY-13", no_detector())
        assert result.verdict == VERDICT_PASS


class TestAdminIsAuditAccount:
    """SRA-GUARDDUTY-14."""

    def test_the_audit_account_enabled_passes(self):
        assert verdict_for("SRA-GUARDDUTY-14").verdict == VERDICT_PASS

    def test_no_administrator_fails_on_the_enable_branch(self):
        result = verdict_for("SRA-GUARDDUTY-14", admins=no_admin())
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_a_different_account_fails_on_the_realign_branch(self):
        result = verdict_for("SRA-GUARDDUTY-14", admins=admins((MEMBER, "ENABLED")))
        assert result.variant == 1
        assert MEMBER in result.evidence

    def test_the_audit_account_registered_but_not_enabled_fails_on_its_own_branch(self):
        # The half of the answer Organizations cannot report: registered, but administering
        # nothing yet.
        result = verdict_for("SRA-GUARDDUTY-14", admins=admins((AUDIT, "DISABLE_IN_PROGRESS")))
        assert result.variant == 2
        assert "DISABLE_IN_PROGRESS" in result.evidence

    def test_no_recorded_audit_account_skips_saying_which_field_to_record(self):
        with pytest.raises(Unassessable, match="security_tooling_account_id"):
            verdict_for("SRA-GUARDDUTY-14", scope=scope(audit_account_id=""))

    def test_the_missing_context_is_reported_before_the_admin_list_is_required(self):
        # Otherwise an unreadable list would mask the actionable reason.
        with pytest.raises(Unassessable, match="context.json"):
            verdict_for(
                "SRA-GUARDDUTY-14",
                scope=scope(audit_account_id=""),
                admins=ServiceAdmins.of("GuardDuty", denied()),
            )

    def test_an_unreadable_list_skips_rather_than_reporting_nothing_delegated(self):
        with pytest.raises(Unassessable, match="AccessDenied"):
            verdict_for("SRA-GUARDDUTY-14", admins=ServiceAdmins.of("GuardDuty", denied()))

    def test_an_audit_account_nobody_confirmed_skips_rather_than_passing_by_construction(self):
        # The sharpest form of the problem this guard exists for. The default evidence has AUDIT
        # administering GuardDuty and enabled, so the first test in this class asserts a PASS on it
        # and if the recorded audit account was *derived from* that same registration, the PASS
        # says only that a value equals itself. A skip naming what to do is the honest answer, and
        # it is the answer for all four delegation checks, which ask for the account the same way.
        with pytest.raises(Unassessable, match="nobody has confirmed"):
            verdict_for(
                "SRA-GUARDDUTY-14",
                scope=scope(
                    audit_account_unconfirmed=(
                        "the security tooling (audit) account recorded in .sra/context.json is a "
                        "value this package derived, which nobody has confirmed"
                    )
                ),
                admins=admins((AUDIT, "ENABLED")),
            )


class TestAutoEnableMembers:
    """SRA-GUARDDUTY-15."""

    def test_all_passes(self):
        assert verdict_for("SRA-GUARDDUTY-15").verdict == VERDICT_PASS

    def test_new_fails_because_it_leaves_the_existing_accounts_alone(self):
        result = verdict_for(
            "SRA-GUARDDUTY-15", organization=organization(auto_enable_organization_members="NEW")
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0
        assert "NEW" in result.evidence

    def test_an_unset_value_says_not_set_rather_than_naming_one(self):
        result = verdict_for(
            "SRA-GUARDDUTY-15", organization=organization(auto_enable_organization_members="")
        )
        assert "not set" in result.evidence

    def test_an_unreadable_organization_configuration_skips(self):
        # This is what AWS returns to an account that is not the delegated administrator, so it
        # must not read as a gap in the customer's configuration.
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-GUARDDUTY-15", organization=denied())

    def test_a_region_with_no_detector_skips(self):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID["SRA-GUARDDUTY-15"](no_detector())


class TestMemberLimit:
    """SRA-GUARDDUTY-16."""

    def test_below_the_limit_passes(self):
        assert verdict_for("SRA-GUARDDUTY-16").verdict == VERDICT_PASS

    def test_the_limit_reached_fails(self):
        result = verdict_for(
            "SRA-GUARDDUTY-16", organization=organization(member_account_limit_reached=True)
        )
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 0

    def test_an_unreadable_organization_configuration_skips(self):
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-GUARDDUTY-16", organization=denied())


class TestAutoEnableChecks:
    """SRA-GUARDDUTY-20, -21, -22, -24, -25 and -26, each one organization-configuration lookup."""

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_all_passes(self, check_id, feature):
        assert own(check_id, evidence()).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_new_fails_on_the_narrow_branch(self, check_id, feature):
        # NEW leaves the accounts that already exist as they are, so it is not what these rows
        # ask for but the feature is listed, so only the setting needs changing.
        result = own(check_id, with_auto_enable("NEW", feature))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == AUTO_ENABLE_VARIANTS[check_id][0]
        assert "NEW" in result.evidence

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_an_unlisted_feature_fails_on_the_wider_branch(self, check_id, feature):
        # Variant 2 enables the feature *and* configures it, which is what an organization
        # configuration that does not mention the feature needs.
        result = own(check_id, with_auto_enable(None, feature))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == AUTO_ENABLE_VARIANTS[check_id][1]
        assert "does not list" in result.evidence

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_each_check_reads_only_its_own_feature(self, check_id, feature):
        others = [name for name in ALL_FEATURES if name != feature]
        assert own(check_id, with_auto_enable("NONE", *others)).verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_an_unreadable_organization_configuration_skips(self, check_id, feature):
        with pytest.raises(Unassessable, match="organization configuration"):
            BY_ID[check_id](evidence(organization=denied()))

    @pytest.mark.parametrize("check_id,feature", AUTO_ENABLE_CHECKS)
    def test_a_region_with_no_detector_skips(self, check_id, feature):
        with pytest.raises(Unassessable, match="SRA-GUARDDUTY-01"):
            BY_ID[check_id](no_detector())


class TestRuntimeMonitoringAutoEnabled:
    """SRA-GUARDDUTY-23, the only auto-enablement check with more than one thing to satisfy."""

    def test_the_feature_and_all_three_components_at_all_passes(self):
        assert verdict_for("SRA-GUARDDUTY-23").verdict == VERDICT_PASS

    def test_an_unlisted_feature_fails_on_the_first_branch(self):
        result = own("SRA-GUARDDUTY-23", with_auto_enable(None, RUNTIME_MONITORING))
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1

    def test_a_feature_not_set_to_all_fails_on_the_second_branch(self):
        result = own("SRA-GUARDDUTY-23", with_auto_enable("NEW", RUNTIME_MONITORING))
        assert result.variant == 2
        assert "NEW" in result.evidence

    def test_an_unlisted_component_fails_on_the_configure_branch(self):
        # Variant 3 configures components the organization configuration does not list at all,
        # the same distinction _feature_auto_enabled makes one level up.
        result = verdict_for("SRA-GUARDDUTY-23", organization=organization(components={}))
        assert result.variant == 3

    def test_a_component_not_set_to_all_fails_on_the_narrower_branch(self):
        states = {(RUNTIME_MONITORING, name): "ALL" for name in ALL_COMPONENTS}
        states[(RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT)] = "NEW"
        result = verdict_for("SRA-GUARDDUTY-23", organization=organization(components=states))
        assert result.variant == 4
        assert "EC2 agent management" in result.evidence

    def test_every_failing_component_is_named(self):
        states = {(RUNTIME_MONITORING, EKS_ADDON_MANAGEMENT): "ALL"}
        result = verdict_for("SRA-GUARDDUTY-23", organization=organization(components=states))
        assert "ECS Fargate agent management" in result.evidence
        assert "EC2 agent management" in result.evidence

    def test_the_feature_gap_is_reported_before_the_component_gaps(self):
        # A feature that does not reach every account makes the component settings moot, so the
        # branch that names the smallest useful change is the feature one.
        bundle = evidence(
            organization=organization(
                features={
                    name: ("NEW" if name == RUNTIME_MONITORING else "ALL") for name in ALL_FEATURES
                },
                components={},
            )
        )
        assert BY_ID["SRA-GUARDDUTY-23"](bundle).variant == 2

    def test_an_unreadable_organization_configuration_skips(self):
        with pytest.raises(Unassessable, match="organization configuration"):
            verdict_for("SRA-GUARDDUTY-23", organization=denied())


# Bundles broken one way each, used to sweep every predicate's FAIL branches at once.
BROKEN_BUNDLES = {
    "nothing enabled": evidence(
        detector=detector(status="DISABLED", frequency="", features={}, components={}),
        organization=organization(
            auto_enable_organization_members="NONE",
            member_account_limit_reached=True,
            features={},
            components={},
        ),
        admins=no_admin(),
    ),
    "everything set to NEW": evidence(
        detector=detector(features={name: "DISABLED" for name in ALL_FEATURES}),
        organization=organization(
            auto_enable_organization_members="NEW",
            features={name: "NEW" for name in ALL_FEATURES},
            components={(RUNTIME_MONITORING, name): "NEW" for name in ALL_COMPONENTS},
        ),
        admins=admins((MEMBER, "ENABLED")),
    ),
    "delegated but never finished": evidence(
        admins=admins((AUDIT, "DISABLE_IN_PROGRESS")),
        organization=organization(components={}),
    ),
    "no detector": no_detector(),
}


class TestTheMembersAreGradedIndividually:
    """The fan-out itself: one evaluation, one verdict per account, each about the right one.

    The classes above assert what a verdict *says* by narrowing to the assessed account, which is
    the same assertion whether the answer came from one detector or a hundred. These assert the part
    that is new -- that a member's answer describes the member, carries the member's remediation,
    and does not borrow the administrator's state.
    """

    def test_every_described_account_gets_its_own_verdict(self):
        verdicts = by_account(
            "SRA-GUARDDUTY-04", with_members(described(MEMBER), described(OTHER_MEMBER))
        )
        # The administrator is in there too: its member list names members, not itself, so a check
        # graded only from that list would stop answering for the account holding the credentials.
        assert set(verdicts) == {AUDIT, MEMBER, OTHER_MEMBER}
        assert all(v.verdict == VERDICT_PASS for v in verdicts.values())

    def test_one_member_failing_does_not_move_the_others(self):
        off = described(MEMBER, features={DNS_LOGS: "DISABLED"})
        verdicts = by_account("SRA-GUARDDUTY-04", with_members(off, described(OTHER_MEMBER)))
        assert verdicts[MEMBER].verdict == VERDICT_FAIL
        assert verdicts[OTHER_MEMBER].verdict == VERDICT_PASS
        assert verdicts[AUDIT].verdict == VERDICT_PASS

    def test_a_members_gap_names_the_members_own_detector_to_remediate(self):
        # The remediation is a command someone runs against the account that has the gap. Naming
        # the administrator's detector would send them to the wrong one.
        off = described(MEMBER, features={DNS_LOGS: "DISABLED"})
        verdicts = by_account("SRA-GUARDDUTY-04", with_members(off))
        assert verdicts[MEMBER].remediation_context["detector_id"] == MEMBER_DETECTOR
        assert MEMBER_DETECTOR in verdicts[MEMBER].evidence

    def test_a_member_with_no_detector_fails_existence_beside_a_member_that_has_one(self):
        # NO_PASS rather than MEMBER: MEMBER is the log archive account here, whose own pass grades
        # SRA-GUARDDUTY-01, so the administrator leaves it to that pass.
        verdicts = by_account(
            "SRA-GUARDDUTY-01",
            with_members(described(NO_PASS, detector_id=""), described(OTHER_MEMBER)),
        )
        assert verdicts[NO_PASS].verdict == VERDICT_FAIL
        assert verdicts[NO_PASS].variant == 0
        assert verdicts[OTHER_MEMBER].verdict == VERDICT_PASS

    def test_a_member_with_no_detector_is_left_out_of_the_feature_checks(self):
        # Twelve checks restating "there is no detector here" is noise; -01 reports it once.
        verdicts = by_account(
            "SRA-GUARDDUTY-04",
            with_members(described(MEMBER, detector_id=""), described(OTHER_MEMBER)),
        )
        assert MEMBER not in verdicts
        assert set(verdicts) == {AUDIT, OTHER_MEMBER}

    @pytest.mark.parametrize("check_id", MEMBER_FEATURE_CHECKS)
    def test_a_member_the_administrator_did_not_describe_is_skipped_rather_than_failed(
        self, check_id
    ):
        # The member is enrolled and has a detector; only its *configuration* was never read, which
        # is what AWS returns as an UnprocessedAccount and what a failed batch of fifty produces
        # wholesale. Its features index is empty for that reason, and an empty index reads as
        # FEATURE_ABSENT, which every one of these checks reads as a gap -- so without the flag this
        # account collects twelve findings nobody looked for. Reported rather than dropped, so a
        # reader can tell it from an account that was never in the run at all.
        verdicts = by_account(
            check_id,
            with_members(described(MEMBER, features_read=False), described(OTHER_MEMBER)),
        )
        assert verdicts[MEMBER].is_skip
        assert "unprocessed account" in verdicts[MEMBER].reason
        assert verdicts[OTHER_MEMBER].verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id", MEMBERSHIP_ONLY_CHECKS)
    def test_a_member_the_administrator_did_not_describe_still_answers_what_listmembers_knows(
        self, check_id
    ):
        # The half that stays answerable, and why these two are not gated on the configuration
        # read: -01 asks whether a detector exists and -03 what the membership relationship is,
        # both of which ListMembers returned. Gating them would un-grade a check whose evidence is
        # in hand, fifty times over for one failed batch.
        verdicts = by_account(
            check_id,
            with_members(described(NO_PASS, features_read=False), described(OTHER_MEMBER)),
        )
        assert verdicts[NO_PASS].verdict == VERDICT_PASS
        assert verdicts[OTHER_MEMBER].verdict == VERDICT_PASS

    @pytest.mark.parametrize("check_id", MEMBER_FEATURE_CHECKS + ("SRA-GUARDDUTY-03",))
    def test_an_unreadable_own_configuration_skips_this_account_rather_than_dropping_it(
        self, check_id
    ):
        # The regression that costs the most, because it is invisible: this account is one the run
        # holds credentials for, so the writer treats its group as assessed in full and exempts only
        # the checks that emitted a SKIP. A check with no verdict at all is neither answered nor
        # exempted, and merge_findings then resolves its open findings as fixed -- real gaps leaving
        # the report because one read failed. A member gets dropped safely for the opposite reason:
        # it is not a scope target, so _exemptions names its unanswered rows itself.
        verdicts = by_account(check_id, with_members(described(MEMBER), detector=denied()))
        assert verdicts[MEMBER].verdict == VERDICT_PASS
        assert AUDIT in verdicts
        assert verdicts[AUDIT].is_skip

    @pytest.mark.parametrize(
        "check_id", MEMBER_FEATURE_CHECKS + MEMBERSHIP_ONLY_CHECKS + ("SRA-GUARDDUTY-02",)
    )
    def test_no_check_answers_twice_for_the_same_account(self, check_id):
        # Not provable through ``by_account``, which keys on the subject and so keeps whichever
        # verdict came last: a check answering twice for one account looks identical there to one
        # answering once. The engine is stricter -- two verdicts for one subject collapse the whole
        # check into one subject-less SKIP -- so a duplicate here does not merely double-report the
        # administrator, it un-grades the check for every member as well.
        #
        # The case that produced one: -03 reads ``relationship_status``, which for a member is the
        # membership the administrator reported and for this account is its detector's own status,
        # taken from the configuration lookup. So the own record belongs in -03's population only
        # when that read succeeded, and ``_skip_unread_own`` answers for it when it did not.
        verdicts = BY_ID[check_id](with_members(described(MEMBER), detector=denied()))
        subjects = [verdict.subject_account for verdict in verdicts]
        assert len(subjects) == len(set(subjects)), f"{check_id} answered twice for one account"

    def test_a_throttled_own_configuration_says_so_in_the_skip_it_leaves(self):
        # Same wording ``require`` produced before this became a per-account SKIP. The reason is the
        # one line a human reads, and "wait and run it again" is a different instruction from
        # anything else that lands here, so the marker has to survive the narrowing.
        throttled = Lookup.of(
            {"status": "error", "error_type": "throttled", "message": "Rate exceeded"}
        )
        verdicts = by_account(
            "SRA-GUARDDUTY-04", with_members(described(MEMBER), detector=throttled)
        )
        assert "(rate limited)" in verdicts[AUDIT].reason
        assert "Rate exceeded" in verdicts[AUDIT].reason

    @pytest.mark.parametrize("check_id", ["SRA-GUARDDUTY-01", "SRA-GUARDDUTY-04"])
    def test_an_unreadable_member_list_still_grades_this_accounts_own_detector(self, check_id):
        # The regression this fan-out could most easily have caused. ListMembers only answers from
        # the audit account, so every other pass -- including a single-account run, which has no
        # audit account recorded at all -- gets an unreadable member list. The account the
        # credentials belong to has its detector in the bundle already and must keep its verdict.
        verdicts = BY_ID[check_id](
            evidence(members=Members(error="this check must run from the audit account"))
        )
        assert [v.subject_account for v in verdicts] == [AUDIT]
        assert verdicts[0].verdict == VERDICT_PASS

    @pytest.mark.parametrize(
        "check_id",
        ["SRA-GUARDDUTY-03", "SRA-GUARDDUTY-04", "SRA-GUARDDUTY-12", "SRA-GUARDDUTY-19"],
    )
    def test_no_detector_names_the_row_that_reports_it_not_the_member_read(self, check_id):
        # The member read is never attempted without a detector: ``_gather_members`` returns
        # _NO_DETECTOR on its first branch, before the call, the moment the detector id is empty. So
        # the member list is the one reason these rows may not give here -- it would blame a read
        # that never happened, and name an account to run from for a region where the answer is that
        # GuardDuty is off. What they owe instead is the promise require_detector makes everywhere
        # else: SRA-GUARDDUTY-01 is the check for the missing detector, and the other thirteen
        # member rows skip naming it.
        #
        # This replaces a test that asserted the opposite while pinning a bundle the gatherer cannot
        # build -- an empty detector id beside a real member-read refusal -- which is what let the
        # defect sit behind a green suite.
        with pytest.raises(
            Unassessable, match="SRA-GUARDDUTY-01 is the check for a missing detector"
        ):
            BY_ID[check_id](no_detector())

    def test_a_members_relationship_is_not_reported_as_a_detector_status(self):
        # -03 reads the detector's own status for this account and the membership relationship for a
        # member, and those are different facts. A member that is REMOVED may have a healthy
        # detector this administrator is simply not watching, so telling the customer its detector
        # is suspended would send them to fix the wrong thing.
        verdicts = by_account("SRA-GUARDDUTY-03", with_members(described(MEMBER, status="REMOVED")))
        assert verdicts[MEMBER].verdict == VERDICT_FAIL
        assert "membership" in verdicts[MEMBER].evidence
        assert "REMOVED" in verdicts[MEMBER].evidence
        assert "suspended" not in verdicts[MEMBER].evidence

    @pytest.mark.parametrize(
        ("status", "expected"),
        [
            ("REMOVED", "re-invited"),
            ("RESIGNED", "re-invited"),
            ("INVITED", "never finished joining"),
            ("CREATED", "never finished joining"),
            ("DISABLED", "not analyzing events"),
            ("REGIONDISABLED", "not analyzing events"),
        ],
    )
    def test_each_kind_of_unmonitored_member_gets_the_fix_it_needs(self, status, expected):
        # The consequence is the same in all of them; the first step a customer takes is not.
        verdicts = by_account("SRA-GUARDDUTY-03", with_members(described(MEMBER, status=status)))
        assert expected in verdicts[MEMBER].gap

    def test_this_accounts_own_suspended_detector_still_reads_as_one(self):
        # The other half of the same distinction: here the status really is the detector's.
        result = verdict_for("SRA-GUARDDUTY-03", detector=detector(status="DISABLED"))
        assert result.verdict == VERDICT_FAIL
        assert f"detector {DETECTOR} is DISABLED" in result.evidence
        assert "suspended detector" in result.gap

    def test_a_readable_but_empty_member_list_is_not_reported_as_a_refusal(self):
        # An administrator that covers no accounts. Not an error, so the own detector answers and
        # the message about reading members must not appear.
        verdicts = BY_ID["SRA-GUARDDUTY-04"](evidence(members=Members()))
        assert [v.subject_account for v in verdicts] == [AUDIT]


# The fifteen checks the administrator answers per member: the thirteen organization-routed
# GuardDuty checks, SRA-GUARDDUTY-01, which each account also grades for itself, and
# SRA-GUARDDUTY-02, which enrolled members inherit from the administrator.
MEMBER_CHECKS = (
    "SRA-GUARDDUTY-01",
    "SRA-GUARDDUTY-02",
    "SRA-GUARDDUTY-03",
    *(check_id for check_id, _ in FEATURE_CHECKS),
    "SRA-GUARDDUTY-11",
    "SRA-GUARDDUTY-17",
    "SRA-GUARDDUTY-18",
    "SRA-GUARDDUTY-19",
)
# The thirteen a member account's own pass leaves to the administrator. SRA-GUARDDUTY-01 and -02 are
# graded in each account instead, and have their own classes below.
ORGANIZATION_ROUTED = tuple(
    c for c in MEMBER_CHECKS if c not in ("SRA-GUARDDUTY-01", "SRA-GUARDDUTY-02")
)


def organization_run(*members, **overrides):
    """Build the administrator's bundle for an organization with non-enrolled accounts in it.

    MEMBER is the log archive account in ``scope``, so it has a designated pass of its own and
    grades these checks there. NOT_ENROLLED and PAST_THE_CAP are ordinary organization accounts the
    administrator does not describe.

    Args:
        *members: The members the administrator describes, from ``described``.
        **overrides: GuardDutyEvidence fields to replace.

    Returns:
        The bundle.
    """
    run_scope = scope(member_account_ids=[MEMBER, OTHER_MEMBER, NOT_ENROLLED, PAST_THE_CAP])
    return evidence(scope=run_scope, members=Members(detectors=tuple(members)), **overrides)


class TestTheAccountsTheAdministratorDoesNotDescribe:
    """Every organization account gets a row from the administrator's pass.

    A member account's own pass drops these checks as organization-routed, and the administrator's
    member list names only its enrolled members, so an account outside it used to get nothing -- no
    verdict and no SKIP -- and its open findings were resolved by a run that never looked.
    """

    @pytest.mark.parametrize("check_id", ORGANIZATION_ROUTED)
    def test_every_member_check_answers_for_every_account_nothing_else_does(self, check_id):
        verdicts = by_account(check_id, organization_run(described(OTHER_MEMBER)))
        assert NOT_ENROLLED in verdicts
        assert PAST_THE_CAP in verdicts

    def test_not_being_enrolled_fails_detector_enabled(self):
        # -03 judges the membership relationship here, so an account with no relationship at all is
        # the plainest case of one this administrator is not monitoring.
        result = by_account("SRA-GUARDDUTY-03", organization_run())[NOT_ENROLLED]
        assert result.verdict == VERDICT_FAIL
        assert result.variant == 1
        assert "does not list this account as a GuardDuty member" in result.evidence
        assert AUDIT in result.evidence

    @pytest.mark.parametrize(
        "check_id", [c for c in ORGANIZATION_ROUTED if c != "SRA-GUARDDUTY-03"]
    )
    def test_the_detector_checks_skip_rather_than_guess(self, check_id):
        # An administrator cannot see a detector in an account it does not manage, so "not
        # enrolled" is not evidence of "no detector", nor of any feature's state.
        result = by_account(check_id, organization_run())[NOT_ENROLLED]
        assert result.verdict == VERDICT_SKIP
        assert result.skip_type == "not_enabled"
        assert "SRA-GUARDDUTY-03" in result.reason

    def test_an_account_with_a_designated_pass_of_its_own_gets_no_row_from_here(self):
        # MEMBER is the log archive account: its own pass grades these checks, and a second row
        # for the same identity from here would race it in the writer.
        verdicts = by_account("SRA-GUARDDUTY-03", organization_run())
        assert MEMBER not in verdicts
        assert MGMT not in verdicts

    def test_an_enrolled_member_is_graded_once_as_before(self):
        verdicts = BY_ID["SRA-GUARDDUTY-03"](organization_run(described(OTHER_MEMBER)))
        about_other = [v for v in verdicts if v.subject_account == OTHER_MEMBER]
        assert [v.verdict for v in about_other] == [VERDICT_PASS]

    def test_without_a_delegated_administrator_nothing_fails_and_the_skip_names_the_delegation(
        self,
    ):
        # An organization where the audit account reads an empty member list and is not the
        # administrator. Failing -03 for every account would restate -13's one finding per account.
        # The member list is complete, but a non-administrator's lists only its own invited members.
        # GuardDuty refuses a non-administrator with BadRequestException, which safe_call classifies
        # as not_enabled.
        bundle = organization_run(
            organization=Lookup(error="not the delegated administrator", error_type="not_enabled")
        )
        result = by_account("SRA-GUARDDUTY-03", bundle)[NOT_ENROLLED]
        assert result.verdict == VERDICT_SKIP
        assert "SRA-GUARDDUTY-13" in result.reason
        assert result.skip_type == "not_enabled"

    def test_an_unreadable_member_list_skips_with_its_reason(self):
        bundle = organization_run()
        bundle = evidence(
            scope=bundle.scope,
            members=Members(error="ListMembers throttled", error_type="throttled"),
        )
        result = by_account("SRA-GUARDDUTY-03", bundle)[NOT_ENROLLED]
        assert result.verdict == VERDICT_SKIP
        assert result.skip_type == "throttled"
        assert "ListMembers throttled" in result.reason

    def test_an_unreadable_organization_configuration_skips_with_its_own_reason(self):
        # Throttled, denied or unexpected says nothing about delegation, so the reason must not
        # claim this account is not the administrator.
        bundle = organization_run(
            organization=Lookup(
                error="DescribeOrganizationConfiguration throttled", error_type="throttled"
            )
        )
        result = by_account("SRA-GUARDDUTY-03", bundle)[NOT_ENROLLED]
        assert result.verdict == VERDICT_SKIP
        assert result.skip_type == "throttled"
        assert "DescribeOrganizationConfiguration throttled" in result.reason
        assert "is not GuardDuty's delegated administrator" not in result.reason

    def test_a_truncated_member_list_is_not_evidence_of_absence(self):
        run_scope = organization_run().scope
        bundle = evidence(scope=run_scope, members=Members(truncated=True))
        result = by_account("SRA-GUARDDUTY-03", bundle)[NOT_ENROLLED]
        assert result.verdict == VERDICT_SKIP
        assert result.skip_type == SKIP_INCOMPLETE

    def test_an_administrator_with_nothing_of_its_own_still_answers_for_the_others(self):
        # Previously the predicate raised, the engine turned that into one SKIP for this pass, and
        # every other account's row went with it.
        bundle = evidence(
            scope=organization_run().scope,
            status=ok(configured=False, detector_ids=[], detector_count=0),
            detector_id="",
            members=Members(error="GuardDuty is not enabled in this region"),
        )
        verdicts = by_account("SRA-GUARDDUTY-04", bundle)
        assert verdicts[AUDIT].verdict == VERDICT_SKIP
        assert verdicts[NOT_ENROLLED].verdict == VERDICT_SKIP

    def test_a_pass_that_is_not_the_administrator_answers_for_no_one_else(self):
        run_scope = scope(
            audit_account_id=OTHER_MEMBER,
            member_account_ids=[NOT_ENROLLED, PAST_THE_CAP],
        )
        verdicts = by_account("SRA-GUARDDUTY-01", evidence(scope=run_scope))
        assert set(verdicts) == {AUDIT}

    @pytest.mark.parametrize("check_id", ORGANIZATION_ROUTED)
    def test_the_engine_accepts_every_row_and_files_one_per_account(self, check_id):
        # Through the engine rather than the predicate, because it is the engine that rejects a
        # verdict naming an account a predicate may not name, or two verdicts for one account.
        from sra_agent_core.assess._engine import _evaluate_for_members
        from sra_agent_core.checks import get_check

        entry = next(e for e in PREDICATES if e.check_id == check_id)
        verdicts = _evaluate_for_members(
            get_check(check_id), entry, organization_run(described(OTHER_MEMBER)), REGION
        )
        subjects = [v.subject_account for v in verdicts]
        assert len(subjects) == len(set(subjects))
        assert {NOT_ENROLLED, PAST_THE_CAP} <= set(subjects)
        assert not any("could not be evaluated" in v.reason for v in verdicts)

    def test_a_non_administrator_with_no_detector_does_not_blame_the_administrator(self):
        # The log archive account's reason used to be "could not be read from the delegated
        # administrator" for what was this account's own missing detector.
        run_scope = scope(audit_account_id=OTHER_MEMBER)
        bundle = evidence(
            scope=run_scope,
            status=ok(configured=False, detector_ids=[], detector_count=0),
            detector_id="",
            members=Members(error="not looked up"),
        )
        with pytest.raises(Unassessable) as raised:
            BY_ID["SRA-GUARDDUTY-04"](bundle)
        assert "GuardDuty is not enabled in this region" in str(raised.value)
        assert "delegated administrator" not in str(raised.value)


class TestDetectorExistenceIsGradedInEachAccount:
    """SRA-GUARDDUTY-01 is answered from inside every account a pass runs in.

    The administrator can only see detectors in the accounts it manages, so for any other account
    its SKIP hid both real gaps and real passes. The account's own ListDetectors, already read for
    SRA-GUARDDUTY-02, answers the check instead. The administrator still answers for accounts no
    pass reaches.
    """

    @pytest.fixture
    def capped(self, monkeypatch):
        """Cap the run so PAST_THE_CAP and NO_PASS get no pass of their own.

        Planned in order: the caller (AUDIT), MGMT, MEMBER (log archive), then the members, so five
        accounts covers OTHER_MEMBER and NOT_ENROLLED and leaves the last two past the cap.
        """
        monkeypatch.setenv(MAX_ACCOUNTS_PER_RUN_ENV, "5")

    def member_bundle(self, account_id, **overrides):
        """Build one member account's own pass, the way the engine hands it the predicate.

        Args:
            account_id: The member account.
            **overrides: GuardDutyEvidence fields to replace.

        Returns:
            The bundle, scoped to that account's pass.
        """
        run_scope = scope(member_account_ids=[OTHER_MEMBER, NOT_ENROLLED, PAST_THE_CAP])
        target = next(t for t in run_scope.targets if t.account_id == account_id)
        return evidence(scope=run_scope.for_target(target), **overrides)

    def test_a_member_pass_with_no_detector_fails_it(self):
        bundle = self.member_bundle(
            NOT_ENROLLED,
            status=ok(configured=False, detector_ids=[], detector_count=0),
            detector_id="",
            members=Members(error="not looked up"),
        )
        verdicts = by_account("SRA-GUARDDUTY-01", bundle)
        assert set(verdicts) == {NOT_ENROLLED}
        assert verdicts[NOT_ENROLLED].verdict == VERDICT_FAIL
        assert verdicts[NOT_ENROLLED].variant == 0

    def test_a_member_pass_with_a_standalone_detector_passes_it(self):
        # The case a blanket FAIL for "not enrolled" would have got wrong: an account that runs
        # its own detector and is enrolled with nobody.
        bundle = self.member_bundle(NOT_ENROLLED, members=Members(error="not looked up"))
        verdicts = by_account("SRA-GUARDDUTY-01", bundle)
        assert verdicts[NOT_ENROLLED].verdict == VERDICT_PASS

    def test_an_unreadable_detector_list_in_a_member_pass_still_skips(self):
        bundle = self.member_bundle(NOT_ENROLLED, status=denied(), members=Members(error="x"))
        with pytest.raises(Unassessable, match="detector list"):
            BY_ID["SRA-GUARDDUTY-01"](bundle)

    def test_the_administrator_answers_its_members_and_leaves_the_rest_to_their_passes(self):
        bundle = organization_run(described(OTHER_MEMBER), described(NOT_ENROLLED))
        verdicts = by_account("SRA-GUARDDUTY-01", bundle)
        # AUDIT is this pass. Every other account has a pass of its own: the two described members
        # keep the administrator's row beside it, and the rest are left to their passes.
        assert set(verdicts) == {AUDIT, OTHER_MEMBER, NOT_ENROLLED}

    def test_past_the_cap_an_enrolled_member_is_still_answered_by_the_administrator(self, capped):
        bundle = evidence(
            scope=scope(member_account_ids=[MEMBER, OTHER_MEMBER, NOT_ENROLLED, NO_PASS]),
            members=Members(detectors=(described(NO_PASS, detector_id=""),)),
        )
        verdicts = by_account("SRA-GUARDDUTY-01", bundle)
        assert verdicts[NO_PASS].verdict == VERDICT_FAIL
        assert OTHER_MEMBER not in verdicts and NOT_ENROLLED not in verdicts

    def test_past_the_cap_an_account_nothing_describes_skips(self, capped):
        verdicts = by_account("SRA-GUARDDUTY-01", organization_run())
        assert verdicts[PAST_THE_CAP].verdict == VERDICT_SKIP
        assert verdicts[PAST_THE_CAP].skip_type == "not_enabled"

    def test_a_row_from_the_accounts_own_pass_is_stamped_account_local(self):
        from sra_agent_core.assess._engine import _grounded_in
        from sra_agent_core.checks import get_check

        own = BY_ID["SRA-GUARDDUTY-01"](self.member_bundle(NOT_ENROLLED, members=Members()))
        [stamped] = _grounded_in(get_check("SRA-GUARDDUTY-01"), own, NOT_ENROLLED)
        assert stamped.evidence_source == "account_local"
        answered_for_another = [v for v in own if v.subject_account == NOT_ENROLLED]
        [by_admin] = _grounded_in(get_check("SRA-GUARDDUTY-01"), answered_for_another, AUDIT)
        assert by_admin.evidence_source == "org_admin"


class TestVerdictShapeAcrossEveryCheck:
    """Properties every predicate must hold, asserted once over the whole table."""

    def test_every_verdict_reports_the_region_it_was_handed(self):
        # Every GuardDuty row is regional, which the shared property reads off the registry rather
        # than being told here.
        assert_every_verdict_reports_the_registrys_scope(
            BY_ID, evidence(region=OTHER_REGION), OTHER_REGION
        )

    def test_every_fail_selects_a_variant_the_registry_has(self):
        assert_every_fail_selects_a_variant_the_registry_has(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_carries_both_the_observation_and_why_it_is_a_gap(self):
        assert_every_fail_carries_both_the_observation_and_why_it_is_a_gap(BY_ID, BROKEN_BUNDLES)

    def test_every_fail_leaves_no_placeholder_the_predicate_knew_unresolved(self):
        assert_every_fail_resolves_every_placeholder_it_knew(BY_ID, BROKEN_BUNDLES, AUDIT)

    def test_every_fail_from_a_region_with_a_detector_supplies_the_detector_id(self):
        # {detector_id} is the one GuardDuty placeholder that is an observation rather than a
        # run-wide value, and most of these remediations are aws guardduty update-detector calls.
        for check_id, evaluate in BY_ID.items():
            for label in ("nothing enabled", "everything set to NEW"):
                result = evaluate_or_none(evaluate, BROKEN_BUNDLES[label])
                if result is None or result.verdict != VERDICT_FAIL:
                    continue
                assert result.remediation_context.get("detector_id") == DETECTOR, f"{check_id}"

    def test_at_least_one_broken_bundle_fails_every_check(self):
        assert_every_check_fails_in_at_least_one_bundle(BY_ID, BROKEN_BUNDLES)

    def test_a_healthy_environment_passes_every_check(self):
        assert_a_healthy_environment_passes_every_check(BY_ID, evidence())

    def test_no_check_grades_an_environment_it_could_not_read(self):
        assert_no_check_reaches_a_verdict_on_an_unreadable_environment(BY_ID, unreadable())

    def test_a_region_with_no_detector_skips_every_check_but_three(self):
        # One missing detector produces one finding, not twenty-five restating it and a SKIP
        # rather than a PASS, so the other rows stay out of the resolution sweep.
        bundle = no_detector()
        for check_id, evaluate in BY_ID.items():
            result = evaluate_or_none(evaluate, bundle)
            if check_id in ("SRA-GUARDDUTY-01", "SRA-GUARDDUTY-13", "SRA-GUARDDUTY-14"):
                # -01 reports the missing detector; the two delegation rows read only the
                # administrator listing, which exists whether or not this region has a detector.
                continue
            assert result is None, check_id


@pytest.fixture
def tools(monkeypatch):
    """Record every GuardDuty tool call and return healthy responses.

    Args:
        monkeypatch: The pytest fixture.

    Returns:
        The list of called tool labels, appended to as the gatherer runs.
    """
    calls = []

    def responder(label, payload):
        """Build a recorded stub for one tool.

        Args:
            label: What to record the call as.
            payload: The data the stub returns.

        Returns:
            The stub.
        """

        def stub(*args, **kwargs):
            """Record the call and return the payload.

            Args:
                *args: Ignored.
                **kwargs: Ignored.

            Returns:
                The ToolResponse.
            """
            calls.append(label)
            return {"status": "success", "data": dict(payload)}

        return stub

    stubs = {
        "get_guardduty_status": ("status", {"configured": True, "detector_ids": [DETECTOR]}),
        "get_guardduty_detector_configuration": (
            "detector",
            {"configured": True, "status": "ENABLED", "features": []},
        ),
        "check_guardduty_organization_configuration": ("organization", {"features": []}),
        "check_guardduty_delegated_admin": ("admins", {"admin_accounts": []}),
    }
    for tool, (label, payload) in stubs.items():
        monkeypatch.setattr(f"{GUARDDUTY_MODULE}.{tool}", responder(label, payload))
    return calls


class TestGatherGuardDutyEvidence:
    """Which calls the gatherer makes, and which it declines to make."""

    def test_one_bundle_per_assessed_region(self, tools):
        bundles = gather_guardduty_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        assert sorted(bundles) == sorted([REGION, OTHER_REGION])
        assert bundles[REGION].region == REGION

    def test_every_lookup_is_made_per_region(self, tools):
        # GuardDuty registers its detector, its configuration and its administrator per region,
        # so unlike Organizations nothing here is shareable across regions.
        gather_guardduty_evidence(gathering_scope(regions=[REGION, OTHER_REGION]))
        for label in ("status", "detector", "organization", "admins"):
            assert tools.count(label) == 2, label

    def test_the_detector_id_is_read_out_of_the_status_lookup(self, tools):
        bundles = gather_guardduty_evidence(gathering_scope())
        assert bundles[REGION].detector_id == DETECTOR

    def test_the_features_are_indexed_from_the_detector_configuration(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_detector_configuration",
            lambda detector_id, region: {
                "status": "success",
                "data": {
                    "configured": True,
                    "features": feature_list({DNS_LOGS: "enabled"}, "status"),
                },
            },
        )
        bundles = gather_guardduty_evidence(gathering_scope())
        # Uppercased on the way in, so a predicate comparing against ENABLED_STATES matches.
        assert bundles[REGION].features.is_enabled(DNS_LOGS)

    def test_the_delegation_call_is_not_made_from_another_account(self, tools):
        bundles = gather_guardduty_evidence(gathering_scope(management_account_id=MGMT))
        assert "admins" not in tools
        assert not bundles[REGION].admins.readable
        assert "not looked up" in bundles[REGION].admins.error
        assert "management account" in bundles[REGION].admins.error

    def test_the_organization_configuration_is_not_read_from_another_account(self, tools):
        # It is what AWS denies to an account that is not the delegated administrator, and the
        # audit-account checks are already gated out, so making the call would only spend it.
        bundles = gather_guardduty_evidence(gathering_scope(audit_account_id=MEMBER))
        assert "organization" not in tools
        assert not bundles[REGION].organization.ok
        assert "audit" in bundles[REGION].organization.error

    def test_the_detector_is_read_from_any_account(self, tools):
        # The feature rows are application rows, so they are assessed wherever the run happens.
        elsewhere = gathering_scope(management_account_id=MGMT, audit_account_id=MEMBER)
        gather_guardduty_evidence(elsewhere)
        assert "status" in tools
        assert "detector" in tools

    def test_a_region_with_no_detector_makes_neither_detector_scoped_call(self, monkeypatch, tools):
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_status",
            lambda region: {
                "status": "success",
                "data": {"configured": False, "detector_ids": []},
            },
        )
        bundles = gather_guardduty_evidence(gathering_scope())
        assert "detector" not in tools
        assert "organization" not in tools
        assert bundles[REGION].detector_id == ""
        assert "not enabled in this region" in bundles[REGION].detector.error

    def test_a_failed_status_lookup_leaves_no_detector_and_makes_no_further_call(
        self, monkeypatch, tools
    ):
        # And unlike the case above, the failure, not "no detector", is what the predicates
        # report, which is why _require_detector requires the status lookup first.
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_status",
            lambda region: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        bundles = gather_guardduty_evidence(gathering_scope())
        assert "detector" not in tools
        assert bundles[REGION].detector_id == ""
        assert "AccessDenied" in bundles[REGION].status.error


class TestGatheringTheMembers:
    """The two-call join the whole organization-level path rests on."""

    @pytest.fixture
    def members_tools(self, monkeypatch, tools):
        """Stub the two member calls on top of the healthy gatherer stubs.

        Args:
            monkeypatch: The pytest fixture.
            tools: The gatherer's recorded call labels.

        Returns:
            A dict of the arguments each member call was made with, keyed by call.
        """
        seen = {}

        def listed(detector_id, region, max_members=None):
            """Stand in for ListMembers.

            Args:
                detector_id: The administrator's detector.
                region: The region.
                max_members: The cap the caller asked for.

            Returns:
                The ToolResponse.
            """
            seen["members"] = {"max_members": max_members, "detector_id": detector_id}
            tools.append("members")
            return {
                "status": "success",
                "data": {
                    "members": [
                        {
                            "account_id": MEMBER,
                            "detector_id": MEMBER_DETECTOR,
                            "relationship_status": "Enabled",
                        },
                        {
                            "account_id": OTHER_MEMBER,
                            "detector_id": "",
                            "relationship_status": "Removed",
                        },
                    ]
                },
            }

        def detectors(detector_id, account_ids, region):
            """Stand in for GetMemberDetectors.

            Args:
                detector_id: The administrator's detector.
                account_ids: The comma-joined accounts asked about.
                region: The region.

            Returns:
                The ToolResponse.
            """
            seen["detectors"] = {"account_ids": account_ids}
            tools.append("detectors")
            return {
                "status": "success",
                "data": {
                    "members": [
                        {
                            "account_id": MEMBER,
                            "features": feature_list({DNS_LOGS: "ENABLED"}, "status"),
                        }
                    ]
                },
            }

        monkeypatch.setattr(f"{GUARDDUTY_MODULE}.get_guardduty_members", listed)
        monkeypatch.setattr(f"{GUARDDUTY_MODULE}.get_guardduty_member_detectors", detectors)
        return seen

    def test_an_account_the_configuration_read_dropped_is_marked_unread(
        self, monkeypatch, members_tools
    ):
        # The join is where the two reads can disagree about how many accounts they answer for, and
        # the completeness signal is the tool's ``configured``/``error_detail`` rather than its
        # status: a partial read is a success. Both accounts here are enrolled with a detector, so
        # the flag is the only thing separating the described one from the dropped one.
        def listed(detector_id, region, max_members=None):
            """Stand in for ListMembers, naming two accounts that both carry a detector.

            Args:
                detector_id: The administrator's detector.
                region: The region.
                max_members: The cap the caller asked for.

            Returns:
                The ToolResponse.
            """
            return {
                "status": "success",
                "data": {
                    "members": [
                        {
                            "account_id": MEMBER,
                            "detector_id": MEMBER_DETECTOR,
                            "relationship_status": "Enabled",
                        },
                        {
                            "account_id": OTHER_MEMBER,
                            "detector_id": "d-other",
                            "relationship_status": "Enabled",
                        },
                    ]
                },
            }

        monkeypatch.setattr(f"{GUARDDUTY_MODULE}.get_guardduty_members", listed)
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        by_id = {member.account_id: member for member in members.detectors}
        # The dropped account is still recorded: the membership read answered for it, and -01 is
        # graded from that. What it must not claim is a feature configuration nobody returned.
        assert by_id[OTHER_MEMBER].detector_id == "d-other"
        assert by_id[MEMBER].features_read is True
        assert by_id[OTHER_MEMBER].features_read is False

    def test_the_two_reads_are_joined_by_account(self, members_tools):
        # ListMembers says who is enrolled and whether it has a detector; GetMemberDetectors says
        # what is switched on inside it. Neither answers the other's question.
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        by_account = {m.account_id: m for m in members.detectors}
        assert set(by_account) == {MEMBER, OTHER_MEMBER}
        assert by_account[MEMBER].detector_id == MEMBER_DETECTOR
        assert by_account[MEMBER].relationship_status == "ENABLED"
        assert by_account[MEMBER].features.is_enabled(DNS_LOGS)

    def test_every_enrolled_account_is_asked_about_not_only_the_ones_with_detectors(
        self, members_tools
    ):
        # The second call is keyed on the accounts the first returned, so an account AWS named no
        # detector for is still asked about -- -01 is the check that reports it.
        gather_guardduty_evidence(gathering_scope())
        assert MEMBER in members_tools["detectors"]["account_ids"]
        assert OTHER_MEMBER in members_tools["detectors"]["account_ids"]

    def test_a_member_the_second_call_did_not_describe_keeps_an_empty_feature_index(
        self, members_tools
    ):
        # Enrolled, no feature configuration returned. Absent is not disabled, so the feature
        # checks report "not reported" rather than a gap the administrator never claimed.
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        other = next(m for m in members.detectors if m.account_id == OTHER_MEMBER)
        assert other.features.state(DNS_LOGS) == "not reported"

    def test_the_whole_organization_is_asked_for_rather_than_a_first_page(self, members_tools):
        # The tool's default caps at 1000, which is a sampling default. A caller grading every
        # account wants the ceiling, or an account past the cap is silently ungraded.
        gather_guardduty_evidence(gathering_scope())
        assert members_tools["members"]["max_members"] == MAX_MEMBERS_FOR_ASSESSMENT

    def test_neither_call_is_made_from_outside_the_audit_account(self, monkeypatch, tools):
        # They return AccessDenied anywhere else, so not spending them is the same answer.
        bundles = gather_guardduty_evidence(gathering_scope(audit_account_id=MEMBER))
        assert "members" not in tools
        assert "detectors" not in tools
        assert not bundles[REGION].members.readable
        assert "audit" in bundles[REGION].members.error

    def test_a_truncated_member_list_is_carried(self, monkeypatch, members_tools):
        # Absence from a prefix of the list is not evidence an account is not enrolled, so the
        # predicates have to know which they were handed.
        def truncated(detector_id, region, max_members=None):
            """Stand in for a ListMembers that stopped at the cap."""
            return {
                "status": "success",
                "data": {"members": [], "truncated": True},
            }

        monkeypatch.setattr(f"{GUARDDUTY_MODULE}.get_guardduty_members", truncated)
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        assert members.readable
        assert members.truncated

    def test_outside_the_audit_account_the_reason_is_the_gate_even_with_no_detector(
        self, monkeypatch, tools
    ):
        # The gate is asked first. A non-administrator never reads the member list, and naming its
        # own missing detector as the reason it could not read the administrator's members was the
        # misleading SKIP the log archive account used to carry.
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_status",
            lambda region: {"status": "success", "data": {"configured": False, "detector_ids": []}},
        )
        bundles = gather_guardduty_evidence(gathering_scope(audit_account_id=MEMBER))
        assert "audit" in bundles[REGION].members.error
        assert "not enabled" not in bundles[REGION].members.error

    def test_a_throttled_member_list_says_so_rather_than_reading_as_a_refusal(
        self, monkeypatch, tools
    ):
        # The read whose failure costs the most: fourteen checks for every account in the
        # organization. "Wait and re-run" must not look like "add a permission".
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_members",
            lambda *args, **kwargs: {
                "status": "error",
                "error_type": "throttled",
                "message": "Rate exceeded",
            },
        )
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        assert members.rate_limited
        with pytest.raises(Unassessable, match="rate limited") as raised:
            members.require()
        assert "SraAgentCustomerRole" not in str(raised.value)

    def test_a_failed_feature_read_keeps_the_membership_answers_it_already_had(
        self, monkeypatch, members_tools
    ):
        # Every batch failing is not the same as an unreadable member list, and recording it as one
        # threw away evidence already paid for: the accounts, their detector ids and their
        # relationship statuses came back from ListMembers, which is the whole of what -01 and -03
        # read. So the rows survive with features_read=False and the failure is carried as a
        # configuration failure, which is what the feature checks report as their reason.
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_member_detectors",
            lambda *args, **kwargs: {
                "status": "error",
                "error_type": "access_denied",
                "message": "AccessDenied",
            },
        )
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        assert members.readable
        assert not members.error
        assert "AccessDenied" in members.config_error
        assert not members.config_rate_limited
        assert {member.account_id for member in members.detectors} == {MEMBER, OTHER_MEMBER}
        assert not any(member.features_read for member in members.detectors)

    def test_a_throttled_feature_read_says_so_on_the_configuration_failure(
        self, monkeypatch, members_tools
    ):
        # The distinction the reason exists for: a throttle asks the reader to run again, where a
        # refusal asks them to change a policy. It travels on config_error now rather than error,
        # so it has to be readable from there too.
        monkeypatch.setattr(
            f"{GUARDDUTY_MODULE}.get_guardduty_member_detectors",
            lambda *args, **kwargs: {
                "status": "error",
                "error_type": "throttled",
                "message": "Rate exceeded",
            },
        )
        members = gather_guardduty_evidence(gathering_scope())[REGION].members
        assert members.readable
        assert members.config_rate_limited


class TestFeatureStates:
    """The feature index, at its edges."""

    def test_a_feature_aws_did_not_mention_is_absent_rather_than_disabled(self):
        states = FeatureStates.of(feature_list({DNS_LOGS: "ENABLED"}), "status")
        assert states.state(FLOW_LOGS) == "not reported"
        assert not states.is_enabled(FLOW_LOGS)

    def test_both_enabled_states_count_as_enabled(self):
        states = FeatureStates.of(
            feature_list({DNS_LOGS: "ENABLED", FLOW_LOGS: "ALL_ACCOUNTS_ENABLED"}), "status"
        )
        assert states.is_enabled(DNS_LOGS)
        assert states.is_enabled(FLOW_LOGS)

    def test_only_all_counts_as_auto_enabling_every_account(self):
        # NEW leaves the accounts that already exist as they are.
        states = FeatureStates.of(
            feature_list({DNS_LOGS: "ALL", FLOW_LOGS: "NEW"}, "auto_enable"), "auto_enable"
        )
        assert states.auto_enables_all(DNS_LOGS)
        assert not states.auto_enables_all(FLOW_LOGS)

    def test_a_features_list_that_is_not_a_list_reads_as_nothing_reported(self):
        # A response shape that changed should read as ignorance rather than raise inside a
        # gatherer, where it would lose the whole region.
        assert FeatureStates.of("not-a-list", "status").states == {}

    def test_a_malformed_feature_entry_is_dropped_rather_than_raising(self):
        states = FeatureStates.of(["not-a-dict", {"status": "ENABLED"}], "status")
        assert states.states == {}

    def test_the_component_index_is_keyed_by_parent_and_component(self):
        states = FeatureStates.of(
            feature_list(
                {RUNTIME_MONITORING: "ENABLED"},
                "status",
                {(RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT): "ENABLED"},
            ),
            "status",
        )
        assert states.is_component_enabled(RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT)
        assert not states.is_component_enabled(RUNTIME_MONITORING, EKS_ADDON_MANAGEMENT)

    def test_a_component_of_an_unreported_feature_is_absent(self):
        assert FeatureStates().component_state(RUNTIME_MONITORING, EC2_AGENT_MANAGEMENT) == (
            "not reported"
        )

    def test_feature_names_are_matched_case_insensitively(self):
        states = FeatureStates.of(feature_list({"dns_logs": "enabled"}), "status")
        assert states.is_enabled(DNS_LOGS)


class TestEvidenceHelpers:
    """The readers on the evidence bundle, at their edges."""

    def test_the_context_carries_the_detector_id_as_an_observation(self):
        assert evidence().context()["detector_id"] == DETECTOR

    def test_the_context_omits_the_detector_id_when_there_is_none(self):
        # Dropped rather than passed as "", so an unsubstituted {detector_id} stays literal and
        # visible instead of rendering as an empty argument in a copy-pasted command.
        assert "detector_id" not in no_detector().context()

    def test_the_context_carries_this_regions_code(self):
        assert evidence(region=OTHER_REGION).context()["region"] == OTHER_REGION

    def test_a_predicates_own_fact_wins_over_the_run_wide_value(self):
        assert evidence().context({"detector_id": "other"})["detector_id"] == "other"

    def test_an_evidence_bundle_cannot_be_edited(self):
        assert_the_bundle_is_frozen(evidence())

    def test_a_detector_reporting_no_status_reads_as_unknown(self):
        assert evidence(detector=ok(configured=False)).detector_status == "unknown"

    def test_a_second_detector_is_logged_and_the_first_assessed(self, caplog):
        # Not possible through the API today, but merging two would make the region's posture
        # depend on which one a check happened to read.
        with caplog.at_level(logging.WARNING):
            chosen = _detector_id(ok(detector_ids=[DETECTOR, "second"]))
        assert chosen == DETECTOR
        assert any("2 detectors" in r.getMessage() for r in caplog.records)

    def test_a_failed_status_lookup_yields_no_detector_id(self):
        assert _detector_id(denied()) == ""
