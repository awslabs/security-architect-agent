# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What the GuardDuty predicates read, and the tool calls that produce it.

NOT exposed as @tool functions. Split from the predicates for the reason ``_config`` is: what one
AWS response looks like and what a check concludes from it change for different reasons.

Two things about the shape are worth knowing before reading the predicates.

**Features are a table lookup, not a field.** GuardDuty stopped adding a boolean per data source
years ago: ``get_detector`` returns a ``Features`` list of ``{name, status}``, and Runtime
Monitoring's three agent-management components sit a level below that in each feature's
``additional_configuration``. Sixteen of the twenty-five checks are one lookup into that structure,
so ``FeatureStates`` indexes it once per region and every predicate asks it by name. A feature AWS
did not mention is *absent* rather than disabled, which the predicates report differently: an
absent feature usually means the region does not offer it or the detector predates it, and the
remediation is the same either way but the evidence text should not claim AWS said "DISABLED".

**The organization configuration is read from the delegated administrator's own detector.** The
six auto-enablement checks are audit-account rows, so they run from the delegated administrator,
and ``describe_organization_configuration`` needs that account's detector id in the same region.
There is no separate lookup: the detector this region's own checks read is the right one, because
the account under test *is* the administrator whenever the gate lets these checks run at all.

**Delegation is read per region, through GuardDuty rather than Organizations.** CloudTrail's
delegation rows are global and read ``_delegation.DelegatedAdminList``; SRA-GUARDDUTY-13 and -14 are
regional, because GuardDuty registers its administrator per region, and both name
``guardduty:ListOrganizationAdminAccounts`` in their check logic. That API is also the only one that
reports the administrator's *status*, which -13's third remediation branch is written for, an
account registered but stuck mid-enablement administers nothing, and the Organizations listing
cannot tell that apart from a working registration. The record itself is
``_delegation.ServiceAdmins``, shared with Security Hub, which has the same per-region API.
"""

import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, Mapping, Optional, Sequence, Tuple

from sra_agent_core.assess._delegation import ServiceAdmins
from sra_agent_core.assess._evidence import Lookup, gather, not_looked_up
from sra_agent_core.assess._regions import gather_regions
from sra_agent_core.assess._scope import (
    ACCOUNT_TYPE_AUDIT,
    ACCOUNT_TYPE_MANAGEMENT,
    AssessmentScope,
    merged_context,
)
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.helpers.contracts import ErrorType
from sra_agent_core.tools.guardduty import (
    MAX_MEMBERS_FOR_ASSESSMENT,
    check_guardduty_delegated_admin,
    check_guardduty_organization_configuration,
    get_guardduty_detector_configuration,
    get_guardduty_member_detectors,
    get_guardduty_members,
    get_guardduty_status,
)

logger = logging.getLogger(__name__)

# The feature names the checks ask about, as GuardDuty spells them in the Features list.
CLOUD_TRAIL = "CLOUD_TRAIL"
DNS_LOGS = "DNS_LOGS"
FLOW_LOGS = "FLOW_LOGS"
S3_DATA_EVENTS = "S3_DATA_EVENTS"
EKS_AUDIT_LOGS = "EKS_AUDIT_LOGS"
EBS_MALWARE_PROTECTION = "EBS_MALWARE_PROTECTION"
RDS_LOGIN_EVENTS = "RDS_LOGIN_EVENTS"
RUNTIME_MONITORING = "RUNTIME_MONITORING"
LAMBDA_NETWORK_LOGS = "LAMBDA_NETWORK_LOGS"
AI_PROTECTION = "AI_PROTECTION"

# The predecessor of RUNTIME_MONITORING, still reported by detectors that enabled runtime
# monitoring for EKS before the unified feature existed. SRA-GUARDDUTY-11 accepts either, which is
# why its check logic names both.
EKS_RUNTIME_MONITORING = "EKS_RUNTIME_MONITORING"

# Runtime Monitoring's agent-management components, which live in that feature's
# additional_configuration rather than in the top-level Features list. Each is its own check.
EKS_ADDON_MANAGEMENT = "EKS_ADDON_MANAGEMENT"
ECS_FARGATE_AGENT_MANAGEMENT = "ECS_FARGATE_AGENT_MANAGEMENT"
EC2_AGENT_MANAGEMENT = "EC2_AGENT_MANAGEMENT"

# The two feature states that mean a data source is on. GuardDuty reports ENABLED for a feature the
# account turned on itself and ALL_ACCOUNTS_ENABLED for one the delegated administrator turned on
# organization-wide; both mean the same thing to a check asking whether the data source is being
# collected in this account.
ENABLED_STATES = frozenset({"ENABLED", "ALL_ACCOUNTS_ENABLED"})

# What AutoEnable has to be for a feature to reach every member account. NEW covers accounts that
# join later and leaves the existing ones as they are, which is why the SRA asks for ALL.
AUTO_ENABLE_ALL = "ALL"

# Reported in place of a status AWS never mentioned, so the evidence text does not put a word in
# AWS's mouth. Read by the predicates as "not enabled", the same as DISABLED.
FEATURE_ABSENT = "not reported"

# Why the organization configuration was not read, when there was no detector to read it against.
_NO_DETECTOR = "GuardDuty is not enabled in this region, so there is no detector to read"

# How GuardDuty names itself in the SKIP reason its administrator record raises.
_GUARDDUTY = "GuardDuty"


@dataclass(frozen=True)
class FeatureStates:
    """One region's GuardDuty feature states, indexed for lookup by name.

    Built from a detector configuration or from an organization configuration, the two carry the
    same nested shape under different key names, and this holds whichever value was read under the
    single name ``state``.
    """

    # Feature name to its state, uppercased. A feature AWS did not report is absent from the map
    # rather than present as "DISABLED": the two are different observations.
    states: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    # (feature, component) to the component's state, for Runtime Monitoring's agent management.
    components: Mapping[Tuple[str, str], str] = field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def of(cls, features: Any, key: str) -> "FeatureStates":
        """Index a normalized ``features`` list.

        Args:
            features: The ``features`` value from a detector or organization configuration. Not
                assumed to be a list: a response shape that changed should read as "nothing was
                reported" rather than raise inside a gatherer.
            key: Which field holds the state, ``status`` on a detector configuration,
                ``auto_enable`` on an organization one.

        Returns:
            The indexed states.
        """
        states: Dict[str, str] = {}
        components: Dict[Tuple[str, str], str] = {}
        if not isinstance(features, (list, tuple)):
            return cls()
        for feature in features:
            if not isinstance(feature, dict):
                continue
            name = str(feature.get("name") or "").upper()
            if not name:
                continue
            states[name] = str(feature.get(key) or "").upper()
            for component in feature.get("additional_configuration") or ():
                if not isinstance(component, dict):
                    continue
                component_name = str(component.get("name") or "").upper()
                if component_name:
                    components[(name, component_name)] = str(component.get(key) or "").upper()
        return cls(states=MappingProxyType(states), components=MappingProxyType(components))

    def state(self, feature: str) -> str:
        """Read one feature's state.

        Args:
            feature: The feature name.

        Returns:
            The state as AWS reported it, or ``FEATURE_ABSENT`` when AWS did not mention the
            feature at all.
        """
        return self.states.get(feature.upper()) or FEATURE_ABSENT

    def component_state(self, feature: str, component: str) -> str:
        """Read one of a feature's sub-component states.

        Args:
            feature: The parent feature, e.g. ``RUNTIME_MONITORING``.
            component: The component, e.g. ``EC2_AGENT_MANAGEMENT``.

        Returns:
            The state, or ``FEATURE_ABSENT`` when the parent feature or the component was not
            reported.
        """
        return self.components.get((feature.upper(), component.upper())) or FEATURE_ABSENT

    def is_enabled(self, feature: str) -> bool:
        """Whether a feature's data source is being collected.

        Args:
            feature: The feature name.

        Returns:
            True when the state is one of ``ENABLED_STATES``.
        """
        return self.state(feature) in ENABLED_STATES

    def is_component_enabled(self, feature: str, component: str) -> bool:
        """Whether one of a feature's sub-components is enabled.

        Args:
            feature: The parent feature.
            component: The component.

        Returns:
            True when the component's state is one of ``ENABLED_STATES``.
        """
        return self.component_state(feature, component) in ENABLED_STATES

    def auto_enables_all(self, feature: str) -> bool:
        """Whether a feature auto-enables for every member account.

        Args:
            feature: The feature name.

        Returns:
            True only for ALL. NEW leaves the accounts that already exist as they are, so it is
            not what the six auto-enablement checks ask for.
        """
        return self.state(feature) == AUTO_ENABLE_ALL

    def component_auto_enables_all(self, feature: str, component: str) -> bool:
        """Whether one of a feature's sub-components auto-enables for every member account.

        Args:
            feature: The parent feature.
            component: The component.

        Returns:
            True only for ALL.
        """
        return self.component_state(feature, component) == AUTO_ENABLE_ALL


@dataclass(frozen=True)
class MemberDetector:
    """One member account's detector, as its delegated administrator describes it.

    The same three facts the account's own pass reads from inside it, that a detector exists, what
    status it reports, and which features are on, read once from the administrator instead of once
    per account with a role assumed in each.
    """

    account_id: str
    # The member's detector id, or "" when AWS named none for it. Empty is not the same as absent:
    # the member is enrolled and AWS did not name a detector, which is what SRA-GUARDDUTY-01 fails
    # on rather than skips.
    detector_id: str
    # For a member, the membership relationship ListMembers reported, uppercased: ENABLED means the
    # administrator is actively monitoring the account, and every other value means it is not, for
    # differing reasons. For the administrator's own row this is its detector's own status instead,
    # which is a different fact about a different thing.
    relationship_status: str
    features: FeatureStates = field(default_factory=FeatureStates)
    # Whether the administrator actually reported this account's features. False for a member
    # ListMembers named that GetMemberDetectors did not describe: AWS returns those as
    # UnprocessedAccounts, and a whole batch of fifty can fail while the rest succeed. Empty
    # features cannot carry that by themselves, because a detector AWS described with nothing
    # switched on indexes empty too, and the feature checks read an absent feature as a gap -- so
    # collapsing the two reports false gaps against accounts nobody read. Defaults True because
    # both real construction sites read the features first; only the join in _gather_members
    # overrides it.
    features_read: bool = True
    # Whether this is the account the pass holds credentials for rather than one the administrator
    # described. Its detector was read directly, so ``relationship_status`` above is a detector
    # status and a verdict about it may say so; for a member it may not.
    own: bool = False


@dataclass(frozen=True)
class Members:
    """Every member account the administrator described in one region.

    The evidence for the checks that used to need a role in each member account. Built from two
    reads that fail independently, and kept apart here because they answer different checks:
    ``ListMembers`` names who is enrolled and what detector id and relationship each has, which is
    the whole of what SRA-GUARDDUTY-01 and -03 need, while ``GetMemberDetectors`` says what is
    switched on inside them, which is what the twelve feature checks need. Conflating the two cost
    -01 and -03 their answers for every account in the organization whenever the second read failed,
    on evidence the first had already paid for.

    A member is present here only if the administrator answered for it. An organization account
    that is absent gets a row saying why from ``_members``, never a verdict saying nothing is
    enabled in it.
    """

    detectors: Tuple[MemberDetector, ...] = ()
    # Why the member *list* could not be read. Nothing is known about any member account when this
    # is set, because the accounts themselves are what went missing.
    error: str = ""
    # The kind of failure, from the ToolResponse, so a throttle reads differently from a refusal.
    # This is the read whose failure costs the most -- fourteen checks for every account in the
    # organization -- so it is the one where "wait and re-run" is most worth distinguishing from
    # "add this permission".
    error_type: str = ""
    # Why the members' *configurations* could not be read, when the list itself was. The rows are
    # present and carry ``features_read=False``, so -01 to -03 still answer and the feature checks
    # report this as their reason rather than reading an empty feature index as a gap.
    config_error: str = ""
    config_error_type: str = ""

    # Whether ListMembers stopped at MAX_MEMBERS_FOR_ASSESSMENT. Read by one thing: the rows the
    # administrator's pass writes for the organization accounts it did not describe. Absence from a
    # complete list is evidence an account is not enrolled; absence from a prefix of one is not, so
    # a truncated list turns those rows into SKIPs rather than SRA-GUARDDUTY-03 failures.
    truncated: bool = False

    @property
    def readable(self) -> bool:
        """Whether the administrator's answer may be read.

        Returns:
            True when the member list was read, whether or not the configurations were. A caller
            reading features must check the row's ``features_read`` as well: this says the accounts
            are known, not that everything about them is.
        """
        return not self.error

    @property
    def config_rate_limited(self) -> bool:
        """Whether the configuration read failed because GuardDuty throttled it.

        Returns:
            True when the member list was read and the configurations were throttled, which asks
            the reader to run again rather than to change anything in the account.
        """
        return self.config_error_type == ErrorType.THROTTLED.value

    @property
    def rate_limited(self) -> bool:
        """Whether the read failed because GuardDuty throttled it.

        Returns:
            True for a read AWS made us wait for and then gave up on, which asks the reader to run
            again rather than to change anything in the account.
        """
        return self.error_type == ErrorType.THROTTLED.value

    def require(self) -> None:
        """Assert the members may be read, raising the SKIP the predicates owe when they may not.

        Raises:
            Unassessable: When neither the member list nor the member detectors could be read, so
                nothing is known about any member account. A throttled read says so before the AWS
                message, the same way ``Lookup.require`` does.
        """
        if not self.readable:
            kind = " (rate limited)" if self.rate_limited else ""
            raise Unassessable(
                f"GuardDuty's member accounts could not be read from the delegated "
                f"administrator{kind}: {self.error}",
                # Forwarded, because this is the read whose failure costs the most. The message can
                # name the administrator account, so an unclassified skip is grouped by reason and
                # produces one report row per member account, for fourteen checks. Classified, one
                # failed member read is one row.
                skip_type=self.error_type,
            )


@dataclass(frozen=True)
class GuardDutyEvidence:
    """Everything the GuardDuty predicates read, for one region.

    Frozen, and built once per region by ``gather_guardduty_evidence``. The predicates are pure
    functions of this object, which is what makes them table-testable without an AWS mock.
    """

    region: str
    scope: AssessmentScope
    # list_detectors for this region. A successful call reporting no detector is the FAIL
    # SRA-GUARDDUTY-01 exists for.
    status: Lookup
    # The detector's id, or "" when the region has no detector.
    detector_id: str
    # get_detector for that detector. Unreadable when there is no detector.
    detector: Lookup
    # describe_organization_configuration, read against the same detector. Only meaningful from
    # the delegated administrator account, which is where the six checks reading it are gated to.
    organization: Lookup
    # GuardDuty's delegated administrators in this region, with their statuses. Per region rather
    # than shared: GuardDuty registers its administrator per region.
    admins: ServiceAdmins
    # The detector's features, and the organization configuration's, indexed by name.
    features: FeatureStates = field(default_factory=FeatureStates)
    auto_enable: FeatureStates = field(default_factory=FeatureStates)
    # Every member account this administrator described, for the checks graded per member rather
    # than per pass. Read only from the audit account, and unreadable everywhere else for the same
    # reason the organization configuration is.
    members: Members = field(default_factory=Members)

    def context(self, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
        """Build the remediation placeholder values for a verdict from this evidence.

        Args:
            extra: Per-check facts the predicate observed.

        Returns:
            The merged placeholder map. Every GuardDuty remediation that carries a placeholder
            carries ``{region}`` or ``{audit_account_id}``, both of which are run-wide.
        """
        values: Dict[str, Any] = {}
        if self.detector_id:
            values["detector_id"] = self.detector_id
        values.update(extra or {})
        return merged_context(self.scope, self.region, values)

    @property
    def detector_status(self) -> str:
        """The detector's own enablement status.

        Returns:
            The status AWS reported, or "unknown" when it reported none.
        """
        return self.detector.text("status") or "unknown"

    @property
    def member_limit_reached(self) -> bool:
        """Whether GuardDuty reports the organization at its member account limit.

        Returns:
            True when the delegated administrator cannot add more member accounts.
        """
        return bool(self.organization.get("member_account_limit_reached"))

    def require_detector(self) -> None:
        """Assert this region's detector may be read, raising the SKIP owed when it may not.

        Three different things, all of which mean no check about the detector's configuration may
        reach a verdict. An unreadable detector list is ignorance. A readable one naming no detector
        is the environment SRA-GUARDDUTY-01 exists to fail on, and something for that row to report
        rather than for every other check to restate as its own finding, so those skip too and name
        -01. An unreadable configuration is ignorance again, about a detector that does exist.

        Raises:
            Unassessable: When the detector list or the detector itself could not be read, or when
                there is no detector in this region.
        """
        self.status.require("the GuardDuty detector list")
        if not self.detector_id:
            # Named as the check for it, not as the row that reports it: -01 is graded from the
            # administrator, which cannot see a detector in an account it does not manage, so for an
            # account outside it -01 is a SKIP and "reports the missing detector itself" was false.
            raise Unassessable(
                "GuardDuty is not enabled in this region, so there is no detector configuration to "
                "read; SRA-GUARDDUTY-01 is the check for a missing detector"
            )
        self.detector.require(f"the configuration of GuardDuty detector {self.detector_id}")

    def require_organization(self) -> None:
        """Assert the organization configuration may be read, raising the SKIP owed if not.

        The guard the six auto-enablement checks and -15/-16 need.

        Raises:
            Unassessable: When there is no readable detector, or the organization configuration
                could not be read, which is what AWS returns to an account that is not GuardDuty's
                delegated administrator in this region.
        """
        self.require_detector()
        self.organization.require(
            f"GuardDuty's organization configuration for detector {self.detector_id}"
        )


def _detector_id(status: Lookup) -> str:
    """Choose the detector this region's checks are about.

    Args:
        status: This region's ``get_guardduty_status`` lookup.

    Returns:
        The detector id, or "" when the region has no detector or the lookup failed. GuardDuty
        allows at most one detector per account and region, so the first is the only.
    """
    if not status.ok:
        return ""
    detector_ids = [str(d) for d in (status.get("detector_ids") or ()) if d]
    if len(detector_ids) > 1:
        # Not possible through the API today. Logged rather than merged, because a second
        # detector would mean the region's posture depends on which one a check happened to read.
        logger.warning(
            "GuardDuty reported %d detectors in one region; assessing the first", len(detector_ids)
        )
    return detector_ids[0] if detector_ids else ""


def gather_guardduty_evidence(scope: AssessmentScope) -> Mapping[str, GuardDutyEvidence]:
    """Gather every GuardDuty lookup the predicates read, once per assessed region.

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code.
    """
    # Both delegation checks are management-account rows and both auto-enablement groups are
    # audit-account rows, so from anywhere else those calls return AccessDenied and making them in
    # every region would only spend the calls.
    admin_gate = scope.gate(ACCOUNT_TYPE_MANAGEMENT)
    organization_gate = scope.gate(ACCOUNT_TYPE_AUDIT)

    def _one_region(region: str) -> GuardDutyEvidence:
        """Read one region's GuardDuty evidence.

        Args:
            region: The region to read.

        Returns:
            That region's bundle. Each region has its own detector, so every lookup below is
            region-scoped; the two gates above are what the whole pass shares.
        """
        status = gather(get_guardduty_status, region, region=region)
        if admin_gate:
            admins = ServiceAdmins.not_looked_up(_GUARDDUTY, admin_gate)
        else:
            admins = ServiceAdmins.of(
                _GUARDDUTY, gather(check_guardduty_delegated_admin, region, region=region)
            )
        detector_id = _detector_id(status)
        if detector_id:
            detector = gather(
                get_guardduty_detector_configuration, detector_id, region, region=region
            )
        else:
            detector = Lookup.failed(_NO_DETECTOR)

        if not detector_id:
            organization = Lookup.failed(_NO_DETECTOR)
        elif organization_gate:
            organization = Lookup.not_looked_up(organization_gate)
        else:
            organization = gather(
                check_guardduty_organization_configuration, detector_id, region, region=region
            )

        return GuardDutyEvidence(
            region=region,
            scope=scope,
            status=status,
            detector_id=detector_id,
            detector=detector,
            organization=organization,
            admins=admins,
            features=FeatureStates.of(detector.get("features"), "status"),
            auto_enable=FeatureStates.of(organization.get("features"), "auto_enable"),
            members=_gather_members(detector_id, region, organization_gate),
        )

    return gather_regions(scope.regions, _one_region)


def _gather_members(detector_id: str, region: str, organization_gate: str) -> Members:
    """Read every member account's detector from the delegated administrator.

    Two calls for the whole organization, whatever its size: one for the member list and one for
    their feature configuration, batched by the tool. That is what replaces a role assumed in every
    member account and a pass run in each, the cost stops scaling with the number of accounts, and
    it reaches accounts no role was ever deployed to.

    The list is asked for at ``MAX_MEMBERS_FOR_ASSESSMENT`` rather than at the tool's default,
    because this caller wants every account in the organization and not a first page of them. The
    default exists for a reader sampling the list; a member missing from a capped read here would
    silently be an account nothing was graded for.

    Args:
        detector_id: The administrator's detector in this region, or "" when there is none.
        region: The region being assessed.
        organization_gate: Why this pass is not the audit account, or "" when it is.

    Returns:
        The members, or a ``Members`` carrying why there are none. A gate is not a failure: from
        anywhere but the administrator these calls return AccessDenied, so not making them is the
        same answer for less money, and the reason names the account to run from.
    """
    # The gate first. A pass that is not the administrator never reads the member list whatever its
    # own detector looks like, and reporting "GuardDuty is not enabled in this region" as the reason
    # it could not read the *administrator's* members blamed the administrator for this account's
    # missing detector.
    if organization_gate:
        return Members(error=not_looked_up(organization_gate))
    if not detector_id:
        return Members(error=_NO_DETECTOR)

    listed = gather(
        get_guardduty_members, detector_id, region, MAX_MEMBERS_FOR_ASSESSMENT, region=region
    )
    if not listed.ok:
        return Members(error=listed.error, error_type=listed.error_type)

    truncated = bool(listed.get("truncated"))
    summaries = [entry for entry in listed.get("members") or () if isinstance(entry, dict)]
    account_ids = [str(entry.get("account_id") or "") for entry in summaries]
    account_ids = [account_id for account_id in account_ids if account_id]
    if not account_ids:
        # A readable list with nothing in it: the administrator is registered and covers no
        # accounts. Not an error, the predicates report it as an unassessable check rather than as
        # a clean bill for accounts that do not exist.
        return Members(truncated=truncated)

    detectors = gather(
        get_guardduty_member_detectors, detector_id, ",".join(account_ids), region, region=region
    )
    if not detectors.ok:
        # Every batch failed, so no configuration is known -- but the membership read succeeded, and
        # the accounts, their detector ids and their relationship statuses are in hand. Those are
        # the whole of what -01 and -03 read, so the rows are kept and the failure is recorded as a
        # configuration failure rather than as an unreadable member list. Returning
        # ``Members(error=...)`` here discarded them, which un-graded both checks for every account
        # in the organization over one throttle, on evidence already paid for.
        return Members(
            detectors=_member_rows(summaries, {}),
            config_error=detectors.error,
            config_error_type=detectors.error_type,
            truncated=truncated,
        )

    # Indexed by account so the two reads can be joined: ListMembers says who is enrolled and what
    # relationship they report, GetMemberDetectors says what is switched on inside them, and neither
    # answers the other's question.
    features_by_account = {
        str(entry.get("account_id") or ""): FeatureStates.of(entry.get("features"), "status")
        for entry in detectors.get("members") or ()
        if isinstance(entry, dict)
    }
    return Members(detectors=_member_rows(summaries, features_by_account), truncated=truncated)


def _member_rows(
    summaries: Sequence[Mapping[str, Any]], features_by_account: Mapping[str, FeatureStates]
) -> Tuple[MemberDetector, ...]:
    """Join one member list against whatever configurations were read for it.

    One builder for both paths, so a row means the same thing whether every configuration was read
    or none was: an account absent from ``features_by_account`` carries ``features_read=False``
    rather than an empty feature index that reads as a gap.

    Args:
        summaries: The ``ListMembers`` entries, already filtered to dicts.
        features_by_account: Account id to its indexed features, empty when the configuration read
            failed outright.

    Returns:
        One row per summary that names an account.
    """
    return tuple(
        MemberDetector(
            account_id=account_id,
            detector_id=str(entry.get("detector_id") or ""),
            relationship_status=str(entry.get("relationship_status") or "").upper(),
            features=features_by_account.get(account_id, FeatureStates()),
            features_read=account_id in features_by_account,
        )
        for entry in summaries
        if (account_id := str(entry.get("account_id") or ""))
    )
