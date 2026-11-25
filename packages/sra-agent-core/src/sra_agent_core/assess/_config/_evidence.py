# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What the Config predicates read, and the tool calls that produce it.

NOT exposed as @tool functions. Split from the predicates for the reason the ``tools/<service>/``
packages are: what one AWS response looks like and what a check concludes from it change for
different reasons, and four more services are about to grow the same pair. Everything here is
either a frozen record of an observation or the code that makes the observation; nothing here
decides a verdict.

The organization-wide lookups, the aggregator search with the source statuses of whatever it found,
and the delegated administrators, are made once and shared by every region's bundle, because
CONFIG-04, -05, -07, -08 and -09 ask about the organization rather than about a region.
"""

import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Dict, List, Mapping, Optional, Tuple

from sra_agent_core.assess._evidence import Lookup, gather, not_looked_up
from sra_agent_core.assess._regions import gather_regions
from sra_agent_core.assess._scope import (
    ACCOUNT_TYPE_AUDIT,
    ACCOUNT_TYPE_MANAGEMENT,
    AssessmentScope,
    merged_context,
)
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.helpers.constants import CONFIG_MULTIACCOUNT_PRINCIPAL, CONFIG_PRINCIPAL
from sra_agent_core.tools.config_service import (
    check_config_aggregator,
    check_config_aggregator_sources_status,
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_recorder_status,
)
from sra_agent_core.tools.organizations import list_delegated_administrators

logger = logging.getLogger(__name__)

# Both service principals Config administration is delegated under. Upstream requires the same
# account registered for both: config.amazonaws.com covers the service itself and
# config-multiaccountsetup.amazonaws.com covers the multi-account setup APIs, and a delegated
# admin holding only one of them cannot actually administer Config organization-wide.
CONFIG_PRINCIPALS: Tuple[str, ...] = (CONFIG_PRINCIPAL, CONFIG_MULTIACCOUNT_PRINCIPAL)

# The name AWS assigns a recorder or delivery channel created without one, and the name upstream's
# remediation commands assume. Used only so a remediation command stays runnable when the tool
# reported no name.
_DEFAULT_RESOURCE_NAME = "default"

# The scope check_config_aggregator reports for an aggregator built on an
# OrganizationAggregationSource, as opposed to an explicit account list.
_ORGANIZATION_SCOPE = "organization"

# Why the source statuses were not read, when the search found no aggregator to read them for.
# CONFIG-09 fails on the missing aggregator rather than skipping on this, so it is the reason a
# reader would only ever see through a bug, but it is a real distinction from a failed call, and
# the record cannot tell them apart without being told which happened.
_NO_AGGREGATOR = "no organization aggregator was found to read source statuses for"

# Stands in for the name of an aggregator AWS reported without one, so CONFIG-04's and -05's
# evidence text reads as a sentence. It is not an identifier: the source-status API takes an
# aggregator name, and sending this one would ask about an aggregator that does not exist.
#
# Applied at display time by the properties below and never stored on the search, so that it stays
# a label and cannot be read back as a sentence about the name. Storing it would make it
# indistinguishable from a real name: an aggregator a customer called "unnamed" -- legal, Config
# names are [\w\-]+ -- would be taken for a nameless one, and CONFIG-09 would go unassessed
# claiming AWS reported no name for an aggregator that has one.
_UNNAMED_AGGREGATOR = "unnamed"

# Why the source statuses were not read, when the aggregator found has no name to ask about. Not
# reachable through the API as it stands, a name is an aggregator's primary key, and recorded
# rather than assumed away because the alternative is a call that asks AWS about "unnamed".
_UNNAMED_AGGREGATOR_REASON = (
    "the organization aggregator was reported without a name, so its sources could not be asked "
    "about by name"
)

# What a source-status record nobody gathered into says. The default, so a bundle assembled by hand
# rather than by the gatherer reports that nothing was looked at instead of a successful read.
_SOURCES_NOT_LOOKED_UP = "the source statuses were not looked up"

# Why a pass did not read the account-local Config resources. See ``gather_config_evidence``.
_NOT_THIS_ACCOUNTS_CREDENTIALS = (
    "this pass reads the organization with the caller's own credentials, so the assessed "
    "account's own recorder and delivery channel are read by its other pass"
)


@dataclass(frozen=True)
class AggregatorSearch:
    """The result of looking for one organization Config aggregator across the assessed regions.

    Shared by every region's bundle: CONFIG-04 and -05 ask "does the organization have one
    anywhere", not "does this region have one".
    """

    # An organization-scoped aggregator was found.
    found: bool = False
    name: str = ""
    region: str = ""
    # One was found that aggregates all current and future regions, which is what CONFIG-05
    # requires. Tracked separately because an org aggregator scoped to an explicit region list
    # satisfies CONFIG-04 and fails CONFIG-05.
    all_regions_found: bool = False
    all_regions_name: str = ""
    all_regions_region: str = ""
    # Regions whose aggregator lookup succeeded. Empty means nothing was readable, in which case
    # the predicates have no evidence rather than evidence of absence.
    searched: Tuple[str, ...] = ()
    # Why each region that failed could not be read. Non-empty means the assessed regions were not
    # covered exhaustively, which is why it is read by ``require_complete`` and not only reported
    # by ``require``: an aggregator could be sitting in a region that failed.
    error: str = ""

    @property
    def readable(self) -> bool:
        """Whether at least one region's aggregator list was retrieved.

        Returns:
            True when there is something to reason about. Enough for a predicate reading what the
            search *found*; a predicate concluding an aggregator is absent needs
            ``require_complete`` instead, since one unread region is where the aggregator would be.
        """
        return bool(self.searched)

    @property
    def display_name(self) -> str:
        """The found aggregator's name as evidence text should read it.

        Returns:
            The reported name, or ``_UNNAMED_AGGREGATOR`` when AWS reported none. For prose only;
            ``name`` is what anything asking AWS about this aggregator must use, and it stays
            empty in that case rather than carrying a label no API would recognise.
        """
        return self.name or _UNNAMED_AGGREGATOR

    @property
    def all_regions_display_name(self) -> str:
        """The all-regions aggregator's name as evidence text should read it.

        Returns:
            As ``display_name``, for the separately tracked all-regions aggregator.
        """
        return self.all_regions_name or _UNNAMED_AGGREGATOR

    def require(self) -> None:
        """Assert the search found something to reason about, raising the SKIP owed when it did not.

        Beside ``readable`` for the reason ``Lookup.require`` sits beside ``ok``: the guard belongs
        to the thing it guards, so a predicate cannot read this search without the rule that says
        when it may.

        Raises:
            Unassessable: When no region's aggregator list could be read, so "no organization
                aggregator" would be a false FAIL against an organization that may well have one.
        """
        if not self.readable:
            raise Unassessable(
                f"Config aggregators could not be listed in any assessed region: "
                f"{self.error or 'no region was readable'}"
            )

    def require_complete(self, subject: str) -> None:
        """Assert the search covered every assessed region, not just the ones that answered.

        The counterpart to ``require`` for the branches about to report an absence, and the rule
        ``OuTree.require_complete`` applies to a truncated OU tree. ``require`` asks only whether
        *some* region was readable, which is the right question for reading the search at all and
        the wrong one for concluding nothing was found anywhere: a region that was throttled or
        denied could be the one hosting the aggregator, so an absence across a partially read
        region set is ignorance rather than evidence.

        Keyed on ``error`` rather than on ``searched`` covering the scope's regions, because the
        search stops early once one aggregator satisfies both CONFIG-04 and -05 and so leaves
        ``searched`` legitimately short on the paths that found something. The absence branches are
        reachable only when no such break happened, which makes an empty ``error`` exactly "every
        assessed region was read".

        Args:
            subject: What the predicate was about to conclude was absent, named as the human
                reading the SKIP would name it, e.g. "an organization aggregator".

        Raises:
            Unassessable: When no region was readable, or when any region's lookup failed, since
                either way the absence would be a false FAIL against an organization that may well
                have what the predicate is about to say it lacks.
        """
        self.require()
        if self.error:
            raise Unassessable(
                f"Config aggregators could not be listed in every assessed region "
                f"({self.error}), so the absence of {subject} could not be established"
            )


@dataclass(frozen=True)
class AggregatorSources:
    """The sync status of the sources feeding the organization aggregator the search found.

    Shared by every region's bundle for the same reason the search is: SRA-CONFIG-09 asks one
    question about one aggregator and upstream reports one global finding for it.

    Read only when the search found a named aggregator, because the API needs its name. That makes
    ``read`` false in three different situations, no aggregator to ask about, one reported without
    a name, and a call that failed, and only the last is grounds for a SKIP. CONFIG-09 checks the
    search first, so it fails on the missing aggregator before it ever requires this.
    """

    # Sources not reporting SUCCEEDED, already rendered as "TYPE:id in region (STATUS)" by the tool.
    failing: Tuple[str, ...] = ()
    # How many sources were reported at all. Zero from a successful call means the aggregator
    # aggregates nothing, which is a gap and not a failure to look.
    source_count: int = 0
    # The tool capped the list. A prefix can still show that a source is failing, but not that
    # none is.
    truncated: bool = False
    # Why the statuses could not be read. Empty means they were, which is what ``read`` reports:
    # the two cannot disagree, the way they could when this record carried a separate flag.
    # Defaulted to a reason rather than to "" so a record nobody gathered into reads as unread: a
    # default-constructed one claiming a successful read of zero sources would turn a bundle built
    # by hand into a FAIL saying the aggregator has no sources.
    error: str = _SOURCES_NOT_LOOKED_UP

    @classmethod
    def of(
        cls, failing: Tuple[str, ...], source_count: int, truncated: bool
    ) -> "AggregatorSources":
        """Build the record of a successful read.

        The counterpart to constructing one with an ``error``: those are the only two states, and
        naming both means neither can be built by remembering to clear the other's field. The
        default ``error`` makes an unread record the one you get by accident, which is the safe
        direction, and this is how the read one is asked for on purpose.

        Args:
            failing: Sources not reporting SUCCEEDED, as the tool rendered them.
            source_count: How many sources were reported.
            truncated: Whether the tool capped the list.

        Returns:
            The record, whose ``read`` is true.
        """
        return cls(failing=tuple(failing), source_count=source_count, truncated=truncated, error="")

    @property
    def read(self) -> bool:
        """Whether the statuses were retrieved.

        Derived rather than stored, matching ``AggregatorSearch.readable`` and
        ``DelegatedAdmins.readable`` in this module: a flag beside the reason is one more thing a
        construction site can set inconsistently, and every reader wants them to agree.

        Returns:
            True when a source reporting a problem is evidence rather than ignorance. A successful
            call that reported no sources at all is still read.
        """
        return not self.error

    def require(self) -> None:
        """Assert the statuses may be read, raising the SKIP CONFIG-09 owes when they may not.

        Raises:
            Unassessable: When the statuses were not retrieved. Reporting "no sources are
                delivering" off a failed DescribeConfigurationAggregatorSourcesStatus call would
                be a false FAIL against an organization whose aggregation is healthy.
        """
        if not self.read:
            raise Unassessable(
                f"the Config aggregator's source statuses could not be read: {self.error}"
            )


@dataclass(frozen=True)
class DelegatedAdmins:
    """Config's delegated administrators, per service principal.

    Both principals are looked up separately, because "registered for one of the two" is a real
    and distinct posture: the account appears as a delegated admin but cannot run the
    multi-account setup APIs.
    """

    # Every principal whose lookup succeeded, mapped to the account ids registered under it.
    by_principal: Mapping[str, Tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    # Account id to display name, for evidence text.
    names: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    # Why the lookups could not be made, when any of them failed.
    error: str = ""

    @property
    def readable(self) -> bool:
        """Whether the delegated administrator list was retrieved for both principals.

        Returns:
            True only when every principal was readable. A partial read cannot distinguish "not
            registered under this principal" from "could not ask", and CONFIG-07 and -08 both
            turn on exactly that distinction.
        """
        return len(self.by_principal) == len(CONFIG_PRINCIPALS)

    def require(self) -> None:
        """Assert the list may be read, raising the SKIP the predicates owe when it may not.

        Raises:
            Unassessable: When either service principal could not be read. Reporting "no delegated
                administrator" off a failed ListDelegatedAdministrators call would be a false FAIL
                against an organization that may be correctly delegated.
        """
        if not self.readable:
            raise Unassessable(
                f"Config's delegated administrators could not be listed: "
                f"{self.error or 'not every service principal was readable'}"
            )

    @property
    def accounts(self) -> Tuple[str, ...]:
        """Every account registered under either principal.

        Returns:
            The account ids, deduplicated, in first-seen order.
        """
        found: List[str] = []
        for principal in CONFIG_PRINCIPALS:
            for account_id in self.by_principal.get(principal, ()):
                if account_id not in found:
                    found.append(account_id)
        return tuple(found)

    def principals_for(self, account_id: str) -> int:
        """How many of Config's two service principals an account is delegated for.

        Args:
            account_id: The account to count.

        Returns:
            0, 1 or 2.
        """
        return sum(
            1
            for principal in CONFIG_PRINCIPALS
            if account_id in self.by_principal.get(principal, ())
        )

    def label(self, account_id: str) -> str:
        """Render an account as "id (name)" for evidence text.

        Args:
            account_id: The account to label.

        Returns:
            The label, falling back to the bare id when no name is known.
        """
        name = self.names.get(account_id, "")
        return f"{account_id} ({name})" if name else account_id


@dataclass(frozen=True)
class ConfigEvidence:
    """Everything the Config predicates read, for one region.

    Frozen, and built once per region by ``gather_config_evidence``. The predicates are pure
    functions of this object, which is what makes them table-testable without an AWS mock.
    """

    region: str
    scope: AssessmentScope
    recorder: Lookup
    delivery_channel: Lookup
    delivery_status: Lookup
    # Organization-wide, and so gathered once and shared rather than looked up per region.
    aggregator: AggregatorSearch
    admins: DelegatedAdmins
    # The found aggregator's per-source sync status, read from the region the aggregator lives in.
    # Defaulted so a bundle built by hand, in a test, or by a caller predating CONFIG-09 -- has
    # the record every predicate expects rather than None, and its unread state skips CONFIG-09
    # instead of raising inside it.
    aggregator_sources: AggregatorSources = field(default_factory=AggregatorSources)

    def context(self, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
        """Build the remediation placeholder values for a verdict from this evidence.

        Args:
            extra: Per-check facts the predicate observed, such as the recorder or channel name.

        Returns:
            The merged placeholder map.
        """
        return merged_context(self.scope, self.region, extra)

    @property
    def recorder_name(self) -> str:
        """The configured recorder's name.

        Returns:
            The name, or "default" when the recorder exists but reported none.
        """
        return self.recorder.text("name") or _DEFAULT_RESOURCE_NAME

    @property
    def channel_name(self) -> str:
        """The configured delivery channel's name.

        Returns:
            The name, or "default" when the channel exists but reported none.
        """
        return self.delivery_channel.text("name") or _DEFAULT_RESOURCE_NAME


def _search_aggregators(scope: AssessmentScope) -> AggregatorSearch:
    """Look for an organization Config aggregator across every approved region.

    Every approved Region rather than the one this run assesses: the aggregator is one resource for
    the organization and can live in any of them, and the run that grades CONFIG-04, -05 and -09 is
    the home Region's alone, so searching only that Region would report a missing aggregator that
    lives in the next one.

    Stops describing regions as soon as one aggregator satisfies both CONFIG-04 and CONFIG-05,
    since nothing found later could change either verdict.

    Args:
        scope: The resolved assessment scope.

    Returns:
        The search result. ``readable`` is false when no region's lookup succeeded, and ``error``
        is set when any of them failed, which together make CONFIG-04, -05 and -09 skip rather
        than report a missing aggregator they may simply not have been able to see.
    """
    searched: List[str] = []
    errors: List[str] = []
    found = False
    name = ""
    region = ""
    all_regions_found = False
    all_regions_name = ""
    all_regions_region = ""

    for candidate in scope.approved_regions:
        lookup = gather(check_config_aggregator, candidate, region=candidate)
        if not lookup.ok:
            errors.append(f"{candidate}: {lookup.error}")
            continue
        searched.append(candidate)

        for aggregator in lookup.get("aggregators") or ():
            if not isinstance(aggregator, dict):
                continue
            if aggregator.get("scope") != _ORGANIZATION_SCOPE:
                continue
            # The name as AWS reported it, empty when it reported none. The placeholder belongs to
            # the display properties: substituting it here would put a label where the only
            # consumer that matters passes it back to AWS as an identifier.
            aggregator_name = str(aggregator.get("name") or "")
            if not found:
                found = True
                name = aggregator_name
                region = candidate
            if aggregator.get("all_aws_regions") and not all_regions_found:
                all_regions_found = True
                all_regions_name = aggregator_name
                all_regions_region = candidate
        if all_regions_found:
            break

    return AggregatorSearch(
        found=found,
        name=name,
        region=region,
        all_regions_found=all_regions_found,
        all_regions_name=all_regions_name,
        all_regions_region=all_regions_region,
        searched=tuple(searched),
        error="; ".join(errors),
    )


def _fetch_aggregator_sources(search: AggregatorSearch) -> AggregatorSources:
    """Read the sync status of every source feeding the aggregator the search found.

    One call, in the region the aggregator lives in rather than in each assessed region: the
    aggregator is a single resource and its sources are reported wherever it is.

    Args:
        search: The completed aggregator search. Only called when it found one, since the API
            takes the aggregator's name.

    Returns:
        The statuses. ``read`` is false when the call failed, which makes CONFIG-09 skip rather
        than report an organization's aggregation as broken because it could not be inspected.
    """
    if not search.name:
        return AggregatorSources(error=_UNNAMED_AGGREGATOR_REASON)
    lookup = gather(
        check_config_aggregator_sources_status,
        search.name,
        search.region,
        region=search.region,
        detail=search.name,
    )
    if not lookup.ok:
        return AggregatorSources(error=lookup.error)
    return AggregatorSources.of(
        failing=tuple(str(source) for source in lookup.get("failing_sources") or ()),
        source_count=int(lookup.get("source_count") or 0),
        truncated=bool(lookup.get("truncated")),
    )


def _fetch_delegated_admins(scope: AssessmentScope) -> DelegatedAdmins:
    """Look up Config's delegated administrators for both service principals.

    Args:
        scope: The resolved assessment scope. The lookups are made in the first assessed region,
            since Organizations is a global service.

    Returns:
        The delegated administrators. ``readable`` is false unless both principals were
        retrieved, because CONFIG-07 and -08 both turn on "registered for one but not both".
    """
    region = scope.regions[0]
    by_principal: Dict[str, Tuple[str, ...]] = {}
    names: Dict[str, str] = {}
    errors: List[str] = []

    for principal in CONFIG_PRINCIPALS:
        lookup = gather(
            list_delegated_administrators, principal, region, region=region, detail=principal
        )
        if not lookup.ok:
            errors.append(f"{principal}: {lookup.error}")
            continue
        accounts: List[str] = []
        for admin in lookup.get("delegated_administrators") or ():
            if not isinstance(admin, dict):
                continue
            account_id = str(admin.get("account_id") or "")
            if not account_id:
                continue
            accounts.append(account_id)
            name = str(admin.get("name") or "")
            if name:
                names[account_id] = name
        by_principal[principal] = tuple(accounts)

    return DelegatedAdmins(
        by_principal=MappingProxyType(by_principal),
        names=MappingProxyType(names),
        error="; ".join(errors),
    )


def gather_config_evidence(scope: AssessmentScope) -> Mapping[str, ConfigEvidence]:
    """Gather every Config lookup the predicates read, once per assessed region.

    The organization-wide lookups, the aggregator search with the source statuses of whatever it
    found, and the delegated administrators, are made once and shared by every region's bundle.
    Both are skipped entirely when the caller's account is not the one those checks run from: from
    anywhere else the calls return AccessDenied, the checks are already gated out, and making them
    would only spend the call. And in every run but the home Region's, because only global checks
    read them and only that run grades those (``AssessmentScope.assesses_global``).

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code.
    """
    # Both reasons are the gate's own, not a rephrasing of it: the gate names the account the
    # gated-out checks run from and the one these credentials are for, which is what makes the
    # resulting SKIP actionable. "this is not the audit account" left the reader to work out which
    # account was.
    audit_gate = scope.gate(ACCOUNT_TYPE_AUDIT) or scope.home_region_gate()
    if audit_gate:
        aggregator = AggregatorSearch(error=not_looked_up(audit_gate))
        sources = AggregatorSources(error=not_looked_up(audit_gate))
    else:
        aggregator = _search_aggregators(scope)
        # Needs the aggregator's name, so there is nothing to ask when the search found none.
        # CONFIG-09 reads the search first and fails on the absence, which is why this is not a
        # lost verdict.
        sources = (
            _fetch_aggregator_sources(aggregator)
            if aggregator.found
            else AggregatorSources(error=_NO_AGGREGATOR)
        )

    admin_gate = scope.gate(ACCOUNT_TYPE_MANAGEMENT) or scope.home_region_gate()
    if admin_gate:
        admins = DelegatedAdmins(error=not_looked_up(admin_gate))
    else:
        admins = _fetch_delegated_admins(scope)

    def _one_region(region: str) -> ConfigEvidence:
        """Read one region's Config evidence.

        Args:
            region: The region to read.

        Returns:
            That region's bundle. The aggregator and delegated-admin lookups above are shared: they
            answer for the organization, so they are read once before the fan-out.
        """
        if not scope.reads_assessed_account:
            # The management account's evidence-gated pass, which is here only for SRA-CONFIG-07
            # and -08. Its calls are signed as the caller, so a recorder read here would be the
            # caller's recorder filed under the management account.
            unread = Lookup.not_looked_up(_NOT_THIS_ACCOUNTS_CREDENTIALS)
            return ConfigEvidence(
                region=region,
                scope=scope,
                recorder=unread,
                delivery_channel=unread,
                delivery_status=unread,
                aggregator=aggregator,
                admins=admins,
                aggregator_sources=sources,
            )
        return ConfigEvidence(
            region=region,
            scope=scope,
            recorder=gather(check_config_recorder_status, region, region=region),
            delivery_channel=gather(check_config_delivery_channel, region, region=region),
            delivery_status=gather(check_config_delivery_status, region, region=region),
            aggregator=aggregator,
            admins=admins,
            aggregator_sources=sources,
        )

    return gather_regions(scope.regions, _one_region)
