# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What the CloudTrail predicates read, and the tool calls that produce it.

NOT exposed as @tool functions. Split from the predicates for the reason ``_config`` is: what one
AWS response looks like and what a check concludes from it change for different reasons.

Two decisions in here are worth knowing before reading the predicates.

**One subject trail per region, chosen the way upstream chooses it.** Most of the checks
are about *a* trail, not about every trail, and upstream scores the organization trail when there
is one and the first trail otherwise. Matching it means a verdict can be diffed against
upstream's. So the subject is selected here, once, and every predicate reads the same one.

**The subject's configuration is read in the trail's own home region.** A multi-region or
organization trail appears in every region as a shadow copy sharing one ARN, and
``describe_trails(trailNameList=["name"])`` only resolves a bare name against a trail homed in the
region the call is made in. Reading the subject in its home region is what keeps the assessment
from concluding "trail not found" in every region but one, and the answer is identical wherever it
is read from because it is one trail. The lookups are cached per (name, home region) so twenty
assessed regions covered by one organization trail cost one pair of calls rather than twenty.
"""

import logging
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Mapping, Optional, Tuple, TypeVar

from sra_agent_core.assess._delegation import (
    DelegatedAdminList,
    fetch_delegated_admins,
    not_looked_up,
)
from sra_agent_core.assess._evidence import Lookup, gather
from sra_agent_core.assess._regions import gather_regions
from sra_agent_core.assess._scope import (
    ACCOUNT_TYPE_MANAGEMENT,
    AssessmentScope,
    merged_context,
)
from sra_agent_core.helpers.constants import CLOUDTRAIL_PRINCIPAL
from sra_agent_core.tools.cloudtrail import (
    check_cloudtrail_logging_status,
    get_cloudtrail_event_selectors,
    get_cloudtrail_status,
    get_cloudtrail_trail_configuration,
)

logger = logging.getLogger(__name__)

# How recent a delivery has to be for CloudTrail to count as still delivering. Upstream applies this
# window to the S3, CloudWatch Logs and digest delivery timestamps, and it is what
# SRA-CLOUDTRAIL-08, -09 and -10 mean by "publishing".
DELIVERY_FRESHNESS = timedelta(hours=24)

# Why there is no subject lookup at all, as opposed to a lookup that failed. Read only through
# ``require``, and only by a predicate that already established a subject exists, so it appears in
# no verdict, but a failed Lookup needs a reason, and "there was no trail to ask about" is the
# honest one.
_NO_SUBJECT = "no trail was found in this region, so no trail configuration was read"

_T = TypeVar("_T")


def within_freshness_window(timestamp: Any, now: Optional[datetime] = None) -> bool:
    """Whether a delivery timestamp is inside the 24-hour freshness window.

    The window SRA-CLOUDTRAIL-08, -09 and -10 apply. It accepts a string because that is what
    actually arrives: ``helpers.fmt_ts`` renders every boto3 datetime with ``isoformat()`` before
    it reaches a predicate.

    Args:
        timestamp: An ISO 8601 string, a datetime, or None when the delivery never happened.
        now: The moment to measure from. Injected for the tests; defaults to now, in UTC.

    Returns:
        True when the delivery happened inside the window. False for an absent timestamp and for
        one that cannot be parsed: neither is evidence that CloudTrail delivered recently.
    """
    if not timestamp:
        return False
    if isinstance(timestamp, str):
        try:
            timestamp = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError:
            logger.info("Cannot parse the delivery time %r; treating it as no delivery", timestamp)
            return False
    if not isinstance(timestamp, datetime):
        return False
    if timestamp.tzinfo is None:
        # CloudTrail returns aware datetimes; a naive one can only come from a hand-built
        # response, and UTC is the assumption the rest of the package makes.
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    return (now or datetime.now(timezone.utc)) - timestamp < DELIVERY_FRESHNESS


@dataclass(frozen=True)
class CloudTrailEvidence:
    """Everything the CloudTrail predicates read, for one region.

    Frozen, and built once per region by ``gather_cloudtrail_evidence``. The predicates are pure
    functions of this object, which is what makes them table-testable without an AWS mock.
    """

    region: str
    scope: AssessmentScope
    # describe_trails for this region, shadow trails included, so a trail homed elsewhere that
    # covers this region is seen here.
    status: Lookup
    # The subject trail's name, or "" when this region has no trail at all. Selected the way
    # upstream selects it: the first organization trail, else the first trail.
    trail_name: str
    # Whether the subject is an organization trail. False when the only trails are per-account
    # ones, which SRA-CLOUDTRAIL-01 reports and the other checks then judge anyway, matching
    # upstream's fallback.
    subject_is_organization_trail: bool
    # The subject's home region, which is where its configuration was read and the region every
    # ``update-trail`` remediation has to name.
    trail_home_region: str
    # The subject's configuration and logging status. Unreadable when there is no subject; a
    # predicate must establish ``trail_name`` before requiring either.
    config: Lookup
    logging_status: Lookup
    # Organization-wide, and so gathered once and shared rather than looked up per region.
    admins: DelegatedAdminList
    # The subject's event selectors, for SRA-CLOUDTRAIL-14. Unreadable when there is no subject.
    selectors: Lookup = field(default_factory=lambda: Lookup.failed(_NO_SUBJECT))

    def context(self, extra: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
        """Build the remediation placeholder values for a verdict from this evidence.

        The subject's own home region wins over the run's: every CloudTrail remediation that
        carries ``{home_region}`` uses it as ``update-trail --region``, and that has to be the
        region the trail is homed in rather than the first region the customer approved.

        Args:
            extra: Per-check facts the predicate observed.

        Returns:
            The merged placeholder map.
        """
        values: Dict[str, Any] = {}
        if self.trail_name:
            values["trail_name"] = self.trail_name
        if self.trail_home_region:
            values["home_region"] = self.trail_home_region
        values.update(extra or {})
        return merged_context(self.scope, self.region, values)

    @property
    def trail_count(self) -> int:
        """How many distinct trails cover this region.

        Returns:
            The count, or 0 when the lookup failed.
        """
        value = self.status.get("trail_count") or 0
        return value if isinstance(value, int) else 0

    @property
    def organization_trail_count(self) -> int:
        """How many of this region's trails are organization trails.

        Returns:
            The count, or 0 when the lookup failed.
        """
        value = self.status.get("organization_trail_count") or 0
        return value if isinstance(value, int) else 0

    @property
    def trail_label(self) -> str:
        """The subject trail, described as a predicate's evidence text should describe it.

        Returns:
            The trail name qualified by whether it is an organization trail.
        """
        kind = "Organization trail" if self.subject_is_organization_trail else "Trail"
        return f"{kind} '{self.trail_name}'"


def _select_subject(status: Lookup) -> Tuple[str, bool, str]:
    """Choose the trail the region's checks are about.

    Args:
        status: This region's ``get_cloudtrail_status`` lookup.

    Returns:
        A ``(trail_name, is_organization_trail, home_region)`` triple, all empty/False when the
        region has no trail or the lookup failed. The organization trail wins over a per-account
        one, which is upstream's rule.
    """
    if not status.ok:
        return "", False, ""

    trails = [t for t in (status.get("trails") or ()) if isinstance(t, dict)]
    subject = next((t for t in trails if t.get("is_organization_trail")), None)
    if subject is None:
        subject = trails[0] if trails else None
    if subject is None:
        return "", False, ""

    name = str(subject.get("name") or "")
    if not name:
        # A trail AWS reported without a name cannot be looked up by name, so there is nothing to
        # read its configuration from. Treated as no subject rather than as a nameless one.
        logger.warning("describe_trails returned a trail with no name; ignoring it as a subject")
        return "", False, ""
    return name, bool(subject.get("is_organization_trail")), str(subject.get("home_region") or "")


class _SubjectCache:
    """One pass's trail lookups, shared by the regions reading them at the same time.

    The saving this exists for is specific to an organization trail: every assessed region sees the
    same trail with the same home region, so without a cache the run would read one trail's
    configuration and logging status once per region for an answer that cannot differ between them.
    """

    def __init__(self) -> None:
        """Start empty."""
        self._facts: Dict[Tuple[str, str], Tuple[Lookup, Lookup]] = {}
        # Guards the two maps below and nothing else. Deliberately not held while a trail is being
        # read: one lock across the AWS calls would dedupe the organization-trail case correctly and
        # serialize the opposite one, so a customer with a separate local trail in each of twenty
        # regions, the customer with the most to read, would get no region concurrency at all.
        self._lock = threading.Lock()
        # One lock per trail, so callers wanting the same trail queue behind the one reading it
        # while callers wanting different trails do not. Both properties at once, then: the same
        # trail is read once, and different trails are read at the same time.
        self._reading: Dict[Tuple[str, str], threading.Lock] = {}
        # The trail's event selectors, cached the same way under their own keys.
        self._selectors: Dict[Tuple[str, str], Lookup] = {}
        self._reading_selectors: Dict[Tuple[str, str], threading.Lock] = {}

    def selectors(self, trail_name: str, home_region: str, fallback_region: str) -> Lookup:
        """Read one trail's event selectors, once per trail.

        Args:
            trail_name: The subject trail's name.
            home_region: The region the trail is homed in, when AWS reported one.
            fallback_region: The region being assessed, used when the home region is unknown.

        Returns:
            The lookup.
        """
        region = home_region or fallback_region
        return self._once(
            self._selectors,
            self._reading_selectors,
            (trail_name, region),
            lambda: gather(get_cloudtrail_event_selectors, trail_name, region, region=region),
        )

    def _once(
        self,
        cache: Dict[Tuple[str, str], _T],
        locks: Dict[Tuple[str, str], threading.Lock],
        key: Tuple[str, str],
        read: Callable[[], _T],
    ) -> _T:
        """Read something about a trail once per key.

        Args:
            cache: Where the answers are kept.
            locks: The per-key locks for that cache.
            key: The ``(trail_name, region)`` being read.
            read: Makes the read.

        Returns:
            The cached or freshly read answer.
        """
        with self._lock:
            cached = cache.get(key)
            if cached is not None:
                return cached
            reading = locks.setdefault(key, threading.Lock())
        # Blocks only the callers asking for this key. The second one through finds the answer the
        # first one recorded: an organization trail is visible in every assessed region with the
        # same home region, so without this it would be read once per region.
        with reading:
            with self._lock:
                cached = cache.get(key)
            if cached is not None:
                return cached
            value = read()
            with self._lock:
                cache[key] = value
            return value

    def facts(
        self, trail_name: str, home_region: str, fallback_region: str
    ) -> Tuple[Lookup, Lookup]:
        """Read one trail's configuration and logging status, once per trail.

        Args:
            trail_name: The subject trail's name.
            home_region: The region the trail is homed in, when AWS reported one.
            fallback_region: The region being assessed, used when the home region is unknown.

        Returns:
            A ``(config, logging_status)`` pair.
        """
        region = home_region or fallback_region
        return self._once(
            self._facts,
            self._reading,
            (trail_name, region),
            lambda: (
                gather(get_cloudtrail_trail_configuration, trail_name, region, region=region),
                gather(check_cloudtrail_logging_status, trail_name, region, region=region),
            ),
        )


def gather_cloudtrail_evidence(scope: AssessmentScope) -> Mapping[str, CloudTrailEvidence]:
    """Gather every CloudTrail lookup the predicates read, once per assessed region.

    Args:
        scope: The resolved assessment scope.

    Returns:
        One evidence bundle per assessed region, keyed by region code.
    """
    gate = scope.gate(ACCOUNT_TYPE_MANAGEMENT)
    if gate:
        admins = not_looked_up(CLOUDTRAIL_PRINCIPAL, gate)
    else:
        admins = fetch_delegated_admins(CLOUDTRAIL_PRINCIPAL, scope.regions[0])

    subjects = _SubjectCache()

    def _one_region(region: str) -> CloudTrailEvidence:
        """Read one region's CloudTrail evidence.

        Args:
            region: The region to read.

        Returns:
            That region's bundle. Which trail is the subject is decided per region; the trail's own
            facts are shared through ``_SubjectCache``, because an organization trail is the same
            trail wherever it is read from.
        """
        status = gather(get_cloudtrail_status, region, region=region)
        trail_name, is_org, home_region = _select_subject(status)
        if trail_name:
            config, logging_status = subjects.facts(trail_name, home_region, region)
            selectors = subjects.selectors(trail_name, home_region, region)
        else:
            config = Lookup.failed(_NO_SUBJECT)
            logging_status = Lookup.failed(_NO_SUBJECT)
            selectors = Lookup.failed(_NO_SUBJECT)
        return CloudTrailEvidence(
            region=region,
            scope=scope,
            status=status,
            trail_name=trail_name,
            subject_is_organization_trail=is_org,
            trail_home_region=home_region,
            config=config,
            logging_status=logging_status,
            admins=admins,
            selectors=selectors,
        )

    return gather_regions(scope.regions, _one_region)
