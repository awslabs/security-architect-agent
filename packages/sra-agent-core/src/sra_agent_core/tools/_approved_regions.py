# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What AWS says an organization's approved regions probably are, and how a stored list has drifted.

NOT exposed as @tool functions. Two sources, read concurrently under the proposal deadline:

* **A. AWS Control Tower's governed regions.** ``ListLandingZones`` then ``GetLandingZone``, reading
  ``governedRegions`` from the landing zone manifest. These are the regions the customer approved
  for governance, which is what the field records, so A is the proposal whenever it answers.
* **B. Billing by region.** One ``ce:GetCostAndUsage`` call over the last three full months,
  grouped by ``REGION``, excluding security and audit services and counting usage records at
  amortized cost. These are the regions in use. B is the proposal only when A does not answer;
  when A does, B's regions outside A are reported separately as ``also_in_use`` and are not
  proposed.

Where each source answers:

* ``ListLandingZones`` is called in the run region, then ``GetLandingZone`` in the home region its
  ARN names (``arn:aws:controltower:<home>:...``), which supplies the manifest's
  ``governedRegions``. The Control Tower user guide's "Identify your landing zone"
  (https://docs.aws.amazon.com/controltower/latest/userguide/lz-api-list.html) says
  ListLandingZones lists the landing zone from any commercial region, except one whose home is an
  opt-in region, which is listed only when called in that region. From any other run region such a
  landing zone reads as absent: the proposal comes from billing, and ``no_longer_governed`` is
  never reported. When no landing zone is listed, either read fails, or the manifest or its
  ``governedRegions`` is not of the documented shape, the proposal falls back to B.
* Both sources describe the organization only from its management account. Control Tower runs there,
  and only the payer account sees the organization's spend: a member account's Cost Explorer covers
  its own spend, and proposing that as the organization's regions would be wrong. So neither
  source is called unless the caller is the management account, and from the audit account
  (setups B and C) nothing is proposed and the interview asks as before.

Nothing here writes. A proposal reaches context.json only through the confirmed save, and regions
need no provenance stamp: no check compares a service's regions against ``approved_regions``.

Billing results are cached per account and three-month window for the life of the process. The
window covers full months only, so the answer cannot change until the month rolls over, and Cost
Explorer bills per request. Control Tower is free and is what drift detection depends on, so it is
read every time.
"""

import datetime
import functools
import itertools
import logging
import threading
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from sra_agent_core.helpers import is_region_code, success_data
from sra_agent_core.helpers.constants import SERVICE_CONTROLTOWER, SERVICE_COST_EXPLORER
from sra_agent_core.helpers.contracts import ErrorType, error_type_of
from sra_agent_core.helpers.credentials import ambient_credential_key
from sra_agent_core.helpers.safe_call import ACCESS_DENIED_CODES, safe_call
from sra_agent_core.tools._context_io import MAX_APPROVED_REGIONS, normalise_regions
from sra_agent_core.tools._deadline import within_deadline
from sra_agent_core.tools.findings._identity import caller_account_id
from sra_agent_core.tools.organizations import describe_organization

logger = logging.getLogger(__name__)

# Cost Explorer's SERVICE dimension values for the security and audit services. Excluded because
# they bill in every region they run in, and the SRA runs GuardDuty, Config and Security Hub in all
# of them, so without the filter every enabled region looks in use. A misspelt value excludes
# nothing.
SECURITY_SERVICES: Tuple[str, ...] = (
    "Amazon GuardDuty",
    "AWS Security Hub",
    "AWS Config",
    "AWS CloudTrail",
    "Amazon Inspector",
    "Amazon Macie",
    "Amazon Detective",
    "Amazon Security Lake",
    "AWS Firewall Manager",
)

# How many full months of billing count as "in use".
_BILLING_MONTHS = 3

# The metric whose amount above zero means "in use", summed over usage records only. Amortized, so
# usage covered by a Reserved Instance or Savings Plan counts at its effective rate; unblended, it
# costs zero. Credits, refunds, tax and Savings Plan negation are not usage records, so they cannot
# bring a region in use to zero or below.
_BILLING_METRIC = "AmortizedCost"
# Cost Explorer's RECORD_TYPE values for usage itself: on demand, Reserved Instance-covered and
# Savings Plan-covered, as the billing line item types are documented. A misspelt one matches no
# record, so every region would read as not in use.
USAGE_RECORD_TYPES: Tuple[str, ...] = ("Usage", "DiscountedUsage", "SavingsPlanCoveredUsage")

# Bound on Cost Explorer pages. Three months of one group per region is a single page in practice.
_MAX_BILLING_PAGES = 5

# Billed regions by (account, window start, window end).
_billing_cache: Dict[Tuple[str, str, str], Tuple[str, ...]] = {}
# Whether each caller account is the management account, for the life of the process. Guarded by
# the same lock as the billing cache.
_management_cache: Dict[str, bool] = {}
# The error code AWS returns when the caller's account is in no organization.
_NOT_IN_USE = "AWSOrganizationsNotInUseException"
# How read_landing_zone_manifest's read went: read (a manifest, or no landing zone listed), refused
# for a missing grant, or failed otherwise.
LANDING_ZONE_READ = "read"
LANDING_ZONE_REFUSED = "refused"
LANDING_ZONE_UNREADABLE = "unreadable"
_billing_cache_lock = threading.Lock()

# How long a caller read that ends in an unexpected error, which is how safe_call reports a
# connection failure, stops the derivation for the same region and credentials.
_UNREACHABLE_SECONDS = 60.0
# (region, ambient credential key) -> monotonic time until which the derivation is not attempted.
# Expired entries are swept on each insert, so what is resident is the last window's failures.
_unreachable_until: Dict[Tuple[str, str], float] = {}
# The (region, ambient credential key) pairs whose caller read is still running, which can outlast
# a load's deadline. Keyed like _unreachable_until, so a read hanging under one set of credentials
# does not stop a load under another.
_reading_caller: Set[Tuple[str, str]] = set()
_caller_read_lock = threading.Lock()

SOURCE_CONTROL_TOWER = (
    "the regions your AWS Control Tower landing zone governs (home region {home})"
)
SOURCE_BILLING = (
    f"the regions with AWS spend in the last {_BILLING_MONTHS} full months, not counting "
    f"security and audit services"
)

# Why no regions are proposed, in RegionsProposal.reason and the interview entry's
# "proposal_unavailable".
NO_CALLER_REASON = (
    "The agent's own account could not be read (sts:GetCallerIdentity), so Control Tower and "
    "billing were not read."
)
CALLER_IN_PROGRESS_REASON = (
    "An earlier read of the agent's own account (sts:GetCallerIdentity) has not answered yet, "
    "so Control Tower and billing were not read."
)
NOT_MANAGEMENT_REASON = (
    "Control Tower and billing describe the organization only from its management account, and "
    "the agent is not running in it, or the organization could not be read "
    "(organizations:DescribeOrganization)."
)
NOTHING_FOUND_REASON = (
    "Control Tower reported no landing zone and billing no regions with spend, or both reads "
    "failed or did not answer in time."
)

# How the interview applies a drift report. Carried in the report itself, because drift is reported
# when the interview is complete, and the interview guidance is not returned then. Names no tool.
REGION_DRIFT_GUIDANCE = (
    "The approved regions on record differ from what AWS reports. Put each entry to the customer "
    "separately, naming its source. Then save once, with customer_confirmed set to true, to "
    "interview_answers.approved_regions: if they confirmed exactly one entry, its 'save_as' list; "
    "if they confirmed more than one, the 'save_as_options' list named by the confirmed entries "
    "joined with '+', in the order the entries appear. The save replaces the list, so never save "
    "only the changed regions. If they confirm none, save the 'stored' list unchanged, which "
    "records that they reviewed this difference so it is not raised again."
)

# The context.json key recording what AWS reported when the customer last answered the approved
# regions. Written by save_sra_context, never by the caller, and not returned by load_sra_context:
# drift is reported only for what AWS's answer has changed since then, so a region the customer
# left out once is not put to them again on every load.
REGION_REVIEW_KEY = "region_review"

# The drift entries, in the order they are reported and their names are joined in.
_DRIFT_ENTRIES = ("proposed_additions", "no_longer_governed", "also_in_use")


@dataclass(frozen=True)
class RegionsProposal:
    """A candidate list of approved regions, and where it came from.

    Empty by default: every failure mode, no landing zone, no spend, an unreadable source, the
    deadline passing, gives no ``regions``, and the interview asks as it did before.
    """

    # The proposal, sorted.
    regions: Tuple[str, ...] = ()
    # Where it came from, phrased for the customer being asked to confirm it.
    source: str = ""
    # True when the proposal is Control Tower's governed set, the only source that can say a stored
    # region is no longer approved.
    governed: bool = False
    # Billing regions outside the governed set, when Control Tower answered. Not proposed: put to
    # the customer separately, as regions with spend that are not governed.
    also_in_use: Tuple[str, ...] = ()
    # Set when the proposal holds more regions than an assessment covers.
    over_cap: str = ""
    # Why nothing is proposed, for the interview to report; empty when regions are proposed. Not
    # compared: two empty proposals are the same proposal whatever left each empty.
    reason: str = field(default="", compare=False)


def _regions(values: Iterable[Any]) -> Tuple[str, ...]:
    """Keep the valid region codes, normalised as the assessment reads them, and sorted.

    Args:
        values: Candidate region codes.

    Returns:
        The region codes. Keys such as ``global`` and ``NoRegion`` are dropped.
    """
    return tuple(sorted(normalise_regions(values)[0]))


def _home_region(landing_zone_arn: str) -> str:
    """Read the home region out of a landing zone ARN.

    Args:
        landing_zone_arn: ``arn:<partition>:controltower:<home>:<account>:landingzone/<id>``.

    Returns:
        The home region, or "" when the ARN does not have that shape.
    """
    parts = landing_zone_arn.split(":")
    if len(parts) < 6 or parts[2] != SERVICE_CONTROLTOWER:
        return ""
    return parts[3] if is_region_code(parts[3]) else ""


def _failed_read(result: Mapping[str, Any]) -> str:
    """Classify a failed Control Tower call.

    Args:
        result: The error response safe_call returned.

    Returns:
        ``LANDING_ZONE_REFUSED`` when AWS refused the call for a missing grant, and
        ``LANDING_ZONE_UNREADABLE`` for any other failure.
    """
    # By the AWS code, not the error type, which also counts expired credentials as a refusal.
    if result.get("code") in ACCESS_DENIED_CODES:
        return LANDING_ZONE_REFUSED
    return LANDING_ZONE_UNREADABLE


def read_landing_zone_manifest(
    region: str,
) -> Tuple[str, Optional[Tuple[str, Mapping[str, Any]]]]:
    """Read the organization's Control Tower landing zone manifest, saying how the read went.

    Args:
        region: The region to call ``ListLandingZones`` in.

    Returns:
        ``(state, found)``. ``found`` is ``(home_region, manifest)``, or None. ``state`` is
        ``LANDING_ZONE_READ`` when the manifest was read, or when ``ListLandingZones`` answered
        with no landing zone; ``LANDING_ZONE_REFUSED`` when either call was refused for a missing
        grant; and ``LANDING_ZONE_UNREADABLE`` when either call failed otherwise, or a landing zone
        was listed whose ARN or manifest is not of the documented shape.
    """
    listed = safe_call(
        SERVICE_CONTROLTOWER,
        region,
        "list_landing_zones",
        lambda client: client.list_landing_zones(),
    )
    listed_data = success_data(listed)
    if listed_data is None:
        return _failed_read(listed), None
    zones = listed_data.get("landingZones") or []
    if not zones:
        return LANDING_ZONE_READ, None
    arn = str(zones[0].get("arn", "") if isinstance(zones[0], dict) else "")
    home = _home_region(arn)
    if not home:
        return LANDING_ZONE_UNREADABLE, None
    described = safe_call(
        SERVICE_CONTROLTOWER,
        home,
        "get_landing_zone",
        lambda client: client.get_landing_zone(landingZoneIdentifier=arn),
    )
    described_data = success_data(described)
    if described_data is None:
        return _failed_read(described), None
    landing_zone = described_data.get("landingZone") or {}
    manifest = landing_zone.get("manifest") if isinstance(landing_zone, dict) else None
    if not isinstance(manifest, Mapping):
        return LANDING_ZONE_UNREADABLE, None
    return LANDING_ZONE_READ, (home, manifest)


def landing_zone_manifest(region: str) -> Optional[Tuple[str, Mapping[str, Any]]]:
    """Read the organization's Control Tower landing zone manifest.

    A failed read returns None, as no landing zone does.

    Args:
        region: The region to call ``ListLandingZones`` in.

    Returns:
        ``(home_region, manifest)``, or None when there is no landing zone, either read failed, or
        the manifest is not a mapping. No landing zone is not an error.
    """
    return read_landing_zone_manifest(region)[1]


def governed_regions(region: str) -> Optional[Tuple[str, Tuple[str, ...]]]:
    """Read the regions the organization's Control Tower landing zone governs.

    Args:
        region: The region to call ``ListLandingZones`` in.

    Returns:
        ``(home_region, regions)``, or None when there is no landing zone, either read failed, or
        the manifest or its ``governedRegions`` is not of the documented shape. No landing zone is
        not an error. ``regions`` always includes the home region, which a landing zone governs
        whether or not the manifest lists it; ``governedRegions`` is optional in every published
        manifest schema, so a manifest without it governs the home region alone.
    """
    found = landing_zone_manifest(region)
    if found is None:
        return None
    home, manifest = found
    raw = manifest.get("governedRegions", [])
    if not isinstance(raw, list):
        return None
    return home, _regions([home, *raw])


def billing_window(today: datetime.date) -> Tuple[str, str]:
    """Give the last full months as a Cost Explorer time period.

    Args:
        today: The current date.

    Returns:
        ``(start, end)`` as ISO dates: the first day of the month ``_BILLING_MONTHS`` months back,
        and the first day of the current month, which Cost Explorer treats as exclusive.
    """
    end = today.replace(day=1)
    months = end.year * 12 + (end.month - 1) - _BILLING_MONTHS
    start = datetime.date(months // 12, months % 12 + 1, 1)
    return start.isoformat(), end.isoformat()


def _management_account_status(caller: str, region: str) -> Optional[bool]:
    """Whether an account is the organization's management account, or None when unknown.

    Args:
        caller: The agent's own account id.
        region: The region to make the read in.

    Returns:
        True when the organization names ``caller`` as its management account, and False when it
        names another account or AWS reports no organization. None when the read failed for any
        other reason. Only an answer read from the organization is cached; the rest are read again
        on the next load.
    """
    with _billing_cache_lock:
        known = _management_cache.get(caller)
    if known is not None:
        return known
    result = describe_organization(region=region)
    data = success_data(result)
    if data is None:
        return False if result.get("code") == _NOT_IN_USE else None
    is_management = str(data.get("master_account_id") or "") == caller
    with _billing_cache_lock:
        _management_cache[caller] = is_management
    return is_management


def _is_management_account(caller: str, region: str) -> bool:
    """Whether an account is the organization's management account, cached per account.

    Args:
        caller: The agent's own account id.
        region: The region to make the read in.

    Returns:
        True only when the organization names ``caller`` as its management account. A failed read
        is False and is not cached, so it is tried again on the next load.
    """
    return _management_account_status(caller, region) is True


def runs_in_management_account(region: str) -> Optional[bool]:
    """Whether the agent's own credentials are the organization's management account, if known.

    Takes no caller-read gate, so it can run while ``propose_approved_regions`` holds one.

    Args:
        region: The region to make the reads in.

    Returns:
        True when the organization names the caller as its management account. False when it
        names another account, or AWS reports no organization. None when the caller read failed or
        returned no id, or ``DescribeOrganization`` failed for another reason. Answers read from
        the organization are cached for the process; the rest are read again on the next load.
    """
    caller, error = caller_account_id(region)
    if error is not None or not caller:
        return None
    return _management_account_status(caller, region)


def billed_regions(region: str, today: Optional[datetime.date] = None) -> Optional[Tuple[str, ...]]:
    """Read the regions with spend outside the security and audit services.

    Args:
        region: The region to make the reads in. Cost Explorer itself resolves to us-east-1.
        today: The current date, for tests; defaults to today in UTC.

    Returns:
        The regions whose filtered spend over the window is above zero, or None when the caller is
        not the management account or the read failed.
    """
    caller, error = caller_account_id(region)
    if error is not None or not caller:
        return None
    start, end = billing_window(today or datetime.datetime.now(datetime.timezone.utc).date())
    key = (caller, start, end)
    # Before the organization read: an entry exists only for an account found to be the management
    # account, so a hit needs no second look.
    with _billing_cache_lock:
        cached = _billing_cache.get(key)
    if cached is not None:
        return cached
    if not _is_management_account(caller, region):
        return None

    def _read(client: Any) -> List[Mapping[str, Any]]:
        """Read every page of the grouped costs.

        Args:
            client: The Cost Explorer client.

        Returns:
            The ``ResultsByTime`` entries of every page.
        """
        request: Dict[str, Any] = {
            "TimePeriod": {"Start": start, "End": end},
            "Granularity": "MONTHLY",
            "Metrics": [_BILLING_METRIC],
            "GroupBy": [{"Type": "DIMENSION", "Key": "REGION"}],
            "Filter": {
                "And": [
                    {"Not": {"Dimensions": {"Key": "SERVICE", "Values": list(SECURITY_SERVICES)}}},
                    {"Dimensions": {"Key": "RECORD_TYPE", "Values": list(USAGE_RECORD_TYPES)}},
                ]
            },
        }
        results: List[Mapping[str, Any]] = []
        for _ in range(_MAX_BILLING_PAGES):
            page = client.get_cost_and_usage(**request)
            results.extend(page.get("ResultsByTime") or [])
            token = page.get("NextPageToken")
            if not token:
                break
            request["NextPageToken"] = token
        return results

    response = safe_call(SERVICE_COST_EXPLORER, region, "get_cost_and_usage", _read)
    if response.get("status") != "success":
        return None
    raw = response.get("data")
    regions = _regions(_with_spend(raw if isinstance(raw, list) else []))
    with _billing_cache_lock:
        _billing_cache[key] = regions
    return regions


def _with_spend(results: Sequence[Mapping[str, Any]]) -> List[str]:
    """Total each region key's amount across the months and keep the ones above zero.

    Args:
        results: Cost Explorer ``ResultsByTime`` entries.

    Returns:
        The region keys with a total above zero, unvalidated.
    """
    totals: Dict[str, float] = {}
    for result in results:
        for group in (result.get("Groups") or []) if isinstance(result, Mapping) else ():
            keys = group.get("Keys") or []
            amount = (group.get("Metrics") or {}).get(_BILLING_METRIC, {}).get("Amount", "0")
            try:
                value = float(amount)
            except (TypeError, ValueError):
                continue
            if keys:
                totals[str(keys[0])] = totals.get(str(keys[0]), 0.0) + value
    return [key for key, total in totals.items() if total > 0]


# The last regions report a load showed in each project, kept so the save that answers it can
# record the review. In process only, like the audit-account proposal record, and keyed by the
# resolved working directory because one server process can serve several projects. Only a reset
# clears a project's entry (forget_report).
_reported: Dict[str, "RegionsProposal"] = {}
_reported_lock = threading.Lock()


def remember_reported(working_directory: str, proposal: Optional["RegionsProposal"]) -> None:
    """Record what a load showed the customer about the regions, for the save that answers it.

    A load that showed no region leaves the record as it was: the customer last saw the earlier
    report, so that is what a save answers. A reset forgets it (``forget_report``), so a report
    shown before one never answers a save after it. The
    derivation never calls this, so a result that arrives after the load's deadline is never
    recorded.

    Args:
        working_directory: The project the load was for, resolved.
        proposal: What the load returned, or None when it returned nothing for the regions.
    """
    if proposal is None or not proposal.regions:
        return
    with _reported_lock:
        _reported[working_directory] = proposal


def reported_for(working_directory: str) -> Optional["RegionsProposal"]:
    """Read what the sources last reported to a load in a project.

    Args:
        working_directory: The project, resolved.

    Returns:
        The proposal, or None when no load in this process derived one for the project.
    """
    with _reported_lock:
        return _reported.get(working_directory)


def forget_report(working_directory: str) -> None:
    """Forget the report recorded for one project, for ``reset_sra_state``. Every other project's
    report is kept; ``forget_all_reports`` is the one that clears them all.

    Args:
        working_directory: The project, resolved.
    """
    with _reported_lock:
        _reported.pop(working_directory, None)


def forget_all_reports() -> None:
    """Forget the report recorded for every project, for tests. A tool resetting one project calls
    ``forget_report`` instead."""
    with _reported_lock:
        _reported.clear()


def review_record(
    proposal: "RegionsProposal", reviewed_at: str, previous: Any = None
) -> Dict[str, Any]:
    """Build the ``region_review`` entry for a save that answers a report.

    A report from billing alone does not replace a review Control Tower answered: it says nothing
    about which regions are governed. The governed review is kept, with the billed regions outside
    its governed set added to ``also_in_use``.

    Args:
        proposal: What the sources reported.
        reviewed_at: When the answer was saved, ISO 8601.
        previous: The ``region_review`` on record, of any shape.

    Returns:
        A JSON-safe record of the reviewed regions, whether Control Tower answered, and the
        regions with spend outside the governed set.
    """
    reviewed = _reviewed(previous)
    if not proposal.governed and reviewed is not None and reviewed[1]:
        governed, in_use = reviewed[0], reviewed[2]
        billed = [region for region in proposal.regions if region not in governed]
        return {
            "regions": list(governed),
            "governed": True,
            "also_in_use": sorted(set(in_use) | set(billed)),
            "reviewed_at": reviewed_at,
        }
    return {
        "regions": list(proposal.regions),
        "governed": proposal.governed,
        "also_in_use": list(proposal.also_in_use),
        "reviewed_at": reviewed_at,
    }


def _reviewed(record: Any) -> Optional[Tuple[Tuple[str, ...], bool, Tuple[str, ...]]]:
    """Read a ``region_review`` entry from context.json.

    Args:
        record: The stored entry, of any shape.

    Returns:
        ``(regions, governed, also_in_use)``, or None when there is no entry or it is not of the
        shape ``review_record`` writes, in which case drift is reported in full.
    """
    if not isinstance(record, Mapping):
        return None
    regions, governed, in_use = (
        record.get("regions"),
        record.get("governed"),
        record.get("also_in_use", []),
    )
    if not isinstance(regions, list) or not isinstance(governed, bool):
        return None
    if not isinstance(in_use, list):
        return None
    return _regions(regions), governed, _regions(in_use)


def forget_billing_cache() -> None:
    """Forget every cached billing result, management-account check and failed caller read, for
    tests."""
    with _billing_cache_lock:
        _billing_cache.clear()
        _management_cache.clear()
    with _caller_read_lock:
        _unreachable_until.clear()
        _reading_caller.clear()


def _over_cap(regions: Sequence[str]) -> str:
    """Say when a region list is longer than an assessment covers.

    Args:
        regions: The regions.

    Returns:
        The note, or "" within the cap.
    """
    if len(regions) <= MAX_APPROVED_REGIONS:
        return ""
    return (
        f"{len(regions)} regions, and an assessment covers at most {MAX_APPROVED_REGIONS}: ask the "
        f"customer which {MAX_APPROVED_REGIONS} to assess"
    )


def combine(
    governed: Optional[Tuple[str, Tuple[str, ...]]], billed: Optional[Tuple[str, ...]]
) -> RegionsProposal:
    """Decide the proposal from the two sources' readings.

    Args:
        governed: Control Tower's ``(home_region, regions)``, or None.
        billed: The billed regions, or None.

    Returns:
        Control Tower's governed regions when it answered, with billed regions outside them in
        ``also_in_use``; otherwise the billed regions; otherwise an empty proposal.
    """
    if governed:
        home, regions = governed
        outside = tuple(region for region in (billed or ()) if region not in regions)
        return RegionsProposal(
            regions=regions,
            source=SOURCE_CONTROL_TOWER.format(home=home),
            governed=True,
            also_in_use=outside,
            over_cap=_over_cap(regions),
        )
    if billed:
        return RegionsProposal(regions=billed, source=SOURCE_BILLING, over_cap=_over_cap(billed))
    return RegionsProposal()


def propose_approved_regions(region: str) -> RegionsProposal:
    """Propose the approved regions from Control Tower, with billing as the fallback.

    Args:
        region: The region to make the reads in.

    Returns:
        The proposal. A source that fails, is unreadable or misses the deadline contributes nothing.
        Outside the management account, or when that cannot be established, nothing is proposed
        and neither source is called: the operator role there is not granted their actions, so
        each call would only be refused. Nothing is proposed either, without calling AWS, while an
        earlier caller read in the region with the same credentials is still running or for
        ``_UNREACHABLE_SECONDS`` after one with the same credentials failed to reach AWS, so a load
        with no route to AWS does not wait the deadline every time.
    """
    window = (region, ambient_credential_key()[0])
    with _caller_read_lock:
        if window in _reading_caller:
            return RegionsProposal(reason=CALLER_IN_PROGRESS_REASON)
        if time.monotonic() < _unreachable_until.get(window, 0.0):
            return RegionsProposal(reason=NO_CALLER_REASON)
        _reading_caller.add(window)
    try:
        caller, error = caller_account_id(region)
    finally:
        with _caller_read_lock:
            _reading_caller.discard(window)
    if error_type_of(error) == ErrorType.UNEXPECTED.value:
        now = time.monotonic()
        with _caller_read_lock:
            for stale in [key for key, until in _unreachable_until.items() if until <= now]:
                del _unreachable_until[stale]
            _unreachable_until[window] = now + _UNREACHABLE_SECONDS
    if error is not None or not caller:
        return RegionsProposal(reason=NO_CALLER_REASON)
    if not _is_management_account(caller, region):
        return RegionsProposal(reason=NOT_MANAGEMENT_REASON)
    reads: List[Tuple[str, Callable[[], Any]]] = [
        ("Control Tower", functools.partial(governed_regions, region)),
        ("billing", functools.partial(billed_regions, region)),
    ]
    governed, billed = within_deadline(reads, "region sources")
    proposal = combine(governed, billed)
    return proposal if proposal.regions else replace(proposal, reason=NOTHING_FOUND_REASON)


def _save_list(
    stored: Sequence[str], entries: Mapping[str, Mapping[str, Any]], names: Sequence[str]
) -> List[str]:
    """Apply some confirmed drift entries to the stored list.

    Args:
        stored: The approved regions on record.
        entries: Every drift entry, by name.
        names: The entries confirmed.

    Returns:
        The stored regions minus confirmed removals, then confirmed additions in entry order.
    """
    removed = {
        r for name in names if name == "no_longer_governed" for r in entries[name]["regions"]
    }
    regions = [region for region in stored if region not in removed]
    for name in names:
        if name != "no_longer_governed":
            regions.extend(region for region in entries[name]["regions"] if region not in regions)
    return regions


def region_drift(
    stored: Sequence[str], proposal: RegionsProposal, review: Any = None
) -> Optional[Dict[str, Any]]:
    """Compare the stored approved regions with what AWS reports.

    Args:
        stored: The approved regions on record, normalised.
        proposal: What the sources propose now.
        review: context.json's ``region_review``, what AWS reported when the customer last
            answered. A difference the customer already saw, in the same terms, is not reported
            again: a governed addition Control Tower governed then, a billed addition or an
            also_in_use region that was proposed or in use then, or a stored region Control Tower
            did not govern then. Without a readable review, every difference is reported.

    Returns:
        A report with up to three entries, each with its regions, its source and the full list to
        save if only it is confirmed: ``proposed_additions`` (proposed, not stored);
        ``no_longer_governed`` (stored, and Control Tower answered without them); and
        ``also_in_use`` (billed regions outside the governed set, not stored). With more than one
        entry, ``save_as_options`` holds the list for every combination, keyed by the confirmed
        entries' names joined with '+'. None when there is no difference. Billing never proposes a
        removal: a region with no spend may still be approved.
    """
    if not proposal.regions:
        return None
    reviewed = _reviewed(review)
    # What the customer was shown at the review, and as what. A governed region is a different claim
    # from one with spend, so a region left out while it was only in use, or proposed from billing,
    # is put to them again once Control Tower governs it.
    governed_then: Tuple[str, ...] = reviewed[0] if reviewed and reviewed[1] else ()
    in_use_then: Tuple[str, ...] = reviewed[0] + reviewed[2] if reviewed else ()
    seen = governed_then if proposal.governed else in_use_then
    ungoverned_then = (
        {region for region in stored if region not in reviewed[0]}
        if reviewed and reviewed[1]
        else set()
    )
    entries: Dict[str, Dict[str, Any]] = {}
    additions = [
        region for region in proposal.regions if region not in stored and region not in seen
    ]
    if additions:
        entries["proposed_additions"] = {"regions": additions, "source": proposal.source}
    if proposal.governed:
        removals = [
            region
            for region in stored
            if region not in proposal.regions and region not in ungoverned_then
        ]
        if removals:
            entries["no_longer_governed"] = {"regions": removals, "source": proposal.source}
        in_use = [
            region
            for region in proposal.also_in_use
            if region not in stored and region not in in_use_then
        ]
        if in_use:
            entries["also_in_use"] = {"regions": in_use, "source": SOURCE_BILLING}
    if not entries:
        return None
    names = [name for name in _DRIFT_ENTRIES if name in entries]
    report: Dict[str, Any] = {}
    for name in names:
        entries[name]["save_as"] = _save_list(stored, entries, [name])
        report[name] = entries[name]
    if len(names) > 1:
        report["save_as_options"] = {
            "+".join(combo): _save_list(stored, entries, combo)
            for size in range(2, len(names) + 1)
            for combo in itertools.combinations(names, size)
        }
    largest = _save_list(stored, entries, [n for n in names if n != "no_longer_governed"])
    if _over_cap(largest):
        report["over_cap"] = _over_cap(largest)
    report["stored"] = list(stored)
    report["guidance"] = REGION_DRIFT_GUIDANCE
    return report
