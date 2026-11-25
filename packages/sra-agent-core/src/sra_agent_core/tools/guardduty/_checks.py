# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The Amazon GuardDuty check @tool functions.

Each tool checks one GuardDuty posture aspect (detector enablement, detector configuration,
organization auto-enable, delegated admin, findings publishing destination, and active
findings) and returns a ToolResponse whose data carries the common ``configured``/``message``
envelope so the agent can judge SRA gaps consistently.
"""

from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    SERVICE_GUARDDUTY,
    ErrorType,
    ToolResponse,
    ToolResponseBuilder,
    clamp,
    delegated_admin_response,
    error_type_of,
    is_account_id,
    paginate_all,
    require_non_empty,
    safe_call,
    sanitized_message,
    validation_error,
)
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools.guardduty._models import (
    DetectorConfiguration,
    FindingSummary,
    MemberDetectorConfiguration,
    MemberSummary,
    OrganizationConfiguration,
    PublishingDestination,
)

# A serialized publishing-destination dict ({destination_id, destination_type, status}).
_Destination = Dict[str, Any]

# A serialized finding dict (FindingSummary fields).
_Finding = Dict[str, Any]

# Both ListFindings(MaxResults) and GetFindings(FindingIds) cap at 50 today, so a single
# (unpaginated) list keeps severity ordering global and the get_findings call within limit.
# If these limits ever diverge, split into two constants.
_MAX_FINDINGS_LIMIT = 50

# Restricts findings queries to current (non-archived) findings; archived ones are
# suppressed/already-triaged and would inflate the active counts. "false" is the GuardDuty
# filter-value convention (a string, not a Python bool).
_ACTIVE_FINDINGS_FILTER = {"Criterion": {"service.archived": {"Eq": ["false"]}}}

# The RelationshipStatus of a member account the administrator actually manages. Load-bearing: the
# other values (Created, Invited, Disabled, Removed, Resigned) all describe an account whose
# detector the administrator does not answer for, so a typo here would count them as covered.
_MEMBER_STATUS_ENABLED = "Enabled"

# GetMemberDetectors takes between 1 and 50 account ids per call and has no paginator, so a large
# organization is read in batches of this size rather than one call per account.
_MEMBER_DETECTOR_BATCH = 50

# How many members a caller gets by default, and the ceiling one that needs every member may ask
# for. Split for the reason Security Hub's member tool splits them: an agent reading this through
# MCP is answered by the counts, so the default keeps the response small, while a caller
# quantifying over every member account passes the ceiling and reads ``truncated`` to tell a
# complete list from a prefix of one. A member list cannot exceed the organization.
_DEFAULT_MAX_MEMBERS = 1000
MAX_MEMBERS_FOR_ASSESSMENT = 10000

# ListMembers returns only accounts currently associated with the administrator unless asked for
# all of them. All of them is what a coverage question needs: an account that was invited and never
# enabled, or that resigned, is a gap in the organization's threat detection rather than something
# to leave out of the list. A string, not a Python bool, per the API.
_ALL_MEMBERS = "false"


@tool
def get_guardduty_status(region: str = "") -> ToolResponse:
    """Check whether Amazon GuardDuty is enabled in a region by listing detectors.

    Use this tool to verify GuardDuty threat detection is active. A gap exists if no
    detector is configured in the region (GuardDuty is not enabled).

    Args:
        region: AWS region to check GuardDuty status in.

    Returns:
        On success, data has configured (true when a detector exists), region, message,
        detector_ids, and detector_count.
    """
    validation = require_non_empty(region=region)
    if validation is not None:
        return validation

    # Not paginated: at most one detector per region.
    result = safe_call(SERVICE_GUARDDUTY, region, "list_detectors", lambda c: c.list_detectors())
    if result["status"] != "success":
        return result

    detector_ids = result["data"].get("DetectorIds", [])
    configured = len(detector_ids) > 0
    message = (
        f"GuardDuty is enabled ({len(detector_ids)} detector(s))"
        if configured
        else "GuardDuty is not enabled in this region"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(detector_ids=detector_ids, detector_count=len(detector_ids))
        .build()
    )


@tool
def get_guardduty_detector_configuration(detector_id: str, region: str = "") -> ToolResponse:
    """Get a GuardDuty detector's recording configuration and enabled data sources.

    Use this tool to inspect a detector's status, finding-publishing frequency, and which
    data sources/features are enabled. A gap exists if the detector is not ENABLED.

    Args:
        detector_id: The GuardDuty detector ID to inspect.
        region: AWS region where the detector exists.

    Returns:
        On success, data has configured (true when the detector is ENABLED), region,
        message, and the detector fields (status, service_role, finding_publishing_frequency,
        created_at, updated_at, features).
    """
    validation = require_non_empty(region=region, detector_id=detector_id)
    if validation is not None:
        return validation

    result = safe_call(
        SERVICE_GUARDDUTY, region, "get_detector", lambda c: c.get_detector(DetectorId=detector_id)
    )
    if result["status"] != "success":
        return result

    config = DetectorConfiguration.from_boto3(detector_id, result["data"])
    configured = config.status == "ENABLED"
    message = (
        f"Detector {detector_id} is {config.status}"
        if configured
        else f"Detector {detector_id} is not enabled (status {config.status or 'unknown'})"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(**asdict(config))
        .build()
    )


@tool
def get_guardduty_members(
    detector_id: str, region: str = "", max_members: int = _DEFAULT_MAX_MEMBERS
) -> ToolResponse:
    """List the GuardDuty member accounts a delegated administrator manages, and their status.

    Use this tool from the delegated admin account to learn which accounts this administrator has
    enrolled in a region, without credentials in any of them. Every account listed with a
    relationship_status of Enabled has a detector the administrator manages; a member listed with
    any other status (Invited, Created, Disabled, Removed, Resigned) is an account whose threat
    detection the administrator does not answer for, which is a gap. A gap also exists if no members
    are listed at all: the administrator is registered but covers nothing.

    Enrollment is the whole of what this answers, so an absence from the list is evidence about
    enrollment and about nothing else. An organization account running its own standalone detector
    has GuardDuty enabled and is still missing from here, which is why "not a member" must not be
    reported as "not covered by GuardDuty": both are findings against the SRA, which prescribes one
    delegated administrator for every member, but they call for opposite remediations -- enrolling
    an account that already monitors itself, against enabling GuardDuty in one that does not.
    Account-local ``get_guardduty_status``, run with credentials in the account itself, is the only
    evidence about a non-member's detector.

    What this is not is the organization's account list, and the difference matters both ways: the
    administrator's own account is never a member of itself, an organization account that was never
    enrolled does not appear here at all, and an account that has left the organization can still
    appear as Removed or Resigned. Cross-reference organizations.list_organization_accounts to tell
    those apart before concluding an account is unenrolled.

    This is also the only administrator-side evidence that a member account has a detector and that
    it is enabled, get_guardduty_member_detectors reports a member's features without reporting
    whether its detector exists. Pair the two to judge a member account's posture.

    Args:
        detector_id: The delegated admin's GuardDuty detector ID in this region.
        region: AWS region where the detector exists.
        max_members: Maximum number of members to fetch. Defaults to 1000, which bounds the
            response rather than any real organization; raise it when every member has to be
            accounted for, and read ``truncated`` to tell a complete list from a prefix of one.

    Returns:
        On success, data has configured (true when members exist and all are Enabled, so an
        organization that removed a member reports false until that record ages out of the
        listing), region, message, member_count, enabled_count, and members (each with account_id,
        detector_id, relationship_status, administrator_id, invited_at, updated_at), plus truncated
        when max_members was reached. An empty detector_id means AWS named no detector for that
        member, not that the member has none.
    """
    validation = require_non_empty(region=region, detector_id=detector_id)
    if validation is not None:
        return validation

    result = paginate_all(
        SERVICE_GUARDDUTY,
        region,
        "list_members",
        "Members",
        max_items=clamp(max_members, 1, MAX_MEMBERS_FOR_ASSESSMENT),
        DetectorId=detector_id,
        OnlyAssociated=_ALL_MEMBERS,
    )
    if result["status"] != "success":
        return result

    members = [asdict(MemberSummary.from_boto3(m)) for m in result["data"]]
    enabled = sum(1 for m in members if m["relationship_status"] == _MEMBER_STATUS_ENABLED)
    configured = len(members) > 0 and enabled == len(members)
    if not members:
        message = "No GuardDuty member accounts are configured"
    elif configured:
        message = f"All {len(members)} GuardDuty member account(s) are enabled"
    else:
        message = f"{enabled} of {len(members)} GuardDuty member account(s) are enabled"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(members=members, member_count=len(members), enabled_count=enabled)
        .truncated(result["truncated"])
        .build()
    )


@tool
def get_guardduty_member_detectors(
    detector_id: str, account_ids: str, region: str = ""
) -> ToolResponse:
    """Get the GuardDuty feature configuration of member accounts, read from the administrator.

    Use this tool from the delegated admin account to check which GuardDuty data sources and
    features each member account has enabled, without credentials in those accounts. A gap exists
    for any account the administrator cannot report on, it is listed in the requested accounts
    and absent from members, and, per account, for any feature that account reports as DISABLED.
    Read the second per member: configured answers only the first, because one boolean cannot carry
    a verdict for each of many accounts. The account ids come from get_guardduty_members, which is
    also what says whether a member has a detector at all: this response describes features and not
    detector existence.

    Each member's features carry the same names as a detector's own, so the same feature names
    apply to a member account and to the administrator's detector. CLOUD_TRAIL, DNS_LOGS and
    FLOW_LOGS are reported for a member account only through GuardDuty's deprecated per-data-source
    block, which this tool reads and folds in under those names. FindingPublishingFrequency is not
    reported for a member at all: read that inside the account with
    get_guardduty_detector_configuration.

    Args:
        detector_id: The delegated admin's GuardDuty detector ID in this region.
        account_ids: The member account ids to read, comma-separated, at most 10000 of them once
            duplicates are dropped, which is as many as get_guardduty_members can return. Requested
            in batches of 50, which is the API's per-call limit, so the batching is not the caller's
            concern; a longer list is rejected rather than shortened, because reading a prefix of it
            would be reported as having read all of it. Every value must be a 12-digit account id;
            anything else is rejected before the first call, because GuardDuty validates the whole
            batch and one bad id would cost the other forty-nine.
        region: AWS region where the detector exists.

    Returns:
        On success, data has configured (true when every requested account was reported on, which is
        a statement about the evidence and not about any account's posture), region, message,
        requested_count, member_count, and members (each with account_id and features, where a
        feature is {name, status, additional_configuration}). error_detail is set when a batch
        failed or AWS returned an account as unprocessed, and the accounts it names are absent from
        members rather than reported as having nothing enabled.
    """
    validation = require_non_empty(region=region, detector_id=detector_id, account_ids=account_ids)
    if validation is not None:
        return validation

    requested, malformed = _requested_accounts(account_ids)
    if malformed:
        # Rejected before any call rather than passed through: GuardDuty validates AccountIds for
        # the whole request, so one malformed id would fail a batch of fifty and cost the
        # forty-nine good accounts in it. A caller that supplied a bad id can fix it; an
        # organization cannot.
        return validation_error(
            f"account_ids contains value(s) that are not 12-digit account ids: "
            f"{', '.join(quote_untrusted(repr(value)) for value in malformed)}."
        )
    if not requested:
        return validation_error(
            "account_ids must name at least one account id, comma-separated (e.g. "
            '"111111111111,222222222222").'
        )
    # Refused rather than clamped, for the reason the malformed branch above refuses: ``configured``
    # below is decided against ``requested``, so dropping the ids past a ceiling would report a
    # complete answer to a narrower question than the one asked, with the accounts never read absent
    # from members and nothing saying they were never asked about. get_guardduty_members can clamp
    # because it reports ``truncated`` beside the list it shortened; this response has no such
    # channel, and inventing one would put a second completeness signal beside ``configured``.
    # Counted after ``_requested_accounts`` deduplicates, since a list that repeats one id names one
    # account and costs one batch however long the string was.
    if len(requested) > MAX_MEMBERS_FOR_ASSESSMENT:
        return validation_error(
            f"account_ids names {len(requested)} accounts, more than the "
            f"{MAX_MEMBERS_FOR_ASSESSMENT} this tool reads per request. Split it across several "
            f"requests: get_guardduty_members returns at most {MAX_MEMBERS_FOR_ASSESSMENT} ids, so "
            f"a longer list did not come from it."
        )

    members, errors, first_error = _member_detectors(detector_id, region, requested)
    # A single failing batch degrades the answer; every batch failing means nothing was read, and
    # the caller needs the AccessDenied itself rather than a report of no members. Returning the
    # first error is what makes "not the delegated administrator" reach the evidence layer as the
    # error it is, instead of as an organization whose members enable nothing.
    if not members and first_error is not None:
        return first_error

    # configured here means every account asked about was reported on, and says nothing about what
    # those accounts have enabled -- a member with every feature DISABLED still counts. That is the
    # completeness of the evidence rather than the posture it describes, and it is deliberate: this
    # tool answers for many accounts at once, so one boolean cannot carry their verdicts. A consumer
    # judging posture reads each member's features. Compared as sets, not counts, since AWS
    # reporting an account nobody asked about must not offset one it dropped.
    member_ids = {m["account_id"] for m in members}
    configured = member_ids >= set(requested)
    # Counted over the requested ids actually present, which is what configured is decided on, and
    # not over len(members). The two differ exactly when AWS drops an account that was asked about
    # and reports one that was not: the counts balance, and "1 of 1" beside configured=false reads
    # as a complete answer contradicting its own flag. member_count still carries len(members), so
    # the accounts nobody asked about are not hidden, they are just not counted as answers.
    answered = len(member_ids.intersection(requested))
    if configured:
        message = f"Read the GuardDuty configuration of all {answered} requested member account(s)"
    else:
        message = (
            f"Read the GuardDuty configuration of {answered} of {len(requested)} requested "
            f"member account(s)"
        )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(members=members, member_count=len(members), requested_count=len(requested))
        .errors(errors)
        .build()
    )


def _requested_accounts(account_ids: str) -> Tuple[List[str], List[str]]:
    """Parse the comma-separated account ids, separating the well-formed from the rest.

    Args:
        account_ids: The caller's comma-separated ids, as an agent supplies them.

    Returns:
        A (requested, malformed) pair. ``requested`` holds the 12-digit ids in first-seen order,
        deduplicated because a repeat would be asked for twice and then counted twice against the
        accounts reported on, which would read as a member the administrator could not see.
        ``malformed`` holds every other non-blank value, in first-seen order, for the caller to
        reject on: blanks are dropped silently since a trailing comma is not a mistake worth
        reporting.
    """
    requested: List[str] = []
    malformed: List[str] = []
    for candidate in account_ids.split(","):
        value = candidate.strip()
        if not value:
            continue
        target = requested if is_account_id(value) else malformed
        if value not in target:
            target.append(value)
    return requested, malformed


def _describe_member_batch(detector_id: str, region: str, accounts: List[str]) -> ToolResponse:
    """Read one batch of member accounts' configuration (raw safe_call passthrough).

    A function rather than a lambda inside the loop, so the batch it reads is the one it was
    called with: a lambda closing over the loop variable would read whichever batch the loop had
    reached by the time safe_call ran it.

    Args:
        detector_id: The administrator's detector ID.
        region: AWS region where the detector exists.
        accounts: At most ``_MEMBER_DETECTOR_BATCH`` member account ids.

    Returns:
        The raw safe_call result (success with the boto3 response, or an error).
    """
    return safe_call(
        SERVICE_GUARDDUTY,
        region,
        "get_member_detectors",
        lambda c: c.get_member_detectors(DetectorId=detector_id, AccountIds=accounts),
    )


def _member_detectors(
    detector_id: str, region: str, requested: List[str]
) -> Tuple[List[Dict[str, Any]], List[str], Optional[ToolResponse]]:
    """Read every requested account's configuration, in batches, surviving a failing batch.

    Args:
        detector_id: The administrator's detector ID.
        region: AWS region where the detector exists.
        requested: The member account ids to read.

    Returns:
        A (members, errors, first_error) tuple: the serialized configurations that were read, a
        message for each batch or account that was not, and the first failed call's response so
        the caller can propagate it when nothing was read at all.
    """
    members: List[Dict[str, Any]] = []
    errors: List[str] = []
    first_error: Optional[ToolResponse] = None

    for start in range(0, len(requested), _MEMBER_DETECTOR_BATCH):
        batch = requested[start : start + _MEMBER_DETECTOR_BATCH]
        result = _describe_member_batch(detector_id, region, batch)
        if result["status"] != "success":
            if first_error is None:
                first_error = result
            errors.append(
                f"accounts {batch[0]}-{batch[-1]}: "
                f"[{error_type_of(result) or ErrorType.UNEXPECTED.value}] "
                f"{sanitized_message(result)}"
            )
            continue
        data = result["data"]
        members.extend(
            asdict(MemberDetectorConfiguration.from_boto3(m))
            for m in data.get("MemberDataSourceConfigurations", [])
        )
        errors.extend(
            f"account {u.get('AccountId', 'unknown')}: {u.get('Result', 'unprocessed')}"
            for u in data.get("UnprocessedAccounts", [])
        )
    return members, errors, first_error


@tool
def check_guardduty_organization_configuration(detector_id: str, region: str = "") -> ToolResponse:
    """Check GuardDuty organization auto-enable configuration for new member accounts.

    Use this tool from the delegated admin account to verify GuardDuty auto-enables for
    organization accounts. A gap exists if auto_enable_organization_members is NONE (new
    accounts are not protected automatically).

    Args:
        detector_id: The delegated admin's GuardDuty detector ID.
        region: AWS region where the detector exists.

    Returns:
        On success, data has configured (true when auto-enable is not NONE), region,
        message, auto_enable_organization_members, member_account_limit_reached, and
        features (per-feature auto-enable status).
    """
    validation = require_non_empty(region=region, detector_id=detector_id)
    if validation is not None:
        return validation

    result = safe_call(
        SERVICE_GUARDDUTY,
        region,
        "describe_organization_configuration",
        lambda c: c.describe_organization_configuration(DetectorId=detector_id),
    )
    if result["status"] != "success":
        return result

    config = OrganizationConfiguration.from_boto3(result["data"])
    # NONE (or absent) means new accounts are not auto-protected — the SRA gap.
    configured = bool(config.auto_enable_organization_members) and (
        config.auto_enable_organization_members != "NONE"
    )
    message = (
        f"GuardDuty auto-enable is {config.auto_enable_organization_members}"
        if configured
        else "GuardDuty does not auto-enable for new organization accounts"
    )
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(**asdict(config))
        .build()
    )


@tool
def check_guardduty_delegated_admin(region: str = "") -> ToolResponse:
    """Check whether a GuardDuty delegated administrator is configured for the organization.

    Use this tool from the management account to verify GuardDuty administration is
    delegated to a security account. A gap exists if no delegated admin is configured.
    From any other account AWS refuses this call; use list_delegated_administrators with
    guardduty.amazonaws.com there instead.

    Args:
        region: AWS region to check in.

    Returns:
        On success, data has configured (true when a delegated admin exists), region,
        message, admin_account_id (the first admin), admin_count, and admin_accounts
        (each with account_id, status).
    """
    validation = require_non_empty(region=region)
    if validation is not None:
        return validation

    result = paginate_all(
        SERVICE_GUARDDUTY, region, "list_organization_admin_accounts", "AdminAccounts"
    )
    if result["status"] != "success":
        return result

    # Shared builder (as Security Hub uses): GuardDuty's keys are AdminAccountId/AdminStatus.
    # Keeps the multi-admin message consistent across services rather than listing only the
    # first admin.
    return delegated_admin_response(
        region,
        "GuardDuty",
        result["data"],
        id_key="AdminAccountId",
        status_key="AdminStatus",
        truncated=result["truncated"],
    )


@tool
def get_guardduty_publishing_destination(detector_id: str, region: str = "") -> ToolResponse:
    """Check whether a GuardDuty detector exports findings to a publishing destination.

    Use this tool to verify GuardDuty findings are exported (e.g. to an S3 bucket) for
    retention and downstream processing. A gap exists if no publishing destination is
    configured.

    Args:
        detector_id: The GuardDuty detector ID to inspect.
        region: AWS region where the detector exists.

    Returns:
        On success, data has configured (true when at least one destination is PUBLISHING),
        region, message, destination_count, and destinations (each with destination_id,
        destination_type, status). error_detail is set if a per-destination lookup failed.
    """
    validation = require_non_empty(region=region, detector_id=detector_id)
    if validation is not None:
        return validation

    # Not paginated: the API has no paginator; a detector has only a few destinations.
    list_result = safe_call(
        SERVICE_GUARDDUTY,
        region,
        "list_publishing_destinations",
        lambda c: c.list_publishing_destinations(DetectorId=detector_id),
    )
    if list_result["status"] != "success":
        return list_result

    raw_destinations = list_result["data"].get("Destinations", [])
    destinations, errors = _describe_all(detector_id, region, raw_destinations)
    publishing = sum(1 for d in destinations if d["status"] == "PUBLISHING")
    configured = publishing > 0
    if not raw_destinations:
        message = "No GuardDuty findings publishing destination is configured"
    elif configured:
        message = f"{publishing} of {len(destinations)} publishing destination(s) are active"
    elif not destinations:
        message = "Unable to determine publishing destination status (all lookups failed)"
    else:
        message = "No GuardDuty findings publishing destination is active"
    return (
        ToolResponseBuilder(configured=configured, region=region, message=message)
        .add(destinations=destinations, destination_count=len(destinations))
        .errors(errors)
        .build()
    )


def _describe_all(
    detector_id: str, region: str, raw_destinations: List[Dict[str, Any]]
) -> Tuple[List[_Destination], List[str]]:
    """Describe each destination, collecting per-destination failures instead of aborting.

    Args:
        detector_id: The GuardDuty detector ID.
        region: AWS region where the detector exists.
        raw_destinations: The raw Destinations entries from list_publishing_destinations.

    Returns:
        A (destinations, errors) tuple: destinations that described successfully, and a
        message for each that failed.
    """
    destinations = []
    errors = []
    for raw in raw_destinations:
        destination_id = raw.get("DestinationId", "")
        detail = _describe_destination(detector_id, region, destination_id)
        if detail["status"] != "success":
            # error_type_of rather than a raw get: safe_call stores the ErrorType member, and
            # formatting that into a string renders "ErrorType.ACCESS_DENIED" where the wire value
            # "access_denied" is what every other error the agent reads carries. It returns None
            # for a response carrying no classification at all, hence the floor.
            errors.append(
                f"destination {destination_id}: "
                f"[{error_type_of(detail) or ErrorType.UNEXPECTED.value}] "
                f"{sanitized_message(detail)}"
            )
        else:
            destinations.append(asdict(PublishingDestination.from_boto3(detail["data"])))
    return destinations, errors


@tool
def get_guardduty_findings(
    detector_id: str, region: str = "", max_findings: int = 20
) -> ToolResponse:
    """List active GuardDuty findings for a detector, highest-severity first.

    Inspection tool, not a gap check: configured is always True; the agent keys off
    finding_count. Findings are capped at max_findings.

    Args:
        detector_id: The GuardDuty detector ID to inspect.
        region: AWS region where the detector exists.
        max_findings: Maximum number of findings to return (most severe first).

    Returns:
        On success, data has configured, region, message, finding_count (returned),
        total_finding_count (all active), findings (each with finding_id, finding_type,
        severity, title, resource_type, action_type, count, created_at, updated_at, region,
        account_id), and truncated (true when total exceeds the returned set).
    """
    validation = require_non_empty(region=region, detector_id=detector_id)
    if validation is not None:
        return validation

    limit = clamp(max_findings, 1, _MAX_FINDINGS_LIMIT)
    summaries, total, error = _collect_findings(detector_id, region, limit)
    if error is not None:
        return error

    # total (from statistics) and the detailed set come from separate calls; clamp so a
    # concurrent-archival skew can never report a total below what's shown.
    total = max(total, len(summaries))
    truncated = total > len(summaries)
    if not summaries:
        message = "No active findings"
    else:
        shown = f" (showing top {len(summaries)})" if truncated else ""
        message = f"{total} active finding(s) require attention{shown}"
    return (
        ToolResponseBuilder(configured=True, region=region, message=message)
        .add(findings=summaries, finding_count=len(summaries), total_finding_count=total)
        .truncated(truncated)
        .build()
    )


def _collect_findings(
    detector_id: str, region: str, limit: int
) -> Tuple[List[_Finding], int, Optional[ToolResponse]]:
    """Fetch the top-severity active findings' detail plus the total active count.

    A single ListFindings call (not paginated) keeps severity ordering global and the ID
    count within the GetFindings 50-ID limit; get_findings_statistics supplies the true
    total so the agent sees overall scale even when only the top findings are detailed.

    Args:
        detector_id: The GuardDuty detector ID.
        region: AWS region where the detector exists.
        limit: Maximum number of findings to detail (already capped at the API limit).

    Returns:
        A (findings, total, error) tuple; error is an error ToolResponse if any of the
        list/statistics/detail calls failed (findings and total are then unset), else None.
    """
    summaries, error = _top_findings(detector_id, region, limit)
    if error is not None:
        return [], 0, error

    total, error = _active_finding_total(detector_id, region)
    if error is not None:
        return [], 0, error

    return summaries, total, None


def _top_findings(
    detector_id: str, region: str, limit: int
) -> Tuple[List[_Finding], Optional[ToolResponse]]:
    """List the top-severity active finding IDs and fetch their detail.

    Args:
        detector_id: The GuardDuty detector ID.
        region: AWS region where the detector exists.
        limit: Maximum number of findings to detail (already capped at the API limit).

    Returns:
        A (findings, error) tuple; error is set if list_findings or get_findings failed.
    """
    severity_desc = {"AttributeName": "severity", "OrderBy": "DESC"}
    list_result = safe_call(
        SERVICE_GUARDDUTY,
        region,
        "list_findings",
        lambda c: c.list_findings(
            DetectorId=detector_id,
            MaxResults=limit,
            FindingCriteria=_ACTIVE_FINDINGS_FILTER,
            SortCriteria=severity_desc,
        ),
    )
    if list_result["status"] != "success":
        return [], list_result

    finding_ids = list_result["data"].get("FindingIds", [])
    summaries: List[_Finding] = []
    if finding_ids:
        get_result = safe_call(
            SERVICE_GUARDDUTY,
            region,
            "get_findings",
            lambda c: c.get_findings(
                DetectorId=detector_id, FindingIds=finding_ids, SortCriteria=severity_desc
            ),
        )
        if get_result["status"] != "success":
            return [], get_result
        summaries = [
            asdict(FindingSummary.from_boto3(f)) for f in get_result["data"].get("Findings", [])
        ]

    return summaries, None


def _active_finding_total(detector_id: str, region: str) -> Tuple[int, Optional[ToolResponse]]:
    """Return the total count of active (non-archived) findings via get_findings_statistics.

    Args:
        detector_id: The GuardDuty detector ID.
        region: AWS region where the detector exists.

    Returns:
        A (total, error) tuple; error is set if get_findings_statistics failed.
    """
    result = safe_call(
        SERVICE_GUARDDUTY,
        region,
        "get_findings_statistics",
        lambda c: c.get_findings_statistics(
            DetectorId=detector_id,
            FindingStatisticTypes=["COUNT_BY_SEVERITY"],
            FindingCriteria=_ACTIVE_FINDINGS_FILTER,
        ),
    )
    if result["status"] != "success":
        return 0, result

    counts = result["data"].get("FindingStatistics", {}).get("CountBySeverity", {})
    return sum(counts.values()), None


def _describe_destination(detector_id: str, region: str, destination_id: str) -> ToolResponse:
    """Describe one publishing destination (raw safe_call passthrough).

    Args:
        detector_id: The GuardDuty detector ID.
        region: AWS region where the detector exists.
        destination_id: The publishing destination ID to describe.

    Returns:
        The raw safe_call result (success with the boto3 response, or an error).
    """
    return safe_call(
        SERVICE_GUARDDUTY,
        region,
        "describe_publishing_destination",
        lambda c: c.describe_publishing_destination(
            DetectorId=detector_id, DestinationId=destination_id
        ),
    )
