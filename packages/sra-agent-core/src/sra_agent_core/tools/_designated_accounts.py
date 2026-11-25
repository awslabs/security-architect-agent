# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What an organization's own records say its designated accounts probably are.

NOT exposed as @tool functions. One question is answered here, for each designated account: when
the interview is about to ask which account serves as the security tooling account, or as the log
archive account, is there something in AWS worth proposing instead of asking cold?

The distinction this module rests on is that a *designation* and a *registration* are not the same
fact. Which account a customer decided would hold security tooling is an organizational decision
with no API behind it, which is why it is an interview answer at all and why its absence is a SKIP
rather than a guess. But an organization that made that decision generally acted on it, and the
acting leaves traces: GuardDuty, Security Hub, Config and CloudTrail each record which account
administers them for the organization. So the registrations are evidence about the decision without
being the decision, which is exactly the shape a proposal wants, strong enough to put in front of
the customer, not strong enough to record on their behalf.

Config's and CloudTrail's registrations are read as well as GuardDuty's and Security Hub's.

That is also why nothing here writes anything. A confirmed proposal reaches context.json through
``save_sra_context`` like any other answer, so the recorded value is one a human attested to. Four
checks depend on that: SRA-GUARDDUTY-14, SRA-SECURITYHUB-07, SRA-CONFIG-08 and SRA-CLOUDTRAIL-13
compare the delegated administrator against the designated audit account, and a value *derived* from
the delegated administrator would make all four compare a thing to itself and pass by construction.
The confirmation is what keeps them honest, so it is not a nicety in the flow: it is the reason the
flow has that shape.

Every registration that names exactly one administrator must name the same one, and every
registration that names several must include it, for anything to be proposed; there is no
precedence between sources. CloudTrail and Config each allow several delegated administrators, and
Organizations' list for GuardDuty or Security Hub can name a different one per region, so a
registration naming several is consistent with the account rather than a vote against it. On
disagreement, or when only registrations naming several answered, the proposal is empty and names
every candidate. A registration that does not answer (refused, unreadable or too slow) neither
blocks the others nor counts as disagreeing.

The log archive account has no registration: it is an SRA convention, not an AWS one. Two records
come close enough to propose from, read concurrently, the first winning when it answers:

* **Control Tower's landing zone,** whose manifest names the account its centralized logging
  writes to (``centralizedLogging.accountId``, used only when that logging is enabled). Control
  Tower answers only the management account, and the operator role is granted it only there, so
  it is not called from anywhere else.
* **The account's name.** When Control Tower answered without naming an account, or is not read
  because this is not the management account, the one ACTIVE account whose name has "log"
  starting a word, followed by "archive", is proposed. Nothing is proposed from an account list
  that reaches MAX_ACCOUNTS_FOR_ASSESSMENT, since an account past it could carry such a name too.
  When the Control Tower lookup, the management-account check included, is late, refused or
  fails, the names are held back, since the landing zone may name another account. Several such
  accounts are a conflict, reported with each name rather than resolved. The account list answers
  the management account and any delegated administrator. Each account sets its own name, so the
  question says so, and a name is quoted only when it is plain text.

Neither the organization trail's KMS key owner nor a Config delivery channel's key is used: each
names whichever account owns the key, which is as often the audit account as the log archive. The
Security OU is not used either, since SRA-ORGANIZATIONS-09 checks that the log archive account is
in it. No check reads either source, so neither is recorded as provenance: SRA-ORGANIZATIONS-09
reads the Security OU's members, and SRA-CONFIG-06 and SRA-CLOUDTRAIL-11 read the account's own
buckets.
"""

import functools
import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from sra_agent_core.helpers import admin_enabled, is_account_id, success_data
from sra_agent_core.helpers.constants import (
    CLOUDTRAIL_PRINCIPAL,
    CONFIG_MULTIACCOUNT_PRINCIPAL,
    CONFIG_PRINCIPAL,
    GUARDDUTY_PRINCIPAL,
    SECURITYHUB_PRINCIPAL,
)
from sra_agent_core.helpers.credentials import ambient_credential_key, current_target_account
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools import _approved_regions
from sra_agent_core.tools._context_io import AUDIT_ACCOUNT, LOG_ARCHIVE_ACCOUNT
from sra_agent_core.tools._deadline import within_deadline
from sra_agent_core.tools.guardduty import check_guardduty_delegated_admin
from sra_agent_core.tools.organizations import (
    MAX_ACCOUNTS_FOR_ASSESSMENT,
    list_delegated_administrators,
    list_organization_accounts,
)
from sra_agent_core.tools.securityhub import get_securityhub_administrator_account

logger = logging.getLogger(__name__)


# Every service whose registration a proposal can be derived from, in the order they are named.
# Exported so the assessment's explanation of an unconfirmed proposal names the same set this
# module reads.
PROPOSAL_SERVICES: Tuple[str, ...] = ("GuardDuty", "Security Hub", "Config", "CloudTrail")

# The paths this module can propose a value for. Spelled as the persisted path rather than the field
# name so the caller matches on the same string the field registry and the writer use.
AUDIT_ACCOUNT_PATH = AUDIT_ACCOUNT.id_path
LOG_ARCHIVE_ACCOUNT_PATH = LOG_ARCHIVE_ACCOUNT.id_path

# Where a proposed log archive account came from, phrased for the question that puts it to the
# customer: "Is 111111111111 your log archive account? It is <source>."
LOG_ARCHIVE_FROM_CONTROL_TOWER = (
    "the account your AWS Control Tower landing zone uses for centralized logging"
)
_LOG_ARCHIVE_FROM_NAME = (
    'the only active account in your organization whose name, "{name}", reads as a log archive '
    "account (a name each account can set for itself)"
)
# For a name _quotable refuses: the account is still proposed, by id alone.
_LOG_ARCHIVE_FROM_UNQUOTED_NAME = (
    "the only active account in your organization whose name reads as a log archive account (a "
    "name each account can set for itself)"
)
# An account sets its own name (account:PutAccountName with no AccountId), and the name reaches
# the agent inside the question, so only plain names are quoted: up to the Account API's 50
# letters, digits, spaces, hyphens, underscores and dots. None of these can close the quote or
# break the line, so a quoted name stays inside its quotes. The words inside can still read as an
# instruction.
_QUOTABLE_NAME = re.compile(r"[A-Za-z0-9 _.\-]{1,50}")

# Why no log archive account is proposed, in AccountProposal.reason and the interview entry's
# "proposal_unavailable": one clause for what Control Tower did and one for what the account list
# did, joined by log_archive_unavailable_reason. A late read is one within_deadline returned None
# for. Neither read raises for a refused AWS call, so None means a missed deadline, or an exception
# neither read expects.
LOG_ARCHIVE_CONTROL_TOWER_NOT_READ = (
    "Control Tower was not read, as it answers only the organization's management account"
)
LOG_ARCHIVE_CONTROL_TOWER_NOTHING = "no Control Tower landing zone named a log archive account"
LOG_ARCHIVE_CONTROL_TOWER_UNREADABLE = "the Control Tower lookup failed"
LOG_ARCHIVE_CONTROL_TOWER_REFUSED = (
    "Control Tower refused the lookup (the agent needs controltower:ListLandingZones and "
    "controltower:GetLandingZone in the management account, which the current operator role "
    "template grants)"
)
# The management-account check runs first in the same read, so a late read may not have reached
# Control Tower at all.
LOG_ARCHIVE_CONTROL_TOWER_LATE = "the Control Tower lookup did not finish in time"
LOG_ARCHIVE_NAMES_NOTHING = "no active account's name reads as a log archive account"
# For a name match held back because the Control Tower lookup failed, was refused or was late, so
# the landing zone may name another account.
LOG_ARCHIVE_NAMES_HELD_BACK = (
    "an account whose name reads as a log archive account is not suggested without the landing "
    "zone's answer, which takes precedence"
)
LOG_ARCHIVE_NAMES_UNREADABLE = (
    "the organization's account list could not be read (organizations:ListAccounts, which "
    "answers the management account or a delegated administrator)"
)
LOG_ARCHIVE_NAMES_LATE = "the organization's account list did not answer in time"
# For a list that reaches MAX_ACCOUNTS_FOR_ASSESSMENT, which paginate_all reports as truncated
# whether or not more accounts follow: a match in it could be one of two, and no match in it says
# nothing about the rest.
LOG_ARCHIVE_NAMES_TRUNCATED = (
    f"the organization's account list reached the {MAX_ACCOUNTS_FOR_ASSESSMENT:,} accounts the "
    "agent reads, which may not be all of them"
)
# What the account-name read did, as _accounts_named_log_archive reports it.
_NAMES_READ = "read"
_NAMES_UNREADABLE = "unreadable"
_NAMES_TRUNCATED = "truncated"
# What the Control Tower read did, as _landing_zone_log_archive reports it.
_CONTROL_TOWER_NOT_READ = "not read"
_CONTROL_TOWER_UNREADABLE = "unreadable"
_CONTROL_TOWER_REFUSED = "refused"
_CONTROL_TOWER_ANSWERED = "answered"
# Why nothing is proposed when the derivation as a whole is still running at the deadline, which
# does not say which lookup was slow, or whether Control Tower was called.
LOG_ARCHIVE_LATE_REASON = (
    "The log archive lookups did not finish in time, so no account could be suggested."
)

# A log archive account's name: "log" starting a word, then "archive" after any separators. A word
# starts the name, follows a separator, or is a capital after a lower-case letter or digit, or a
# capitalized word after an upper-case run, so "Log Archive", "log-archive", "LogArchive",
# "AcmeLogArchive", "AWSLogArchive" and "acme-logarchive" all match, and "Catalog Archive" and
# "Blog-Archive" do not.
_LOG_ARCHIVE_NAME = re.compile(r"(?:^|[\s_.\-])log[\s_.\-]*archive")
_CAMEL_CASE_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


# Every value this process has proposed, by the project and field it was proposed for. Recorded for
# both designated accounts, and read only for the audit account's, which is the one whose provenance
# decides anything.
#
# Kept because a proposal handed back unchanged is the one case the writer must treat differently
# from an answer. ``save_sra_context`` cannot tell them apart from the value alone, an account id
# is an account id, and the difference decides whether four checks are graded or skipped:
# SRA-GUARDDUTY-14, SRA-SECURITYHUB-07, SRA-CONFIG-08 and SRA-CLOUDTRAIL-13 compare the delegated
# administrator against the designated audit account, so a value *derived from* that registration
# makes all four compare a thing to itself and pass by construction.
#
# Keyed by project as well as by field, because one process can serve several: under the MCP server
# a single process handles whatever directories its client points it at, and an account id is not
# unique to a project. Without the project in the key, a value derived for one project would be
# recorded as derived for another whose customer had actually named it, skipping four checks for a
# customer who did nothing wrong.
#
# In-process and never persisted. Its purpose is to make the default safe within the session where
# the proposal was made, not to be a record of anything: an agent restarted between proposing and
# saving simply loses the recognition, and the write is then treated as an answer, which is what
# every write was treated as before proposals existed.
_proposed: Dict[Tuple[str, str], Set[str]] = {}
# Every account the organization's records named while proposing, by the same key: the proposals
# above plus every side of a conflict. Read only to tell the customer that "we have no such account"
# contradicts what AWS reports, and never used to decide provenance, which is ``_proposed``'s job
# alone. Guarded by the same lock.
_registered: Dict[Tuple[str, str], Set[str]] = {}
# What the registrations proposed, by region, the account the reads were routed to, and the
# ambient credentials they were made with, for the life of the process. Each load of a project
# whose security tooling account is still unanswered asks again, and without this each ask re-read
# five registrations, waiting out the whole proposal deadline on a stalled network. Registrations
# change rarely within a session; a new one shows after a restart or once the credentials change.
# The credentials are in the key because the interview reads with the ambient ones, so the routed
# account is "" for every proposal: without them, a customer who switched profile to another
# organization would be offered the first organization's account. Only a derivation in which every
# read answered is kept: one that failed or ran past the deadline may have missed the registration
# that decides the proposal, so it is tried again on the next load. Guarded by the same lock.
_read_proposals: Dict[Tuple[str, str, str], "AccountProposal"] = {}
_proposed_lock = threading.Lock()


@dataclass(frozen=True)
class AccountProposal:
    """A candidate for a designated account, and where it came from.

    Frozen, and empty by default: every failure mode here, no registration, an unreadable call,
    two services disagreeing, produces a proposal with no ``account_id``, and the caller's
    behaviour in that case is to ask the question exactly as it did before this module existed.
    """

    # The candidate, or "" when there is nothing worth proposing.
    account_id: str = ""
    # Where it came from, phrased for the customer being asked to confirm it. Carried rather than
    # composed by the caller because "confirm 111111111111" and "confirm 111111111111, which is
    # what administers GuardDuty and Security Hub for this organization" are different questions,
    # and only the second one can be answered without going to look.
    source: str = ""
    # Every candidate and the services naming it, when the registrations disagree and no single
    # value can be proposed. Non-empty only when ``account_id`` is "", and reported so the
    # interview can put the disagreement in front of the customer instead of picking one.
    conflict: str = ""
    # The accounts the disagreeing registrations name, beside ``conflict``. Not proposals, but
    # still accounts the organization has, which is what an "we have no security tooling
    # account" answer contradicts.
    conflicting_accounts: Tuple[str, ...] = ()
    # Why nothing is proposed, for the interview to report, when the derivation knows more than
    # the interview can see; empty otherwise. Not compared: two empty proposals are the same
    # proposal whatever left each empty.
    reason: str = field(default="", compare=False)


@dataclass(frozen=True)
class _Source:
    """One registration a proposal can be derived from."""

    # The service, as the customer knows it. What ``source`` names when this one agreed. Two
    # sources may share a service, Config's two principals do, and are then named once.
    service: str
    # The same, specific enough to tell two sources of one service apart. Used in a conflict only
    # when sources sharing a service disagree, where "Config" alone would name both sides.
    label: str
    # Reads the registration in a region. Returns every account it names: none when nothing is
    # registered, more than one when the service has several administrators, and None when the read
    # failed, so a derivation that could not read every registration is not kept.
    read: Callable[[str], Optional[Tuple[str, ...]]]


def _account_ids(entries: object) -> Tuple[str, ...]:
    """Read every valid account id from a list of administrator entries.

    The one parser for both response shapes, the service tools' ``admin_accounts`` and
    Organizations' ``delegated_administrators``, which share the ``account_id`` key. All of them
    are returned rather than the first, so ``_agree`` can check that the agreed account is among
    them, wherever they were read from.

    Args:
        entries: The list of entries, or anything else, which reads as none.

    Returns:
        Each distinct valid account id once, in the order listed. An id that is not 12 digits is
        dropped: it would be stored, then silently dropped by the assessment's own format check.
    """
    if not isinstance(entries, (list, tuple)):
        return ()
    return _unique(
        account_id
        for account_id in (
            str(entry.get("account_id", "") or "").strip()
            for entry in entries
            if isinstance(entry, dict)
        )
        if is_account_id(account_id)
    )


def _unique(values: Iterable[str]) -> Tuple[str, ...]:
    """Drop repeats, keeping the first occurrence of each.

    Args:
        values: The values, in the order they should be named.

    Returns:
        Each distinct value once, in first-seen order. Order is kept so the text a customer reads
        is the same on every run for the same organization.
    """
    return tuple(dict.fromkeys(values))


def _organizations_admins(service_principal: str, region: str) -> Optional[Tuple[str, ...]]:
    """Read one service principal's delegated administrators from Organizations' registration list.

    The only reader for Config and CloudTrail, and the fallback for GuardDuty and Security Hub
    from a caller that is not the management account: a delegated administrator can call
    ``ListDelegatedAdministrators``, while GuardDuty's and Security Hub's
    ``ListOrganizationAdminAccounts`` answer only the management account.

    Args:
        service_principal: The service principal to ask about.
        region: The region to make the call in.

    Returns:
        Every registered account id, none when nothing is registered, or None when the call
        failed. All are returned so ``_agree`` can check whether the agreed account is among them.
    """
    data = success_data(
        list_delegated_administrators(service_principal=service_principal, region=region)
    )
    return _account_ids(data.get("delegated_administrators")) if data is not None else None


def _service_admin(
    read: Callable[..., object], service_principal: str, region: str
) -> Optional[Tuple[str, ...]]:
    """Read one service's administrator, falling back to Organizations when the service refuses.

    Args:
        read: The service's own delegated-administrator tool.
        service_principal: Its service principal, for the fallback.
        region: The region to make the lookups in.

    Returns:
        Every administrator the service reports, none, or None when neither the service nor the
        fallback could be read. Read from ``admin_accounts`` rather than
        ``admin_account_id``, which is only the first of them, so ``_agree`` sees every
        administrator from the management account, as it does through the fallback. The fallback
        is tried only when the service's own call failed. A successful call reporting no
        administrator is an answer, and asking again elsewhere could only contradict it.
        An administrator whose status is not ENABLED, including one with no status, is left out of
        the service's own answer: one still DISABLE_IN_PROGRESS is the outgoing account in a
        handover. Organizations' list cannot show that, because its status is the account's state,
        so from a caller other than the management account an outgoing administrator still counts.
    """
    response = read(region=region)
    if isinstance(response, dict) and response.get("status") == "success":
        data = success_data(response)
        if data is None:
            return None
        return _account_ids(_administering(data.get("admin_accounts")))
    return _organizations_admins(service_principal, region)


def _administering(entries: object) -> object:
    """Drop the service-API entries for accounts that no longer administer the service.

    Args:
        entries: The tool's ``admin_accounts``, or anything else, which is passed on unchanged for
            ``_account_ids`` to read as none.

    Returns:
        The entries whose status is ENABLED, in the order listed. A missing status is not
        ENABLED, by the same rule the checks apply (``admin_enabled``).
    """
    if not isinstance(entries, (list, tuple)):
        return entries
    return [
        entry for entry in entries if isinstance(entry, dict) and admin_enabled(entry.get("status"))
    ]


def _guardduty_admins(region: str) -> Optional[Tuple[str, ...]]:
    """Read GuardDuty's administrator.

    Args:
        region: The region to make the lookups in.

    Returns:
        Every administrator account id the service reports, none, or None when it could not
        be read.
    """
    return _service_admin(check_guardduty_delegated_admin, GUARDDUTY_PRINCIPAL, region)


def _securityhub_admins(region: str) -> Optional[Tuple[str, ...]]:
    """Read Security Hub's administrator.

    Args:
        region: The region to make the lookups in.

    Returns:
        Every administrator account id the service reports, none, or None when it could not
        be read.
    """
    return _service_admin(get_securityhub_administrator_account, SECURITYHUB_PRINCIPAL, region)


# Every registration read, in the order their services are named. Each one is a separate lookup run
# concurrently with the rest; see ``tools._deadline.within_deadline``. Config's two principals are
# read separately: an organization may have registered only one, and that one is still evidence of
# which account it chose.
_SOURCES: Tuple[_Source, ...] = (
    _Source("GuardDuty", "GuardDuty", _guardduty_admins),
    _Source("Security Hub", "Security Hub", _securityhub_admins),
    _Source(
        "Config",
        f"Config ({CONFIG_PRINCIPAL})",
        functools.partial(_organizations_admins, CONFIG_PRINCIPAL),
    ),
    _Source(
        "Config",
        f"Config ({CONFIG_MULTIACCOUNT_PRINCIPAL})",
        functools.partial(_organizations_admins, CONFIG_MULTIACCOUNT_PRINCIPAL),
    ),
    _Source(
        "CloudTrail",
        "CloudTrail",
        functools.partial(_organizations_admins, CLOUDTRAIL_PRINCIPAL),
    ),
)


def _join(names: Sequence[str]) -> str:
    """Join names the way a sentence lists them.

    Args:
        names: The names, at least one.

    Returns:
        "A", "A and B", or "A, B and C".
    """
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _describe_conflict(answered: Sequence[Tuple[_Source, Tuple[str, ...]]]) -> str:
    """Say which registrations name which accounts, for a customer asked to choose between them.

    Args:
        answered: Every source that named at least one account, with the accounts it named.

    Returns:
        One sentence naming every candidate and the services behind it. A service is named by its
        label rather than its plain name only where its own sources disagree, so the common case
        reads "Config" and the case of Config's two principals naming different accounts says
        which principal named which.
    """
    readings_by_service: Dict[str, Set[Tuple[str, ...]]] = {}
    for source, accounts in answered:
        readings_by_service.setdefault(source.service, set()).add(accounts)

    def _name(source: _Source) -> str:
        """Name one source, by label only where its service's sources disagree.

        Args:
            source: The source to name.

        Returns:
            Its service, or its label.
        """
        return source.label if len(readings_by_service[source.service]) > 1 else source.service

    by_account: Dict[str, List[str]] = {}
    ambiguous: List[str] = []
    for source, accounts in answered:
        if len(accounts) > 1:
            # Deduplicated like the single-account names below: Config's two principals reading the
            # same ambiguous registration agree with each other, are both named "Config", and would
            # otherwise produce the same clause twice.
            clause = f"{_name(source)} registers {_join(accounts)}"
            if clause not in ambiguous:
                ambiguous.append(clause)
            continue
        names = by_account.setdefault(accounts[0], [])
        if _name(source) not in names:
            names.append(_name(source))
    parts = [
        f"{_join(names)} {'is' if len(names) == 1 else 'are'} administered from {account}"
        for account, names in by_account.items()
    ]
    return (
        f"{'; '.join(parts + ambiguous)}, so which account is the designated security tooling "
        f"account cannot be read from the organization's registrations"
    )


def _agree(readings: Sequence[Tuple[_Source, Tuple[str, ...]]]) -> AccountProposal:
    """Decide what, if anything, the registrations jointly propose.

    Args:
        readings: Every source with the accounts it named, none for a source that failed, was not
            readable, registered nothing or did not answer in time.

    Returns:
        A proposal of the one account every single-administrator source names, when every source
        naming several administrators includes it, naming every service that answered; or an
        empty proposal with the conflict described, when single-administrator sources name
        different accounts, a multi-administrator source leaves out the one they name, or no
        source names exactly one. No source outranks another. A source with nothing to say is left
        out rather than counted against the rest.
    """
    answered = [(source, accounts) for source, accounts in readings if accounts]
    if not answered:
        return AccountProposal()
    candidates = _unique(account for _, accounts in answered for account in accounts)
    single = _unique(accounts[0] for _, accounts in answered if len(accounts) == 1)
    if len(single) == 1 and all(single[0] in accounts for _, accounts in answered):
        return AccountProposal(
            account_id=single[0],
            source=f"the account administering "
            f"{_join(_unique(source.service for source, _ in answered))} for this organization",
        )
    # Not resolved by preferring a service; every candidate is reported.
    logger.info(
        "Delegated-administrator registrations name different accounts (%s); proposing none",
        ", ".join(candidates),
    )
    return AccountProposal(conflict=_describe_conflict(answered), conflicting_accounts=candidates)


def propose_audit_account(region: str) -> AccountProposal:
    """Propose which account the customer's security tooling probably lives in.

    Reads every registration in ``_SOURCES`` at once, under one deadline. GuardDuty's and Security
    Hub's own APIs answer only from the management account, so from anywhere else each is read
    from Organizations' registration list instead, which a delegated administrator may read; Config
    and CloudTrail are read from that list from anywhere. A caller that can read none of them gets
    nothing, which is the same outcome as an organization that registered no administrator: the
    interview asks.

    Args:
        region: The region to make the lookups in, the region the caller is about to assess.
            GuardDuty's and Security Hub's administrator APIs are regional; Organizations'
            registrations are organization-wide.

    Returns:
        A proposal. One account named by every single-administrator source and included by every
        multi-administrator one is proposed, naming every service that answered. Otherwise,
        when any source answered, nothing is proposed and the conflict is reported; nothing
        answering proposes nothing. Kept for the life of the process when every read answered, and
        returned from there on the next call for the same region, account and ambient
        credentials. Not kept when the credentials cannot be keyed, since one key for every set
        would hand one organization's proposal to another.
    """
    credentials, _ = ambient_credential_key()
    key = (region, current_target_account(), credentials)
    cached = None
    if credentials:
        with _proposed_lock:
            cached = _read_proposals.get(key)
    if cached is not None:
        logger.debug("Reusing the delegated-administrator registrations read earlier in %s", region)
        return cached
    readings = within_deadline(
        [(source.label, functools.partial(source.read, region)) for source in _SOURCES],
        "delegated-administrator registrations",
    )
    proposal = _agree([(source, reading or ()) for source, reading in zip(_SOURCES, readings)])
    if credentials and all(reading is not None for reading in readings):
        with _proposed_lock:
            _read_proposals[key] = proposal
    return proposal


def _landing_zone_log_archive(region: str) -> Tuple[str, str]:
    """Read the account the Control Tower landing zone's centralized logging writes to.

    Args:
        region: The region to make the reads in.

    Returns:
        ``(state, account_id)``. ``state`` is ``_CONTROL_TOWER_NOT_READ`` outside the management
        account, where Control Tower is not called; ``_CONTROL_TOWER_REFUSED`` when Control Tower
        refused a call for a missing grant; ``_CONTROL_TOWER_UNREADABLE`` when a read failed
        otherwise, the management-account check included; and ``_CONTROL_TOWER_ANSWERED``
        otherwise.
        ``account_id`` is "" unless it answered with one: without a landing zone, with centralized
        logging disabled, or when the manifest names no valid account, it is "". A manifest without
        ``enabled`` is read as enabled: the field is required from landing zone 4.0 and optional
        before it, when ``centralizedLogging`` itself is required
        (https://docs.aws.amazon.com/controltower/latest/userguide/lz-manifest-file.html).
    """
    management = _approved_regions.runs_in_management_account(region)
    if management is None:
        return _CONTROL_TOWER_UNREADABLE, ""
    if not management:
        return _CONTROL_TOWER_NOT_READ, ""
    state, found = _approved_regions.read_landing_zone_manifest(region)
    if state == _approved_regions.LANDING_ZONE_REFUSED:
        return _CONTROL_TOWER_REFUSED, ""
    if state != _approved_regions.LANDING_ZONE_READ:
        return _CONTROL_TOWER_UNREADABLE, ""
    if found is None:
        return _CONTROL_TOWER_ANSWERED, ""
    _, manifest = found
    logging_config = manifest.get("centralizedLogging")
    if not isinstance(logging_config, Mapping) or logging_config.get("enabled") is False:
        return _CONTROL_TOWER_ANSWERED, ""
    account_id = str(logging_config.get("accountId") or "").strip()
    return _CONTROL_TOWER_ANSWERED, account_id if is_account_id(account_id) else ""


def _reads_as_log_archive(name: str) -> bool:
    """Whether an account's name says it is a log archive account.

    Args:
        name: The account's name.

    Returns:
        True when "log" starts a word of the name and "archive" follows it after any spaces,
        hyphens, underscores or dots. Case is ignored, except that a capital after a lower-case
        letter or digit, or a capitalized word after an upper-case run ("AWS" in "AWSLogArchive"),
        starts a word.
    """
    words = _CAMEL_CASE_BOUNDARY.sub(" ", str(name or "")).lower()
    return _LOG_ARCHIVE_NAME.search(words) is not None


def _quotable(name: str) -> bool:
    """Whether an account's name may be quoted in the question and the conflict text.

    Args:
        name: The account's name.

    Returns:
        True for up to 50 letters, digits, spaces, hyphens, underscores and dots.
    """
    return _QUOTABLE_NAME.fullmatch(name) is not None


def _accounts_named_log_archive(region: str) -> Tuple[str, Tuple[Tuple[str, str], ...]]:
    """Read which active accounts are named as a log archive account.

    The whole list is read, up to the assessment's ceiling, because a match found in a prefix
    could be one of two. A list that reaches the ceiling is reported as truncated, with no matches.

    Args:
        region: The region to make the read in.

    Returns:
        ``(state, matches)``: ``_NAMES_READ``, ``_NAMES_UNREADABLE`` or ``_NAMES_TRUNCATED``, and
        for a read list each ACTIVE account whose name reads as a log archive account, as
        ``(account_id, name)`` in the order listed.
    """
    data = success_data(
        list_organization_accounts(region=region, max_accounts=MAX_ACCOUNTS_FOR_ASSESSMENT)
    )
    if data is None:
        return _NAMES_UNREADABLE, ()
    accounts = data.get("accounts")
    if not isinstance(accounts, list):
        return _NAMES_UNREADABLE, ()
    if data.get("truncated"):
        return _NAMES_TRUNCATED, ()
    matches = []
    for account in accounts:
        if not isinstance(account, dict) or account.get("status") != "ACTIVE":
            continue
        account_id = str(account.get("account_id", "") or "").strip()
        name = str(account.get("name", "") or "")
        if is_account_id(account_id) and _reads_as_log_archive(name):
            matches.append((account_id, name))
    return _NAMES_READ, tuple(matches)


def log_archive_unavailable_reason(control_tower: str, names: str) -> str:
    """Say why no log archive account was proposed, from what each source did.

    Args:
        control_tower: One of the ``LOG_ARCHIVE_CONTROL_TOWER_*`` clauses.
        names: One of the ``LOG_ARCHIVE_NAMES_*`` clauses.

    Returns:
        The two clauses as one sentence.
    """
    return (
        f"{control_tower[:1].upper()}{control_tower[1:]}, and {names}, so no account could be "
        "suggested."
    )


def _what_control_tower_said(landing_zone: Optional[Tuple[str, str]]) -> str:
    """Pick the clause for a Control Tower read that named no account.

    Args:
        landing_zone: What ``_landing_zone_log_archive`` returned, or None when it was late.

    Returns:
        The ``LOG_ARCHIVE_CONTROL_TOWER_*`` clause.
    """
    if landing_zone is None:
        return LOG_ARCHIVE_CONTROL_TOWER_LATE
    state, _ = landing_zone
    return {
        _CONTROL_TOWER_NOT_READ: LOG_ARCHIVE_CONTROL_TOWER_NOT_READ,
        _CONTROL_TOWER_UNREADABLE: LOG_ARCHIVE_CONTROL_TOWER_UNREADABLE,
        _CONTROL_TOWER_REFUSED: LOG_ARCHIVE_CONTROL_TOWER_REFUSED,
    }.get(state, LOG_ARCHIVE_CONTROL_TOWER_NOTHING)


def _what_the_names_said(named: Optional[Tuple[str, Tuple[Tuple[str, str], ...]]]) -> str:
    """Pick the clause for an account list that matched no name.

    Args:
        named: What ``_accounts_named_log_archive`` returned, or None when it was late.

    Returns:
        The ``LOG_ARCHIVE_NAMES_*`` clause.
    """
    if named is None:
        return LOG_ARCHIVE_NAMES_LATE
    return {
        _NAMES_UNREADABLE: LOG_ARCHIVE_NAMES_UNREADABLE,
        _NAMES_TRUNCATED: LOG_ARCHIVE_NAMES_TRUNCATED,
    }.get(named[0], LOG_ARCHIVE_NAMES_NOTHING)


def propose_log_archive_account(region: str) -> AccountProposal:
    """Propose which account the organization's logs are archived in.

    Reads the Control Tower landing zone and the account list at once, under one deadline. The
    landing zone's centralized-logging account wins when it answers with one. The names are used
    only when it answered without one, or is not read because this is not the management account:
    when the lookup, the management-account check included, is late, refused or fails, nothing is
    proposed from them. Nor is anything proposed from a list that reaches
    MAX_ACCOUNTS_FOR_ASSESSMENT, since an account past it could carry such a name too.

    Args:
        region: The region to make the reads in.

    Returns:
        A proposal of the landing zone's logging account, or of the one account named as a log
        archive; the conflict, naming each, when several are; or an empty proposal with a reason
        saying why when there is nothing to propose.
    """
    reads: List[Tuple[str, Callable[[], Any]]] = [
        ("Control Tower", functools.partial(_landing_zone_log_archive, region)),
        ("account names", functools.partial(_accounts_named_log_archive, region)),
    ]
    landing_zone, named = within_deadline(reads, "log archive sources")
    if landing_zone is not None and landing_zone[1]:
        return AccountProposal(account_id=landing_zone[1], source=LOG_ARCHIVE_FROM_CONTROL_TOWER)
    matches = named[1] if named is not None and named[0] == _NAMES_READ else ()
    control_tower_known = landing_zone is not None and landing_zone[0] not in (
        _CONTROL_TOWER_UNREADABLE,
        _CONTROL_TOWER_REFUSED,
    )
    if matches and not control_tower_known:
        return AccountProposal(
            reason=log_archive_unavailable_reason(
                _what_control_tower_said(landing_zone), LOG_ARCHIVE_NAMES_HELD_BACK
            )
        )
    if not matches:
        return AccountProposal(
            reason=log_archive_unavailable_reason(
                _what_control_tower_said(landing_zone), _what_the_names_said(named)
            )
        )
    if len(matches) == 1:
        ((account_id, name),) = matches
        return AccountProposal(
            account_id=account_id,
            source=(
                # Quoted for the labeller: the name is the account's own, so the model reads it
                # as data even inside the server's question.
                _LOG_ARCHIVE_FROM_NAME.format(name=quote_untrusted(name))
                if _quotable(name)
                else _LOG_ARCHIVE_FROM_UNQUOTED_NAME
            ),
        )
    logger.info(
        "Several accounts are named as a log archive (%s); proposing none",
        ", ".join(account_id for account_id, _ in matches),
    )
    return AccountProposal(
        conflict=(
            "More than one active account has a name that reads as a log archive account: "
            + _join(
                [
                    f'{account_id} ("{quote_untrusted(name)}")' if _quotable(name) else account_id
                    for account_id, name in matches
                ]
            )
        ),
        conflicting_accounts=tuple(account_id for account_id, _ in matches),
    )


def proposal_for(path: str, region: str, working_directory: str = "") -> Optional[AccountProposal]:
    """Propose a value for one interview field, when this module knows how to derive one.

    The one entry point the interview uses, so that a caller walking its outstanding fields does not
    need a table of which of them are derivable, it asks for each and gets None for the ones that
    are not.

    Args:
        path: The field's persisted path, ``organization.security_tooling_account_id`` or
            ``organization.log_archive_account_id``.
        region: The region to make any lookups in.
        working_directory: The project the proposal is for, resolved. Recorded with the proposal so
            that a write for a *different* project is not read as a write of this one's suggestion.
            Defaulted for callers outside the interview, which get an unscoped record.

    Returns:
        The proposal, or None when nothing here derives that field. A field this module knows about
        but could not derive returns an empty proposal rather than None, so a caller can tell "not
        derivable" from "tried and found nothing" if it ever needs to.
    """
    # Looked up here rather than in a table built at import, so a test patching a derivation is
    # the one that answers.
    if path == AUDIT_ACCOUNT_PATH:
        derive = propose_audit_account
    elif path == LOG_ARCHIVE_ACCOUNT_PATH:
        derive = propose_log_archive_account
    else:
        return None
    try:
        # Each derivation's lookups share one deadline inside it.
        proposal = derive(region)
    except Exception as exc:  # a convenience must not raise into the interview
        # Silent like a failed lookup: the interview asks its question either way.
        logger.debug("Deriving a proposal failed: %s", exc)
        proposal = AccountProposal()
    key = (working_directory, path)
    with _proposed_lock:
        if proposal.account_id:
            # Recorded before it is returned, so that whatever happens next, the customer confirms
            # it, the agent quietly saves it, the session ends, the writer can recognise this value
            # as something this process suggested rather than something it was told.
            _proposed.setdefault(key, set()).add(proposal.account_id)
        named = {proposal.account_id, *proposal.conflicting_accounts} - {""}
        if named:
            _registered.setdefault(key, set()).update(named)
    return proposal


def was_proposed(path: str, value: str, working_directory: str = "") -> bool:
    """Say whether this process proposed this value for this field, for this project.

    Read by ``save_sra_context`` to decide what a write means. A value it proposed is recorded as
    proposed unless the caller says the customer confirmed it, so the failure mode of an agent that
    saves a suggestion without asking is four skipped checks with a reason saying what to do, not
    four checks that pass because a value was compared with itself.

    Args:
        path: The field's persisted path.
        value: The value about to be written.
        working_directory: The project being written to, resolved.

    Returns:
        True when this process proposed exactly this value, for exactly this field, for exactly this
        project.
    """
    if not value:
        return False
    with _proposed_lock:
        return value in _proposed.get((working_directory, path), set())


def registered_values(path: str, working_directory: str = "") -> Tuple[str, ...]:
    """List every account the organization's records named while proposing this field, here.

    Read by ``save_sra_context`` when the customer says the organization has no such account. A
    proposal, or any side of a conflict, came from a delegated-administrator registration, the
    Control Tower landing zone or an account's name, so it names an account the organization does
    have, and the customer is asked about it before "none" is recorded.

    Args:
        path: The field's persisted path.
        working_directory: The project being written to, resolved.

    Returns:
        The accounts, sorted, or an empty tuple when nothing named one.
    """
    with _proposed_lock:
        return tuple(sorted(_registered.get((working_directory, path), set())))


def forget_proposals() -> None:
    """Forget every value this process has proposed, for every project.

    For tests, which must not inherit one test's proposals in another, and for a caller that has
    reason to believe every derivation should be redone from scratch. The registrations read for
    them are forgotten too, so the next proposal reads them again.
    """
    with _proposed_lock:
        _proposed.clear()
        _registered.clear()
        _read_proposals.clear()
