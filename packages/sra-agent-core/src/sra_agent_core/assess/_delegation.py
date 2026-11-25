# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which account administers one AWS service on the organization's behalf.

NOT exposed as @tool functions. Four of the five services ask the same two questions,
SRA-CLOUDTRAIL-12/13, SRA-GUARDDUTY-13/14, SRA-SECURITYHUB-06/07 and SRA-ORGANIZATIONS' own
delegation rows, so the record and the lookup live here once rather than in each service
package.

``Lookup`` already carries "the data, or why there is none". What this adds is the shape the
delegation predicates need on top of it: the account ids in registration order, their display
names for evidence text, and ``require``, the rule that an unreadable
ListDelegatedAdministrators call is not evidence that nothing is delegated. Reporting "no
delegated administrator" off a failed call is a false FAIL against an organization that may be
correctly delegated, which is the one mistake these six checks are most able to make.

Config is the exception and keeps its own record in ``_config._evidence``: it is delegated under
*two* service principals and "registered for one but not both" is a distinct posture that a
single-principal record cannot express. It shares the parsing here.

``ServiceAdmins`` is the other half, and answers a different question from ``DelegatedAdminList``.
Organizations says which account is *registered* as delegated administrator; GuardDuty and Security
Hub each have their own ``ListOrganizationAdminAccounts``, which says which account the service
itself considers its administrator and, the part Organizations cannot report, whether that
registration finished. Both services register per region, and both return the same normalized shape
because ``helpers.delegated_admin_response`` builds it, so one record serves both.
"""

import logging
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Dict, List, Mapping, Tuple

# Aliased because this module exports its own ``not_looked_up``, which builds a DelegatedAdminList
# rather than phrasing a reason. Both end up carrying the same prefix, which is the point.
from sra_agent_core.assess._evidence import Lookup, gather
from sra_agent_core.assess._evidence import not_looked_up as _phrase_not_looked_up
from sra_agent_core.assess._verdict import Unassessable
from sra_agent_core.helpers import admin_enabled
from sra_agent_core.tools.organizations import list_delegated_administrators

logger = logging.getLogger(__name__)


def audit_account_purpose(service: str) -> str:
    """Phrase why SRA-<service>-nn needs a recorded audit account, for the SKIP when there is none.

    Args:
        service: The service as a reader would name it, e.g. "CloudTrail", "Security Hub".

    Returns:
        The purpose clause ``AssessmentScope.require_audit_account`` appends its own explanation to.
    """
    return f"nothing to compare {service}'s delegated administrator against"


def nothing_delegated_gap(service: str, audit: str, consequence: str) -> str:
    """Phrase the gap when a service's administration has not been delegated at all.

    The four services that ask this question, SRA-CONFIG-08, SRA-CLOUDTRAIL-13,
    SRA-GUARDDUTY-14 and SRA-SECURITYHUB-07, state the same finding, and stating it four times
    is how three of them end up drifting from whichever one gets edited.

    Args:
        service: The service as a reader would name it.
        audit: The security tooling account id the administration should have been delegated to.
        consequence: What follows for this service specifically, e.g. "so it is still performed
            from the management account". Kept per-caller because it is the part that differs and
            the part that tells the customer why the gap matters to them.

    Returns:
        The gap description.
    """
    return (
        f"{service} administration has not been delegated to the security tooling account "
        f"{audit}, {consequence}"
    )


def wrong_account_delegated_gap(service: str, consequence: str) -> str:
    """Phrase the gap when administration is delegated, but not to the audit account.

    Args:
        service: The service as a reader would name it.
        consequence: What spreading this service's administration costs, e.g. "which spreads
            security tooling across accounts that are not managed for it".

    Returns:
        The gap description.
    """
    return (
        f"{service} administration is delegated to an account other than the one dedicated to "
        f"operating security services, {consequence}"
    )


def admin_accounts(lookup: Lookup) -> Tuple[Tuple[str, ...], Dict[str, str]]:
    """Read the account ids and display names out of a ListDelegatedAdministrators response.

    Args:
        lookup: A successful ``list_delegated_administrators`` lookup.

    Returns:
        An ``(account_ids, names)`` pair. Ids keep the order AWS returned them in, which is
        registration order; an entry carrying no account id is dropped rather than recorded as
        an empty administrator.
    """
    accounts: List[str] = []
    names: Dict[str, str] = {}
    for admin in lookup.get("delegated_administrators") or ():
        if not isinstance(admin, dict):
            continue
        account_id = str(admin.get("account_id") or "")
        if not account_id or account_id in accounts:
            continue
        accounts.append(account_id)
        name = str(admin.get("name") or "")
        if name:
            names[account_id] = name
    return tuple(accounts), names


@dataclass(frozen=True)
class DelegatedAdminList:
    """The accounts registered as delegated administrator for one service principal.

    Organization-wide, so gathered once per run and shared by every region's evidence bundle.
    """

    principal: str
    # In registration order. Empty *and readable* is evidence that nothing is delegated; empty
    # because the call failed is not, which is what ``require`` separates.
    accounts: Tuple[str, ...] = ()
    # Account id to display name, for evidence text.
    names: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    # Why the list could not be read, when it could not.
    error: str = ""

    @property
    def readable(self) -> bool:
        """Whether the delegated administrator list was retrieved.

        Returns:
            True when the absence of an administrator is evidence rather than ignorance.
        """
        return not self.error

    def require(self) -> None:
        """Assert the list may be read, raising the SKIP the predicates owe when it may not.

        Raises:
            Unassessable: When the list could not be retrieved, so "not delegated" would be a
                false FAIL against an organization that may be correctly delegated.
        """
        if not self.readable:
            raise Unassessable(
                f"the delegated administrators for {self.principal} could not be listed: "
                f"{self.error}"
            )

    @property
    def admin(self) -> str:
        """The registered administrator.

        Returns:
            The first registered account id, or "" when none is registered. First rather than
            "the only one": AWS permits several, and the remediation that deregisters the wrong
            one has to name a concrete account.
        """
        return self.accounts[0] if self.accounts else ""

    def label(self, account_id: str) -> str:
        """Render an account as "id (name)" for evidence text.

        Args:
            account_id: The account to label.

        Returns:
            The label, falling back to the bare id when no name is known.
        """
        name = self.names.get(account_id, "")
        return f"{account_id} ({name})" if name else account_id

    @property
    def listed(self) -> str:
        """Render every registered administrator for evidence text.

        Returns:
            The labelled account ids, comma separated.
        """
        return ", ".join(self.label(account) for account in self.accounts)


@dataclass(frozen=True)
class ServiceAdmins:
    """One service's own administrators in one region, with their enablement status.

    Read from the service's ``ListOrganizationAdminAccounts`` rather than from the Organizations
    listing, because that is the only API reporting whether a registration finished.
    Per region, because both services that have this API register per region.
    """

    # How the service names itself in a SKIP reason, e.g. "GuardDuty".
    service: str
    # (account_id, status) in the order AWS returned them, which is registration order.
    accounts: Tuple[Tuple[str, str], ...] = ()
    # Why the list could not be read, when it could not.
    error: str = ""

    @classmethod
    def of(cls, service: str, lookup: Lookup) -> "ServiceAdmins":
        """Read the administrators out of a delegated-administrator lookup.

        Args:
            service: How the service names itself in a SKIP reason.
            lookup: The lookup. Its data is the shape ``helpers.delegated_admin_response``
                builds, which is why one reader serves GuardDuty and Security Hub both.

        Returns:
            The administrators, or an unreadable record carrying the failure.
        """
        if not lookup.ok:
            return cls(service=service, error=lookup.error)
        accounts: List[Tuple[str, str]] = []
        for entry in lookup.get("admin_accounts") or ():
            if not isinstance(entry, dict):
                continue
            account_id = str(entry.get("account_id") or "")
            if account_id:
                accounts.append((account_id, str(entry.get("status") or "").upper()))
        return cls(service=service, accounts=tuple(accounts))

    @classmethod
    def not_looked_up(cls, service: str, reason: str) -> "ServiceAdmins":
        """Build a record that was deliberately never fetched, carrying why.

        Used when every check reading it is already gated out by account role: from anywhere but
        the account those checks run from the call returns AccessDenied, so making it would only
        spend the call.

        Args:
            service: How the service names itself in a SKIP reason.
            reason: Why it was not looked up, without the "not looked up:" prefix, normally the
                reason ``AssessmentScope.gate`` gave for gating the checks out, which names the
                account they run from and so is actionable where "wrong account" is not.

        Returns:
            An unreadable record carrying the reason.
        """
        return cls(service=service, error=_phrase_not_looked_up(reason))

    @property
    def readable(self) -> bool:
        """Whether the administrator list was retrieved.

        Returns:
            True when the absence of an administrator is evidence rather than ignorance.
        """
        return not self.error

    def require(self) -> None:
        """Assert the list may be read, raising the SKIP the predicates owe when it may not.

        Raises:
            Unassessable: When the list could not be retrieved, so "not delegated" would be a
                false FAIL against an organization that may be correctly delegated.
        """
        if not self.readable:
            raise Unassessable(
                f"{self.service}'s delegated administrators could not be listed: {self.error}"
            )

    @property
    def admin(self) -> str:
        """The registered administrator.

        Returns:
            The first registered account id, or "" when none is registered.
        """
        return self.accounts[0][0] if self.accounts else ""

    @property
    def enabled(self) -> Tuple[str, ...]:
        """The administrators whose registration finished.

        An account still DISABLE_IN_PROGRESS is not one of them.

        Returns:
            The account ids reporting ENABLED.
        """
        return tuple(account for account, status in self.accounts if admin_enabled(status))

    def status_of(self, account_id: str) -> str:
        """Read one account's administrator status.

        Args:
            account_id: The account to look up.

        Returns:
            The status, or "" when the account is not a registered administrator.
        """
        return next((status for account, status in self.accounts if account == account_id), "")

    @property
    def listed(self) -> str:
        """Render every registered administrator for evidence text.

        Returns:
            The account ids with their statuses, comma separated.
        """
        return ", ".join(
            f"{account} ({status or 'no status reported'})" for account, status in self.accounts
        )


def fetch_delegated_admins(principal: str, region: str) -> DelegatedAdminList:
    """Look up the delegated administrators registered for one service principal.

    Args:
        principal: The service principal, e.g. ``cloudtrail.amazonaws.com``.
        region: The region to make the call in. Organizations is global, so this is the first
            assessed region rather than a region the answer depends on.

    Returns:
        The list. ``readable`` is false when the call failed, in which case the predicates
        depending on it must skip rather than report nothing delegated.
    """
    lookup = gather(
        list_delegated_administrators, principal, region, region=region, detail=principal
    )
    if not lookup.ok:
        return DelegatedAdminList(principal=principal, error=lookup.error)
    accounts, names = admin_accounts(lookup)
    return DelegatedAdminList(principal=principal, accounts=accounts, names=MappingProxyType(names))


def not_looked_up(principal: str, reason: str) -> DelegatedAdminList:
    """Build a list that was deliberately never fetched, carrying why.

    Used when every check reading it is already gated out by account role: from anywhere but the
    account those checks run from the call returns AccessDenied, so making it would only spend
    the call.

    Args:
        principal: The service principal that was not looked up.
        reason: Why it was not looked up, without the "not looked up:" prefix, normally the
            reason ``AssessmentScope.gate`` gave for gating the checks out, which names the
            account they run from and so is actionable where "wrong account" is not.

    Returns:
        An unreadable list carrying the reason, prefixed by ``_evidence.not_looked_up``, the same
        function ``ServiceAdmins.not_looked_up`` and the gatherers' own skipped lookups use, so a
        reader of the report cannot tell which record a skip came from.
    """
    return DelegatedAdminList(principal=principal, error=_phrase_not_looked_up(reason))
