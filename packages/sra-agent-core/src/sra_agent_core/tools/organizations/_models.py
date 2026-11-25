# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Dataclasses shared across the Organizations tools.

Each returned sub-shape is a frozen dataclass with a ``from_boto3`` classmethod so the
flat tools and the OU-tree walk normalize raw boto3 entries the same way. ``OuWalkState``
is the mutable state threaded through the recursive structure walk.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from sra_agent_core.helpers import fmt_ts


def _account_state(entry: Dict[str, Any]) -> str:
    """Return an account's lifecycle state: State, falling back to the retired Status.

    Organizations retired the Account Status field on September 9, 2026 in favour of State, whose
    values include Status's (ACTIVE, SUSPENDED, PENDING_CLOSURE); DelegatedAdministrator carries the
    same pair. Every consumer compares against those names, so reading State here keeps them
    correct.

    Args:
        entry: A raw Account or DelegatedAdministrator entry.

    Returns:
        The state, or "" when the entry carries neither field.
    """
    return str(entry.get("State") or entry.get("Status") or "")


@dataclass(frozen=True)
class AccountSummary:
    """An organization account. ``status`` is the account's State (see ``_account_state``).

    The account's email address is deliberately not carried: it is personal data the checks have
    no use for.
    """

    account_id: str
    name: str
    status: str
    joined_method: Optional[str]
    joined_timestamp: Optional[str]

    @classmethod
    def from_boto3(cls, acct: Dict[str, Any]) -> "AccountSummary":
        """Build an AccountSummary from a raw list_accounts entry.

        Args:
            acct: A raw Account entry from list_accounts / list_accounts_for_parent.

        Returns:
            An AccountSummary.
        """
        return cls(
            account_id=acct.get("Id", ""),
            name=acct.get("Name", ""),
            status=_account_state(acct),
            joined_method=acct.get("JoinedMethod"),
            joined_timestamp=fmt_ts(acct.get("JoinedTimestamp")),
        )


@dataclass(frozen=True)
class DelegatedAdmin:
    """A delegated administrator account for a service principal.

    The account's email address is deliberately not carried: it is personal data the checks have
    no use for.
    """

    account_id: str
    arn: str
    name: str
    status: str
    joined_method: Optional[str]
    joined_timestamp: Optional[str]
    delegation_enabled_date: Optional[str]

    @classmethod
    def from_boto3(cls, admin: Dict[str, Any]) -> "DelegatedAdmin":
        """Build a DelegatedAdmin from a raw list_delegated_administrators entry.

        Args:
            admin: A raw DelegatedAdministrator entry.

        Returns:
            A DelegatedAdmin.
        """
        return cls(
            account_id=admin.get("Id", ""),
            arn=admin.get("Arn", ""),
            name=admin.get("Name", ""),
            status=_account_state(admin),
            joined_method=admin.get("JoinedMethod"),
            joined_timestamp=fmt_ts(admin.get("JoinedTimestamp")),
            delegation_enabled_date=fmt_ts(admin.get("DelegationEnabledDate")),
        )


@dataclass(frozen=True)
class OuAccount:
    """A lean account entry as it appears inside the OU tree."""

    account_id: str
    name: str
    status: str

    @classmethod
    def from_boto3(cls, acct: Dict[str, Any]) -> "OuAccount":
        """Build an OuAccount from a raw list_accounts_for_parent entry.

        Args:
            acct: A raw Account entry.

        Returns:
            An OuAccount.
        """
        return cls(
            account_id=acct.get("Id", ""),
            name=acct.get("Name", ""),
            status=_account_state(acct),
        )


@dataclass(frozen=True)
class ServiceAccess:
    """A service principal with trusted access enabled in the organization."""

    service_principal: str
    date_enabled: Optional[str]

    @classmethod
    def from_boto3(cls, svc: Dict[str, Any]) -> "ServiceAccess":
        """Build a ServiceAccess from a raw EnabledServicePrincipals entry.

        Args:
            svc: A raw EnabledServicePrincipal entry.

        Returns:
            A ServiceAccess.
        """
        return cls(
            service_principal=svc.get("ServicePrincipal", ""),
            date_enabled=fmt_ts(svc.get("DateEnabled")),
        )


@dataclass(frozen=True)
class PolicySummary:
    """One organization policy, as ListPolicies describes it."""

    id: str
    name: str
    description: str
    # False for a policy the customer wrote, True for one AWS attaches and does not let you detach:
    # FullAWSAccess for SCPs, RCPFullAWSAccess for RCPs. This flag is the whole reason the tool
    # returns policies rather than a count, "a policy exists" is true of every organization with
    # the type enabled, and only a custom one is evidence of a guardrail somebody chose.
    aws_managed: bool

    @classmethod
    def from_boto3(cls, policy: Dict[str, Any]) -> "PolicySummary":
        """Build a PolicySummary from a raw ListPolicies entry.

        Args:
            policy: A raw PolicySummary entry.

        Returns:
            A PolicySummary.
        """
        return cls(
            id=policy.get("Id", ""),
            name=policy.get("Name", ""),
            description=policy.get("Description", ""),
            aws_managed=bool(policy.get("AwsManaged")),
        )


@dataclass
class OuWalkState:
    """Mutable state threaded through the recursive OU walk.

    Replaces an untyped shared dict so the truncation flag, accumulated errors, and
    the running account count have an explicit, type-checked contract. Mutated in place
    by the synchronous walk; not thread-safe if traversal is ever parallelized.
    """

    errors: List[str] = field(default_factory=list)
    truncated: bool = False
    account_count: int = 0
    # The account budget for this walk: the tool's default for an agent reading the tree, the
    # assessment's ceiling for a caller that has to prove an OU or an account is absent from it.
    max_accounts: int = 100
