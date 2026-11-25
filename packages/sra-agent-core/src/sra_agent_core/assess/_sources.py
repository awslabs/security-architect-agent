# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which of a check's declared evidence sources this run actually reads it from.

NOT exposed as @tool functions. Two facts kept apart on purpose:

* ``checks._evidence_sources.EVIDENCE_SOURCES`` says which sources *can* ground a check. That is a
  claim about AWS's APIs and does not change as this package grows.
* ``UNROUTED_EVIDENCE_SOURCES`` below says which of those this package cannot yet read end to end.
  That is a claim about this repository and shrinks with every change that lands a gatherer.

Selection is the cheapest declared source not in the second set. Splitting it this way is what lets
a check declare an organization-level path before the code to use it exists: the declaration is
written once, from the API documentation, and the routing follows automatically as the entries here
are deleted. The alternative, declaring only what is implemented, means the declaration has to
be revisited in the same diff as the gatherer, and a diff that lands a gatherer while forgetting to
promote the declaration leaves the expensive path in use with nothing to say so.

Read end to end means both halves: a tool that returns the evidence, *and* a pass in the plan that
calls it and attributes what it finds to the right account. An entry here stays until both exist,
because removing it on the strength of the gatherer alone stops the per-account pass from grading
the check without anything having started to grade it centrally, leaving it silently ungraded, which
is the exact failure mode the per-account fan-out was built to fix.

The attribution half exists now. ``Verdict.subject_account`` lets a verdict name the account it is
about rather than inheriting the pass's, ``_verdict.MemberPredicateEntry`` registers the predicates
allowed to set it, and ``_engine`` fans one evaluation out into one verdict per member account. That
is what emptied GuardDuty's fourteen entries from the table below: they were waiting on this
and on nothing else.

What is left is not waiting on the same thing, and neither entry is a matter of writing the pass:

* Config's three want a per-account read the API does not offer.
  ``check_config_aggregator_sources_status`` wraps the aggregator API, so the gatherer half looks
  present, but that call reports one row per *source* and an organization aggregator's source is the
  organization: what it answers is SRA-CONFIG-09's question, not whether a particular member's
  recorder is on. The APIs that could -- ``SelectAggregateResourceConfig`` grouped by accountId, or
  ``GetAggregateDiscoveredResourceCounts`` grouped by ACCOUNT_ID -- are wrapped by nothing here, and
  are a weaker proxy again, reporting that resources were recorded rather than that the aggregator
  verified the source. So those three are waiting on a decision about what proxy evidence is
  acceptable, not on plumbing. They stay on the per-account recorder read, and they are the reason
  the account-local fallback has to keep working.
* Security Hub's one wants a join. Central-configuration associations name a target that may be an
  account, an organizational unit or the root, so reaching member accounts means expanding OUs
  through Organizations first.

None of that is enforced mechanically, which is worth knowing before reading a deletion from this
table as safe. ``_assert_routable`` reads the declarations -- that an entry names a real check and a
source that check really declares, and that it does not list every source the check has -- and
cannot see whether the source it leaves routed has a tool behind it. An entry removed while its
read is still missing would route the cheap path to nothing, and would surface as an ungraded check
at run time rather than as a failure at import. Closing that gap needs a source-to-tool mapping
this package does not have yet.
"""

from types import MappingProxyType
from typing import FrozenSet, Mapping

from sra_agent_core.checks import CheckDefinition, all_checks
from sra_agent_core.checks._constants import (
    EVIDENCE_SOURCE_ACCOUNT_LOCAL,
    EVIDENCE_SOURCE_AGGREGATOR,
    EVIDENCE_SOURCE_ORG_ADMIN,
    EVIDENCE_SOURCE_RANK,
)
from sra_agent_core.checks._evidence_sources import EVIDENCE_SOURCES

_AGGREGATOR = frozenset({EVIDENCE_SOURCE_AGGREGATOR})
_ORG_ADMIN = frozenset({EVIDENCE_SOURCE_ORG_ADMIN})

# check_id -> the declared sources this package cannot yet read end to end.
#
# Every entry must name a source the check actually declares, and no check may have all of its
# sources listed; ``_assert_routable`` asserts both at import, so an entry that outlives the
# declaration it qualifies fails the load rather than quietly suppressing a path that works.
UNROUTED_EVIDENCE_SOURCES: Mapping[str, FrozenSet[str]] = MappingProxyType(
    {
        # ``check_config_aggregator_sources_status`` now wraps the API these three would be read
        # through, which is what closed SRA-CONFIG-09. It does not close these, and the reason is
        # not the missing attribution pass: the statuses are reported per *source*, and an
        # organization aggregator's source is the organization rather than each member account, so
        # what the call answers is whether the organization's data is arriving. Reading it per
        # account needs a different API, see ``checks._evidence_sources``, so these three stay
        # on the per-account recorder read.
        "SRA-CONFIG-01": _AGGREGATOR,
        "SRA-CONFIG-02": _AGGREGATOR,
        "SRA-CONFIG-03": _AGGREGATOR,
        # ``get_securityhub_configuration_policy_associations`` plus
        # ``get_securityhub_configuration_policy`` read this, and answer at all only for an
        # organization that uses central configuration rather than per-account standards, and only
        # for a target that central configuration does not leave self-managed.
        #
        # GuardDuty's entries are gone, the attribution pass they were waiting on exists now --
        # and this one is not waiting on the same thing. Associations name a *target*, which may be
        # an account, an organizational unit or the root, so attributing one to members means
        # expanding OUs through Organizations first, and then reporting the two conditions above
        # wherever they do not hold. That is a join rather than a read, which is why it did not come
        # along with GuardDuty's.
        "SRA-SECURITYHUB-01": _ORG_ADMIN,
        # The same join, for the one standard 12 asks about.
        "SRA-SECURITYHUB-12": _ORG_ADMIN,
    }
)


def _assert_routable() -> None:
    """Check that every entry above qualifies a real declaration and leaves a usable source.

    Raises:
        ValueError: If an entry names a check outside the registry, names a source that check does
            not declare, or lists every source a check has which would leave the check with no
            way to be graded at all, the one outcome no amount of cost saving is worth.
    """
    unknown = sorted(set(UNROUTED_EVIDENCE_SOURCES) - set(EVIDENCE_SOURCES))
    if unknown:
        raise ValueError(
            f"UNROUTED_EVIDENCE_SOURCES names check id(s) with no evidence declaration: {unknown}"
        )
    for check_id, unrouted in UNROUTED_EVIDENCE_SOURCES.items():
        declared = set(EVIDENCE_SOURCES[check_id])
        stale = sorted(unrouted - declared)
        if stale:
            # A source that stopped being declared and stayed listed here
            # is dead weight, but the same edit could equally have *renamed* the source, in which
            # case the path is now unrouted with nothing recording it.
            raise ValueError(
                f"UNROUTED_EVIDENCE_SOURCES lists {stale} for {check_id!r}, which declares "
                f"{sorted(declared)}; the entry no longer matches the declaration"
            )
        if declared <= unrouted:
            raise ValueError(
                f"every evidence source declared by {check_id!r} is listed as unrouted, so nothing "
                "can grade it; leave account_local routed or remove the check's declaration"
            )


# Checks graded from inside every account a pass runs in, as well as from the organization-level
# source they are routed to. That source still answers for every account no pass reaches, so the
# cap costs these nothing it did not cost before; what changes is that an account the run *does*
# have credentials in is graded from its own evidence.
#
# The exception to "a second entry is not a runtime fallback" (see ``checks._evidence_sources``),
# and only for a check whose organization-level answer is inconclusive about exactly the accounts
# that matter. SRA-GUARDDUTY-01 asks whether a detector exists, and the delegated administrator can
# only see detectors in accounts it manages: for any other account "not listed" says nothing about
# the detector. A SKIP there would hide both real gaps and real passes, which the account's own
# ListDetectors -- already read for SRA-GUARDDUTY-02, at no extra cost -- answers, as sraverify
# does.
#
# SRA-GUARDDUTY-02 is the same shape from the other side. The administrator answers it for its
# enrolled members, which use its frequency, and cannot for any other account, whose frequency is
# its own detector's.
GRADED_IN_EACH_ACCOUNT: FrozenSet[str] = frozenset({"SRA-GUARDDUTY-01", "SRA-GUARDDUTY-02"})


def _assert_graded_in_each_account() -> None:
    """Check that every check graded in each account can be: it must declare both kinds of source.

    Raises:
        ValueError: If an entry names a check outside the registry, or one that does not declare
            ``account_local`` alongside an organization-level source, so there is either no local
            read to grade it from or no organization-level read to fall back to.
    """
    for check_id in sorted(GRADED_IN_EACH_ACCOUNT):
        declared = EVIDENCE_SOURCES.get(check_id)
        if declared is None:
            raise ValueError(
                f"GRADED_IN_EACH_ACCOUNT names {check_id!r}, which is not in the registry"
            )
        if EVIDENCE_SOURCE_ACCOUNT_LOCAL not in declared or not any(
            is_org_level(source) for source in declared
        ):
            raise ValueError(
                f"GRADED_IN_EACH_ACCOUNT names {check_id!r}, which declares {list(declared)}; it "
                "must declare account_local and an organization-level source"
            )


_assert_routable()


# Derived per call rather than stamped onto CheckDefinition at registry load. Not for reload
# safety, the coupling is the point. What *can* ground a check is a claim about AWS's APIs and
# belongs on the definition; which source this package can read *today* is a claim about this
# repository as of this commit, and a CheckDefinition carrying it would read as durable to the
# next person to touch _evidence_sources. checks cannot import this module in any case, since
# _sources imports checks, and emptying the table is how the tests drive a promotion.
def select_source(check: CheckDefinition) -> str:
    """Return the cheapest source this run can actually read the check's evidence from.

    Args:
        check: A registry check, carrying its declared ``evidence_sources``.

    Returns:
        One member of ``VALID_EVIDENCE_SOURCES``. The first declared source with a way to read it,
        which is the cheapest such source because declarations are validated as ordered.

    Raises:
        ValueError: If the check declares no sources, which means it did not come from the registry.
    """
    if not check.evidence_sources:
        raise ValueError(
            f"check {check.check_id!r} declares no evidence sources; it was built by hand rather "
            "than loaded from the registry, so nothing can say what it costs to grade"
        )
    unrouted = UNROUTED_EVIDENCE_SOURCES.get(check.check_id, frozenset())
    for source in check.evidence_sources:
        if source not in unrouted:
            return source
    # Unreachable: _assert_routable rejects a check whose every source is unrouted, at import. Kept
    # so a future edit that slips past the gate fails here rather than returning None into a
    # comparison that then reads as "not org-level" and fans the run out.
    raise ValueError(
        f"check {check.check_id!r} has no routable evidence source among "
        f"{list(check.evidence_sources)}"
    )


def is_org_level(source: str) -> bool:
    """Whether a source answers for many accounts from one credential set.

    The distinction the cap is about, and the only comparison callers should make between sources:
    ``org_admin`` and ``aggregator`` differ in how much a verdict grounded in them can claim, which
    is a reporting question, but they cost the same, O(1) credentials against O(N).

    Args:
        source: One member of ``VALID_EVIDENCE_SOURCES``.

    Returns:
        True for the organization-level sources, False for ``account_local``.

    Raises:
        KeyError: If the source is not a known one, rather than reporting an unknown string as
            account-local and fanning the run out over it.
    """
    return EVIDENCE_SOURCE_RANK[source] < EVIDENCE_SOURCE_RANK[EVIDENCE_SOURCE_ACCOUNT_LOCAL]


def account_local_checks() -> FrozenSet[str]:
    """Give the checks that still need a principal inside the account they are about.

    The residue, and the only thing ``_plan.MAX_ACCOUNTS_PER_RUN`` costs a customer now: every other
    check is answered once from a delegated administrator for every account in the organization, so
    an account this run did not assume a role in is still graded for all of them.

    Derived from the routing rather than listed, so it cannot fall out of step with it. Promoting a
    source shrinks this set on its own, and the run's report of what the cap cost shrinks with it.

    Returns:
        The check ids whose cheapest routed source is ``account_local``.
    """
    return frozenset(
        check.check_id for check in all_checks() if not is_org_level(select_source(check))
    )


_assert_graded_in_each_account()
