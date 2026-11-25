# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Where each check's evidence can be read from, cheapest source first.

Not extracted from upstream, and deliberately not stored in checks.json. ``evidence_source`` is
this package's own engineering judgement about which AWS APIs can ground a check, which upstream
sra-verify has no notion of, and checks.json is regenerated wholesale by
``bin/extract_check_registry.py``. A field only this repository knows about would be dropped by the
next regeneration, silently and with nothing to say so -- the same failure
``_registry._SCOPE_OVERRIDES`` is applied here rather than edited into the JSON to avoid. The
extraction script also runs under a bare interpreter holding only sraverify's dependencies, so it
cannot import the vocabulary in ``_constants`` and would need a third copy of it.

**What a declaration means.** The tuple names every source that *can* ground the check, ordered
cheapest first per ``EVIDENCE_SOURCE_RANK``. It is a durable claim about what AWS's APIs report, so
it does not change as this package grows tools; what changes is
``assess._sources.UNROUTED_EVIDENCE_SOURCES``, which names the declared sources this package cannot
read yet. Selection consults both, so a check can declare an org-level path before the code to use
it exists without the run trying to use it.

**Why the ordering is the whole point.** A check declaring ``("org_admin", "account_local")`` is
gradeable either from a delegated administrator, once, or from inside each member account, N times.
Both produce a verdict; only the second needs a role deployed in every account and a pass per
account, which is what caps a run at ``MAX_ACCOUNTS_PER_RUN``. Preferring the cheaper source is
therefore not an optimization but the difference between an assessment bounded by how many
accounts a run can assume a role in and one bounded by nothing much: the cap is a hundred now, and
what an account past it loses is the six checks this file leaves account-local.

**A second entry is not a runtime fallback, and this matters.** Where a check declares both, the
org-level source is not always the better *evidence*: the Config aggregator reports whether data is
arriving, not how the recorder is configured, so a recorder that is running but not authorized to
the aggregator reads as absent. But ``assess._sources.select_source`` picks one source per check
*before* any evidence is read, and the pass that would have used the other one is dropped, so a
second entry here is the declaration of a path, not a retry. An org-level read that comes back
inconclusive today has nowhere to fall back to.

That hole is why the first sources routed were GuardDuty's and not Config's. ``GetMemberDetectors``
reports a member's own detector configuration, so its answer is the same fact the per-account read
would have found and there is nothing to fall back from. The Config aggregator is the opposite: it
reports arrival rather than configuration, so promoting it would trade a per-account cost for a
per-account false FAIL, and a gatherer would first have to distinguish "the aggregator says no
recorder exists" from "the aggregator cannot see this account", where only the second is grounds for
reaching into the account. Those three stay unrouted for that reason, and their account-local entry
stays declared because it is what the fallback reaches for. Which source a
verdict was read through is no longer a question this table leaves open: ``_engine._grounded_in``
stamps every verdict with ``_sources.select_source``'s answer, so the routing decision and the
provenance claim are the same value and a promoted source shows up in the report the moment it is
routed.

Counts, against the 67 rows extracted at sraverify commit ad40888: 47 declare an org-level source
alone -- every ``audit``- and ``management``-typed row, which reads from a designated account this
agent needs credentials in under any design. The 20 ``application``-typed rows are the ones
organization size actually costs something for, and they are enumerated individually below.
"""

from types import MappingProxyType
from typing import Mapping, Tuple

from sra_agent_core.checks._constants import (
    EVIDENCE_SOURCE_ACCOUNT_LOCAL,
    EVIDENCE_SOURCE_AGGREGATOR,
    EVIDENCE_SOURCE_ORG_ADMIN,
    EVIDENCE_SOURCE_RANK,
    VALID_EVIDENCE_SOURCES,
)

# Spelled once so the org-level-only rows read as the single fact they are.
_ORG_ADMIN_ONLY: Tuple[str, ...] = (EVIDENCE_SOURCE_ORG_ADMIN,)

# A check whose evidence exists only inside the account it is about. No org-level API reports it,
# so the per-account role is the mechanism rather than a fallback.
_ACCOUNT_LOCAL_ONLY: Tuple[str, ...] = (EVIDENCE_SOURCE_ACCOUNT_LOCAL,)

# Readable per member account from a delegated administrator, and from inside the account itself.
_ORG_ADMIN_OR_LOCAL: Tuple[str, ...] = (EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL)

# Readable as aggregator source status, and directly from inside the account itself.
_AGGREGATOR_OR_LOCAL: Tuple[str, ...] = (EVIDENCE_SOURCE_AGGREGATOR, EVIDENCE_SOURCE_ACCOUNT_LOCAL)


# check_id -> the sources that can ground it, cheapest first.
#
# Every row in the registry must appear here and every id here must be in the registry;
# ``_registry._load_registry`` asserts both directions, so an upstream regeneration that adds a
# check fails the load naming it rather than shipping a row whose cost nothing has classified.
EVIDENCE_SOURCES: Mapping[str, Tuple[str, ...]] = MappingProxyType(
    {
        # --- Config -----------------------------------------------------------------------
        # 01/02/03 read the recorder and delivery channel of one account in one region. The
        # aggregator's own account can read whether data is arriving without credentials in the
        # account, and the declaration stands on that, but *which* API reports it per account is not
        # DescribeConfigurationAggregatorSourcesStatus: that returns one row per source, and
        # botocore types a source as ACCOUNT or ORGANIZATION, an organization aggregator's source
        # being the organization. Read that way it answers for the organization as a whole, which is
        # SRA-CONFIG-09's question and not these three. The per-account read is
        # SelectAggregateResourceConfig, grouping recorded resources by accountId and awsRegion, or
        # GetAggregateDiscoveredResourceCounts grouped by ACCOUNT_ID -- neither wrapped by a tool
        # yet, and both a weaker proxy again, since they report that resources were recorded rather
        # than that the aggregator verified the source.
        #
        # Proxy evidence either way: none of them can see a recorder that runs but is not authorized
        # to the aggregator, nor one recording a subset of resource types, so the account-local read
        # stays declared. Whether an organization aggregator ever reports ACCOUNT-typed sources is
        # worth confirming against a real organization before the cheaper path is routed.
        "SRA-CONFIG-01": _AGGREGATOR_OR_LOCAL,
        "SRA-CONFIG-02": _AGGREGATOR_OR_LOCAL,
        "SRA-CONFIG-03": _AGGREGATOR_OR_LOCAL,
        # The aggregator's own definition and status, read from the account that owns it.
        "SRA-CONFIG-04": _ORG_ADMIN_ONLY,
        "SRA-CONFIG-05": _ORG_ADMIN_ONLY,
        # The delivery channel's S3 bucket owner, and there is no org-level path to it at all:
        # Config does not record AWS::Config::DeliveryChannel as a resource type, so no aggregator
        # query returns it. The canonical account_local row, the reason the per-account role has
        # to keep working however good the org-level coverage gets.
        "SRA-CONFIG-06": _ACCOUNT_LOCAL_ONLY,
        # Delegation is an Organizations fact, which the management account or any delegated
        # administrator can read; that is why ``_plan.EVIDENCE_GATED_CHECKS`` names 07 and 08.
        "SRA-CONFIG-07": _ORG_ADMIN_ONLY,
        "SRA-CONFIG-08": _ORG_ADMIN_ONLY,
        "SRA-CONFIG-09": _ORG_ADMIN_ONLY,
        # 10 reads every recorder's recordingGroup, which neither aggregator API reports: source
        # status says data is arriving, and a resource count says something was recorded, not which
        # resource types the recorder is configured for. So it is read inside the account.
        "SRA-CONFIG-10": _ACCOUNT_LOCAL_ONLY,
        # --- CloudTrail -------------------------------------------------------------------
        # Every CloudTrail check is about the organization trail, a management-account resource.
        # One credential set answers for the whole organization however many accounts it has, so
        # these cost nothing extra at 100 accounts. Note that org-level here does *not* mean
        # readable from a delegated administrator: DescribeTrails answers for the account it is
        # called in, so reaching the management account's trail from elsewhere still means assuming
        # a role there. That distinction is ``_plan.EVIDENCE_GATED_SERVICES``, not this table.
        "SRA-CLOUDTRAIL-01": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-02": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-03": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-04": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-05": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-06": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-07": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-08": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-09": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-10": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-11": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-12": _ORG_ADMIN_ONLY,
        "SRA-CLOUDTRAIL-13": _ORG_ADMIN_ONLY,
        # 14 reads the organization trail's event selectors, in the account that owns the trail.
        "SRA-CLOUDTRAIL-14": _ORG_ADMIN_ONLY,
        # --- GuardDuty --------------------------------------------------------------------
        # 01 and 03 are detector existence and enablement, which ListMembers reports per member
        # account from the delegated administrator, as each member's relationship status.
        # GetMemberDetectors does not: it reports a member's features without saying whether the
        # detector carrying them exists, which is why these two are grounded in the member listing
        # and 04-12 and 17-19 in the member detectors.
        #
        # 01 is also graded from inside every account a pass runs in (``assess._sources.
        # GRADED_IN_EACH_ACCOUNT``): the administrator sees detectors only in the accounts it
        # manages, so for any other account the listing is silent about exactly what 01 asks.
        "SRA-GUARDDUTY-01": _ORG_ADMIN_OR_LOCAL,
        # 02 is FindingPublishingFrequency, which GetMemberDetectors does not return. It does not
        # have to: only the administrator can set it and every enrolled member uses the
        # administrator's value, so the administrator's own detector answers for its ENABLED
        # members. Like 01 it is also graded from inside every account a pass runs in
        # (``assess._sources.GRADED_IN_EACH_ACCOUNT``), because an account that is not an enrolled
        # member has a frequency of its own that only its own detector reports.
        "SRA-GUARDDUTY-02": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-03": _ORG_ADMIN_OR_LOCAL,
        # 04-12 and 17-19 are per-feature detector configuration, which GetMemberDetectors returns
        # for every member account from the delegated administrator. Preferred over
        # DescribeOrganizationConfiguration even where both would answer: auto-enable governs
        # accounts as they join, so a pre-existing account can have drifted out of it. Observed
        # member state is the evidence; organization intent is a different claim.
        #
        # Three of them: 04 (DNS logs), 05 (VPC flow logs) and 08 (CloudTrail events) are read
        # from a corner of that response worth knowing about: a member's Features list is typed
        # OrgFeature, which has no entry for those three data sources, and they are reported for a
        # member account only in the deprecated per-data-source block. The path exists, which is
        # what this declaration claims, but it runs through a shape AWS has marked for removal, so
        # if that block ever stops being populated these three lose their org-level path while the
        # other nine keep theirs.
        "SRA-GUARDDUTY-04": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-05": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-06": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-07": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-08": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-09": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-10": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-11": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-12": _ORG_ADMIN_OR_LOCAL,
        # Delegation and auto-enable configuration, read from the management or audit account.
        "SRA-GUARDDUTY-13": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-14": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-15": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-16": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-17": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-18": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-19": _ORG_ADMIN_OR_LOCAL,
        "SRA-GUARDDUTY-20": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-21": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-22": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-23": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-24": _ORG_ADMIN_ONLY,
        "SRA-GUARDDUTY-25": _ORG_ADMIN_ONLY,
        # 26 is the AI_PROTECTION feature's organization auto-enable, the same read as 20-25.
        "SRA-GUARDDUTY-26": _ORG_ADMIN_ONLY,
        # --- Security Hub -----------------------------------------------------------------
        # 01 is the standards enabled in one account. Security Hub central configuration reports
        # policy associations per account from the delegated administrator, and the policy each
        # association names carries the standards it enables, so there is an org-level path in two
        # calls, conditional on the organization using central configuration, which is itself what
        # SRA-SECURITYHUB-04 checks. It is conditional twice over: central configuration may leave
        # a given account self-managed, and that account's standards are then readable only from
        # inside it. The account-local read covers both conditions.
        "SRA-SECURITYHUB-01": _ORG_ADMIN_OR_LOCAL,
        # Everything else Security Hub checks is administration, membership or organization
        # configuration, all read from the delegated administrator or the management account.
        "SRA-SECURITYHUB-02": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-03": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-04": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-05": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-06": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-07": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-08": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-09": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-10": _ORG_ADMIN_ONLY,
        "SRA-SECURITYHUB-11": _ORG_ADMIN_ONLY,
        # 12 is 01's question about one standard, so it has 01's two paths: the configuration policy
        # an account is associated with, and the account's own enabled standards.
        "SRA-SECURITYHUB-12": _ORG_ADMIN_OR_LOCAL,
        # 13 reads the delegated administrator's configuration policies in its home Region.
        "SRA-SECURITYHUB-13": _ORG_ADMIN_ONLY,
        # 14 is whether Security Hub V2 is enabled in the account, which DescribeSecurityHubV2
        # answers only for the account that calls it.
        "SRA-SECURITYHUB-14": _ACCOUNT_LOCAL_ONLY,
        # --- Organizations ----------------------------------------------------------------
        # The organization's own structure. Read once for the whole organization by definition,
        # and the one service whose read-only APIs answer for a registered delegated administrator
        # as well as for the management account.
        "SRA-ORGANIZATIONS-01": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-02": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-03": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-04": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-05": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-06": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-07": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-08": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-09": _ORG_ADMIN_ONLY,
        # 10-12 are the Bedrock policy type on the root, the customer's Bedrock policies, and each
        # active account's effective Bedrock policy. DescribeEffectivePolicy takes a target account
        # and is answered by the management account for any account in the organization, so 12 is
        # one call per account made from one credential set, not a read inside each account.
        "SRA-ORGANIZATIONS-10": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-11": _ORG_ADMIN_ONLY,
        "SRA-ORGANIZATIONS-12": _ORG_ADMIN_ONLY,
    }
)


def assert_declarations(declarations: Mapping[str, Tuple[str, ...]]) -> None:
    """Check that every declaration in a table is well formed, independently of any registry.

    Whether the table *covers* the registry is the registry's question and ``_registry`` asks it.
    This is the half that is only about the table, so it lives with the table and it is checked
    rather than trusted because the declarations are hand-maintained and every one of these mistakes
    is silent at the point it is made. An unknown source string matches no branch in selection, so
    the check is never routed anywhere; a declaration reading ``("account_local", "org_admin")``
    reverses the preference and fans a run out over N accounts to read what one call would have
    answered; a repeat makes one fallback look like two options. All three produce correct verdicts
    at the wrong cost, which is invisible in the output.

    Called by ``_registry`` on the table it is about to read rather than at this module's import,
    for the same reason ``_SCOPE_OVERRIDES`` is validated by its consumer: the table checked is then
    the one actually applied, including where a test substitutes another.

    Args:
        declarations: check_id -> the sources that can ground it, cheapest first.

    Raises:
        ValueError: If any declaration is empty, names a source outside
            ``VALID_EVIDENCE_SOURCES``, repeats one, or is not ordered cheapest first.
    """
    for check_id, sources in declarations.items():
        if not sources:
            raise ValueError(
                f"check {check_id!r} declares an empty evidence source tuple; every row must name "
                "at least one source that can ground it"
            )
        unknown = sorted(set(sources) - VALID_EVIDENCE_SOURCES)
        if unknown:
            raise ValueError(
                f"check {check_id!r} declares unknown evidence source(s) {unknown}; valid values "
                f"are {sorted(VALID_EVIDENCE_SOURCES)}"
            )
        if len(set(sources)) != len(sources):
            raise ValueError(f"check {check_id!r} declares a duplicate evidence source: {sources}")
        ranks = [EVIDENCE_SOURCE_RANK[source] for source in sources]
        if ranks != sorted(ranks):
            raise ValueError(
                f"check {check_id!r} declares evidence sources out of order: {sources}; they must "
                "be cheapest first, since selection takes the first one it can use"
            )
