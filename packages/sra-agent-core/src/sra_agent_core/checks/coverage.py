# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which registry checks each assessment tool supplies evidence for, and which tools serve none.

Kept as a declarative map rather than a ``check_ids`` attribute on each ``@tool`` function,
because ``@tool`` returns a ``DecoratedFunctionTool`` object (not the plain function), so
annotating the tools would mean setting attributes on a third-party class. One table here is
also easier to read as a coverage answer than the same data spread across five packages.

What a mapping means: calling that tool returns the data the check's logic needs to reach a
verdict. It does not mean the tool evaluates the check -- ``sra_agent_core.assess`` does that, and
a check may have its evidence covered here while no predicate for it has been ported yet. So
``coverage_report()`` answers "could we assess this check with the tools we have", which is the
ceiling on assessment coverage rather than a claim about what any one run assessed.

A check with no tool listed is a real gap: nothing currently retrieves its evidence. Those are
what the report's ``uncovered`` list is for.

The map is also read backwards. A tool no check cites is either an oversight -- a check's evidence
source that was never wired up -- or deliberate, because the tool exists for something other than
reaching a verdict. ``EVIDENCE_ONLY_TOOLS`` is where the deliberate ones are declared, so
``unnamed_tools`` can name the oversights and a test can fail on them. That check runs in the
opposite direction from ``uncovered`` and catches the opposite mistake: a check with no evidence,
versus evidence attached to no check.
"""

from typing import Dict, FrozenSet, Iterable, List, Tuple

from sra_agent_core.checks._registry import all_checks

# check_id -> the tool functions whose output feeds that check's verdict.
#
# Multi-tool entries are checks needing evidence from more than one API: the delegated-admin
# "is it the audit account" checks, for instance, need both the service's own admin listing
# and the Organizations view to compare against.
_CHECK_TOOLS: Dict[str, Tuple[str, ...]] = {
    # --- Config -----------------------------------------------------------------------
    "SRA-CONFIG-01": ("check_config_recorder_status", "check_config_status"),
    "SRA-CONFIG-02": ("check_config_recorder_status", "check_config_status"),
    "SRA-CONFIG-03": ("check_config_delivery_status", "check_config_status"),
    "SRA-CONFIG-04": ("check_config_aggregator",),
    "SRA-CONFIG-05": ("check_config_aggregator",),
    "SRA-CONFIG-06": ("check_config_delivery_channel", "list_organization_accounts"),
    "SRA-CONFIG-07": ("list_delegated_administrators",),
    "SRA-CONFIG-08": ("list_delegated_administrators", "list_organization_accounts"),
    # Two tools because the sources-status read needs an aggregator name to ask about, which the
    # aggregator listing is what supplies: the first finds the organization aggregator, the second
    # reports whether each of its sources is delivering.
    "SRA-CONFIG-09": ("check_config_aggregator", "check_config_aggregator_sources_status"),
    "SRA-CONFIG-10": ("check_config_recorder_status", "check_config_status"),
    # --- CloudTrail -------------------------------------------------------------------
    "SRA-CLOUDTRAIL-01": ("get_cloudtrail_status", "get_cloudtrail_trail_configuration"),
    "SRA-CLOUDTRAIL-02": ("get_cloudtrail_trail_configuration",),
    "SRA-CLOUDTRAIL-03": ("get_cloudtrail_trail_configuration",),
    "SRA-CLOUDTRAIL-04": ("get_cloudtrail_trail_configuration",),
    "SRA-CLOUDTRAIL-05": ("get_cloudtrail_trail_configuration",),
    "SRA-CLOUDTRAIL-06": ("get_cloudtrail_trail_configuration",),
    "SRA-CLOUDTRAIL-07": ("check_cloudtrail_logging_status",),
    "SRA-CLOUDTRAIL-08": ("check_cloudtrail_logging_status",),
    "SRA-CLOUDTRAIL-09": ("check_cloudtrail_logging_status",),
    "SRA-CLOUDTRAIL-10": ("check_cloudtrail_logging_status",),
    "SRA-CLOUDTRAIL-11": ("get_cloudtrail_trail_configuration", "list_organization_accounts"),
    "SRA-CLOUDTRAIL-12": ("list_delegated_administrators",),
    "SRA-CLOUDTRAIL-13": ("list_delegated_administrators", "list_organization_accounts"),
    "SRA-CLOUDTRAIL-14": ("get_cloudtrail_status", "get_cloudtrail_event_selectors"),
    # --- GuardDuty --------------------------------------------------------------------
    # The application-typed rows below list two tools each, and the pair is the same question asked
    # of two credential sets: get_guardduty_detector_configuration reads the account the credentials
    # belong to, get_guardduty_member_detectors reads every member account from the delegated
    # administrator. Both retrieve the evidence, which is what this map records; which one a run
    # uses is ``assess._sources``.
    #
    # -01 and -03 pair differently: GetMemberDetectors reports a member's features without reporting
    # whether its detector exists or is enabled, so the member-side evidence for those two is the
    # member listing's relationship status. The feature rows list the member listing too, for the
    # reason SRA-CONFIG-09 lists the aggregator listing and SRA-SECURITYHUB-01 the associations: it
    # is what supplies the account ids the second call takes.
    "SRA-GUARDDUTY-01": ("get_guardduty_status", "get_guardduty_members"),
    # -02 is FindingPublishingFrequency, which GetMemberDetectors does not return. Only the
    # administrator sets it and every enrolled member uses its value, so the administrator's own
    # detector answers for the members get_guardduty_members lists as ENABLED. See
    # checks._evidence_sources.
    "SRA-GUARDDUTY-02": ("get_guardduty_detector_configuration", "get_guardduty_members"),
    "SRA-GUARDDUTY-03": ("get_guardduty_detector_configuration", "get_guardduty_members"),
    "SRA-GUARDDUTY-04": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-05": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-06": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-07": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-08": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-09": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-10": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-11": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-12": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-13": ("check_guardduty_delegated_admin",),
    "SRA-GUARDDUTY-14": ("check_guardduty_delegated_admin", "list_organization_accounts"),
    "SRA-GUARDDUTY-15": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-16": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-17": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-18": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-19": (
        "get_guardduty_detector_configuration",
        "get_guardduty_members",
        "get_guardduty_member_detectors",
    ),
    "SRA-GUARDDUTY-20": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-21": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-22": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-23": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-24": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-25": ("check_guardduty_organization_configuration",),
    "SRA-GUARDDUTY-26": ("check_guardduty_organization_configuration",),
    # --- Security Hub -----------------------------------------------------------------
    # Four tools, two paths to the same fact: the hub and its standards read the account the
    # credentials belong to, while an association plus the policy it names says what standards an
    # account has from the delegated administrator. The second path only answers for an organization
    # using central configuration, which is itself what SRA-SECURITYHUB-04 checks.
    "SRA-SECURITYHUB-01": (
        "check_securityhub_status",
        "get_securityhub_standards",
        "get_securityhub_configuration_policy_associations",
        "get_securityhub_configuration_policy",
    ),
    "SRA-SECURITYHUB-02": ("get_securityhub_org_configuration",),
    "SRA-SECURITYHUB-03": (
        "get_securityhub_administrator_account",
        "list_delegated_administrators",
    ),
    "SRA-SECURITYHUB-04": (
        "get_securityhub_administrator_account",
        "get_securityhub_org_configuration",
    ),
    "SRA-SECURITYHUB-05": ("get_securityhub_product_integrations",),
    "SRA-SECURITYHUB-06": (
        "get_securityhub_administrator_account",
        "list_delegated_administrators",
    ),
    "SRA-SECURITYHUB-07": ("list_delegated_administrators", "list_organization_accounts"),
    "SRA-SECURITYHUB-08": ("get_securityhub_members", "list_organization_accounts"),
    "SRA-SECURITYHUB-09": ("get_securityhub_members",),
    "SRA-SECURITYHUB-10": ("get_securityhub_org_configuration",),
    "SRA-SECURITYHUB-11": ("get_securityhub_org_configuration",),
    "SRA-SECURITYHUB-12": ("check_securityhub_status", "get_securityhub_standards"),
    # The aggregator names the home Region; the policies are listed and read there.
    "SRA-SECURITYHUB-13": (
        "get_securityhub_finding_aggregators",
        "get_securityhub_configuration_policies",
        "get_securityhub_configuration_policy",
    ),
    "SRA-SECURITYHUB-14": ("get_securityhub_v2_status",),
    # --- Organizations ----------------------------------------------------------------
    "SRA-ORGANIZATIONS-01": ("describe_organization",),
    "SRA-ORGANIZATIONS-02": ("get_organization_structure",),
    "SRA-ORGANIZATIONS-03": ("get_organization_structure",),
    "SRA-ORGANIZATIONS-04": ("get_organization_structure",),
    "SRA-ORGANIZATIONS-05": ("describe_organization",),
    # -06 and -07 pair the policy listing with the OU structure, and the pair is two different
    # questions: get_organization_structure reads the root's PolicyTypes, which is whether the type
    # is enabled at all, and list_organization_policies reads whether anybody wrote one with it.
    # Both are gaps, with different remediations, so both reads are needed to tell them apart.
    "SRA-ORGANIZATIONS-06": ("get_organization_structure", "list_organization_policies"),
    "SRA-ORGANIZATIONS-07": ("get_organization_structure", "list_organization_policies"),
    # The delegated administrator lists name candidate accounts when the customer recorded none.
    "SRA-ORGANIZATIONS-08": ("get_organization_structure", "list_delegated_administrators"),
    "SRA-ORGANIZATIONS-09": ("get_organization_structure",),
    "SRA-ORGANIZATIONS-10": ("get_organization_structure",),
    "SRA-ORGANIZATIONS-11": ("get_organization_structure", "list_organization_policies"),
    # The account list says which accounts are ACTIVE; the effective policy is read per account.
    "SRA-ORGANIZATIONS-12": (
        "get_organization_structure",
        "list_organization_accounts",
        "get_effective_policy",
    ),
}

# Tools that exist for something other than deciding a check's verdict, and are therefore
# expected to appear in no entry above. Declared rather than inferred so a genuinely forgotten
# wiring-up is a test failure with a tool name in it, instead of a silently uncited tool.
EVIDENCE_ONLY_TOOLS: FrozenSet[str] = frozenset(
    {
        # Config rules and conformance packs. Upstream sra-verify has no check over these: they
        # report what compliance rules a customer has deployed, which is a fact about their own
        # policy choices and not something the SRA prescribes. Read during an assessment
        # conversation, never to reach a verdict.
        "check_config_rules_compliance",
        "check_config_conformance_packs",
        "check_config_organization_conformance_packs",
        "check_config_organization_rules",
        # CloudTrail Insight selectors. No check prescribes Insights, so this answers "is this
        # trail detecting anomalies" for a human. The event selectors used to be here too, until
        # SRA-CLOUDTRAIL-14 began prescribing the Bedrock data-event selectors.
        "get_cloudtrail_insight_selectors",
        # GuardDuty findings and publishing destinations. The registry's checks are about
        # whether the detector and its features are enabled and centrally managed; what it has
        # currently found, and where those findings are exported, are operational questions.
        "get_guardduty_findings",
        "get_guardduty_publishing_destination",
        # Security Hub findings, for the same reason. SRA-SECURITYHUB-05 used to infer its
        # integrations from the products named on these, which failed every hub whose
        # integrations had not sent a finding yet; it reads the subscriptions instead.
        "get_securityhub_findings_summary",
        # Organizations service access. Reported to a human as part of understanding the org,
        # and the checks that care -- delegated administration -- read it through
        # list_delegated_administrators instead.
        "check_aws_service_access",
        # The findings and check-catalog tools. These are how a verdict is recorded and how the
        # catalog is read; a check citing one as its evidence would be circular.
        "record_findings",
        "list_sra_checks",
        # Session state and knowledge retrieval. Context is what the customer told us, not what
        # AWS reports, and no check's verdict may depend on it.
        "load_sra_context",
        "save_sra_context",
        # Resets the session state (backs up and clears context/findings/user-stories); it manages
        # the workspace, never supplies evidence a verdict could read.
        "reset_sra_state",
        "list_ingested_context",
        "retrieve_knowledge",
        # Custom-context staging and ingestion. These move a customer's own documents into the
        # KB; what a customer chose to upload is not evidence about their AWS configuration, so
        # no check cites them.
        "list_custom_context_files",
        "ingest_custom_context",
        # The activity-log writer. Recording that something happened is downstream of every
        # verdict; a check citing it would be circular in the way record_findings would be.
        "log_activity",
        # Deliverable production, downstream of every verdict. The export tools read what was
        # already recorded and reformat it; a check citing one would be circular in the same
        # way record_findings would be.
        "export_architecture_diagram",
        "export_findings",
        "export_user_stories",
        # The plan writer, at the far end of the same flow: the stories it persists are written
        # from findings already recorded, and it reads nothing about the customer's accounts. It
        # sits here rather than under a check for the same reason record_findings does -- a check
        # whose evidence was the plan derived from it would be citing its own conclusion.
        "save_user_stories",
        # The retrieval that grounds those stories, which is downstream of every verdict by
        # construction: it reads findings a check already produced. A check citing it would be
        # graded on retrieved prose rather than on what the AWS APIs reported, which is the one
        # thing the knowledge base must never be allowed to decide.
        "retrieve_plan_guidance",
    }
)


def unnamed_tools(tool_names: Iterable[str]) -> List[str]:
    """Find tools that neither supply a check's evidence nor are declared evidence-only.

    The reverse coverage question, and the one a new tool gets wrong: a tool added for a check
    but never listed in ``_CHECK_TOOLS`` leaves that check reported as ``uncovered`` while the
    evidence for it is sitting right there. Reading the map backwards is what surfaces that.

    Args:
        tool_names: The tool names to account for, normally discovered from the package so the
            answer cannot go stale.

    Returns:
        The names in neither place, sorted. Each is either a check mapping that was forgotten or
        a tool that belongs in EVIDENCE_ONLY_TOOLS -- and which of the two it is, is a decision
        only the person who added the tool can make.
    """
    cited = {tool for tools in _CHECK_TOOLS.values() for tool in tools}
    return sorted(set(tool_names) - cited - EVIDENCE_ONLY_TOOLS)


def tools_for_check(check_id: str) -> FrozenSet[str]:
    """Return the tool names supplying evidence for one check.

    Args:
        check_id: An SRA check id, e.g. "SRA-CONFIG-01".

    Returns:
        The tool names, empty if no tool covers the check.
    """
    return frozenset(_CHECK_TOOLS.get(check_id, ()))


def checks_for_tool(tool_name: str) -> List[str]:
    """Return the check ids one tool supplies evidence for, in registry order.

    A linear scan of the registry. Deliberately not precomputed into an inverse index,
    because no caller is in a loop: this answers a coverage question, not a per-finding one.
    Should that change, build the index from all_checks() rather than by inverting _CHECK_TOOLS.
    The map is hand-maintained in registry order today, so inverting it
    passes every test while quietly dropping the ordering guarantee above.

    Args:
        tool_name: A tool function name, e.g. "check_config_recorder_status".

    Returns:
        The check ids that list this tool.
    """
    return [c.check_id for c in all_checks() if tool_name in _CHECK_TOOLS.get(c.check_id, ())]


def coverage_report(tool_names: Iterable[str] = ()) -> Dict[str, object]:
    """Summarize how much of the registry the current tools can supply evidence for.

    Args:
        tool_names: The package's tool names, for the reverse coverage half of the report. Omit
            to report only the check-side answer: the tools are discovered by walking the
            package, which this module deliberately does not do -- the registry must not import
            the tools it is a catalog for.

    Returns:
        A dict with ``total``, ``covered``, ``uncovered`` (check ids with no tool),
        ``incomplete`` (check ids covered by tools but whose registry row cannot back a finding
        -- empty today, since every row is extracted from upstream code), ``evidence_only`` (the
        count of tools deliberately serving no check) and ``unnamed`` (tools accounted for
        nowhere, which is a wiring mistake and empty when ``tool_names`` is).
    """
    checks = all_checks()
    uncovered = [c.check_id for c in checks if not _CHECK_TOOLS.get(c.check_id)]
    incomplete = [c.check_id for c in checks if _CHECK_TOOLS.get(c.check_id) and not c.is_complete]
    return {
        "total": len(checks),
        "covered": len(checks) - len(uncovered),
        "uncovered": uncovered,
        "incomplete": incomplete,
        "evidence_only": len(EVIDENCE_ONLY_TOOLS),
        "unnamed": unnamed_tools(tool_names),
    }
