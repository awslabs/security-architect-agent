# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What still stands between the files on disk and a plan the customer can act on.

``load_sra_context`` reads the state store and reports what it found. This decides what that state
*means* for the session, which is a different question and the one the response used to leave
unanswered: a session opening on a complete interview, findings on record and no plan looked, from
the payload alone, finished. ``missing_fields`` already did this job for the interview and nothing
did it for anything after.

Kept out of the loader because it is policy, not IO. The rules here -- that the plan is only
current if it names the assessment now on record, that a plan is not saved until it is on disk --
change with the workflow, while reading three JSON files does not, and the loader is long enough
that a reader looking for either one has to skip the other.

No action names a tool. The same text reaches a Strands agent, an MCP client and Kiro, which call
the writer ``save_user_stories``, ``sra_save_user_stories`` and
``mcp_sra_agent_sra_save_user_stories`` respectively, so a response naming any one of them sends
the other two readers looking for a tool their client does not list. Each action describes the
outcome and leaves the model to pick the tool from its own list
(``TestNoActionNamesTheToolThatPerformsIt`` in test_steering_independence, which holds the same rule
over every module that composes an action).
"""

from typing import Any, Dict, List, Optional


def next_actions(
    missing_fields: List[Dict[str, Any]],
    findings_metadata: Optional[Dict[str, Any]],
    stories_metadata: Optional[Dict[str, Any]],
    stories_data: Optional[Dict[str, Any]],
    region_drift: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """State what stands between the state on disk and a plan the customer can act on.

    One list, most-blocking first, describing outcomes rather than tools. The plan step is the
    reason this exists: the plan file had a reader and an exporter and no writer, so an agent that
    had just generated a plan had nowhere to put it, and the response it was working from did not
    say that persisting the plan was a step at all.

    Args:
        missing_fields: Outstanding interview fields, in the order they are to be asked.
        findings_metadata: The findings summary, or None when no assessment is on record.
        stories_metadata: The plan summary, or None when no plan file exists.
        stories_data: The parsed plan document, for the assessment it was derived from.
        region_drift: The approved regions' drift report, or None when they match AWS.

    Returns:
        Zero or more actions. Empty means the interview, the assessment and the plan are all on
        record and current — there is nothing this can infer from the files alone.
    """
    actions: List[str] = []
    if missing_fields:
        actions.append(
            "Complete the interview: ask the customer next_question, confirm the answer, and save "
            f"it. {len(missing_fields)} required field(s) outstanding."
        )
    if region_drift:
        # Before the assessment: the approved regions decide what an assessment covers.
        actions.append(
            "Review the approved regions: they differ from what AWS reports. Put each region_drift "
            "entry to the customer and save as its guidance says, including when they confirm "
            "none: saving the stored list unchanged records that they reviewed the difference, so "
            "it is not raised again."
        )

    assessed = findings_metadata is not None
    open_findings = (findings_metadata or {}).get("count", 0)
    story_count = (stories_metadata or {}).get("count", 0)

    if not assessed:
        actions.append(
            "Run the security assessment and record its findings; the implementation plan is "
            "derived from them."
        )

    if not story_count:
        # Listed whether or not there is an assessment. The plan step is not conditional on the
        # assessment step: the agent is told it may plan from knowledge base guidance alone (see
        # assessment_less_operation, which also says not to push the customer into an assessment
        # they did not ask for), and a session taking that path used to be handed an actions list
        # whose only entry was the assessment -- the plan it was there to produce went unmentioned,
        # which is the same silence that got the plan written by the client's filesystem tool.
        #
        # The basis is a sentence of its own rather than a clause inside the first one. Spliced in
        # before "and save it", the unassessed wording ran the two together -- "from the assessment
        # once that is recorded and save it" -- and the instruction to save, the part of this action
        # that the tooling was missing, was the half that got lost in it.
        action = (
            "Generate the implementation plan and save it, so it survives this session and can be "
            "exported for the customer."
        )
        if assessed:
            action += " Derive it from the open findings."
        else:
            action += (
                " It can be derived from SRA guidance alone -- an assessment is not a prerequisite "
                "-- or from the findings once an assessment is recorded."
            )
        # The precondition, stated where the step is. Told only that a citation is missing, an
        # agent can answer the writer's refusal with a finished plan that no retrieval informed.
        # Saying it here is what makes retrieval part of the step rather than a repair to it.
        action += (
            " Retrieve the SRA guidance it is written from before writing it: every story must "
            "cite either the check id of the gap it closes or a source retrieved for this project, "
            "and a story citing anything else is refused at the save."
        )
        actions.append(action)
    elif findings_metadata is not None and findings_metadata.get("updated_at") != (
        stories_data or {}
    ).get("assessment_timestamp"):
        # The plan records which assessment it was derived from, so a mismatch means findings were
        # recorded after it was saved and the plan does not cover them. Not inferable from the two
        # counts: a re-assessment can leave the open count unchanged while changing what is open.
        # A plan carrying no assessment_timestamp at all lands here too, which is right -- its
        # provenance is unknown, and unknown is not evidence that it covers anything.
        actions.append(
            f"The saved plan ({story_count} story(ies)) was not derived from the findings now on "
            f"record ({open_findings} still open). Retrieve the SRA guidance for the gaps that are "
            f"open now, then regenerate the plan and save it before exporting it."
        )
    return actions
