# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The implementation plan: what a user story is, and the one tool that writes them.

``.sra/user-stories.json`` is the plan. This package owns its shape and its only writer;
``tools.export`` reads it to produce the customer's copy. The direction matters -- the reader
depends on the schema declared here, not the other way round -- and it is the same split
``tools.findings`` uses, where ``_store`` owns findings.json's envelope and everything else asks
it what a row means.

``load_sra_context`` reports how many stories are on record, ``export_user_stories`` writes the
customer a copy, and ``save_user_stories`` puts them there. Without it, an agent that has generated
a plan writes the file through its client's own filesystem access, in a shape of its own invention
that the export refuses to read back.

Three modules:

* ``_schema`` declares the story fields once. The export's reader coerces against that
  declaration and ``_validate`` refuses against it, so the lenient half and the strict half
  cannot drift apart.
* ``_validate`` accepts a plan whole or not at all, and reports every defect in one message.
* ``_citations`` decides what a story may name as its source: an SRA check id, or guidance this
  project actually retrieved. Neither is a phrase a model can invent. It also reads back which gap
  each retrieval was for, which is what the story's ``grounded_in`` is held to -- a check id says
  which gap a story closes and nothing about whether the guidance behind it was read.

``_guidance`` closes the other end. Refusing an uncitable story is correct but late: an agent that
has already written a plan from memory meets the refusal with a finished document and invents a
query to justify it. ``retrieve_plan_guidance`` retrieves first, from the record rather than from a
query a model composed, so the sources a story cites exist before the story does.

This module is the public shim; import ``save_user_stories`` and ``retrieve_plan_guidance`` from
here.

Usage::

    from sra_agent_core.tools.plan import save_user_stories

    save_user_stories(
        user_stories=[
            {
                "epic_id": "EPIC-01",
                "epic_title": "Organization-wide threat detection",
                "security_capability": "Threat detection",
                "story_id": "US-001",
                "title": "Enable GuardDuty across the organization",
                "acceptance_criteria": [
                    {"given": "a new account joins", "when": "it is provisioned",
                     "then": "GuardDuty is enabled in it"}
                ],
                "source": ["SRA-GUARDDUTY-01"],
            }
        ],
        customer_confirmed=True,
    )
"""

from sra_agent_core.tools.plan._citations import (
    RETRIEVE_KNOWLEDGE_TOOL,
    RETRIEVE_PLAN_GUIDANCE_TOOL,
    RecordedGuidance,
    citation_hint,
    recorded_guidance,
    recorded_guidance_from_responses,
    unresolved_citations,
)
from sra_agent_core.tools.plan._guidance import (
    CITATION_ACTION,
    MAX_TOPICS,
    PRESCRIPTION_ACTION,
    RESULTS_PER_TOPIC,
    query_for_check,
    retrieve_plan_guidance,
)
from sra_agent_core.tools.plan._prescriptions import MAX_REMEDIATION_TEXTS, prescriptions_by_check
from sra_agent_core.tools.plan._schema import (
    CONTROL_TYPES,
    EPIC_FIELD_NAMES,
    GROUNDED_IN,
    PLAN_SCHEMA_VERSION,
    PRESCRIBED_REMEDIATION,
    RESOLVED_FIELDS,
    SECURITY_CAPABILITIES,
    STORIES_KEY,
    STORY_FIELD_NAMES,
    STORY_FIELDS,
    AcceptanceCriterion,
    StoryField,
    epic_index,
    example_story,
    expected_shape,
)
from sra_agent_core.tools.plan._tools import save_user_stories, unverified_actions
from sra_agent_core.tools.plan._validate import validate_plan

__all__ = [
    # Tools
    "save_user_stories",
    # The note save_user_stories returns for an unverified plan
    "unverified_actions",
    # The retrieval a plan is written from, and the two rules it carries on its payload
    "retrieve_plan_guidance",
    "CITATION_ACTION",
    "PRESCRIPTION_ACTION",
    # The per-call topic cap, the passages asked for per topic and the query built for a check
    "MAX_TOPICS",
    "RESULTS_PER_TOPIC",
    "query_for_check",
    # The persisted shape, for the export that reads it and the validator that refuses against it
    "PLAN_SCHEMA_VERSION",
    "STORIES_KEY",
    "STORY_FIELDS",
    "STORY_FIELD_NAMES",
    "EPIC_FIELD_NAMES",
    "PRESCRIBED_REMEDIATION",
    "GROUNDED_IN",
    "RESOLVED_FIELDS",
    # The fixed values an epic's security_capability takes
    "SECURITY_CAPABILITIES",
    # The fixed values a story's control_type takes
    "CONTROL_TYPES",
    "StoryField",
    "AcceptanceCriterion",
    "epic_index",
    # Generated from the table: what the writer's refusal quotes back
    "expected_shape",
    "example_story",
    # The assessment's own prescriptions, read by the guidance tool and copied into the plan by the
    # writer -- one reader, so the two cannot disagree about which fix belongs to which check
    "prescriptions_by_check",
    "MAX_REMEDIATION_TEXTS",
    # Validation and provenance, exported so tests exercise them without a filesystem round trip
    "validate_plan",
    "recorded_guidance",
    # The same record read off a run's responses, to validate a plan without a project directory
    "recorded_guidance_from_responses",
    "RETRIEVE_KNOWLEDGE_TOOL",
    "RETRIEVE_PLAN_GUIDANCE_TOOL",
    "RecordedGuidance",
    "unresolved_citations",
    "citation_hint",
]
