# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Deciding whether an environment satisfies each SRA check, deterministically.

This is the half of the assessment the tools package does not do. ``sra_agent_core.tools`` retrieves
evidence, what recorders exist, what the trail's configuration is, and ``sra_agent_core.checks``
says what each check is and how to remediate it. Neither says whether the environment passes, and
until this package existed the only thing that did was a model reading prose. So a finding's
verdict was as reliable as a model's summary of an API response, and a gap it could not map to a
check id was recorded with an empty check_id, title and severity.

Here every verdict is code over a tool response:

* only a **FAIL** becomes a finding, and it carries the observation and the failure branch it hit;
* a **PASS** writes nothing;
* a **SKIP** is a check that was *not evaluated*, wrong account for it, the evidence call failed,
  no tool retrieves what it needs, and is recorded as unassessed so it is never mistaken for a
  pass. This is the distinction the package is built around: both write no finding, but resolution
  reads "absent from the batch" as "the gap is fixed", and applying that to a check nobody looked
  at reports a customer's real gap as closed.

The implementation is split across ._runner (the end-to-end run), ._engine (one service's table,
and accounting for every check it does not run), ._scope (which account and regions, and which
checks may be evaluated from here), ._evidence (one tool call reduced to data-or-reason),
._verdict (the vocabulary every predicate returns) and one ``_<service>`` module per service
holding its predicates. This module is the public shim; import from here.
"""

from sra_agent_core.assess._runner import (
    SERVICE_MODULES,
    AssessmentReport,
    ServiceModule,
    run_assessment,
)
from sra_agent_core.assess._scope import AssessmentScope, resolve_scope
from sra_agent_core.assess._verdict import (
    VALID_VERDICTS,
    VERDICT_FAIL,
    VERDICT_PASS,
    VERDICT_SKIP,
    Unassessable,
    Verdict,
)

__all__ = [
    # Running an assessment
    "run_assessment",
    "AssessmentReport",
    # Data
    "Verdict",
    "AssessmentScope",
    # Vocabulary
    "VERDICT_PASS",
    "VERDICT_FAIL",
    "VERDICT_SKIP",
    "VALID_VERDICTS",
    # Raised by a predicate whose evidence is missing; exported so a service module outside this
    # package could add predicates without importing a private module.
    "Unassessable",
    # Which services are assessed, and how the scope is resolved. Exported for the coverage test
    # and for a caller that wants to report what a run would cover before making one, not because
    # anything outside this package should be running a single service by hand.
    "SERVICE_MODULES",
    "ServiceModule",
    "resolve_scope",
]
