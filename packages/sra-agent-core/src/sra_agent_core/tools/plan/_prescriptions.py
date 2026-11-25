# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The remediation an assessment prescribed, read back per check.

Two callers need the same fact and were never going to keep it in agreement by hand.
``retrieve_plan_guidance`` groups the open findings by check to decide what to retrieve guidance
for and what each gap already prescribes; ``save_user_stories`` needs those same texts to fill
into the story that closes the gap. The grouping is the part worth sharing: findings are recorded
per account and per region, a plan is written per check, and "one story per gap rather than one
per account" is a rule about the plan rather than about either tool.

Nothing here decides what a fix is. The remediation was resolved from the registry when the
finding was recorded -- see findings/_record.py, which refuses caller-supplied remediation for
exactly this reason -- and this only reads it back, deduplicated and capped. That is what lets the
writer copy these texts into the saved plan itself instead of asking a model to carry them across:
a model can put the prescription in a field of its own invention and, told the field does not
exist, drop the text rather than move it, so the plan says what to enable and never how.
"""

from typing import Any, Dict, FrozenSet, List, Mapping, Optional

from sra_agent_core.tools._context_io import (
    DESIGNATED_ACCOUNTS,
    DESIGNATION_ABSENT,
    designation_outcomes,
)
from sra_agent_core.tools.findings import is_open

# How many distinct remediation texts one check contributes. The prescription is resolved per
# account and region when a finding is recorded, so one check assessed across an organization can
# carry a differently filled-in command for every account, and all of them say the same thing.
MAX_REMEDIATION_TEXTS = 3

# The checks whose open finding is a prerequisite for the rest of a plan: there is no organization,
# or no security tooling or log archive account, and every other control assumes them. Read by the
# guidance, which marks their topics, and by the writer, which refuses a plan that does not fix
# them first.
ORGANIZATION_PREREQUISITE = "SRA-ORGANIZATIONS-01"
# The designated accounts' placement checks (-08/-09) are prerequisites only while context.json
# records that the organization has no such account. An existing account outside the Security OU
# is an ordinary gap.
ACCOUNT_PREREQUISITES = tuple(account.placement_check_id for account in DESIGNATED_ACCOUNTS)


def prescriptions_by_check(
    document: Optional[Dict[str, Any]], open_only: bool
) -> Dict[str, List[str]]:
    """Group an assessment's remediation texts by the check that prescribed them.

    Args:
        document: The parsed findings.json, or None when there is no assessment on record. Passed
            in rather than read here so one caller can read the file once and take both the
            prescriptions and the assessment timestamp from it.
        open_only: Whether to consider only findings that are still open. True for deciding what a
            plan has left to cover; False for reading back what was prescribed for a gap, which a
            story still needs to state after the gap is closed -- otherwise re-saving a plan after
            a re-assessment silently drops the steps from every story that has been remediated.

    Returns:
        A mapping of check id to its distinct remediation texts, capped at
        ``MAX_REMEDIATION_TEXTS``, in the order the findings file lists them. A check whose
        findings carry no remediation text still gets an entry with an empty list: it was assessed,
        which is a different fact from not appearing at all, and the guidance caller turns every
        key here into a topic whether or not there was a prescription to read.
    """
    # Insertion-ordered, so the checks come back in the order the assessment recorded them and the
    # remediation texts in the order they were observed.
    prescriptions: Dict[str, List[str]] = {}
    rows = (document or {}).get("findings")
    if not isinstance(rows, list):
        return prescriptions

    for row in rows:
        if not isinstance(row, dict) or (open_only and not is_open(row)):
            continue
        check_id = row.get("check_id")
        if not isinstance(check_id, str) or not check_id:
            continue
        texts = prescriptions.setdefault(check_id, [])
        steps = row.get("remediation_steps")
        if (
            isinstance(steps, str)
            and steps
            and steps not in texts
            and len(texts) < MAX_REMEDIATION_TEXTS
        ):
            texts.append(steps)
    return prescriptions


def _absent_account_checks(context: Optional[Mapping[str, Any]]) -> FrozenSet[str]:
    """The account checks whose account context.json records the organization as not having.

    Args:
        context: The parsed context.json, or None when there is none or it cannot be read.

    Returns:
        The subset of ``ACCOUNT_PREREQUISITES`` whose account is recorded as absent.
    """
    return frozenset(
        account.placement_check_id
        for account, outcome in designation_outcomes(context).items()
        if outcome == DESIGNATION_ABSENT
    )


def prerequisite_check_ids(
    document: Optional[Dict[str, Any]], context: Optional[Mapping[str, Any]]
) -> List[str]:
    """List the checks whose open findings a plan must close before anything else.

    Args:
        document: The parsed findings.json, or None when there is no assessment on record.
        context: The parsed context.json, or None when there is none or it cannot be read; then
            no account check is a prerequisite, the same as an account that was never discussed.

    Returns:
        The prerequisite check ids with an open finding, in the order the findings file lists
        them: SRA-ORGANIZATIONS-01 whenever it is open, and SRA-ORGANIZATIONS-08 or -09 while
        context.json records that the organization has no such account. Read from context.json
        rather than from the finding's text, so it holds when that text is reworded, and stops as
        soon as the customer names the account.
    """
    absent = _absent_account_checks(context)
    found: Dict[str, None] = {}
    rows = (document or {}).get("findings")
    if not isinstance(rows, list):
        return []
    for row in rows:
        if not isinstance(row, dict) or not is_open(row):
            continue
        check_id = row.get("check_id")
        if check_id == ORGANIZATION_PREREQUISITE:
            found[check_id] = None
        elif check_id in absent:
            found[check_id] = None
    return list(found)
