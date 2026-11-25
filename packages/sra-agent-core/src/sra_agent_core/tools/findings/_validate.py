# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Per-item validation for record_findings.

NOT exposed as @tool functions. Every rejection here is a field that would otherwise reach
findings.json empty or wrong, which is the failure this whole subpackage exists to prevent.

Rejections are per item and carry a reason written for the agent to act on rather than for
a log: an unknown check id lists the valid ids for that service, and a missing remediation
selector enumerates the variants. A rejection the agent cannot act on just becomes a retry
with the same mistake.
"""

from typing import Any, Dict, List, Optional, Tuple

from sra_agent_core.checks import CheckDefinition, checks_for_service, get_check
from sra_agent_core.helpers import is_account_id, is_region_code
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools.findings._models import REGION_GLOBAL, identity_of
from sra_agent_core.tools.findings._remediation import for_display, substitute, validate_context

# Caller-supplied keys record_findings accepts. Anything else is rejected rather than
# ignored: a model passing "severity" or "title" is trying to author a registry-owned
# field, and silently dropping it would hide that from whoever reads the prompt output.
#
# remediation_context is the one key that reaches the remediation text, and it still is not
# authoring it: the caller supplies values for the placeholders the registry's text already
# carries, and an unrecognised name changes nothing.
_ALLOWED_KEYS = frozenset(
    {
        "check_id",
        "account_id",
        "region",
        "existing_value",
        "gap_description",
        "remediation_variant",
        "remediation_context",
    }
)

# The one rejection record_findings tests for by identity rather than by wording: it means
# "this entry is valid apart from naming no account", which is the only way an entry can
# consume the caller-account default. A module constant so the `is` check in _record cannot
# be broken by rewording the sentence, and so the two cannot drift the way a predicate
# duplicating this function's conditions did.
#
# Returned by validate_unassessed as well as validate_item, because an exemption leaves the
# account to the credentials exactly as a finding does, and record_findings has to be able to
# ask both the same question with the same answer.
ACCOUNT_UNRESOLVED = (
    "account_id could not be determined from the current credentials; supply it explicitly"
)

# Registry-owned fields, named separately so the rejection can say why rather than just
# listing the allowed keys.
_REGISTRY_OWNED_KEYS = frozenset(
    {
        "title",
        "service",
        "account_type",
        "severity",
        "base_severity",
        "check_logic",
        "remediation_steps",
        "status",
        "first_seen_at",
        "last_seen_at",
        "resolved_at",
    }
)


def _account_id_rejection(label: str, account_id: str) -> str:
    """Build the rejection for a malformed account id.

    Args:
        label: Where the id came from, for the leading noun ("account_id" or
            "assessed account_id").
        account_id: The value the caller supplied.

    Returns:
        The rejection sentence.
    """
    return f"{label} must be 12 digits with no dashes, got {quote_untrusted(repr(account_id))}"


def _region_rejection(label: str, region: str, tail: str) -> str:
    """Build the rejection for a string that is not shaped like a region code.

    Args:
        label: Where the region came from, for the leading noun.
        region: The value the caller supplied.
        tail: The consequence or alternative, appended after the shared opening.

    Returns:
        The rejection sentence.
    """
    return (
        f"{label} {quote_untrusted(repr(region))} is not an AWS region code; supply one like "
        f'"us-east-1". {tail}'
    )


def _known_ids_hint(check_id: str) -> str:
    """Build the "did you mean" tail of an unknown-check_id rejection.

    Args:
        check_id: The id the caller supplied.

    Returns:
        A sentence listing the ids for the service the caller seems to have meant, or the
        available services when the id gives no usable hint.
    """
    # "SRA-CONFIG-99" -> "CONFIG": enough to list the right service's ids even when the
    # number is wrong, which is the common case.
    parts = check_id.upper().split("-")
    if len(parts) >= 2:
        candidates = checks_for_service(parts[1])
        if candidates:
            return " Valid ids for that service: " + ", ".join(c.check_id for c in candidates)
    return " Call list_sra_checks to see the available check ids."


def _validate_remediation(
    check: CheckDefinition, item: Dict[str, Any], account_id: str
) -> Tuple[Optional[str], Optional[str]]:
    """Select the remediation variant this finding should carry, and fill its placeholders.

    A check has one remediation string per failure branch, so which one applies is a fact
    about what the assessment observed and only the caller knows it. Single-variant checks
    fill themselves in; multi-variant checks require the selector, and the rejection lists
    the options so the retry is informed rather than a guess.

    Substitution happens here rather than in the caller so the registry stays the owner of
    the text: what crosses the boundary is a map of observed values, and the prose it goes
    into is never supplied from outside.

    Args:
        check: The registry row for this finding.
        item: The caller-supplied finding dict.
        account_id: The finding's resolved account, aliased onto the ``{self.account_id}``
            placeholder that 27 registry rows carry.

    Returns:
        A ``(remediation_steps, rejection)`` pair; exactly one is non-None.
    """
    context, rejection = validate_context(item.get("remediation_context"))
    if rejection:
        return None, rejection

    variants = check.remediation_variants
    if not variants:
        # is_complete is checked before this, so an extracted row always has at least one
        # variant. Guarded anyway: a hand-edited registry must not produce an empty field.
        return None, (f"{check.check_id} carries no remediation text, so it cannot back a finding")

    raw = item.get("remediation_variant")
    if len(variants) == 1:
        if raw is not None and raw != 0:
            return None, (
                f"{check.check_id} has exactly one remediation variant; "
                f"remediation_variant must be 0 or omitted, got {quote_untrusted(repr(raw))}"
            )
        return substitute(variants[0], context, account_id), None

    if raw is None:
        listing = "; ".join(f"{i}: {for_display(text)}" for i, text in enumerate(variants))
        return None, (
            f"{check.check_id} has {len(variants)} remediation variants, one per failure "
            f"branch, so remediation_variant is required. Pick the one matching what you "
            f"observed -- {listing}"
        )

    if not isinstance(raw, int) or isinstance(raw, bool):
        return None, (f"remediation_variant must be an integer index, got {type(raw).__name__}")
    if not 0 <= raw < len(variants):
        return None, (
            f"remediation_variant {raw} is out of range for {check.check_id}, which has "
            f"{len(variants)} variants (0-{len(variants) - 1})"
        )
    return substitute(variants[raw], context, account_id), None


def _validate_region(check: CheckDefinition, item: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    """Resolve and check the region a finding is reported against.

    The registry knows whether a check reports per region or once per account, so a global
    check carrying a concrete region and a regional check carrying none are both errors this
    can catch without any AWS call.

    The region is lowercased before anything else, because it is part of the finding's
    identity: "US-EAST-1" and "us-east-1" name one region but would key two findings, and
    the second spelling would also miss the assessed scope and so never resolve.

    Args:
        check: The registry row for this finding.
        item: The caller-supplied finding dict.

    Returns:
        A ``(region, rejection)`` pair; the region is "" when rejected.
    """
    raw = str(item.get("region", "") or "").strip().lower()

    if not check.is_regional:
        if raw and raw != REGION_GLOBAL:
            return "", (
                f"{check.check_id} is a global check, which reports once per account, so "
                f'its region must be "{REGION_GLOBAL}", not {quote_untrusted(repr(raw))}'
            )
        return REGION_GLOBAL, None

    if not raw:
        return "", (
            f"{check.check_id} is a regional check, so region is required; supply the "
            f"region you assessed"
        )
    if raw == REGION_GLOBAL:
        return "", (
            f'{check.check_id} is a regional check, so its region cannot be "'
            f'{REGION_GLOBAL}"; supply the region you assessed'
        )
    if not is_region_code(raw):
        return "", _region_rejection(
            "region",
            raw,
            "The region is part of a finding's identity, so a malformed one records a gap "
            "nothing can match on a later run",
        )
    return raw, None


def validate_item(
    item: Any, default_account_id: str
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate one caller-supplied finding and resolve its registry-derived fields.

    Pure: no AWS call and no I/O, which is what lets record_findings run this over the raw
    batch with an empty default to ask whether any entry would consume the caller account,
    before deciding to resolve one. The account is therefore checked last, so a rejection of
    ``ACCOUNT_UNRESOLVED`` carries that meaning and nothing weaker.

    Args:
        item: One entry of the tool's ``findings`` argument, of unverified shape.
        default_account_id: The account resolved from the current credentials, used when the
            caller does not name one. Pass "" to ask whether this entry would need it: the
            answer is a rejection identical to ``ACCOUNT_UNRESOLVED``.

    Returns:
        A ``(resolved, rejection)`` pair; exactly one is non-None. ``resolved`` carries the
        CheckDefinition plus the validated account_id, region, remediation and prose, ready
        for Finding.from_check.
    """
    if not isinstance(item, dict):
        return None, f"each finding must be a JSON object, got {type(item).__name__}"

    unknown = set(item) - _ALLOWED_KEYS
    if unknown:
        owned = sorted(unknown & _REGISTRY_OWNED_KEYS)
        if owned:
            return None, (
                f"{owned} come from the check registry and must not be supplied; pass "
                f"check_id and they are filled in for you"
            )
        return None, (
            f"unknown key(s) {quote_untrusted(repr(sorted(unknown)))}; allowed keys are "
            f"{sorted(_ALLOWED_KEYS)}"
        )

    check_id = str(item.get("check_id", "") or "").strip()
    if not check_id:
        return None, "check_id is required; every finding must name the check it came from"

    check = get_check(check_id)
    if check is None:
        return None, (
            f"unknown check_id {quote_untrusted(repr(check_id))}.{_known_ids_hint(check_id)}"
        )
    if not check.is_complete:
        # A docs-origin row reserves an id without carrying severity or remediation, which
        # is exactly the hollow finding this tool exists to prevent.
        return None, (
            f"{check_id} is catalogued but has no implementation to draw severity and "
            f"remediation from, so it cannot back a finding"
        )

    region, rejection = _validate_region(check, item)
    if rejection:
        return None, rejection

    # Resolved here but not judged until the end, and the two are separate on purpose. The
    # remediation text needs the value, because {self.account_id} appears in 27 registry rows
    # and substitute fills it from this argument. Whether its absence rejects the entry is the
    # question deferred below, so an empty string is passed through rather than returned on:
    # nothing is concluded from it here, and a row carrying the placeholder keeps it verbatim,
    # which is what substitute does with anything it has no value for.
    account_id = str(item.get("account_id", "") or "").strip() or default_account_id

    remediation, rejection = _validate_remediation(check, item, account_id)
    if rejection:
        return None, rejection

    for field in ("existing_value", "gap_description"):
        if not str(item.get(field, "") or "").strip():
            return None, (
                f"{field} is required and must be non-empty: it is the evidence that "
                f"distinguishes this finding from the check definition"
            )

    # Judged last, so ACCOUNT_UNRESOLVED means "valid apart from naming no account" and
    # nothing weaker. record_findings runs this function over the raw batch with an empty
    # default to decide whether to make the sts:GetCallerIdentity call at all, so an entry
    # rejected for its check id or its region must not reach this point and report a missing
    # account: that would resolve identity on behalf of an entry which could never have
    # consumed it, and on failure discard a batch none of whose writes needed it.
    #
    # The cost is rejection precedence: an entry wrong in the account and in the region now
    # reports the region. Deliberate, and the better order of the two -- an account id is the
    # one field the caller is usually right to omit.
    if not account_id:
        return None, ACCOUNT_UNRESOLVED
    if not is_account_id(account_id):
        return None, _account_id_rejection("account_id", account_id)

    return {
        "check": check,
        "account_id": account_id,
        "region": region,
        "remediation_steps": remediation,
        "existing_value": str(item["existing_value"]).strip(),
        "gap_description": str(item["gap_description"]).strip(),
    }, None


def validate_unassessed(
    unassessed: Any, default_account_id: str
) -> Tuple[List[str], Optional[str]]:
    """Validate the identities the caller could not evaluate this run.

    Deliberately laxer than validate_item: an unassessed entry records only that a check went
    unevaluated, so there is no evidence, no remediation and no severity to get wrong. An
    unknown check id is still rejected, because an identity that matches no written row would
    exempt nothing and would hide a typo in whichever predicate table produced it.

    Args:
        unassessed: The tool's ``unassessed`` argument: a list of
            {check_id, account_id, region} dicts.
        default_account_id: The account resolved from the current credentials, used when an
            entry does not name one. Pass "" to ask whether this list would need it: the answer
            is an error identical to ``ACCOUNT_UNRESOLVED``.

    Returns:
        An ``(identities, error)`` pair. The identities are in ``merge_findings``'s ``exempt``
        form, so nothing downstream re-derives the key.
    """
    if unassessed is None:
        return [], None
    if not isinstance(unassessed, list):
        return [], f"unassessed must be a list of objects, got {type(unassessed).__name__}"

    identities: List[str] = []
    for entry in unassessed:
        if not isinstance(entry, dict):
            return [], f"each unassessed entry must be an object, got {type(entry).__name__}"
        unknown = set(entry) - {"check_id", "account_id", "region"}
        if unknown:
            return [], (
                f"unknown key(s) {quote_untrusted(repr(sorted(unknown)))} in an unassessed entry; "
                f"it takes only check_id, account_id and region"
            )

        check_id = str(entry.get("check_id", "") or "").strip()
        if not check_id:
            return [], "each unassessed entry needs a check_id"
        check = get_check(check_id)
        if check is None:
            return [], (
                f"unknown check_id {quote_untrusted(repr(check_id))} in "
                f"unassessed.{_known_ids_hint(check_id)}"
            )

        account_id = str(entry.get("account_id", "") or "").strip() or default_account_id
        if not account_id:
            # ACCOUNT_UNRESOLVED rather than the malformed-id rejection, and by identity, so
            # record_findings can ask this function whether the list would consume the caller
            # account before deciding to resolve one. An exemption naming no account is not
            # malformed: it means the same thing a finding naming none does.
            return [], ACCOUNT_UNRESOLVED
        if not is_account_id(account_id):
            return [], _account_id_rejection("unassessed account_id", account_id)

        region, rejection = _validate_region(check, entry)
        if rejection:
            return [], rejection

        identities.append(identity_of(check_id, account_id, region))
    return identities, None


def validate_scope(scope: Any) -> Tuple[List[Tuple[str, str]], Optional[str]]:
    """Validate the caller's declared assessment scope.

    Regions are lowercased and shape-checked exactly as _validate_region does, because a
    scope entry is matched against a written row's region string. A scope of "US-EAST-1"
    that does not match the "us-east-1" rows it was meant to cover would silently resolve
    nothing, which looks identical to a clean re-assessment.

    Args:
        scope: The tool's ``assessed`` argument: a list of {account_id, region} dicts.

    Returns:
        A ``(pairs, error)`` pair. An empty list with no error means the caller declared no
        scope, in which case nothing is resolved and only upserts happen.
    """
    if scope is None:
        return [], None
    if not isinstance(scope, list):
        return [], f"assessed must be a list of objects, got {type(scope).__name__}"

    pairs: List[Tuple[str, str]] = []
    for entry in scope:
        if not isinstance(entry, dict):
            return [], f"each assessed entry must be an object, got {type(entry).__name__}"
        account_id = str(entry.get("account_id", "") or "").strip()
        region = str(entry.get("region", "") or "").strip().lower()
        if not is_account_id(account_id):
            return [], _account_id_rejection("assessed account_id", account_id)
        if not region:
            return [], (
                f'assessed entry for {account_id} needs a region ("{REGION_GLOBAL}" for '
                f"account-level checks)"
            )
        if region != REGION_GLOBAL and not is_region_code(region):
            return [], _region_rejection(
                "assessed region",
                region,
                f'Use "{REGION_GLOBAL}" for account-level checks',
            )
        pairs.append((account_id, region))
    return pairs, None
