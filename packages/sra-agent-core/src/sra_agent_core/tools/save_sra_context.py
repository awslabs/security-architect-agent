# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Context update tool for Security Architect Agent for AWS.

Deep-merges provided updates into .sra/context.json without replacing the file
wholesale. Creates the .sra/ directory and context.json if they do not exist.

Schema top-level keys:
    schema_version, created_at, updated_at, interview_answers, organization
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, FrozenSet, Mapping, Optional, Tuple

from strands import tool

from sra_agent_core.helpers import (
    ErrorResponse,
    ErrorType,
    ToolResponse,
    copy_new,
    error_response,
    filename_stamp,
    require_confirmation,
    resolve_working_dir,
    success_response,
    unexpected_error,
    validation_error,
    write_text_atomic,
)
from sra_agent_core.helpers.local_io import MAX_JSON_FILE_SIZE_BYTES, hash_regular_file
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools._approved_regions import REGION_REVIEW_KEY, reported_for, review_record
from sra_agent_core.tools._context_io import (
    _CONTEXT_FILE,
    _SRA_DIR,
    APPROVED_REGIONS_PATH,
    AUDIT_ACCOUNT,
    AUDIT_ACCOUNT_SOURCE_KEY,
    AUDIT_ACCOUNT_SOURCE_PATH,
    DESIGNATED_ACCOUNTS,
    FIELDS_BY_PATH,
    LOG_ARCHIVE_ACCOUNT,
    REQUIRED_INTERVIEW_FIELDS,
    SOURCE_CUSTOMER,
    SOURCE_PROPOSED,
    VALID_ANSWER_SOURCES,
    DesignatedAccount,
    InterviewField,
    backup_name,
    ensure_sra_dirs,
    get_sra_dir,
    new_context,
    read_context_json,
    sra_refusal,
    sra_state_lock,
)
from sra_agent_core.tools._designated_accounts import (
    AUDIT_ACCOUNT_PATH,
    registered_values,
    was_proposed,
)

logger = logging.getLogger(__name__)

# The account id's own key, the half of AUDIT_ACCOUNT_PATH under the organization section. Derived
# from that path rather than spelled again, so the key this writer records provenance for cannot
# drift from the key the proposal was made against.
_AUDIT_ACCOUNT_KEY = AUDIT_ACCOUNT_PATH.split(".")[1]
_APPROVED_REGIONS_KEY = APPROVED_REGIONS_PATH.split(".")[1]

# Derive allowed subkeys from the canonical REQUIRED_INTERVIEW_FIELDS definition.
# This ensures save_sra_context rejects typos and stays in sync with load_sra_context.
_ALLOWED_INTERVIEW_KEYS: FrozenSet[str] = frozenset(
    field.persisted_path.split(".")[1]
    for field in REQUIRED_INTERVIEW_FIELDS.values()
    if field.persisted_path.startswith("interview_answers.")
)

_ALLOWED_ORGANIZATION_KEYS: FrozenSet[str] = (
    frozenset(
        field.persisted_path.split(".")[1]
        for field in REQUIRED_INTERVIEW_FIELDS.values()
        if field.persisted_path.startswith("organization.")
    )
    | {
        # Not an interview field, and deliberately not declared as one: it is a fact about an answer
        # rather than an answer, and a declared field is a question the interview asks. Allowed here
        # because the writer has to be able to record it, see AUDIT_ACCOUNT_SOURCE_KEY for what it
        # decides and normalized by _normalize_answer_source rather than through the field registry.
        AUDIT_ACCOUNT_SOURCE_KEY,
    }
    | {
        # The same kind of key: each says the organization has no such account, see
        # _ACCOUNTS_BY_ABSENT_KEY.
        account.absent_key
        for account in DESIGNATED_ACCOUNTS
    }
)

# Each "the organization has no such account" key, and the designated account it is about. True is
# the only value ever stored, with that account's id stored as null; false is accepted on a write
# only to withdraw a recorded absence and is never written. See _settle_absence for how the pair is
# written together and _drop_superseded_absence for how a later answer replaces it.
_ACCOUNTS_BY_ABSENT_KEY: Mapping[str, DesignatedAccount] = {
    account.absent_key: account for account in DESIGNATED_ACCOUNTS
}

# The context.json schema: all valid top-level keys.
# Schema evolution: to add a new top-level key, add it to this set. Subkeys under
# interview_answers and organization are derived automatically from
# REQUIRED_INTERVIEW_FIELDS and require no changes here. A new key that is not an object of
# answers also needs a rule in _normalize_updates -- only interview_answers and organization are
# coerced and shape-checked, so anything else is merged as sent and appears in the confirmation
# summary as a single value.
# Note: created_at and updated_at are included for schema completeness but are
# rejected earlier in _normalize_updates (they're managed automatically). They will
# never reach the unknown-keys check. They remain here so the set documents the
# full file schema, not just the caller-writable subset.
_ALLOWED_TOP_LEVEL_KEYS: FrozenSet[str] = frozenset(
    {
        "schema_version",
        "created_at",
        "updated_at",
        "interview_answers",
        "organization",
        REGION_REVIEW_KEY,
    }
)


def _normalize_field_value(field: InterviewField, value: Any) -> Tuple[Any, Optional[str]]:
    """Put one answer into its declared shape, or say why it cannot be stored.

    Normalizing rather than only validating, because the two rejections this replaced were
    both of answers that were correct. "Okta" for identity_provider was rejected for not being
    a list, and ``null`` for log_archive_account_id -- the agent's only way to say the customer
    has no log archive account -- was rejected for not being a str. Neither error named a value
    that would have worked, so the agent retried the same call and then abandoned the field.

    An empty or blank value is refused even though it type-checks -- see
    ``InterviewField.is_empty``, which both this and load_sra_context judge by. Empty is how an
    unanswered field looks on disk, so storing it would make "asked and there is none"
    indistinguishable from "never asked", and load_sra_context would put the question again.
    ``null`` is the storable form of an answered-with-nothing, on the fields where that is a
    real answer.

    Args:
        field: The field being written.
        value: The value as supplied by the caller.

    Returns:
        ``(stored_value, None)`` with the value in its declared shape, or ``(None, message)``
        naming what to send instead. The message is written for the agent to act on, so it
        carries an example of an accepted value.
    """
    if value is None:
        if field.declinable:
            return None, None
        return None, (
            f"Field '{field.persisted_path}' does not accept null: the answer is required "
            f"before this workflow can proceed, so ask the customer rather than recording "
            f"that there is none. Example: {json.dumps(field.example)}."
        )

    # Before coercion, so an empty string sent for a list field is refused rather than wrapped
    # into the one-element list [""], which type-checks and says nothing. The emptiness rule
    # itself is the field's, so load_sra_context re-asks exactly what this refuses.
    has_entries = isinstance(value, list) and any(
        item is not None and str(item).strip() for item in value
    )
    if field.is_empty(value) and field.item_rule and has_entries:
        return None, (
            f"Field '{field.persisted_path}' needs at least one entry that is one of "
            f"{field.item_rule}, and none of {quote_untrusted(repr(value))} is."
        )
    if field.is_empty(value):
        if field.declinable:
            return None, (
                f"Field '{field.persisted_path}' cannot be empty. Send the customer's answer, "
                f"or null if they were asked and have none — an empty "
                f"{field.type_name} reads as never asked and the question would come back."
            )
        return None, (
            f"Field '{field.persisted_path}' cannot be empty. Send the customer's answer. "
            f"Example: {json.dumps(field.example)}."
        )

    original = value
    value = field.coerce(value)
    if value is not original:
        # The only trace a coercion leaves. Without it, "why does context.json say ['Okta'] when
        # I typed Okta" has no answer in the logs at all.
        #
        # coerce returns the value it was given when it changes nothing, so identity is the exact
        # test for "a coercion happened" and needs no type comparison to keep in agreement with
        # it. Shapes, not values: this path carries account ids and free-form prose about a
        # customer's conventions, and every other log line in this module names a file and a
        # count rather than anything the customer said.
        #
        # "before storing" because this runs per field during normalization: a call that coerces
        # one field and then fails validation on a later one writes nothing, and this line will
        # already have been emitted.
        logger.info(
            "Normalized %s from %s to %s before storing.",
            field.persisted_path,
            type(original).__name__,
            field.type_name,
        )

    if not isinstance(value, field.expected_type):
        # A list of several answers to a single-value field is the one wrong shape with a
        # recovery the agent can act on, and it is a plausible send rather than a mistake:
        # naming_conventions asks the customer to describe their conventions and they describe
        # two. coerce cannot join them -- that would invent the separator, the mirror of why it
        # does not split on commas -- so the message has to say what to send instead. Naming only
        # the type, as the generic case below does, left the agent retrying the identical call.
        if field.expected_type is str and isinstance(value, list):
            return None, (
                f"Field '{field.persisted_path}' takes a single value, got a list of "
                f"{len(value)}. Send one: combine the customer's answer into one string rather "
                f"than dropping any of it. Example: {json.dumps(field.example)}."
            )
        return None, (
            f"Field '{field.persisted_path}' must be a {field.type_name}, got "
            f"{type(value).__name__}. Example: {json.dumps(field.example)}."
        )

    # After coercion, so a string such as "us-east-1, us-west-2", wrapped into a one-entry list, is
    # judged like any other entry. Every entry, not just one: a typo kept beside valid regions is
    # saved, then dropped when the list is read with only a warning, and the customer is never told.
    if field.item_rule and isinstance(value, list):
        rejected = [item for item in value if not field.item_answers(item)]
        if rejected:
            return None, (
                f"Field '{field.persisted_path}' takes only {field.item_rule}, one per list entry, "
                f"and {quote_untrusted(repr(rejected))} {'is' if len(rejected) == 1 else 'are'} "
                f"not. Send each as its own entry, and check any you cannot read with the customer "
                f"rather than dropping it. Example: {json.dumps(field.example)}."
            )

    return value, None


def _deep_merge(base: Dict[str, Any], updates: Dict[str, Any]) -> Dict[str, Any]:
    """Recursively merge updates into base without overwriting sibling fields.

    For each key in updates:
    - If both base[key] and updates[key] are dicts, recurse.
    - Otherwise, updates[key] replaces base[key].

    Args:
        base: The existing context dict (mutated in place).
        updates: New values to merge in.

    Returns:
        The mutated base dict with updates applied.
    """
    for key, value in updates.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def _normalize_answer_source(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Check a recorded provenance value against the two things it can be.

    Closed rather than free text, and rejected rather than coerced, because the assessment branches
    on it: a spelling nothing recognises would be read as neither ``customer`` nor ``proposed``, and
    a reader that has to guess between "attested to" and "derived" would guess in the direction that
    turns four checks into a PASS establishing nothing.

    Args:
        value: What the caller sent.

    Returns:
        ``(source, None)``, or ``(None, message)`` naming the two accepted values.
    """
    if not isinstance(value, str) or value.strip() not in VALID_ANSWER_SOURCES:
        return None, (
            f"{AUDIT_ACCOUNT_SOURCE_PATH} must be one of {sorted(VALID_ANSWER_SOURCES)}, "
            f"got {quote_untrusted(repr(value))}. Use {SOURCE_CUSTOMER!r} for an account the "
            f"customer named or confirmed, and {SOURCE_PROPOSED!r} for one this tool derived that "
            "they have not."
        )
    return value.strip(), None


def _shown(value: Any) -> str:
    """Render a rejected value as JSON, quoting it as data unless it cannot carry text.

    Args:
        value: What the caller sent.

    Returns:
        ``null``, a number or a boolean as is, and anything that can hold free text, a string, a
        list or an object, quoted.
    """
    text = json.dumps(value)
    if value is None or isinstance(value, (bool, int, float)):
        return text
    return quote_untrusted(text)


def _normalize_absent_flag(key: str, value: Any) -> Tuple[Any, Optional[str]]:
    """Validate one "the organization has no such account" key.

    True records the absence. False withdraws one recorded earlier, for a customer correcting
    "we don't have one": it is removed from the file after the merge and never stored, because a
    stored false would be a second way of saying nothing, and a later reader would have to decide
    whether it means "has one" or "was never asked".

    Args:
        key: The key, for the message.
        value: What the caller sent.

    Returns:
        ``(value, None)`` for true or false, or ``(None, message)`` for anything else.
    """
    if isinstance(value, bool):
        return value, None
    id_key = _ACCOUNTS_BY_ABSENT_KEY[key].id_key
    return None, (
        f"organization.{key} must be true or false, got {_shown(value)}. Send true, with "
        f"organization.{id_key} as null, when the customer says the organization has no such "
        "account. Send false to withdraw a recorded absence, and leave the key out otherwise."
    )


def _settle_absence(organization: Dict[str, Any]) -> Optional[str]:
    """Write each "no such account" key together with a null id, or refuse the pair it contradicts.

    Args:
        organization: The normalized organization section, modified in place: an absent key sent
            without its id gets the id as null, which is the only id it can stand beside.

    Returns:
        None, or the message refusing an absent key sent beside a real account id.
    """
    for account in DESIGNATED_ACCOUNTS:
        if organization.get(account.absent_key) is not True:
            # False withdraws a recorded absence and may travel with an id or with none.
            continue
        if organization.get(account.id_key) is not None:
            return (
                f"organization.{account.absent_key} says the organization has no such account, and "
                f"organization.{account.id_key} names one "
                f"({quote_untrusted(str(organization[account.id_key]))}). Send the id if the "
                f"customer has the account, or true for {account.absent_key} with {account.id_key} "
                f"null if they do not -- not both."
            )
        if account.source_key and account.source_key in organization:
            # Refused like the id above rather than dropped after the merge: provenance describes
            # an id, and this write says there is none.
            return (
                f"organization.{account.absent_key} says the organization has no such account, "
                f"so there is no id for organization.{account.source_key} to describe. Send "
                f"one or the other, not both."
            )
        organization[account.id_key] = None
    return None


def _drop_superseded_absence(merged: Dict[str, Any], normalized: Dict[str, Any]) -> None:
    """Remove what a write replaces: a "no such account" key, or the provenance of a removed id.

    A deep merge cannot delete a key, so without this a customer who said they had no log archive
    account and later named one would keep failing SRA-ORGANIZATIONS-09: the stale key would stay
    beside the new id. A real id replaces it, and so does the key sent as false, which is how an
    absence is withdrawn without naming an account ("I'd rather not say" after "we don't have
    one"); the false itself is removed here too, so it is never stored. A null id sent without the
    key is what an agent re-sending the organization section to add another answer carries, so it
    leaves the recorded absence alone rather than quietly turning it into a declination.

    Recording that the organization has no such account also drops the provenance recorded for the
    id it replaces (``security_tooling_account_source``), which no longer describes anything on
    file.

    Args:
        merged: The document about to be written, modified in place.
        normalized: The update that was merged into it.
    """
    sent = normalized.get("organization")
    recorded = merged.get("organization")
    if not isinstance(sent, dict) or not isinstance(recorded, dict):
        return
    for account in DESIGNATED_ACCOUNTS:
        flag = sent.get(account.absent_key)
        if flag is False or (isinstance(sent.get(account.id_key), str) and flag is None):
            recorded.pop(account.absent_key, None)
        if flag is True and account.source_key:
            recorded.pop(account.source_key, None)


# What a "we have no such account" answer contradicts, by designated account, with {accounts} the
# accounts the organization's records named while proposing it.
_CONTRADICTIONS: Mapping[str, str] = {
    AUDIT_ACCOUNT.id_key: (
        "This contradicts the organization's delegated-administrator registrations, which name "
        "{accounts} as administering its security services. Put that to the customer: if one is "
        "their security tooling account, save its id, which replaces the recorded absence."
    ),
    LOG_ARCHIVE_ACCOUNT.id_key: (
        "This contradicts the organization's own records, which suggested {accounts} as its log "
        "archive account, from its Control Tower landing zone or an account's name. Put that to "
        "the customer: if one is their log archive account, save its id, which replaces the "
        "recorded absence."
    ),
}


def _contradicted_absence(normalized: Dict[str, Any], working_directory: str) -> str:
    """Say what an "we have no such account" answer contradicts, or "".

    A delegated-administrator registration, the Control Tower landing zone or an account's name
    names an account the organization has, whether it was proposed or was one side of a conflict.
    Read from what this process recorded while proposing for this project, which makes no AWS
    call. The same text goes in the dry run's summary and in the write's ``warnings``, so the dry
    run and the saved result say the same thing.

    Args:
        normalized: The update about to be written.
        working_directory: The project being written to, resolved.

    Returns:
        One sentence per designated account the write records as absent while a record named one,
        in DESIGNATED_ACCOUNTS order and joined with a space, or "" when nothing contradicts it.
    """
    organization = normalized.get("organization")
    if not isinstance(organization, dict):
        return ""
    sentences = []
    for account in DESIGNATED_ACCOUNTS:
        if organization.get(account.absent_key) is not True:
            continue
        registered = registered_values(account.id_path, working_directory)
        if registered:
            sentences.append(_CONTRADICTIONS[account.id_key].format(accounts=", ".join(registered)))
    return " ".join(sentences)


def _normalize_section(
    obj: Any,
    key: str,
    allowed_keys: FrozenSet[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Normalize one nested object (interview_answers or organization).

    Args:
        obj: The value the caller sent for this key.
        key: The top-level key being normalized (e.g., "interview_answers").
        allowed_keys: The set of allowed subkeys for this object.

    Returns:
        ``(normalized_section, None)``, a new dict holding each field's stored value, or
        ``(None, message)`` for the first subkey that cannot be stored. Subkeys are walked in
        the order the caller sent them, so the same bad call always reports the same defect.
    """
    if not isinstance(obj, dict):
        return None, f"{key} must be a JSON object (dict)."

    # The same rule as the empty-updates check one level up. An empty section merged fine, wrote
    # nothing, and still reported success with the section in written_keys -- so an agent that
    # sent its answers under the wrong key was told the save had worked.
    if not obj:
        return None, (
            f"{key} must not be empty. Send the answers to persist under it, keyed by the "
            f"last segment of each field's persisted_path."
        )

    unknown_subkeys = set(obj.keys()) - allowed_keys
    if unknown_subkeys:
        return None, (
            f"Unknown {key} key(s): {quote_untrusted(repr(sorted(unknown_subkeys)))}. "
            f"Allowed keys: {sorted(allowed_keys)}"
        )

    normalized: Dict[str, Any] = {}
    for field_key, value in obj.items():
        if f"{key}.{field_key}" == AUDIT_ACCOUNT_SOURCE_PATH:
            # The one allowed subkey with no field behind it, because it describes an answer instead
            # of being one.
            stored, error = _normalize_answer_source(value)
        elif key == "organization" and field_key in _ACCOUNTS_BY_ABSENT_KEY:
            stored, error = _normalize_absent_flag(field_key, value)
        else:
            # Indexed, not .get(): allowed_keys is derived from the registry and the unknown-subkey
            # check above has already rejected anything outside it, so every surviving subkey has a
            # field. A miss here would be the registry disagreeing with itself, which should raise
            # rather than write a value no rule was applied to.
            field = FIELDS_BY_PATH[f"{key}.{field_key}"]
            stored, error = _normalize_field_value(field, value)
        if error is not None:
            return None, error
        normalized[field_key] = stored

    return normalized, None


def _normalize_updates(updates: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate the updates dict against the context.json schema and return the form to merge.

    Checks:
    - updates must be a non-empty dict
    - All top-level keys must be in the allowed set
    - interview_answers, if present, must be a dict with valid subkeys and storable values
    - organization, if present, must be a dict with valid subkeys and storable values
    - schema_version, created_at, updated_at are rejected (managed automatically)

    Returns the value to write rather than only a verdict, because the field values are
    coerced on the way through (see ``_normalize_field_value``) and the merge must see the
    coerced form, not the original. The caller's dict is never mutated.

    Args:
        updates: The caller-provided updates dict.

    Returns:
        ``(normalized, None)`` where normalized is safe to deep-merge, or ``(None, message)``
        on the first defect found.
    """
    if not isinstance(updates, dict):
        return None, "updates must be a JSON object (dict)."

    if not updates:
        return None, "updates must not be empty."

    # Reject caller-controlled managed fields
    for managed_field in ("created_at", "updated_at", "schema_version", REGION_REVIEW_KEY):
        if managed_field in updates:
            return None, (
                f"'{managed_field}' is managed automatically and cannot be set directly. "
                f"Remove it from updates."
            )

    # Check for unknown top-level keys
    unknown_keys = set(updates.keys()) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_keys:
        return None, (
            f"Unknown top-level key(s): {quote_untrusted(repr(sorted(unknown_keys)))}. "
            f"Allowed keys: {sorted(_ALLOWED_TOP_LEVEL_KEYS)}"
        )

    normalized: Dict[str, Any] = dict(updates)
    for key, allowed in (
        ("interview_answers", _ALLOWED_INTERVIEW_KEYS),
        ("organization", _ALLOWED_ORGANIZATION_KEYS),
    ):
        if key not in updates:
            continue
        section, error = _normalize_section(updates[key], key, allowed)
        if error is None and key == "organization" and section is not None:
            error = _settle_absence(section)
        if error is not None:
            return None, error
        normalized[key] = section

    return normalized, None


def _record_provenance(
    normalized: Dict[str, Any], existing: Dict[str, Any], working_directory: str
) -> None:
    """Settle where a written audit account came from, before the update is merged.

    The default that makes the guarantee hold. An agent that puts the proposal to the customer and
    records their confirmation says so, and its write is graded as an answer. An agent that skips
    that step and saves the suggestion writes nothing about provenance, so the value is recorded as
    what it is, and the four checks comparing a delegated administrator against the designated audit
    account skip with a reason saying what to do, instead of passing because a value was compared
    with itself.

    Two things it must not do, each of which would cost a customer four checks they had answered
    for. It must not stamp a value this process did not propose *for this project* -- see
    ``_designated_accounts._proposed`` for why the project belongs in that key. And it must not
    downgrade an attestation already on disk: an agent re-sending the organization section to add
    another answer carries the audit account id again without repeating its provenance, and stamping
    that write would merge ``proposed`` over the customer's recorded ``customer``.

    The recorded value is the authority for that second rule, rather than forgetting the proposal
    once it has been confirmed. Both would work, and one rule beats two: a remembered proposal is a
    hint about this process, while the file is what the assessment actually reads, so the file is
    what a write has to be checked against. It also holds for a confirmation made by an earlier
    process, which in-memory bookkeeping cannot see at all.

    Called after the existing document is read, which is what makes that rule possible, and before
    the merge, which is what makes it effective.

    Args:
        normalized: The update about to be merged, modified in place.
        existing: The document already on disk, read but not yet merged into.
        working_directory: The project being written to, resolved.
    """
    organization = normalized.get("organization")
    if not isinstance(organization, dict):
        return
    account_id = organization.get(_AUDIT_ACCOUNT_KEY)
    if not isinstance(account_id, str):
        return

    if AUDIT_ACCOUNT_SOURCE_KEY in organization:
        # The caller said where it came from, and is believed either way: one recording ``customer``
        # is making a claim it can be held to, and one recording ``proposed`` for a value it is only
        # parking is telling the truth about it.
        return
    if not was_proposed(AUDIT_ACCOUNT_PATH, account_id, working_directory):
        return
    recorded = existing.get("organization")
    if isinstance(recorded, dict):
        attested = str(recorded.get(AUDIT_ACCOUNT_SOURCE_KEY, "") or "").strip() == SOURCE_CUSTOMER
        same_account = str(recorded.get(_AUDIT_ACCOUNT_KEY, "") or "").strip() == account_id
        if attested and same_account:
            # Already attested to, for this same account. This write is adding something else.
            return

    logger.info(
        "%s was proposed for this project and the write does not say the customer confirmed it; "
        "recording it as %r",
        _AUDIT_ACCOUNT_KEY,
        SOURCE_PROPOSED,
    )
    organization[AUDIT_ACCOUNT_SOURCE_KEY] = SOURCE_PROPOSED


def _render_value(value: Any) -> str:
    """Render one pending value for the confirmation summary, short enough to scan.

    JSON rather than str(), so the summary uses the vocabulary the agent sent and the file will
    hold: a declination reads as ``null``, not ``None``, which is not a value any caller of this
    tool could have written.

    Args:
        value: The coerced value about to be written.

    Returns:
        The value as JSON, in full. It is not shortened: the person approves this summary in the
        server's own prompt, and text past a cut would be saved without being shown, then read
        back by the model in a later session.
    """
    return json.dumps(value, ensure_ascii=False)


def _describe_updates(normalized: Dict[str, Any]) -> str:
    """Render the pending write for the confirmation gate, as the customer has to see it.

    Sorted by section and by field, so the same call always produces the same summary and the
    customer is confirming against a stable reading of it rather than dict order.

    Args:
        normalized: The coerced updates, as ``_normalize_updates`` returned them. Today every
            surviving top-level value is a non-empty dict, but a scalar or list one is a
            supported way to extend the schema (see ``_ALLOWED_TOP_LEVEL_KEYS``), so a non-dict
            section is rendered whole rather than indexed into.

    Returns:
        One ``section.field = value`` clause per answer, or one ``section = value`` clause for a
        section that is not an object, each value in full and quoted as data.
    """
    clauses = []
    for section_key in sorted(normalized):
        section = normalized[section_key]
        # A dict is walked so each answer is confirmed by name; anything else is shown as one
        # value. Not an assertion, because this runs inside the gate: a top-level key added
        # later without a shape this understands must still produce a summary to approve rather
        # than a TypeError where the refusal should have been.
        if isinstance(section, dict):
            for field_key in sorted(section):
                clauses.append(
                    f"{section_key}.{field_key} = "
                    f"{quote_untrusted(_render_value(section[field_key]))}"
                )
        else:
            clauses.append(f"{section_key} = {quote_untrusted(_render_value(section))}")
    return "; ".join(clauses)


def _gate_state(effective_dir: str, replaces_unreadable: bool) -> Dict[str, Any]:
    """What a save's approval depends on beyond its arguments.

    Args:
        effective_dir: The project directory the save writes to.
        replaces_unreadable: Whether the save replaces an unreadable context.json.

    Returns:
        Whether the file is replaced, and the SHA-256 of context.json's bytes: "" when there is no
        such file, and "unreadable" when it cannot be read, is not a regular file or holds more
        than MAX_JSON_FILE_SIZE_BYTES, including a file that grows past it while it is read.
    """
    path = get_sra_dir(effective_dir) / _CONTEXT_FILE
    try:
        _, digest = hash_regular_file(path, MAX_JSON_FILE_SIZE_BYTES)
    except FileNotFoundError:
        digest = ""
    except OSError:
        digest = "unreadable"
    return {"replaces_unreadable": replaces_unreadable, "context_sha256": digest}


def _unreadable_context(read_error: ErrorResponse) -> ErrorResponse:
    """The reader's own error for an unreadable context.json, with how to discard it.

    The reader's message and error_type are kept rather than relabelled "corrupt": it also
    rejects a file that is merely too large, and load_sra_context reports the same file the same
    way.
    """
    return {
        **read_error,
        "message": (
            f"{read_error['message']} Fix the file, or ask the customer whether to discard it. If "
            f"they agree, call this tool again without customer_confirmed and with "
            f"confirm_overwrite_corrupt=True, and present that dry run: it says the existing file "
            f"is kept as a timestamped backup."
        ),
    }


def _context_changed_since_dry_run(read_error: Optional[ErrorResponse]) -> ErrorResponse:
    """Refuse a confirmed save whose context.json changed readability after its dry run was matched.

    Args:
        read_error: The reader's error now, or None when the file has become readable.

    Returns:
        A confirmation_required error asking for a new dry run when the file is readable now.
        When it has become unreadable, the reader's error with how to discard the file, which is
        what a new dry run would say.
    """
    if read_error:
        unreadable = _unreadable_context(read_error)
        return {
            **unreadable,
            "message": (
                f"Nothing was written: {_CONTEXT_FILE} could not be read when this save was "
                f"confirmed, though it could be read for the dry run. {unreadable['message']}"
            ),
        }
    return error_response(
        ErrorType.CONFIRMATION_REQUIRED,
        f"Nothing was written: {_CONTEXT_FILE} could be read when this save was confirmed, though "
        f"it could not be read for the dry run, so the dry run the customer approved no longer "
        f"describes this write. Call this tool again without customer_confirmed and present that "
        f"dry run.",
    )


@tool
def save_sra_context(
    updates: Dict[str, Any],
    working_directory: str = "",
    confirm_overwrite_corrupt: bool = False,
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Deep-merge updates into .sra/context.json without replacing the file.

    Writes nothing unless customer_confirmed is True. Called without it, this returns the
    values that would have been written for you to put to the customer, and touches nothing on
    disk — not even the .sra/ directory.

    Make this call before showing the customer what will be saved, and present the values it
    returns: a confirmed call with no matching dry run is refused, and the customer is asked
    again. A new dry run of this tool replaces its earlier one, so put every answer the customer is
    approving into one updates dict, such as the security tooling and log archive accounts
    together.

    Merges the provided updates dict into the existing context. Nested objects
    (interview_answers, organization) are merged recursively — sibling fields
    within those objects are preserved. Scalar fields at any level are replaced.

    IMPORTANT: List values are replaced wholesale, not appended. When updating a
    list field (e.g., compliance_frameworks), always send the complete desired list
    including any previously stored values. For example, to add "HIPAA" to an
    existing ["PCI DSS"], send ["PCI DSS", "HIPAA"] — not just ["HIPAA"].

    Send each answer in the shape load_sra_context's missing_fields entry shows in its
    example. A single answer to a list field may be sent as a bare string and is stored as a
    one-element list ("Okta" becomes ["Okta"]), but it is never split on punctuation: send
    ["Azure AD", "Okta"] rather than "Azure AD, Okta", which would be stored as one item.

    To record that a customer was asked and has no answer, send null for that field. Only
    fields whose missing_fields entry says "declinable": true accept null; on the rest the
    answer is required and null is rejected. A null is stored and the field is not asked
    again. Do not send an empty list, an empty string, or a list of blanks for this — all are
    rejected, because an empty value on disk is indistinguishable from a question never asked.

    The two designated accounts (security_tooling_account_id, log_archive_account_id) have three
    answers, and they are saved differently. An account id is saved as the id. "We don't have
    one", "none" or "not applicable" means the organization has no such account: send null for
    the id and true for its absent_key (security_tooling_account_absent or
    log_archive_account_absent) in the same call. "I'd rather not say" or "won't share" means the
    customer declined: send null with no absent_key. "Skip", "not sure" or "later" saves nothing,
    so the question returns next session. If a designated account was proposed to the customer,
    or its sources disagreed about it, AWS names one, so say so before recording that they have
    none; when this process saw that, the dry run says so too. To correct a recorded absent_key,
    send the account id, or for "I'd rather not say" send null for the id and false for its
    absent_key; false is never stored.

    Automatically manages timestamps:
    - Sets created_at on first write (file initialization).
    - Sets updated_at to the current UTC time on every write.
    Saving approved_regions also records, as region_review, the last regions report a
    load_sra_context in this project showed, so a difference the customer has answered is not
    raised again. To decline a region drift, save the list on record unchanged.

    Creates the .sra/ directory if it does not exist.

    Does not expose a delete operation — fields can only be added, updated, or set to null
    on a declinable field.

    If the existing context.json is corrupt (unparseable JSON), the save will fail
    unless confirm_overwrite_corrupt is True, in which case the corrupt file is
    preserved as a timestamped context.backup-<timestamp>.json and a fresh context is initialized.

    Args:
        updates: Dict of fields to merge into context.json. Must conform to its
            schema. Allowed top-level keys: interview_answers, organization.
            The keys schema_version, created_at, updated_at, and region_review are
            managed automatically and must not be included.
        working_directory: Base directory containing (or that will contain) the
            .sra folder. Defaults to the session's working directory if not specified.
        confirm_overwrite_corrupt: When True, allows re-initialization of a
            corrupt (unparseable) context.json. The corrupt file is preserved as a
            timestamped context backup before overwriting. Defaults to False.
        customer_confirmed: Whether the customer has approved this write. Set True only after
            presenting what will be written to the customer and receiving their explicit approval.
            Send it only on a call that repeats, with the same values, the dry run this tool just
            returned. Called without it, this writes nothing and returns the values it would have
            persisted for you to present.

    Returns:
        On success: {"status": "success", "data": {"written_keys": [...], "created": bool,
            "updated_at": str}}, plus a "warnings" list only when the write records that the
            organization has no security tooling or log archive account while something this
            process saw names one; put that warning to the customer.
        On failure: {"status": "error", "error_type": "validation"|"unexpected", "message": "..."}
        Unconfirmed: {"status": "error", "error_type": "confirmation_required", "message": "..."}
    """
    # Resolve working directory
    effective_dir, error = resolve_working_dir(working_directory)
    if error:
        return error

    # Validate updates against the schema and coerce each answer into its declared shape
    normalized, error_msg = _normalize_updates(updates)
    if normalized is None:
        return validation_error(error_msg or "updates could not be validated.")

    # Read, and only read, before the gate: an unreadable context.json is refused here, on the
    # dry run, so the customer is never asked to approve a save that would fail on it and no dry
    # run is used up by one. Discarding the file is its own question, asked first; the dry run
    # with confirm_overwrite_corrupt=True then says the file is kept as a backup, so the customer
    # approves both in one answer. The read after the gate must agree with this one, or nothing is
    # written.
    state_refusal = sra_refusal(get_sra_dir(effective_dir), _CONTEXT_FILE)
    if state_refusal is not None:
        return state_refusal
    _, unreadable = read_context_json(get_sra_dir(effective_dir))
    if unreadable and not confirm_overwrite_corrupt:
        return _unreadable_context(unreadable)
    replaces_unreadable = (
        f" The unreadable {_SRA_DIR}/{_CONTEXT_FILE} would be kept as a timestamped backup and "
        f"replaced by a fresh context holding only these values."
        if unreadable
        else ""
    )

    # Gated before anything changes on disk: no .sra/ directory is created, and a corrupt
    # context.json is not set aside. Validation and the read above run first, so the summary
    # describes values that could actually be written.
    contradiction = _contradicted_absence(normalized, effective_dir)
    refusal = require_confirmation(
        customer_confirmed,
        tool="save_sra_context",
        summary=(
            f"Would write to {_SRA_DIR}/{_CONTEXT_FILE} in {quote_untrusted(effective_dir)}: "
            f"{_describe_updates(normalized)}."
            f"{replaces_unreadable}" + (f" {contradiction}" if contradiction else "")
        ),
        payload={
            "directory": effective_dir,
            "updates": normalized,
            "confirm_overwrite_corrupt": confirm_overwrite_corrupt,
        },
        # Whether the file would be replaced rather than merged into, since the summary words the
        # two differently, and a hash of the file the updates are merged into, read again once the
        # person approves, so a file changed after the dry run or while they were asked is refused.
        # A change after the recheck and before the write takes the state lock is still possible,
        # in a window far shorter than the ask.
        state=_gate_state(effective_dir, bool(unreadable)),
        scope=effective_dir,
        recheck=lambda: _gate_state(effective_dir, bool(unreadable)),
    )
    if refusal is not None:
        return refusal

    # Resolve paths
    sra_dir = get_sra_dir(effective_dir)
    context_path = sra_dir / _CONTEXT_FILE

    # Create .sra/ and its custom-context/ staging folder in one step, shared with the findings
    # recorder. A .sra/ creation failure is returned for the caller to surface; the staging folder
    # is best-effort and never masks this write — see ensure_sra_dirs.
    dir_error = ensure_sra_dirs(sra_dir)
    if dir_error:
        return dir_error

    # Hold the state lock across read -> merge -> write: tool calls are dispatched concurrently
    # (see sra-agent-mcp), so two saves (or a save racing reset/record_findings) could otherwise
    # both read the same context.json and the later write drop the earlier's merge.
    # write_text_atomic keeps each write from tearing; only serializing the whole read-modify-write
    # stops a lost update.
    with sra_state_lock():
        # One timestamp for this write, so the corrupt-backup name, a fresh context's
        # created/updated, and updated_at below cannot disagree. Taken under the lock, so a save
        # that waited for it never writes an updated_at earlier than the one it replaces.
        now = datetime.now(timezone.utc)

        # Read existing context or start fresh
        existing, read_error = read_context_json(sra_dir)
        if bool(read_error) != bool(unreadable):
            # The file became unreadable, or readable again, after the read the dry run was
            # matched against, so writing now would replace where the dry run described a merge,
            # or merge where it described a replacement. Refused rather than decided here; the
            # agent shows a new dry run.
            return _context_changed_since_dry_run(read_error)
        if read_error:
            # Unreadable now and for the dry run, so the matching dry run had
            # confirm_overwrite_corrupt=True and said the file would be kept as a timestamped
            # backup.
            #
            # Preserve the corrupt file under a timestamped backup before re-initializing. copy_new
            # (the same primitive reset uses) is collision-safe -- its O_EXCL -N guard means a
            # second occurrence, even in the same second, lands on -2 rather than overwriting the
            # first; a plain rename would clobber. The original is left in place; the write below
            # overwrites it.
            try:
                corrupt_backup = copy_new(
                    context_path,
                    context_path.with_name(backup_name(_CONTEXT_FILE, filename_stamp(now))),
                )
                logger.warning(
                    "Corrupt %s backed up to %s; re-initializing.",
                    _CONTEXT_FILE,
                    corrupt_backup.name,
                )
            except OSError as e:
                return unexpected_error(
                    f"Cannot back up corrupt {_CONTEXT_FILE}: {quote_untrusted(str(e))}"
                )
            existing = None

        created = existing is None
        if existing is None:
            existing = new_context(now)
            logger.info("Initializing new %s", _CONTEXT_FILE)

        # Here rather than during validation, because deciding what a written audit account
        # *means* needs what is already recorded for it: a proposal stamped over an attestation
        # already on disk would take four checks away from a customer who had answered for
        # them. After the read, before the merge.
        _record_provenance(normalized, existing, effective_dir)

        # Deep-merge the normalized updates into the existing context
        merged = _deep_merge(existing, normalized)
        _drop_superseded_absence(merged, normalized)

        # Manage timestamps
        now_iso = now.isoformat()
        merged["updated_at"] = now_iso
        # A saved approved_regions answers what the last load in this project reported, so that
        # report is what the customer reviewed, and later drift is measured from it.
        reported = reported_for(effective_dir)
        answers = normalized.get("interview_answers")
        if reported is not None and isinstance(answers, dict) and _APPROVED_REGIONS_KEY in answers:
            merged[REGION_REVIEW_KEY] = review_record(
                reported, now_iso, merged.get(REGION_REVIEW_KEY)
            )
        if created or merged.get("created_at") is None:
            merged["created_at"] = now_iso

        # Write atomically via the shared helper (temp file + fsync + rename).
        serialized = json.dumps(merged, indent=2, ensure_ascii=False) + "\n"
        write_error = write_text_atomic(context_path, serialized)
        if write_error:
            return unexpected_error(f"Cannot write {_CONTEXT_FILE}: {write_error}")

    logger.info(
        "%s %s in %s",
        "Created" if created else "Updated",
        _CONTEXT_FILE,
        sra_dir,
    )

    data: Dict[str, Any] = {
        "written_keys": list(normalized.keys()),
        "created": created,
        "updated_at": now_iso,
    }
    if contradiction:
        data["warnings"] = [contradiction]
    return success_response(data)
