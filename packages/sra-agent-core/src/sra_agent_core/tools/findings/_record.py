# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The record_findings and list_sra_checks @tool functions.

Together these are how an assessed gap becomes a durable record. list_sra_checks tells the
agent which checks exist and what each one tests; record_findings takes the agent's verdicts
and writes them, attaching every registry-owned field itself.

The division of labour is the point. The agent decides whether a gap exists and describes
what it saw; the registry decides what the check is called, how severe it is, and how to fix
it. That is why record_findings accepts no title, severity or remediation text: those are
facts about the check, and a model asked to supply them will eventually invent them.
"""

import logging
from dataclasses import replace
from typing import Any, Dict, List, Optional, Tuple

from strands import tool

from sra_agent_core.checks import all_checks, checks_for_service
from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    ToolResponse,
    require_strings,
    resolve_region,
    resolve_working_dir,
    success_response,
    unexpected_error,
    validation_error,
)
from sra_agent_core.helpers.gating import require_confirmation
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools._context_io import (
    _FINDINGS_FILE,
    ensure_sra_dirs,
    get_sra_dir,
    sra_state_lock,
    sra_state_unlocked,
)
from sra_agent_core.tools.findings._identity import (
    account_names,
    caller_account_id,
    resolve_account_name,
)
from sra_agent_core.tools.findings._models import Finding
from sra_agent_core.tools.findings._remediation import for_display
from sra_agent_core.tools.findings._store import (
    STATUS_RESOLVED,
    _existing_rows,
    _identity_of,
    is_open,
    merge_findings,
    now_iso,
    read_findings,
    write_findings,
    zero_counts,
)
from sra_agent_core.tools.findings._validate import (
    ACCOUNT_UNRESOLVED,
    validate_item,
    validate_scope,
    validate_unassessed,
)

logger = logging.getLogger(__name__)

# Cap on findings per call, not on the file: a rejected batch names the limit and tells the
# caller to split, and merge_findings keys on identity, so N calls of 500 record exactly what
# one call of 5000 would.
#
# Public because the assessment runner batches its writes up to this number and has to know it. A
# caller splitting on a number of its own would either waste writes or have the whole call rejected
# for being one finding over, and the rejection happens before anything is written.
MAX_FINDINGS_PER_CALL = 500


@tool
def list_sra_checks(service: str = "") -> ToolResponse:
    """List the SRA checks available to record findings against, with what each one tests.

    Call this before recording findings so you cite real check ids. Every finding must name
    a check_id from this catalog: the check's title, severity and remediation are attached
    from the registry when you record it, so you never write them yourself.

    Each check lists its ``remediation_variants``, one per failure branch. When there is more
    than one, ``remediation_variant`` on the finding you record is the 0-based index of the
    entry describing what you actually observed, so read them and pick rather than guessing.

    Args:
        service: Restrict to one service ("Config", "CloudTrail", "GuardDuty",
            "SecurityHub", "Organizations"), matched case-insensitively. Omit to list every
            check, which is a large response so prefer scoping to the service you are assessing.

    Returns:
        On success: {"status": "success", "data": {"count": int, "service": str,
            "checks": [{"check_id", "title", "service", "account_type", "scope",
            "description", "check_logic", "remediation_variants"}]}}
        On failure: {"status": "error", "error_type": "validation", "message": "..."}
    """
    # Same runtime type guard as record_findings below, for the same reason: .strip() on a
    # model-supplied number would raise out of the tool rather than returning this envelope.
    type_error = require_strings(service=service)
    if type_error:
        return type_error

    wanted = service.strip()
    if wanted:
        checks = checks_for_service(wanted)
        if not checks:
            available = sorted({c.service for c in all_checks()})
            return validation_error(
                f"no checks for service {quote_untrusted(repr(wanted))}; available services are "
                f"{available}"
            )
    else:
        checks = all_checks()

    # The variant text, not just a count. remediation_variant is an index into this list, and a
    # count alone does not let a caller choose one: the variants are in source order of the
    # upstream check's FAIL branches, which is not a convention anything can infer, "recorder
    # not started" is index 1 in SRA-CONFIG-01 and index 3 in SRA-CONFIG-02. A caller holding
    # only "3" is guessing. record_findings does enumerate the variants when the selector is
    # missing, but that only helps a caller that can retry; run_gap_analysis records once, after
    # its agent has returned, so a rejection there is a finding lost rather than a round trip.
    #
    # This is what makes the response worth scoping, and why the Args note above asks for it:
    # the variants roughly double it, from ~10.6K tokens to ~17.8K for the whole catalog
    # against ~1.5K for one service. Sending the text for one service beats sending a number
    # for all of them.
    return success_response(
        {
            "count": len(checks),
            "service": quote_untrusted(wanted) if wanted else "all",
            "checks": [
                {
                    "check_id": check.check_id,
                    "title": check.title,
                    "service": check.service,
                    "account_type": check.account_type,
                    "scope": check.scope,
                    "description": check.description,
                    "check_logic": check.check_logic,
                    # A list even when there is one variant, so the index a caller reads here
                    # is the index remediation_variant takes. Single-variant checks fill
                    # themselves in and need no selector, which the prompts say.
                    #
                    # Shown through for_display because these are templates with no finding
                    # behind them: the registry carries the upstream extraction's f-string source,
                    # so the raw text hands a caller {self._audit_accounts[0]} where an account id
                    # belongs. Renaming only -- nothing is substituted here, because a catalog
                    # listing has no account or region to substitute from.
                    "remediation_variants": [
                        for_display(variant) for variant in check.remediation_variants
                    ],
                }
                for check in checks
            ],
        }
    )


def _batch_needs_caller_account(
    findings: List[Dict[str, Any]], unassessed: Optional[List[Dict[str, str]]]
) -> bool:
    """Whether anything in the call would actually consume the caller-account default.

    Asks the validators rather than re-deriving the condition: both are pure, so running them
    over the raw arguments with an empty default costs nothing, and they are the only things
    that know which entries get far enough to read the default. A predicate that merely looked
    for a missing account_id was coarser than that, it also matched entries rejected for their
    check id or region, so an unreachable STS could discard a batch on behalf of entries that
    could never have consumed the result.

    ``unassessed`` counts as much as ``findings`` do. An exemption may leave the account to the
    credentials just as a finding may, and a run that could evaluate nothing is exactly the
    shape that arrives with an empty ``findings`` list and exemptions in hand -- so asking only
    about the findings left that call resolving no account and rejecting its own exemptions.

    Args:
        findings: The tool's ``findings`` argument, entries of unverified shape.
        unassessed: The tool's ``unassessed`` argument, of unverified shape.

    Returns:
        True when at least one finding or exemption is valid apart from naming no account.
    """
    if any(validate_item(item, "")[1] is ACCOUNT_UNRESOLVED for item in findings):
        return True
    # One question for the whole list, because validate_unassessed is all-or-nothing: it stops
    # at the first bad entry, and a malformed one elsewhere is reported by the real call below.
    return validate_unassessed(unassessed, "")[1] is ACCOUNT_UNRESOLVED


def _resolving(
    document: Optional[Dict[str, Any]],
    accepted: List[Finding],
    scope: Any,
    exempt: Any,
    observed_at: str,
) -> List[Dict[str, Any]]:
    """The open rows this call would mark resolved, in file order.

    The same merge the write runs, so what the person is asked about is exactly what is written.
    """
    existing = _existing_rows(document)
    open_before = {_identity_of(row) for row in existing if is_open(row)}
    rows, _ = merge_findings(existing, accepted, set(scope), observed_at, set(exempt))
    return [
        row
        for row in rows
        if row.get("status") == STATUS_RESOLVED
        and row.get("resolved_at") == observed_at
        and _identity_of(row) in open_before
    ]


def _batch_shape(findings: Any, assessed: Any, unassessed: Any) -> Tuple[Any, Optional[str]]:
    """The declared scope, or why record_findings refuses the call for its shape.

    The checks that need nothing but the arguments, run before any AWS call. Shared with
    ``resolving_rows``, so a call refused here resolves nothing there either.

    Returns:
        The validated scope pairs and None, or an empty scope and the refusal message.
    """
    if not isinstance(findings, list):
        return [], f"findings must be a list of objects, got {type(findings).__name__}"
    if not findings and not assessed:
        # An empty batch with a declared scope is a real statement: "I assessed here and
        # found nothing", which is how a customer's last remaining gap gets resolved. An
        # empty batch with no scope says nothing at all, so it stays an error.
        return [], (
            "findings must not be empty; call this once you have gaps to record, or pass "
            "assessed to declare a scope you checked and found clean"
        )
    if len(findings) > MAX_FINDINGS_PER_CALL:
        return [], (
            f"findings holds {len(findings)} entries, over the {MAX_FINDINGS_PER_CALL} "
            f"per-call limit; record them in batches"
        )

    scope_pairs, scope_error = validate_scope(assessed)
    if scope_error:
        return [], scope_error

    if unassessed and not assessed:
        # Without a declared scope nothing resolves, so there is nothing for an exemption to
        # protect. Rejected rather than ignored: a caller passing one and not the other has
        # misunderstood which argument stops a skipped check being reported as fixed.
        return [], (
            "unassessed only has an effect alongside assessed, which is what declares the "
            "scope findings are resolved in; pass both or neither"
        )
    return scope_pairs, None


def _accepted_batch(
    findings: List[Any],
    default_account_id: str,
    names: Dict[str, str],
    observed_at: str,
) -> Tuple[List[Finding], List[Dict[str, Any]]]:
    """The findings a call would write, one per identity, and the entries it rejects.

    Returns:
        The accepted findings in batch order and the ``rejected`` list the response carries.
    """
    accepted: List[Finding] = []
    rejected: List[Dict[str, Any]] = []
    # Position in `accepted` of each identity seen so far, so a repeat replaces the earlier
    # entry rather than appending a second row for one gap. Two entries naming the same
    # check, account and region are one finding described twice: the identity is a key, and
    # writing both would double every count the file reports from then on. Last wins, since
    # a caller correcting itself mid-batch means the later description.
    positions: Dict[str, int] = {}
    for index, item in enumerate(findings):
        resolved, rejection = validate_item(item, default_account_id)
        if rejection or resolved is None:
            rejected.append(
                {
                    "index": index,
                    "check_id": (str(item.get("check_id", "")) if isinstance(item, dict) else ""),
                    "reason": rejection or "could not be validated",
                }
            )
            continue
        finding = Finding.from_check(
            resolved["check"],
            account_id=resolved["account_id"],
            account_name=resolve_account_name(resolved["account_id"], names),
            region=resolved["region"],
            existing_value=resolved["existing_value"],
            gap_description=resolved["gap_description"],
            remediation_steps=resolved["remediation_steps"],
            observed_at=observed_at,
        )
        previous = positions.get(finding.identity)
        if previous is not None:
            # Reported, not silently collapsed: a duplicate means the caller assessed the
            # same check twice or mapped two observations onto one id, and only it can tell
            # which. Naming the superseded index is what lets it fix the real mistake.
            accepted[previous] = finding
            rejected.append(
                {
                    "index": index,
                    "check_id": finding.check_id,
                    "reason": (
                        f"duplicate of an earlier finding for {finding.check_id} in "
                        f"{finding.account_id}/{finding.region}; a check, account and "
                        f"region identify one finding, so this entry replaced the earlier "
                        f"one rather than being recorded alongside it"
                    ),
                }
            )
            continue
        positions[finding.identity] = len(accepted)
        accepted.append(finding)
    return accepted, rejected


def resolving_rows(
    document: Optional[Dict[str, Any]],
    findings: Any,
    assessed: Any = None,
    unassessed: Any = None,
    *,
    default_account_id: str,
    observed_at: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """The open rows of findings.json a record_findings call with these arguments would resolve.

    The same shape checks, per-entry validation and merge record_findings runs before its gate,
    so a non-empty result is exactly a call record_findings asks the person about. A call it
    refuses for its shape, or for a bad ``unassessed`` entry, resolves nothing here. Pure: it
    reads no file and makes no AWS call, so the caller supplies the document and the account
    that stands in for the credentials.

    Args:
        document: findings.json as read_findings returns it, or None for no file.
        findings: The tool's ``findings`` argument.
        assessed: The tool's ``assessed`` argument.
        unassessed: The tool's ``unassessed`` argument.
        default_account_id: The account an entry naming none is attributed to.
        observed_at: The resolve stamp. Defaults to now.

    Returns:
        The rows that would be marked resolved, in file order, empty when none would.
    """
    scope_pairs, shape_error = _batch_shape(findings, assessed, unassessed)
    if shape_error:
        return []
    exempt, unassessed_error = validate_unassessed(unassessed, default_account_id)
    if unassessed_error:
        return []
    stamp = observed_at or now_iso()
    accepted, _ = _accepted_batch(findings, default_account_id, {}, stamp)
    return _resolving(document, accepted, scope_pairs, exempt, stamp)


def _describe_resolving(rows: List[Dict[str, Any]]) -> str:
    """Every finding the call would resolve, by check, account, region and quoted title.

    Every one of the four is read from findings.json, so each is quoted for the labeller, which
    shows it to the model inside the untrusted-data markers.
    """
    return ", ".join(
        f"{quote_untrusted(str(row.get('check_id', '')))} in "
        f"{quote_untrusted(str(row.get('account_id', '')))}/"
        f"{quote_untrusted(str(row.get('region', '')))} "
        f"{quote_untrusted(str(row.get('title', '')))}"
        for row in rows
    )


def _resolve_gate_key(rows: List[Dict[str, Any]]) -> List[str]:
    """What the dry run fingerprints: the identities a call would resolve, sorted."""
    return sorted(_identity_of(row) for row in rows)


def _batch_rows(document: Optional[Dict[str, Any]], accepted: List[Finding]) -> List[Any]:
    """What findings.json holds for each finding in the batch, in file order.

    The merge replaces a batch finding's row with the batch's own record, so a row another writer
    saved for the same identity while the person was asked would be lost. The gate compares these
    rows before and after the ask so such a write is refused as changed instead. Kept in file
    order, not sorted: when the file holds two rows for one identity the merge keeps the first
    one's first_seen_at, so swapping them changes what is written.
    """
    wanted = {finding.identity for finding in accepted}
    return [
        [_identity_of(row), row] for row in _existing_rows(document) if _identity_of(row) in wanted
    ]


@tool
def record_findings(
    findings: List[Dict[str, Any]],
    assessed: Optional[List[Dict[str, str]]] = None,
    unassessed: Optional[List[Dict[str, str]]] = None,
    working_directory: str = "",
    region: str = "",
    customer_confirmed: bool = False,
) -> ToolResponse:
    """Record assessed security gaps to .sra/findings.json against catalogued SRA checks.

    Supply what you observed; the check registry supplies the rest. For each finding you
    give a check_id (from list_sra_checks), the region you assessed, what you found, and why
    it is a gap. The title, service, severity, base_severity, account_type, check logic and
    remediation steps are attached from the registry -- do not pass them, and do not invent
    them.

    The account defaults to the current credentials via sts:GetCallerIdentity, and the account
    name comes from the organization, so you do not supply either. Pass account_id explicitly
    when the finding is about a different account than the one you are calling from, such as a
    member account inspected through a delegated administrator; a call that never needs the
    default makes no identity call at all.

    Re-running an assessment is safe: a finding for the same check, account and region
    replaces the previous one rather than being listed twice. Declare what you covered in
    ``assessed`` and any previously open finding in that scope which you no longer report is
    marked resolved, which is how a gap the customer has fixed stops being counted.

    If a check inside that scope could not be evaluated -- wrong account for it, the AWS call
    failed, no tool retrieves its evidence -- name it in ``unassessed``. Otherwise it looks
    like a check you ran and passed, and a gap the customer still has would be reported fixed.

    Recording new or updated findings needs no customer confirmation. It records the result of
    an assessment the customer already asked for, into a file only this tool writes, and a
    re-run replaces a row rather than destroying anything. A call that would mark at least one
    open finding resolved does need it, because resolving says a gap is fixed. Called without
    customer_confirmed, such a call writes nothing and returns error_type confirmation_required
    with every finding it would resolve, by check, account, region and title. Present that to
    the customer, and only once they approve, call again with the same values and
    customer_confirmed=True.

    A malformed finding is rejected individually and the rest are still written, so one bad
    entry never discards a whole assessment. Read the ``rejected`` list in the response and
    correct those entries. Reporting the same check, account and region twice in one call is
    also reported there: they are one finding, so the later entry replaces the earlier. A call
    whose every entry is rejected leaves the file untouched rather than recording an
    assessment, so correcting those entries and calling again loses nothing.

    Args:
        findings: The gaps to record. Each entry takes ``check_id`` (required),
            ``region`` (required for regional checks, "global" for account-level ones),
            ``existing_value`` (what you found), ``gap_description`` (why it is a gap), and
            optionally ``account_id``, ``remediation_variant`` (the 0-based index of the
            matching remediation branch, required for checks with more than one) and
            ``remediation_context`` (a flat map of observed values for the placeholders in
            that branch's text, such as ``{"recorder_name": "default"}``).
        assessed: The scope this assessment covered, as ``[{"account_id": ..., "region":
            ...}]``. Omit it and nothing is resolved: findings are only added or updated.
            Pass it with an empty ``findings`` list to declare a scope you checked and found
            clean, which resolves whatever was previously open there.
        unassessed: Checks inside that scope you could not evaluate, as ``[{"check_id": ...,
            "account_id": ..., "region": ...}]``. Their previously recorded findings keep
            their status instead of being resolved.
        working_directory: Base directory holding the .sra folder. Defaults to the session's
            working directory.
        region: AWS region for the identity lookups. Defaults to AWS_REGION. Needed only when
            you are recording findings. A call with an empty ``findings`` list resolves rows
            without any AWS call and needs no region.
        customer_confirmed: Needed only for a call that would resolve an open finding. Set
            True only after presenting what will be written to the customer and receiving their
            explicit approval. Send it only on a call that repeats, with the same values, the dry
            run this tool just returned.

    Returns:
        On success: {"status": "success", "data": {"recorded": int, "updated": int,
            "resolved": int, "unassessed": int, "rejected": [{"index", "check_id",
            "reason"}], "total": int, "path": str, "updated_at": str}}
        On failure: {"status": "error", "error_type": "validation"|"unexpected",
            "message": "..."}
        Resolving without approval: {"status": "error", "error_type": "confirmation_required",
            "message": "..."}
    """
    return _record_findings(
        findings, assessed, unassessed, working_directory, region, customer_confirmed, gated=True
    )


def record_assessment_findings(
    findings: List[Dict[str, Any]],
    assessed: Optional[List[Dict[str, str]]] = None,
    unassessed: Optional[List[Dict[str, str]]] = None,
    working_directory: str = "",
    region: str = "",
) -> ToolResponse:
    """record_findings for the deterministic assessment engine, which resolves without a prompt.

    run_gap_analysis decides every verdict by code over an AWS response and declares only the
    regions it gathered evidence in (assess._writing), so what it resolves is what AWS showed, not
    what a model chose. A prompt per region would stop every assessment that finds a gap fixed.
    The tool a model calls, record_findings, is gated when it resolves.
    """
    return _record_findings(
        findings, assessed, unassessed, working_directory, region, False, gated=False
    )


def _record_findings(
    findings: Any,
    assessed: Any,
    unassessed: Any,
    working_directory: str,
    region: str,
    customer_confirmed: Any,
    gated: bool,
) -> ToolResponse:
    """The body of record_findings and record_assessment_findings. See record_findings."""
    scope_pairs, shape_error = _batch_shape(findings, assessed, unassessed)
    if shape_error:
        return validation_error(shape_error)

    # Type-check before the resolvers, for the reason the sibling export tool does: the str
    # annotations are not enforced at runtime on every path into this function, and these values
    # arrive from model-generated JSON, so a number here would raise AttributeError out of
    # ``region.strip()`` instead of returning the envelope this module promises. It also closes a
    # quieter hole the crash hides: both resolvers guard with truthiness, so a falsy non-string
    # (0, None, []) never reaches .strip() and instead falls silently back to AWS_REGION or the
    # process's cwd -- writing the customer's findings somewhere they did not ask for. Rejecting
    # both shapes here is what makes the declared ``str`` mean something.
    type_error = require_strings(region=region, working_directory=working_directory)
    if type_error:
        return type_error

    # Asked before the region is judged, because the answer is what decides whether the region
    # is needed. Pure, so there is no cost to asking early and no AWS call to order against.
    needs_account = _batch_needs_caller_account(findings, unassessed)

    # Required only when something below actually reads it, which is the two identity lookups
    # and nothing else. A finding's own region comes from its entry, and a resolve's from
    # ``assessed``, so a call that makes neither lookup is entirely local and would be refused
    # here over a value it never consumes.
    #
    # The same rule as the identity call below, applied one step earlier. That comment says an
    # unreachable STS must not discard work it was not needed for; an unset AWS_REGION is the
    # same failure a step sooner, and gating on it unconditionally would break the rule the
    # module already commits to. It matters most on the path that can least afford it:
    # ``findings=[]`` with a declared scope is the only way to close a customer's last open
    # finding, so a missing env var would leave them unable to record that they are now clean.
    #
    # ``needs_account`` and not just ``findings``, because an exemption may leave its account to
    # the credentials exactly as a finding may: an exemption-only call resolves an account, so it
    # does read the region, and gating on the batch alone would let it reach the identity lookup
    # with "" and fail inside botocore rather than saying which value was missing.
    #
    # Deliberately narrower than deferring the check to each call site. A delegated-admin batch
    # naming an account on every finding needs no STS call but does still call account_names,
    # and letting that run without a region would degrade it to {}, costing every row its
    # account name silently rather than saying so.
    effective_region = resolve_region(region)
    if (findings or needs_account) and not effective_region:
        return validation_error(REGION_REQUIRED_MSG)

    effective_dir, dir_error = resolve_working_dir(working_directory)
    if dir_error:
        return dir_error

    # Resolved once for the whole call, and exactly when the call would read it: if some
    # finding or exemption is valid apart from naming no account. Three cases therefore need no
    # STS call at all: a delegated administrator naming an account on every entry, a clean scope
    # with no findings and no exemptions, and a batch whose entries are all rejected for other
    # reasons. Each writes or resolves rows the caller account has no part in, and an
    # unreachable STS must not discard work it was not needed for: the findings exist nowhere
    # but the caller's context until this write lands.
    #
    # Still fatal when it is needed, and deliberately not degraded to a per-item rejection. An
    # account id no longer resolves for one reason at a time: it is the credentials, not the
    # entry, so every affected item fails identically and one classified error saying that is
    # more use than N copies of it. Both validators reject an entry that needs the default and
    # finds it empty, so the empty-account hole stays closed either way; what is decided here is
    # only whether the caller gets one error or a success reporting nothing written.
    default_account_id = ""
    if needs_account:
        default_account_id, identity_error = caller_account_id(effective_region)
        if identity_error:
            return identity_error

    # Best-effort and only for a batch that has findings to name: the clean-scope path writes
    # no new rows, so listing the organization for it is a call whose result is discarded.
    names = account_names(effective_region) if findings else {}

    # After the identity lookup, because an entry may leave account_id to the credentials just
    # as a finding may.
    exempt, unassessed_error = validate_unassessed(unassessed, default_account_id)
    if unassessed_error:
        return validation_error(unassessed_error)

    observed_at = now_iso()
    accepted, rejected = _accepted_batch(findings, default_account_id, names, observed_at)

    sra_dir = get_sra_dir(effective_dir)

    # findings.json as this call last read it, which the merge below starts from.
    document: Optional[Dict[str, Any]] = None

    def _recheck_state() -> Dict[str, Any]:
        # Read into the call's own document, so an approved write merges into exactly what the
        # recheck read. A file that cannot be read now reads as None, which resolves nothing, so it
        # differs from the dry run, which resolved at least one finding, and the write is refused.
        nonlocal document
        document, _ = read_findings(sra_dir)
        return {
            "resolving": _resolve_gate_key(
                _resolving(document, accepted, scope_pairs, exempt, observed_at)
            ),
            "batch": _batch_rows(document, accepted),
        }

    # Hold the state lock across read -> merge -> write, so two concurrently dispatched
    # record_findings calls (or one racing reset) cannot both read the same findings.json and have
    # the later write drop the earlier's rows. Taken here, after the identity lookups above, rather
    # than at the top of the tool: those make AWS calls, and the lock must not be held across
    # network I/O. merge_findings keys on identity, so serialized batches record exactly what one
    # combined batch would.
    with sra_state_lock():
        # Read before the directory is created, so a call with nothing to persist touches the
        # filesystem not at all. load_json_safe reports an absent directory exactly as it reports
        # an absent file, (None, None), so this reads the same either way. It does mean a
        # directory that cannot be created is reported after a corrupt file rather than before,
        # which is the better of the two: the file names a defect the customer can fix.
        document, read_error = read_findings(sra_dir)
        if read_error:
            # Propagated unchanged so the same bad file reads identically here and through
            # load_sra_context. No overwrite escape hatch: unlike context.json, a findings file
            # is an assessment history, and discarding it needs a deliberate decision by the
            # customer rather than a flag the agent can set.
            return read_error

        if not accepted and not scope_pairs:
            # Nothing to add, update or resolve: every entry was rejected and no scope was
            # declared. Returned before the write, because write_findings rebuilds the whole
            # envelope, and read_findings' contract is that the file is rewritten only by "the
            # next recorded assessment". A batch that recorded nothing is not one, and rewriting
            # for it would restamp updated_at with an assessment that never happened, re-pin
            # checks_version onto rows the current check set did not grade, and, on a first run,
            # leave a findings.json holding zero findings, which export_findings reads as
            # "assessed and clean" rather than "never assessed".
            #
            # One thing is given up: merge_findings drops duplicate-identity rows as it writes,
            # so a no-op call no longer repairs a file that holds them. That is the same trade,
            # a batch that recorded nothing has not earned the right to rewrite history.
            existing = _existing_rows(document)
            logger.info(
                "Recorded nothing in %s: all %d entries rejected and no scope declared, so %s "
                "was left untouched",
                sra_dir,
                len(rejected),
                _FINDINGS_FILE,
            )
            return success_response(
                {
                    # Spread from the merge's own vocabulary, exactly as the recorded path does,
                    # so an outcome added to COUNT_KEYS is reported as zero here rather than
                    # missing: assess._runner sums the counts across its per-region calls and a
                    # key absent from one response would drop out of the total.
                    **zero_counts(),
                    "rejected": rejected,
                    "total": len(existing),
                    "path": str(sra_dir / _FINDINGS_FILE),
                    # Type-guarded like every other envelope reader: the key can be present and
                    # null in a hand-edited file, and the response declares a str.
                    "updated_at": str((document or {}).get("updated_at") or ""),
                }
            )

        # Gated only when the call would resolve an open finding, so an assessment that adds or
        # updates findings is not slowed by a prompt. Resolving is the one change here that says a
        # gap is fixed, which an instruction planted in tool output could use to hide one. Checked
        # before .sra/ is created, so a refused call changes nothing.
        resolving = _resolving(document, accepted, scope_pairs, exempt, observed_at)
        if resolving and gated:
            refusal = require_confirmation(
                customer_confirmed,
                tool="record_findings",
                summary=(
                    f"Would write to {sra_dir.name}/{_FINDINGS_FILE} in "
                    f"{quote_untrusted(effective_dir)}, marking {len(resolving)} open finding(s) "
                    f"resolved: {_describe_resolving(resolving)}."
                    + (
                        f" It would also record or update {len(accepted)} finding(s)."
                        if accepted
                        else ""
                    )
                ),
                payload={
                    "directory": effective_dir,
                    "findings": findings,
                    "assessed": sorted(scope_pairs),
                    "unassessed": sorted(exempt),
                },
                state={
                    "resolving": _resolve_gate_key(resolving),
                    "batch": _batch_rows(document, accepted),
                },
                scope=str(sra_dir),
                # The person may take minutes to answer, so the lock is released while they are
                # asked and the file is read again before anything is written.
                while_asking=sra_state_unlocked,
                recheck=_recheck_state,
            )
            if refusal is not None:
                return refusal
            # The lock was released while the person was asked, so the merge below starts from
            # findings.json as the recheck read it after the ask, with the lock held again. An
            # unreadable file was refused there as a change.

        # Stamped again here, on every path, because the time taken above came before this call
        # held the lock, and before any ask. Another writer may have saved a later stamp
        # meanwhile. Stamping each finding with one time taken under the lock, after the last
        # read, keeps first_seen_at <= last_seen_at <= updated_at and resolved_at <= updated_at
        # on every row, whichever writer goes first.
        observed_at = now_iso()
        accepted = [
            replace(finding, first_seen_at=observed_at, last_seen_at=observed_at)
            for finding in accepted
        ]

        # Create .sra/ and its custom-context/ staging folder in one step, shared with
        # save_sra_context. A .sra/ creation failure is returned for the caller to surface; the
        # staging folder is best-effort and never masks this write — see ensure_sra_dirs.
        dir_error = ensure_sra_dirs(sra_dir)
        if dir_error:
            return dir_error

        rows, counts = merge_findings(
            _existing_rows(document), accepted, set(scope_pairs), observed_at, set(exempt)
        )

        write_error = write_findings(sra_dir, rows, observed_at, (document or {}).get("created_at"))
        if write_error:
            return unexpected_error(f"Cannot write {_FINDINGS_FILE}: {write_error}")

    logger.info(
        "Recorded findings in %s: %d new, %d updated, %d resolved, %d left open as "
        "unassessed, %d rejected",
        sra_dir,
        counts["recorded"],
        counts["updated"],
        counts["resolved"],
        counts["unassessed"],
        len(rejected),
    )

    return success_response(
        {
            # Spread from the merge's own vocabulary rather than restated key by key, so an
            # outcome added there reaches the response without a second edit here.
            **counts,
            "rejected": rejected,
            "total": len(rows),
            "path": str(sra_dir / _FINDINGS_FILE),
            "updated_at": observed_at,
        }
    )
