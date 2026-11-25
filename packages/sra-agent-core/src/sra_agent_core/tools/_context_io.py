# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The .sra/ state store contract: layout, schema, and the required interview fields.

Single source of truth for what the agent persists locally: the directory name, the
filenames, the context.json schema version, and the interview fields the workflows
require. The tools that read and write these files import from here so the layout is
defined once.

The filesystem primitives themselves (bounded JSON reads, atomic writes, working
directory validation) live in helpers.local_io and know nothing about .sra store.

Each field declares the *narrowest* workflow that needs it and the wider ones inherit it
through ``_WORKFLOW_INHERITS``, rather than every field restating the nesting in its own
list. See that constant for why.

One field is one ``InterviewField``: the question the agent asks, the shape the answer must
take, an example of that shape, and whether the customer is allowed to have no answer. They
are declared together because they had drifted apart. The interview offered "PCI DSS, SOC 2,
HIPAA, FedRAMP, none" and save_sra_context then rejected "none" for not being a list; the
question "which identity provider do you use" reads as singular and the answer "Okta" was
rejected for not being a list; and there was no way at all to store "we have no log archive
account", so that question came back every session. See ``InterviewField.coerce`` and
``declinable``.
"""

import threading
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple

from sra_agent_core.helpers import (
    ErrorResponse,
    is_account_id,
    is_region_code,
    load_json_safe,
    narrow_dir_to_owner,
    state_dir_refusal,
    state_file_refusal,
    unexpected_error,
    validation_error,
)
from sra_agent_core.helpers.untrusted import quote_untrusted

_SRA_DIR = ".sra"
_CONTEXT_FILE = "context.json"
_FINDINGS_FILE = "findings.json"
_USER_STORIES_FILE = "user-stories.json"
_ACTIVITY_LOG_FILE = "activity-log.jsonl"

# Performance records: one line per tool call, plus one run summary per assessment. Deliberately
# not in SESSION_FILES below -- it is diagnostic rather than session state, so load_sra_context does
# not read it to rebuild a session and reset_sra_state does not clear it. A run's timings are still
# worth having after a reset that threw its findings away, which is usually when someone is asking
# why the run was slow.
_METRICS_FILE = "metrics.jsonl"

# The custom-context sandbox: the only directory whose files may be ingested into the KB. Public
# so list_custom_context_files and ingest_custom_context share one answer — a change cannot leave
# the lister advertising a directory the uploader would reject.
CUSTOM_CONTEXT_DIR = "custom-context"

# File types the KB can index. Compared case-insensitively. Shared between the lister (which
# reports unsupported types under `skipped`) and the uploader (which rejects them).
SUPPORTED_CONTEXT_EXTENSIONS = frozenset({".pdf", ".md", ".txt", ".json"})

# The supported types as they appear in an unsupported-type message. Sorted and joined once here
# rather than on every rejected/skipped file, since the set is a module constant.
_SUPPORTED_EXTENSIONS_DISPLAY = ", ".join(sorted(SUPPORTED_CONTEXT_EXTENSIONS))

# The largest file the Knowledge Base indexes; an ingestion job ignores a larger one ("larger than
# service limit of 52428800 bytes"). Shared between the lister (which reports a larger file under
# `skipped`) and the uploader (which rejects it), so a file is never uploaded only to be left out
# of the index. scripts/upload_corpus.py holds the same limit as MAX_FILE_BYTES.
MAX_CONTEXT_FILE_BYTES = 50 * 1024 * 1024

# The S3 prefix the Bedrock data source indexes. Defined once here so the uploader
# (ingest_custom_context), the object lister (list_ingested_context), and any future reader
# cannot drift apart. The 'content/' segment is not cosmetic: the data source names exactly one
# inclusion prefix (Bedrock caps InclusionPrefixes at one entry and offers no exclusions), so an
# object written outside it is never indexed — a change here silently stops ingestion rather than
# failing loudly. 'content/' mirrors the data source's inclusion prefix in
# customer-knowledge-base.yaml; 'custom/' is this package's sub-prefix within it.
CUSTOM_CONTENT_PREFIX = "content/custom/"

# The single source of truth for the context.json schema version.
# Both load and save use this constant to default new files and validate existing ones.
_SCHEMA_VERSION = "1.0"

# Where a designated account came from, recorded beside the account itself.
#
# The security tooling account is the one interview answer this package derives from the same
# record its checks compare it against: GuardDuty, Security Hub, Config and CloudTrail each record
# which account administers them for the organization, and that is strong evidence about a decision
# the customer made. It is not the decision. Four checks: SRA-GUARDDUTY-14, SRA-SECURITYHUB-07,
# SRA-CONFIG-08, SRA-CLOUDTRAIL-13 compare the delegated administrator against the designated audit
# account, so an id derived from that registration makes all four compare a thing to itself and
# report a PASS that establishes nothing. The log archive account is derived too, from the Control
# Tower landing zone or an account's name, but no check reads either, so it needs no source.
#
# Recorded rather than assumed, because the file outlives the conversation. Whoever reads
# context.json later, the assessment, in this case, has no other way to tell an account the
# customer named from one the interview suggested, and the two mean opposite things for those four
# checks. Absent is read as ``customer``: every value written before this existed was an answer, and
# reading a project's history as unattested would skip four checks for customers who did nothing
# wrong.
AUDIT_ACCOUNT_SOURCE_KEY = "security_tooling_account_source"
AUDIT_ACCOUNT_SOURCE_PATH = f"organization.{AUDIT_ACCOUNT_SOURCE_KEY}"
# The customer named this account, so a comparison against it means something.
SOURCE_CUSTOMER = "customer"
# This package derived it and nobody has confirmed it since.
SOURCE_PROPOSED = "proposed"
VALID_ANSWER_SOURCES = frozenset({SOURCE_CUSTOMER, SOURCE_PROPOSED})

# Where the approved regions are stored, and the cap on how many an assessment covers. A run
# assesses one of them, so the cap bounds how many runs an assessment takes, and an approved list
# holding every AWS region still asks the customer which ones matter. Defined here rather than in
# assess._scope so the interview can say a proposal is over the cap: tools never import assess.
APPROVED_REGIONS_PATH = "interview_answers.approved_regions"
MAX_APPROVED_REGIONS = 20


def normalise_regions(values: Iterable[Any]) -> Tuple[List[str], List[Any]]:
    """Read a list of approved regions the way the assessment does.

    The one reading of the field, shared by the assessment, the drift comparison and the region
    derivation, so a comparison is against exactly the regions a run will assess.

    Args:
        values: The recorded or derived entries.

    Returns:
        ``(regions, rejected)``: the valid region codes, stripped, lower-cased and deduplicated in
        first-seen order, and the entries that are not region codes, as given.
    """
    regions: List[str] = []
    rejected: List[Any] = []
    for entry in values:
        region = str(entry or "").strip().lower()
        if not region or region in regions:
            continue
        if not is_region_code(region):
            rejected.append(entry)
            continue
        regions.append(region)
    return regions, rejected


# The sibling keys recording that the organization has no such account, beside the two designated
# account ids. Like AUDIT_ACCOUNT_SOURCE_KEY they say something about an answer rather than being
# one, so they are not interview fields and are never asked. Set to true with the id stored as
# null; a null id without one is the customer declining to say which account it is.
SECURITY_TOOLING_ACCOUNT_ABSENT_KEY = "security_tooling_account_absent"
LOG_ARCHIVE_ACCOUNT_ABSENT_KEY = "log_archive_account_absent"

CONTEXT_ORG_SECTION = "organization"


@dataclass(frozen=True)
class DesignatedAccount:
    """One designated SRA account: where its answer is recorded and what depends on it.

    The single declaration of each designated account's id key, absent key, role in messages, and
    the check that fails when the organization has no such account. The writer, the re-ask rule,
    the assessment and the plan tools read these from here.

    Attributes:
        id_key: The account id's key under the organization section.
        absent_key: Its sibling key recording that the organization has no such account.
        role: The account's name in customer-facing text, e.g. "log archive".
        placement_check_id: The "this account is in the Security OU" check, which FAILs when the
            organization has no such account.
        source_key: The sibling key recording where the id came from, or "" when it has none.
    """

    id_key: str
    absent_key: str
    role: str
    placement_check_id: str
    source_key: str = ""

    @property
    def id_path(self) -> str:
        """The id's dotted persisted path, as the interview fields name it."""
        return f"{CONTEXT_ORG_SECTION}.{self.id_key}"


AUDIT_ACCOUNT = DesignatedAccount(
    id_key="security_tooling_account_id",
    absent_key=SECURITY_TOOLING_ACCOUNT_ABSENT_KEY,
    role="security tooling (audit)",
    placement_check_id="SRA-ORGANIZATIONS-08",
    source_key=AUDIT_ACCOUNT_SOURCE_KEY,
)
LOG_ARCHIVE_ACCOUNT = DesignatedAccount(
    id_key="log_archive_account_id",
    absent_key=LOG_ARCHIVE_ACCOUNT_ABSENT_KEY,
    role="log archive",
    placement_check_id="SRA-ORGANIZATIONS-09",
)
DESIGNATED_ACCOUNTS: Tuple[DesignatedAccount, ...] = (AUDIT_ACCOUNT, LOG_ARCHIVE_ACCOUNT)

# What context.json says about one designated account. A valid id is RECORDED. ABSENT is the
# customer saying the organization has no such account, its absent key set to true with no valid id
# beside it. DECLINED is a null id with no absent key: asked, and would not say. That includes
# every null written before the absent key existed. NOT_RECORDED is nothing usable at all, a missing
# key or a malformed id with no absent key.
DESIGNATION_RECORDED = "recorded"
DESIGNATION_ABSENT = "absent"
DESIGNATION_DECLINED = "declined"
DESIGNATION_NOT_RECORDED = "not_recorded"


def designation_outcome(organization: Mapping[str, Any], account: DesignatedAccount) -> str:
    """Classify what an organization section says about one designated account.

    The one reading of the three answers, shared by the assessment, the interview's re-ask rule and
    the plan tools so that none of them can disagree with another about which answer is on file.

    Args:
        organization: context.json's organization section.
        account: The designated account to read.

    Returns:
        One of the ``DESIGNATION_*`` values. A valid id wins over an absent key beside it, which
        only a hand edit can produce: a finding must not be invented for an account the file names.
    """
    value = organization.get(account.id_key)
    # Coerced the way the assessment reads an id, so a hand-written number still counts.
    if is_account_id(str(value or "").strip()):
        return DESIGNATION_RECORDED
    if organization.get(account.absent_key) is True:
        return DESIGNATION_ABSENT
    if account.id_key in organization and value is None:
        return DESIGNATION_DECLINED
    return DESIGNATION_NOT_RECORDED


def designation_outcomes(document: Optional[Mapping[str, Any]]) -> Dict[DesignatedAccount, str]:
    """Classify both designated accounts in a context.json document.

    Args:
        document: The parsed context.json, or None when there is none or it cannot be read.

    Returns:
        Each designated account's ``DESIGNATION_*`` outcome; all NOT_RECORDED for no document.
    """
    organization = document.get(CONTEXT_ORG_SECTION) if isinstance(document, Mapping) else None
    if not isinstance(organization, Mapping):
        organization = {}
    return {account: designation_outcome(organization, account) for account in DESIGNATED_ACCOUNTS}


# The files that together make up an assessment session: what load_sra_context reads to rebuild a
# session and what reset_sra_state clears to return to pre-assessment. Defined once here so the
# reader and the reset cannot drift -- a session file added in one place is added for both.
SESSION_FILES: Tuple[str, ...] = (_CONTEXT_FILE, _FINDINGS_FILE, _USER_STORIES_FILE)


def new_context(now: datetime) -> Dict[str, Any]:
    """A fresh, empty context.json object: the schema version and matching timestamps.

    The single definition of an initialized context, shared by save_sra_context (first write) and
    reset_sra_state (start over), so a new top-level key is added once here rather than drifting
    between them. created_at and updated_at are equal on a fresh context.

    Args:
        now: The moment to stamp the fresh context with.

    Returns:
        ``{"schema_version": ..., "created_at": <iso>, "updated_at": <iso>}``.
    """
    stamp = now.isoformat()
    return {"schema_version": _SCHEMA_VERSION, "created_at": stamp, "updated_at": stamp}


def backup_name(name: str, stamp: str) -> str:
    """The backup filename for a .sra file, e.g. ``context.backup-<stamp>.json``.

    Restorable by renaming back to ``name``. ``stamp`` is a filesystem-safe timestamp
    (helpers.filename_stamp); the caller copies to it collision-safe (helpers.copy_new) so a
    same-second backup never overwrites an earlier one.

    Args:
        name: The .sra filename being backed up (e.g. ``context.json``).
        stamp: A filesystem-safe timestamp from ``filename_stamp``.

    Returns:
        The backup filename, e.g. ``findings.backup-2026-08-26T15-45-00.json``.
    """
    return f"{Path(name).stem}.backup-{stamp}.json"


# Serializes the read-modify-write of the .sra state store across concurrently dispatched tool
# calls. FastMCP runs each request in its own task (see sra-agent-mcp) and sync tools run in a
# worker thread, so two tools that each read a .sra file, modify it, and write it back genuinely
# overlap -- the same concurrency write_new_export guards its exports against, and the reason
# helpers.client and tools.findings._identity already hold threading.Locks. write_text_atomic
# makes each individual write atomic (a reader never sees a torn file), but that does not stop a
# lost update across a read-then-write pair: two record_findings calls could both read the same
# findings.json, each merge its own batch, and the second write drop the first. save_sra_context,
# record_findings, save_user_stories, and reset_sra_state hold this across their read-modify-write
# so their updates serialize instead.
#
# A gated write inside the lock can wait minutes for a person to approve it, so record_findings
# when it resolves a finding, save_user_stories and reset_sra_state release the lock with
# sra_state_unlocked while the person is asked, then take it back before they write.
# record_findings refuses when the findings it would resolve have changed, and merges into
# findings.json as it is now under a fresh timestamp. save_user_stories refuses when its plan or
# assessment changed, or when the context or the guidance record now rejects the plan.
# reset_sra_state refuses when the files it would clear changed, and runs its link and owner
# checks again.
#
# One process-wide lock, not one per .sra dir: working_directory is a per-call argument, so a
# process can touch more than one .sra, and this lock over-serializes writes to unrelated ones.
# That is deliberate -- correctness over parallelism; a per-path keyed lock would add a registry
# with its own lifecycle for no correctness gain, and cross-dir contention is negligible (these
# are infrequent local writes). A cross-process flock is unnecessary: the concurrency is threads
# within one server process. No tool takes this while holding it, and sra_state_unlocked
# returns it before it exits, so a plain non-reentrant lock cannot deadlock.
_state_write_lock = threading.Lock()


@contextmanager
def sra_state_lock() -> Iterator[None]:
    """Hold the .sra state-store write lock for one read-modify-write critical section.

    A function rather than the inline ``with _client_cache_lock`` the sibling locks use, because
    this lock lives in a different module from its four consumers; exposing it this way keeps the
    lock itself module-private. Wrap the whole read-then-write -- not just the write -- so a
    concurrently dispatched tool cannot slip its own read between this caller's read and write. See
    ``_state_write_lock`` for the full rationale.
    """
    with _state_write_lock:
        yield


@contextmanager
def sra_state_unlocked() -> Iterator[None]:
    """Release the .sra state lock, and take it back on exit.

    Call only inside ``sra_state_lock``. A plain lock has no owner, so nothing checks that the
    caller is the one holding it. Used by a gated write while it waits for a person. The caller
    must read its state again afterwards, since another writer may have run meanwhile.
    """
    _state_write_lock.release()
    try:
        yield
    finally:
        _state_write_lock.acquire()


# The activity-log event_type a knowledge base retrieval writes, and the key it carries its source
# URIs under. Named here, with the log's filename, because two tools depend on the exact strings
# from opposite directions: retrieve_knowledge writes these records, and the plan writer reads them
# back to decide whether a story's citation names something this project actually retrieved.
# Spelled in both places instead, a rename in one silently empties the other -- every citation
# would become unrecognised and no plan would save. Both keys, not just the event type: the reader
# finding a record and then not finding its sources fails exactly as quietly.
#
# TRUST BOUNDARY: These constants are the integrity root of the grounding guarantee. Only
# retrieve_knowledge (in retrieve_knowledge.py) may write KB_RETRIEVAL_EVENT records. The plan
# writer in _citations.py trusts these records as proof that guidance was actually retrieved for
# this project. Any other writer would let a model claim provenance it never established.
KB_RETRIEVAL_EVENT = "knowledge_retrieval"
KB_SOURCES_KEY = "sources"

# The same pair for the record that says which gap each retrieval was about. A bare retrieval
# cannot say: retrieve_knowledge is called with a query a model composed, and nothing in it names
# the check the answer grounds. retrieve_plan_guidance builds its queries from the check registry,
# so it is the one caller that knows, and it records the mapping under its own event type -- which
# is also why the check id is not a parameter of the retrieval tool. A model that could name the
# check a passage was retrieved for could record any passage against any gap, and the plan writer
# requiring a story to name the guidance behind it would be checking the model's word against
# itself.
#
# TRUST BOUNDARY: Only retrieve_plan_guidance (in plan/_guidance.py) may write KB_GUIDANCE_EVENT
# records. These map check ids to the sources retrieved for them, establishing per-gap provenance.
# The plan writer in _citations.py trusts this mapping as authoritative.
KB_GUIDANCE_EVENT = "plan_guidance_retrieved"
KB_GUIDANCE_SOURCES_KEY = "sources_by_check"
# In the same record, the check ids the guardrail intervened on with no passage left. Not guidance
# and not silence, so they are kept out of sources_by_check. Recorded so the plan writer can tell
# a prerequisite the guardrail blocked from one nothing ever retrieved for.
KB_GUARDRAIL_BLOCKED_KEY = "guardrail_blocked_checks"

# Which workflows each workflow contains the work of, and so inherits the required fields of.
# The system prompt tells the agent that gap_analysis subsumes assessment (comparing against a
# framework means evaluating current state first) and that implementation subsumes both (you
# cannot fix what you have not assessed). That rule has to hold here too, or a gap_analysis
# session is never asked for a field its own assessment needs: the audit and log archive account
# ids came to be missing from gap_analysis exactly that way, and the assessment then skipped 19
# checks -- the 18 audit rows plus SRA-ORGANIZATIONS-09 -- for context nobody was asked for.
#
# So each field below declares only the narrowest workflow that needs it and the wider ones
# inherit it, rather than every field restating the nesting in a list that can be edited out of
# agreement with this one. Empty for assessment because it is the innermost.
_WORKFLOW_INHERITS: Dict[str, Tuple[str, ...]] = {
    "assessment": (),
    "gap_analysis": ("assessment",),
    "implementation": ("gap_analysis", "assessment"),
}


def _expand_workflows(declared: Iterable[str]) -> Tuple[str, ...]:
    """Add every workflow that subsumes a declared one.

    Args:
        declared: The narrowest workflows a field was declared for.

    Returns:
        Those workflows plus the ones inheriting them, sorted so the result is stable to
        compare and to log. A workflow naming itself in ``_WORKFLOW_INHERITS`` would be
        harmless, the result is a set either way.
    """
    wanted = set(declared)
    expanded = {
        workflow
        for workflow, inherited in _WORKFLOW_INHERITS.items()
        if workflow in wanted or wanted.intersection(inherited)
    }
    return tuple(sorted(expanded))


@dataclass(frozen=True)
class InterviewField:
    """One piece of customer context no AWS API can supply, and how to ask for it.

    Frozen and read-only for every consumer: this is the contract between the question the
    agent asks, the value save_sra_context will accept, and the judgement load_sra_context
    makes about whether the answer is still outstanding. All three are declared here so they
    cannot disagree, which is the failure this type exists to prevent -- a question phrased
    in the singular whose answer the writer then rejected for not being a list, and an
    interview that asked the same question every session because "we have none" had nowhere
    to be stored.

    Attributes:
        name: The field name, as it appears in missing_fields and as the leaf of persisted_path.
        description: The question to put to the customer, in their words rather than the
            schema's. It has to be answerable as asked: a plural question for a list field.
        example: A well-formed value, of expected_type. Returned to the agent alongside the
            question so the shape travels with it, not just the name of the shape.
        expected_type: ``str`` or ``list`` -- the type itself, so no name-to-type table has to
            be kept in agreement with this declaration.
        declinable: Whether "we do not have one" is a legitimate answer. When it is, ``null``
            is a storable value meaning the customer was asked and had nothing to record, and
            the field is not asked again. When it is not, the workflow needs the answer and an
            absent one keeps the question open.
        persisted_path: Dotted location of the answer in context.json.
        workflows: Every workflow that requires this field. Declared as the narrowest one and
            expanded through ``_WORKFLOW_INHERITS`` when the registry is built, so no reader
            has to know that a declaration is the narrow form.
        absent_key: The sibling organization key that records "the organization has no such
            account", for a designated-account field; "" for every other field. Reported with the
            question, because "we don't have one" and "I won't say" are different answers that
            both store a null id, and only this key tells them apart.
    """

    name: str
    description: str
    example: Any
    expected_type: type
    declinable: bool
    persisted_path: str
    workflows: Tuple[str, ...]
    # For a list, what an entry must be to count as an answer, and how the writer names the rule
    # when nothing does. None means any non-blank entry counts.
    item_is_answer: Optional[Callable[[str], bool]] = None
    item_rule: str = ""
    absent_key: str = ""

    @property
    def type_name(self) -> str:
        """The expected type as the agent sees it, in a payload or an error message.

        Returns:
            "list" or "str", the two JSON shapes an answer may take.
        """
        return "list" if self.expected_type is list else "str"

    def coerce(self, value: Any) -> Any:
        """Normalize a well-meant answer into the declared shape.

        Two coercions, one in each direction, and both are the same rule: a single answer
        wearing the other shape. "Okta" is the customer's whole answer to "which identity
        provider", correctly transcribed, and rejecting it taught the agent nothing it could act
        on -- it retried the identical call and then gave up on the interview. ``["Terraform"]``
        for a str field is that same defect reversed, and it reaches every str field here, not
        only the prose ones: an account id arriving as ``["111111111111"]`` is as likely as
        either.

        The limit on both is that nothing may be invented and nothing dropped. Unwrapping one
        element loses nothing; unwrapping two would have to discard one, so a longer list stays
        a rejection for the caller to report.

        For the same reason, deliberately not a split on commas. "Azure AD, Okta" becomes one
        element rather than two, because splitting invents a second answer out of punctuation,
        and a framework the customer names "SOC 2, Type II" would be torn in half. The agent is
        told to send a list when the customer named more than one thing; guessing where the list
        breaks is not something this layer can do correctly.

        Args:
            value: The value as supplied.

        Returns:
            The value in expected_type's shape where that is unambiguous, else unchanged for
            the caller to reject.
        """
        if self.expected_type is list and isinstance(value, str):
            return [value]
        if self.expected_type is str and isinstance(value, list) and len(value) == 1:
            return value[0]
        return value

    def item_answers(self, item: Any) -> bool:
        """Whether one list entry is an answer.

        Args:
            item: The entry.

        Returns:
            True when it is non-blank and, where the field has an item rule, satisfies it.
        """
        if item is None or not str(item).strip():
            return False
        return self.item_is_answer is None or self.item_is_answer(str(item).strip().lower())

    def is_empty(self, value: Any) -> bool:
        """Whether a value carries no answer, whatever type it arrived as.

        Both sides of the contract ask this question and must answer it identically: the
        writer refuses an empty value, and the reader reports the field outstanding. Declared
        once here so a rule added on one side cannot go missing on the other.

        Blank is empty, not just absent-of-elements. ``[""]`` and ``"  "`` type-check and look
        like answers to both sides, and ``approved_regions`` holding ``[""]`` was the concrete
        cost: the field reads as answered, ``_scope`` then drops the blank entry and scopes the
        whole assessment to the single caller region without saying why.

        Args:
            value: The value as supplied or as recorded. Never None -- a null is a declination
                and is judged against ``declinable``, not against emptiness.

        Returns:
            True when nothing in the value is an answer.
        """
        if isinstance(value, str):
            return not value.strip()
        if isinstance(value, list):
            return not any(self.item_answers(item) for item in value)
        return False

    def payload(self) -> Dict[str, Any]:
        """What load_sra_context reports for this field while it is still outstanding.

        The shape of the answer travels with the question. A tool response payload is the one
        channel that reaches the model whatever the client does -- server ``instructions`` and
        steering files are both dropped by some clients, Kiro among them -- so everything the
        agent must know to answer correctly on the first attempt is stated here rather than in
        prose it may never see.

        Returns:
            The missing_fields entry for this field. The example is copied, not shared: the
            declaration is frozen against rebinding but a list handed out by reference is not,
            and a caller that edited the one it received would change the question every later
            session asks. ``absent_key`` is present only on a field that has one.
        """
        payload: Dict[str, Any] = {
            "field": self.name,
            "description": self.description,
            "persisted_path": self.persisted_path,
            "expected_type": self.type_name,
            "example": list(self.example) if isinstance(self.example, list) else self.example,
            "declinable": self.declinable,
        }
        if self.absent_key:
            payload["absent_key"] = self.absent_key
        return payload


# Declared with the narrowest workflow that needs each field; REQUIRED_INTERVIEW_FIELDS below
# is this same set with the inheriting workflows filled in.
_DECLARED_FIELDS: Tuple[InterviewField, ...] = (
    InterviewField(
        name="iac_methodology",
        description=(
            "Which IaC frameworks does your team use for AWS deployments? "
            "List all that apply (CloudFormation, Terraform, CDK)."
        ),
        example=["Terraform"],
        expected_type=list,
        declinable=False,
        persisted_path="interview_answers.iac_methodology",
        workflows=("implementation",),
    ),
    InterviewField(
        name="compliance_frameworks",
        # "none" was an offered option here, which invited the answer "none" as a value: a
        # framework the customer must adhere to, named none. Having no obligations is a
        # declination now, recorded as null, not a framework with a funny name.
        description=(
            "Which compliance frameworks must your organization adhere to? "
            "List all that apply (PCI DSS, SOC 2, HIPAA, FedRAMP)."
        ),
        example=["PCI DSS", "SOC 2"],
        expected_type=list,
        declinable=True,
        persisted_path="interview_answers.compliance_frameworks",
        workflows=("assessment",),
    ),
    InterviewField(
        name="deployment_process",
        description=(
            "How does your team deploy infrastructure changes? "
            "List all that apply (CI/CD pipeline, manual, GitOps)."
        ),
        example=["CI/CD pipeline"],
        expected_type=list,
        declinable=False,
        persisted_path="interview_answers.deployment_process",
        workflows=("implementation",),
    ),
    InterviewField(
        name="identity_provider",
        # Plural on purpose. Asked in the singular, this question got the singular answer
        # "Okta", which the writer then rejected for not being a list.
        description=(
            "Which identity provider(s) does your organization use for AWS access? "
            "List all that apply (Azure AD, Okta, Ping, IAM Identity Center native)."
        ),
        example=["Okta"],
        expected_type=list,
        declinable=False,
        persisted_path="interview_answers.identity_provider",
        workflows=("assessment",),
    ),
    InterviewField(
        name="approved_regions",
        # Asked as what the field does: assess._scope assesses exactly these regions.
        description="Which AWS regions should the assessment cover? List all that apply.",
        example=["us-east-1", "us-west-2"],
        expected_type=list,
        declinable=False,
        persisted_path=APPROVED_REGIONS_PATH,
        workflows=("assessment",),
        # A list of entries none of which is a region code reads as answered but scopes the
        # assessment to the single run region, so it is re-asked and refused like an empty one.
        item_is_answer=is_region_code,
        item_rule="AWS region codes such as us-east-1",
    ),
    InterviewField(
        name="security_tooling_account_id",
        description=(
            "Which account serves as your security tooling (delegated admin) account? "
            "Give the 12-digit account id."
        ),
        example="111111111111",
        expected_type=str,
        # Not every organization has designated one. Declining is recorded, and the checks
        # written to run from that account are skipped with a reason instead of the interview
        # asking again next session.
        declinable=True,
        persisted_path=AUDIT_ACCOUNT.id_path,
        workflows=("assessment",),
        absent_key=AUDIT_ACCOUNT.absent_key,
    ),
    InterviewField(
        name="log_archive_account_id",
        description="Which account is designated for log archive? Give the 12-digit account id.",
        example="222222222222",
        expected_type=str,
        declinable=True,
        persisted_path=LOG_ARCHIVE_ACCOUNT.id_path,
        workflows=("assessment",),
        absent_key=LOG_ARCHIVE_ACCOUNT.absent_key,
    ),
    InterviewField(
        name="naming_conventions",
        # Prose, not a list. The question is "describe your conventions", and a convention
        # described in a sentence is one answer; forcing it into a list produced values like
        # ["yes"], which tells a later workflow nothing.
        description=(
            "Does your organization follow resource naming or tagging conventions? "
            "Describe them in your own words."
        ),
        example="All resources prefixed with the environment name and tagged with a cost-center",
        expected_type=str,
        declinable=True,
        persisted_path="interview_answers.naming_conventions",
        workflows=("implementation",),
    ),
    InterviewField(
        name="sdlc_policies",
        description=(
            "Does your team have documented SDLC security policies the agent should follow? "
            "Describe them in your own words."
        ),
        example="Security review before any production merge; IaC scanned in CI",
        expected_type=str,
        declinable=True,
        persisted_path="interview_answers.sdlc_policies",
        workflows=("implementation",),
    ),
)


def _index_by(attribute: str, fields: Iterable[InterviewField]) -> Dict[str, InterviewField]:
    """Index the declarations by one of the attributes that must be unique across them.

    Both indexes below key the same table by an attribute of it, and a dict comprehension
    resolves a duplicate key by silently keeping the last one. Two fields sharing a name, or a
    persisted_path, is a defect in the table rather than a state to handle: on a shared name the
    interview holds nine questions and only ever asks eight, and the writer rejects the ninth as
    an unknown key; on a shared path both questions are asked and the second answer overwrites
    the first, with one field's expected_type and declinable rules applied to the other's value.

    Raised here so the module refuses to import in that state, and named rather than counted so
    the message identifies the offending value. Only an edit to ``_DECLARED_FIELDS`` can cause
    it, so this fails in CI beside the tests covering the same invariant, never mid-interview.
    ``checks/_registry.py`` raises on a duplicate check id for the same reason.

    Args:
        attribute: The InterviewField attribute to key by. Must be unique across ``fields``.
        fields: The declarations to index.

    Returns:
        The fields by that attribute's value.

    Raises:
        ValueError: If two fields share a value for ``attribute``.
    """
    indexed: Dict[str, InterviewField] = {}
    for field in fields:
        key = getattr(field, attribute)
        if key in indexed:
            raise ValueError(f"duplicate {attribute} in _DECLARED_FIELDS: {key!r}")
        indexed[key] = field
    return indexed


# The registry every consumer reads: load_sra_context filters missing_fields on it,
# save_sra_context derives its allowed keys and its type rules from it, and test_prompts
# derives the valid workflow names from it.
REQUIRED_INTERVIEW_FIELDS: Dict[str, InterviewField] = _index_by(
    "name",
    (replace(field, workflows=_expand_workflows(field.workflows)) for field in _DECLARED_FIELDS),
)

# By persisted_path, for the writer: it receives "organization.log_archive_account_id" as a
# parent key and a subkey and needs the field, and a linear scan of the registry per subkey is
# both slower and easy to write with a break in the wrong place.
FIELDS_BY_PATH: Dict[str, InterviewField] = _index_by(
    "persisted_path", REQUIRED_INTERVIEW_FIELDS.values()
)

# How the interview is to be conducted, returned alongside the questions themselves whenever any
# remain. These rules -- one question at a time, confirm before saving -- were only ever stated in
# interview_prompting.txt, which reaches the model as FastMCP instructions or as a steering file,
# and a client is free to drop both. On one that does, the same registry produced a nine-question
# form and a silent save. Stated here instead because a tool's response payload is the one channel
# no MCP client can discard, so the rules arrive wherever the questions do.
# Names neither tool name: this same text is read by a Strands agent calling save_sra_context and
# by an MCP client that only has sra_save_context, and either name would send half the readers
# looking for a tool they do not have.
INTERVIEW_GUIDANCE = (
    "Ask these one at a time, in the order given, using each entry's description as the "
    "question. Do not present them as a list, a form, or a numbered set, and wait for the "
    "customer's answer before asking the next one. Where an entry carries 'proposed', put that "
    "value to the customer to confirm or correct instead of asking the question cold, and say "
    "where it came from using 'proposed_from', an account id nobody can place is one they have "
    "to go and look up. Where it carries 'proposal_conflict', report the disagreement and ask "
    "which of the named accounts is the right one. Where the entry's description already puts "
    "the value and its source, or the disagreement, to the customer, ask it as written rather "
    "than saying them again. Where it carries 'proposal_unavailable', no value could be "
    "suggested: ask the question as given, and say why if the customer asks. A proposed value "
    "is not an answer until the customer confirms it. When they confirm a proposed security "
    "tooling account, save it with "
    f"organization.{AUDIT_ACCOUNT_SOURCE_KEY} set to '{SOURCE_CUSTOMER}' in the same call, which "
    "is what tells the assessment the account was attested to rather than guessed. Without it a "
    "security tooling account this tool proposed is recorded as proposed, and the four checks "
    "that compare the "
    "delegated administrator against the designated audit account skip rather than pass, because "
    "a value derived from that registration cannot corroborate it. Where 'proposed' is a list, "
    "confirm or correct the list as a whole; where the entry also carries 'also_in_use', ask "
    "separately whether to add those regions, which have spend but are not governed; where it "
    "carries 'proposal_over_cap', ask which regions to keep. An entry carrying "
    "'absent_key' has three answers that must not be merged: an account id; 'we don't have one' "
    "(none, not applicable), saved as null for the field and true for the absent_key in the same "
    "call, after first putting any 'proposed' or 'proposal_conflict' account for it to the "
    "customer, since AWS naming one contradicts having none; and 'I'd rather not "
    "say' (won't share), saved as null with no absent_key. Neither is asked again; a corrected "
    "'we don't have one' is saved as the id, or as null with false for the absent_key. When "
    "every entry has been answered or declined, summarize the answers back to the customer and "
    "get their explicit approval, then persist all of them in a single call to the save-context "
    "tool with customer_confirmed set to true."
)


def get_sra_dir(effective_dir: str) -> Path:
    """Compute the .sra directory path from the working directory.

    Args:
        effective_dir: Validated base directory.

    Returns:
        Path to the .sra directory.
    """
    return Path(effective_dir) / _SRA_DIR


def is_within_sandbox(resolved: Path, custom_dir: Path) -> bool:
    """Return whether an already-resolved path lies inside the custom-context sandbox.

    The single definition of the containment rule the discover half (list_custom_context_files)
    and the upload half (ingest_custom_context) both enforce, so they cannot disagree about which
    paths are in scope. Both arguments must already be resolved (symlinks included); with both
    sides resolved this also decides the symlink-escape case. The sandbox root itself counts as
    inside — callers separately reject non-files, so the root directory never passes their
    is-a-regular-file test regardless.

    Args:
        resolved: The resolved candidate path.
        custom_dir: The resolved .sra/custom-context/ directory.

    Returns:
        True if resolved is custom_dir or sits beneath it.
    """
    return resolved == custom_dir or custom_dir in resolved.parents


def unsupported_type_reason(resolved: Path) -> str:
    """The reason string for a path whose extension is not in the type allowlist.

    One definition of the message the discover half (list_custom_context_files, which reports it
    under ``skipped``) and the upload half (ingest_custom_context, which reports it under
    ``rejected``) both emit, so the wording and the supported-types list cannot drift between the
    two. The suffix is reported as-is (original case) and the supported types sorted, so the
    message is deterministic. The caller decides *whether* a path is unsupported
    (``resolved.suffix.lower() not in SUPPORTED_CONTEXT_EXTENSIONS``); this only phrases it.

    Args:
        resolved: The resolved path whose suffix fell outside SUPPORTED_CONTEXT_EXTENSIONS.

    Returns:
        A human-readable reason naming the offending suffix and the supported types.
    """
    return (
        f"unsupported file type '{resolved.suffix}'; supported types are "
        f"{_SUPPORTED_EXTENSIONS_DISPLAY}"
    )


def oversize_reason(size: int) -> str:
    """The reason string for a file larger than MAX_CONTEXT_FILE_BYTES.

    Shared by the lister and the uploader, like unsupported_type_reason, so the two cannot word it
    differently.

    Args:
        size: The file's size in bytes.

    Returns:
        A human-readable reason giving the file's size and the limit.
    """
    return (
        f"file is {size:,} bytes, larger than the {MAX_CONTEXT_FILE_BYTES // (1024 * 1024)} MiB "
        f"({MAX_CONTEXT_FILE_BYTES:,} bytes) the knowledge base indexes"
    )


def unreadable_path_reason(exc: Exception) -> str:
    """The reason string for a path that could not be resolved or read.

    One definition of the message the discover half (list_custom_context_files, under ``skipped``)
    and the upload half (ingest_custom_context, under ``rejected``) both emit when resolving or
    stat-ing a path raises — the lister on an entry removed/unreadable mid-scan, the uploader on a
    caller-supplied entry (permission denied, name too long, embedded NUL). Shared here, like
    ``unsupported_type_reason`` and ``is_within_sandbox``, so the two halves cannot word the same
    condition differently; the caller decides *which* exceptions to catch, this only phrases them.

    Args:
        exc: The error raised while resolving, stat-ing, or reading the path. Both callers catch
            OSError and RuntimeError (``resolve()`` raises the latter, not an OSError, on a symlink
            cycle), and the uploader also catches ValueError for a malformed entry.

    Returns:
        A human-readable reason carrying the underlying error text.
    """
    return f"cannot be read: {exc}"


def ensure_custom_context_dir(sra_dir: Path) -> None:
    """Best-effort creation of the custom-context/ staging folder under an existing .sra dir.

    Materializes the folder so the customer can discover where to drop documents for ingestion —
    list_custom_context_files only reads it and never creates it. Best-effort by design: a failure
    here must not mask (nor change the error surfaced for) the core write the caller is about to
    perform, and the ingestion tools treat the folder as empty when absent, so the OSError is
    swallowed rather than returned. The caller is responsible for creating ``sra_dir`` itself
    first. An existing folder the current user owns is narrowed to owner-only, also best-effort.

    Args:
        sra_dir: The .sra directory the staging folder is created under.
    """
    try:
        (sra_dir / CUSTOM_CONTEXT_DIR).mkdir(mode=0o700, exist_ok=True)
    except OSError:  # convenience dir; never fail the core write over it
        return
    narrow_dir_to_owner(sra_dir / CUSTOM_CONTEXT_DIR)


def sra_refusal(sra_dir: Path, *files: str) -> Optional[ErrorResponse]:
    """Refuse an unusable ``.sra/`` before a gated dry run: a link, or another user's directory.

    Runs state_dir_refusal on *sra_dir* and state_file_refusal on each of *files*, the same checks
    the readers and the writes make. It runs before the confirmation gate, so a dry run returns
    the refusal the confirmed call would return. The write checks again when it happens.

    Args:
        sra_dir: The ``.sra`` directory.
        *files: The names, inside it, that the write would go through.

    Returns:
        A validation error naming the first problem found, or None.
    """
    refusal = state_dir_refusal(sra_dir)
    for name in files:
        if refusal is not None:
            break
        refusal = state_file_refusal(sra_dir / name)
    return validation_error(refusal) if refusal is not None else None


def ensure_sra_dirs(sra_dir: Path) -> Optional[ErrorResponse]:
    """Create the ``.sra`` directory and its ``custom-context/`` staging folder.

    One call for the two-step layout every ``.sra/`` writer needs, so save_sra_context and
    record_findings create it the same way and the next writer of ``.sra/`` gets the staging
    folder for free. The two steps have deliberately different failure semantics:

    - Creating ``.sra/`` is load-bearing — the caller is about to write context.json / findings.json
      under it — so a failure is returned as an ``unexpected_error`` for the caller to surface.
    - Creating ``custom-context/`` is a convenience (list_custom_context_files only reads it), so it
      is best-effort and never fails the call — see ``ensure_custom_context_dir``.

    On POSIX both are created with at most 0o700 whatever the umask. An existing ``.sra/`` or
    ``custom-context/`` the current user owns has its group and other bits cleared, which closes
    the files already inside it to other users: ``mkdir`` leaves an existing directory's mode
    alone, each state file is narrowed only when it is next rewritten, and a backup is never
    rewritten. Parents above ``.sra`` are created with the default mode. A ``.sra/`` another user
    owns is refused.

    Args:
        sra_dir: The ``.sra`` directory to create (parents included).

    Returns:
        None on success, or an ``ErrorResponse`` if ``.sra`` is reached through a link, is owned by
        another user, or could not be created. The staging folder is attempted only after ``.sra``
        exists, so its best-effort failure never shadows a real one.
    """
    # Before the mkdir, so a dangling .sra link is refused as a link rather than failing the mkdir.
    refusal = state_dir_refusal(sra_dir)
    if refusal is not None:
        return validation_error(refusal)
    try:
        sra_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError as exc:
        return unexpected_error(f"Cannot create {_SRA_DIR} directory: {quote_untrusted(str(exc))}")
    # Again after the mkdir, which succeeds on a directory another user created in between.
    refusal = state_dir_refusal(sra_dir)
    if refusal is not None:
        return validation_error(refusal)
    narrow_dir_to_owner(sra_dir)
    ensure_custom_context_dir(sra_dir)
    return None


def custom_context_refusal(sra_dir: Path) -> Optional[ErrorResponse]:
    """Refuse to read the staging folder through a link, or from a directory another user owns.

    The uploader and the listing resolve ``custom-context/`` and then confine every file to it,
    so a ``.sra`` or ``custom-context`` that is itself a link would make wherever it points the
    sandbox, the home directory included, and its files eligible for upload. A directory another
    user owns lets that user add files to what is listed and uploaded.

    Args:
        sra_dir: The ``.sra`` directory.

    Returns:
        A validation error naming the link or the owner, or None.
    """
    refusal = state_dir_refusal(sra_dir, action="read") or state_dir_refusal(
        sra_dir / CUSTOM_CONTEXT_DIR, action="read"
    )
    return validation_error(refusal) if refusal is not None else None


def staged_file_refusal(resolved: Path) -> Optional[str]:
    """Say why a file in ``custom-context/`` must not be listed or uploaded, or None.

    The per-file half of custom_context_refusal, shared by the listing and the uploader so the
    two cannot disagree. Refuses a file another user owns, a file with a second hard link, or a file
    that is not regular.

    Args:
        resolved: The staged file, with symlinks resolved.

    Returns:
        The refusal from state_file_refusal, or None.
    """
    return state_file_refusal(resolved, action="read")


def read_context_json(sra_dir: Path) -> Tuple[Optional[Dict[str, Any]], Optional[ErrorResponse]]:
    """Read and parse .sra/context.json.

    Args:
        sra_dir: Path to the .sra directory.

    Returns:
        Tuple of (parsed_data, error).
        - If the file does not exist: (None, None)
        - If parsed successfully: (dict, None)
        - If an error occurs: (None, ToolResponse error)
    """
    return load_json_safe(sra_dir / _CONTEXT_FILE, _CONTEXT_FILE)
