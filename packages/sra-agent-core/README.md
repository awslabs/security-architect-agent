# sra-agent-core

Python tool library for the AWS Security Reference Architecture (SRA) Agent.
Provides Strands SDK `@tool` functions that retrieve security guidance from
Amazon Bedrock Knowledge Bases and assess customer AWS account configurations
against SRA best practices.

This package is transport-agnostic — tools can be consumed by any Strands Agent
host (MCP server, CLI, Lambda, etc.). The MCP server that exposes them to a
client lives in [sra-agent-mcp](../sra-agent-mcp/README.md).

**Installing the agent, registering it with a client, the AWS setup it needs,
updating and removal are in the [repository README](../../README.md).** This
file describes what the library does and the decisions behind it. If you arrived
here from a package index or a subdirectory link, start there; nothing below is
needed to install or run the agent.

Not everything is covered. [Limitations](#limitations) states what this package
assesses against the whole of the SRA, and what it does not yet detect.

## Check registry

`sra_agent_core.checks` holds the authoritative identity and metadata for every
SRA check: `check_id`, `title`, `service`, `severity`, `description`,
`check_logic`, `account_type`, `scope` and remediation text.

It exists so these facts are **attached from data, never authored by a model**.
A check's id, title and severity are facts about the check rather than
judgements about an account.

The `check_id` itself is the one field the model does supply, and it is validated
rather than authored: `list_sra_checks` returns the catalog with each check's
`check_logic`, the prompt requires citing an id from it, and `record_findings`
rejects an id the registry does not hold instead of writing an empty one. Every
other registry-owned field is then looked up from that id, so `record_findings`
cannot emit a finding with an empty `title`, `severity` or `remediation_steps` —
a hollow field in a written finding is a bug in the writer, not a gap in the
data.

Deciding *which* id an observation maps to is a reasoning step only when the
agent assesses a check by hand. `sra_agent_core.assess` removes it for every
check it covers: a predicate names its check before it runs, so the mapping
cannot be ambiguous. See [Assessment](#assessment).

```python
from sra_agent_core.checks import get_check, all_checks, checks_for_service

check = get_check("SRA-CONFIG-01")
check.title       # "AWS Config recorder is configured in this region"
check.severity    # "HIGH"
check.is_regional # True findings carry a real region, not "global"
```

### Scope and provenance

76 checks across five services: Config 10, CloudTrail 14, GuardDuty 26,
Security Hub 14, Organizations 12. The data is generated from the public
[awslabs/sra-verify](https://github.com/awslabs/sra-verify) repository. At the
commit it was extracted from (`121271f`, extracted 2026-09-25), upstream
implemented 167 checks across 18 services, so this registry carries 76 of 167
checks, 5 of 18 services. `checks.json` records that commit as `source`, and
`test/test_readme_claims.py` holds every count and service list in this file that
a regeneration of the registry can change to the code, so a regeneration fails the
build until the prose is updated. Measured figures, such as memory, call counts and
retrieval volume, cannot be derived and are stated beside the run that measured
them.

### Do not hand-edit checks.json

`checks/checks.json` is generated. Hand edits survive until the next
regeneration and are then silently reverted. To pick up a new upstream revision
or widen scope, re-run the extraction and commit the result:

```bash
git clone --depth 1 https://github.com/awslabs/sra-verify.git /tmp/sra-verify
python3.12 -m venv /tmp/sraverify-venv    # upstream needs Python 3.10 or later
/tmp/sraverify-venv/bin/pip install colorama==0.4.6 tabulate==0.10.0 click==8.5.0 \
    boto3==1.43.116
/tmp/sraverify-venv/bin/python bin/extract_check_registry.py \
    --sraverify-root /tmp/sra-verify/sraverify
```

The script is a developer tool, not part of the build: sraverify is not
published as an installable package, so it cannot be a build or CI dependency.
Extraction raises rather than
defaulting on any missing or invalid field, a silent default there becomes an
empty required field in an exported finding. Widening scope is a one-line change
to `SERVICES` in the script. See
[`bin/extract_check_registry.py`](bin/extract_check_registry.py) for how the two
extraction passes work (each class's `meta` for metadata, AST over its
`self.failed()` calls for remediation).

Regenerating keeps every remediation variant at the index the previous
`checks.json` gave it, because predicates select remediation by index. A text
upstream still emits keeps its slot, a reworded one takes its old slot, one
upstream dropped is retained there, and new texts are appended. The script
prints every slot that changed, and those are what to review against the
predicates' `variant=` arguments.

Regenerating changes the counts asserted in `test/test_checks_registry.py`, which
is deliberate: a change in what the product claims to assess should be a visible
diff rather than silent drift.

### Remediation variants

`remediation_variants` is a tuple of **one string per failure branch**, not a
sequence of numbered steps. 73 of the 76 checks have more than one, and
choosing between them requires knowing which branch failed. Every variant is
extracted from upstream except the ones this package adds for a branch upstream
has no FAIL for: SRA-ORGANIZATIONS-08 and -09 each get a "create the account"
variant, appended when the registry loads (`_REMEDIATION_ADDITIONS` in
`checks/_registry.py`) so regenerating `checks.json` cannot drop it. Placeholders such as
`{account_id}` and `{region}` are preserved literally for the consumer to format
against a real finding.

### Coverage map

`sra_agent_core.checks.coverage` maps each check id to the tool functions that
supply its evidence:

```python
from sra_agent_core.checks.coverage import tools_for_check, coverage_report

tools_for_check("SRA-CONFIG-01")  # {"check_config_recorder_status", "check_config_status"}
coverage_report()                 # {"total": 76, "covered": 76, "uncovered": [], ...}
```

A mapping means "calling this tool returns the data the check's logic needs". It
does **not** mean the tool evaluates the check, that is `sra_agent_core.assess`
(see [Assessment](#assessment)), so `coverage_report()` answers "could we assess
this check with the tools we have", which is the ceiling on coverage rather than a
claim about what is assessed today.

Nothing is uncovered. `SRA-ORGANIZATIONS-06` and `-07` were the last two, and
`list_organization_policies` is the tool they were waiting for.

The map is also checked in reverse. `EVIDENCE_ONLY_TOOLS` names the tools no check
cites on purpose, the findings and context tools, `retrieve_knowledge`,
`export_architecture_diagram`, and the tools that answer "what is this account
doing" rather than "does it match the SRA" (Config rules and conformance packs,
CloudTrail selectors, GuardDuty findings and publishing destinations) and
`unnamed_tools()` reports any `@tool` function that is in neither list. A
tool added to supply a check's evidence but never listed in `_CHECK_TOOLS` would
otherwise leave that check reported as uncovered while the evidence for it sits
right there, so a test walks the tools package and fails on an unaccounted one.

### Local session tools

Every tool that takes a `working_directory` and reads or writes `.sra/` or the exports beside it.
Some also call AWS. `sra_run_gap_analysis` is the one that does not expose the parameter over MCP;
the server passes the directory it was started in. The set is the code's:
`test/test_readme_claims.py` fails when this table and the Core signatures disagree.

| Tool | Description |
|---|---|
| `sra_load_context` | Read `.sra/context.json`, `findings.json`, and `user-stories.json` at session start |
| `sra_save_context` | Deep-merge updates into `.sra/context.json` |
| `sra_reset_state` | Back up (`.sra/<name>.backup-<timestamp>.json`) then clear `.sra/` session state to start over; keeps the activity log and ingested context |
| `sra_record_findings` | Merge assessed gaps into `.sra/findings.json` (see [Recording findings](#recording-findings)) |
| `sra_run_gap_analysis` | Assess one approved Region of the environment against the check registry, one call per Region from the approved regions in `.sra/context.json`, and record each gap to `.sra/findings.json` |
| `sra_log_activity` | Append one lifecycle event (assessment started, plan generated, request declined, …) to the `.sra/activity-log.jsonl` audit trail |
| `sra_retrieve_knowledge` | Search the knowledge base; records the sources it returned in `.sra/` so a plan written later may cite them |
| `sra_retrieve_plan_guidance` | Read the open findings from `.sra/findings.json` and retrieve the guidance for each gap, recording the sources the same way |
| `sra_save_user_stories` | Persist the implementation plan to `.sra/user-stories.json`, checking each story's citations against the sources recorded above |
| `sra_list_custom_context_files` | List the documents staged in `.sra/custom-context/` for ingestion |
| `sra_ingest_custom_context` | Upload selected files from `.sra/custom-context/` to the knowledge base; the only write here that leaves the machine |
| `sra_export_findings` | Export the open findings to a timestamped `./sra-findings-<date>T<time>.{json,csv}` |
| `sra_export_architecture_diagram` | Write the session's Mermaid diagrams to `./sra-architecture-<date>T<time>.md` |
| `sra_export_user_stories` | Export the implementation plan's epics and user stories to a timestamped `./sra-user-stories-<date>T<time>.{json,csv}` |

Given a region (its `region` argument, `AWS_REGION`, `AWS_DEFAULT_REGION`, or the AWS profile's
region), `sra_load_context` also calls AWS: it proposes values for interview questions AWS can
nearly answer, and saves nothing until the customer confirms. For the security tooling account it reads
the delegated administrators registered for GuardDuty, Security Hub, Config and CloudTrail, and
when they agree on one account the question itself asks the customer to confirm it. For
`approved_regions` it proposes the regions the Control Tower landing zone governs, or, without one,
the regions with spend in the last three full months outside security and audit services, and
lists ungoverned regions with spend separately as `also_in_use`; the question then asks the
customer to confirm that list, or to choose up to 20 from it when it is longer than one
assessment covers. For the log archive account it proposes the account the Control Tower landing
zone's centralized logging writes to, read only from the management account, or, without one, the
one active account whose name reads as a log archive account ("Log Archive", `log-archive`,
`acme-logarchive`), from the organization's account list, which the management account
and any delegated administrator can read. Several such names are reported as a conflict rather
than one being picked, and the question names each. When nothing can be suggested for any of
them, the entry's `proposal_unavailable` says why. When the approved regions are already answered,
`sra_load_context` reports a `region_drift` entry:
governed regions not on record, recorded regions the landing zone no longer governs, and ungoverned
regions with spend, each with the full list to save, and `save_as_options` with the list for each
combination when more than one is present. Saving `approved_regions` records the last report shown
as `region_review` in `context.json` (a reset forgets that report), and drift then covers only what
AWS's answer has changed since, so a difference the customer declined, by saving the list
unchanged, is not raised again.
Both region sources describe the organization only from the management account, so when the agent
runs from the audit account neither is called and no regions are proposed. A landing zone whose
home is an opt-in region is listed only when the agent runs in that region ([Identify your landing zone](https://docs.aws.amazon.com/controltower/latest/userguide/lz-api-list.html));
run from anywhere else, the regions proposal comes from billing, the log archive proposal from an
account's name, and `no_longer_governed` is not reported. Every derivation a load needs runs concurrently under one 5-second deadline.
Billing results are cached per account and month for the life of the process, and Control Tower is
read every time.

Under the MCP server, the tools outside this table still write to `.sra/`: each of their calls is
appended to `.sra/activity-log.jsonl` in the server's directory, which creates `.sra/` if it does
not exist.

`sra_list_sra_checks` sits beside these in a session but takes no directory: it lists the check
registry, which is package data, and calls no AWS API. Its only write is that activity-log line.

`export_user_stories` reads the plan from `.sra/user-stories.json` and writes a timestamped
JSON (epic-grouped) or CSV (one row per story) file for import into PM tools. It is read-only
with respect to the plan file (`.sra/user-stories.json`) — never rewriting it — and records each
export by appending to `.sra/activity-log.jsonl`.

`log_activity` is the agent-callable front door to the `.sra/activity-log.jsonl` audit trail,
for the lifecycle events the automatic tool-call logging does not capture: an assessment
starting or completing, a plan being generated, a context reset, or a request declined as out
of scope. It appends exactly one JSON line per call — never overwriting or truncating —
validates `event_type` against a fixed enum, and redacts recognizable sensitive values in
`tool_inputs` (credentials, keys, tokens), and credentials written in `summary`,
`tool_result_summary` and `error`, to `[REDACTED]` before anything is written. A value is hidden
at least as far as the older rule read it, so a pair joined to a status word by ",", ";" or "|"
with no space goes with it (`password=true,user=bob` is written as `password=[REDACTED]`), while
a pair after whitespace, ", ", "&" or a quoted value is kept.

`export_architecture_diagram` takes the Mermaid markup as parameters, the agent
generates the diagrams during conversation, and the tool owns the file: section order
(OU Structure, Current State, Target State), per-diagram legends, the advisory
disclaimer, and an atomic write. The Current State section is skipped when
`.sra/findings.json` holds no *open* findings, since that diagram would otherwise
imply an assessment that never ran, or draw gaps the customer has already fixed.

#### The advisory disclaimer in exported files

Every file the agent writes for you to keep — the findings exports, the user-story exports,
the architecture diagram, and the saved plan in `.sra/user-stories.json` — carries a fixed
advisory notice saying the content is generated guidance and is not a substitute for review by
your security and compliance teams. The tools insert it; the agent does not compose it and
cannot reword or omit it. Conversational replies carry no such notice, deliberately: the point
of putting it in the file is that the file travels to people who never ran the agent, which a
chat turn does not.

Where it appears depends on the format. Markdown gets a blockquote in the header, JSON gets a
`disclaimer` field as the document's first key, and **CSV gets a comment line beginning with `#`
ahead of the header row**. That last one matters if you import the CSV somewhere, because the
header is on line 2:

Every reader does the same thing about it: skip exactly one line. The notice is always a single
line, so that is all any of them need.

| Reader | What to pass |
| --- | --- |
| pandas | `read_csv(path, skiprows=1)` |
| csvkit | `--skip-lines 1` |
| `csv.DictReader` | drop the first line yourself, e.g. `next(handle)` before constructing it |
| Excel, Jira, and other header-on-line-1 importers | delete the first line before importing |

**Do not use pandas' `comment="#"` for this.** It looks like the natural fit and it corrupts data
silently. pandas treats `#` as starting a comment *anywhere* on a line, not only at the start, so a
cell such as `rule #1 is not enabled` is truncated at the `#` and every remaining column on that row
becomes `NaN` — with no error, no warning, and the row still counted. Whether a given cell survives
depends on whether it happens to contain a comma, because that is what makes the CSV writer quote
it. `skiprows=1` drops the notice and reinterprets nothing.

Both CSVs also open with a UTF-8 byte-order mark, so Excel on Windows decodes non-ASCII text
instead of falling back to the system locale. It sits on the notice line, so anything following the
table above skips past it and needs no encoding argument.

#### Providing your own documents (custom context)

To feed your own documents — architecture diagrams, compliance policies, and the like — into
the Knowledge Base so recommendations reflect your environment, place PDF, Markdown (`.md`),
plain-text (`.txt`), or JSON (`.json`) files in `.sra/custom-context/` under your working
directory, then ask the agent to ingest them. The agent lists staged files with
`sra_list_custom_context_files` and, after your explicit confirmation, uploads them with
`sra_ingest_custom_context`. Only files under `.sra/custom-context/` are ever uploaded, and
unsupported types and files over 50 MiB, the largest the Knowledge Base indexes, are skipped. The
directory is created for you the first time the agent writes to `.sra/` (saving context or
recording findings); if it is not there yet, create it by hand with
`mkdir -p .sra/custom-context`.

After ingestion, any later session that uses this Knowledge Base can retrieve the document,
including other people's sessions and from any working directory. The retrieved passages go to the
model of the client that retrieved them. Deleting the file from `.sra/custom-context/` does not
remove the document from the Knowledge Base, and no tool removes it. To remove it, with your own
credentials rather than the operator role's, delete its object from the content bucket, then start
an ingestion job on the data source (`aws bedrock-agent start-ingestion-job`) so the index drops it.
The object's key is `content/custom/` followed by the file's path under `.sra/custom-context/`, and
the upload's response reports it as `uploaded[].key`. It may still be retrieved until that job is
`COMPLETE`. Delete the file from `.sra/custom-context/` too, or a later upload that includes it puts
it back.
Asking the agent to upload again is not a substitute for the ingestion job: it starts one only
when it uploads at least one document, and even then, an upload identical to an earlier one may
replay that earlier job instead of starting a new one. The bucket is versioned, so the deleted
object's versions stay in it, no longer indexed, until you remove them: list them with
`aws s3api list-object-versions`, then remove each version and delete marker with
`aws s3api delete-object --version-id`. The bucket's access logs record the object's key with each
request for it and keep each log for ten years, so the key stays in them after the document is
removed.

## Recording findings

`sra_agent_core.tools.findings` turns an assessed gap into a durable record in
`.sra/findings.json`. It is the consumer of the check registry above, and the
reason that registry exists: the agent decides *whether* a gap exists and
describes *what it observed*, and `record_findings` attaches everything else from
the registry.

```python
from sra_agent_core.tools.findings import record_findings

record_findings(
    findings=[{
        "check_id": "SRA-CONFIG-01",       # from list_sra_checks
        "region": "us-east-1",             # "global" for account-level checks
        "existing_value": "No recorder in us-east-1",
        "gap_description": "SRA requires a recorder in every enabled region",
        "remediation_variant": 0,          # required when the check has >1 variant
    }],
    assessed=[{"account_id": "111111111111", "region": "us-east-1"}],
)
```

### What the caller may and may not supply

`title`, `service`, `account_type`, `severity`, `base_severity`, `check_logic`
and `remediation_steps` are **rejected, not ignored** if passed. Dropping them
silently would hide that a model tried to author a registry-owned field, and a
severity the model wrote is indistinguishable from the published one once it is in
the file.

`account_id` comes from `sts:GetCallerIdentity` and `account_name` from
`organizations:ListAccounts`, both cached per credential set so a multi-check
assessment makes one call each. Pass `account_id` only when the finding's subject
is a different account from the caller's, as with a member account inspected
through a delegated administrator. `account_name` falls back to the account id and
is never `""`.

Rejection is per item: a malformed entry comes back in the response's `rejected`
array with its index and a reason while the rest are still written, so one bad
entry never discards an assessment. Reasons are written to be acted on, an
unknown `check_id` lists that service's valid ids, and a missing
`remediation_variant` enumerates the variants to choose from.

`region` is lowercased and shape-checked, not matched against a list of known
regions — that list would go stale and reject an assessment in a region AWS added
after this shipped. The check is wide enough for every partition
(`us-gov-west-1`, `cn-north-1`, `us-isob-east-1`) and narrow enough to catch the
failure that matters: `"useast1"`, or a sentence written where a region belongs,
would otherwise become part of a finding's identity and never match anything on a
later run.

That check lives in `helpers/aws_ids.py` alongside the account-id one, and every
entry point calls it — including `sra_run_gap_analysis`, which gates the analysis
whose results `record_findings` then gates the write of. The two had their own
patterns and had already diverged over how many letters a partition prefix may
have, which means an analysis that runs and then cannot record what it found.

Two entries naming the same `(check_id, account_id, region)` in one call are one
finding described twice. The later entry replaces the earlier one and the
superseded index appears in `rejected`: only the caller knows whether it assessed
the check twice or mapped two observations onto one id, so the duplicate is
reported rather than silently collapsed.

### Re-running an assessment

Findings are upserted on `(check_id, account_id, region)`, so a re-run updates a
gap rather than listing it twice, and the replacement inherits the original
`first_seen_at` so the age of the gap survives.

Pass `assessed` to declare which `(account_id, region)` pairs the batch covered.
Any previously open finding in that scope which the batch does not report is
marked `resolved` rather than deleted. Marking rather than deleting is deliberate:
nothing in the tool can distinguish an over-declared scope from a genuine clean
bill of health, and a delete driven by the former would destroy real history.
Rows outside the declared scope pass through untouched, status included, which is
what keeps a Config-only re-assessment from resolving GuardDuty's findings.

An empty `findings` list is accepted **when `assessed` is non-empty**: "I assessed
here and found nothing" is a real statement, and it is the only way a customer's
last remaining gap can be resolved. An empty list with no scope says nothing at
all and stays an error.

Resolving stamps `resolved_at` and leaves `last_seen_at` where it was. The
resolving assessment did not observe the gap, so moving `last_seen_at` would claim
an observation that never happened, and folding the two would make "last observed"
and "no longer observed" the same timestamp. A finding that regresses is upserted
back to `open` with `resolved_at` cleared, so it is the same row rather than a
second one.

`(check_id, account_id, region)` is a key, so it appears at most once in the file.
A duplicate row left by an older writer is dropped on the next merge, since two
rows for one gap double every count the file reports and leave no way to say which
is current.

There is no `confirm_overwrite` escape hatch for a damaged `findings.json`, unlike
`context.json`. A findings file is an assessment history, so discarding one is a
decision for the customer rather than a flag the agent can set.

### File shape

```json
{
  "schema_version": "1.0",
  "created_at": "...", "updated_at": "...",
  "checks_version": "121271f...",
  "findings": [{"check_id": "...", "account_id": "...", "region": "...", "...": "..."}]
}
```

`checks_version` pins which check set produced these findings, so a later reader
can tell "this gap predates the re-port" from "this check's definition changed".
It is an opaque identifier and carries no location: which upstream project the
definitions were extracted from is a property of this package, recorded in
`checks/` and in this README, not restated in every customer's findings file.

Every field of a written finding carries a value except `resolved_at`, which is
`""` while the finding is open, it is the one field that legitimately is empty,
because it records an event that has not happened yet.

Counts derived from the file are open-only. `load_sra_context`'s
`findings_metadata.count` and the Current State diagram's skip rule both ignore
resolved rows, so a customer who has fixed everything is not greeted with the
number of gaps they closed.

## Knowledge Base Access

The `retrieve_knowledge` tool (Strands `@tool` pattern) performs semantic search
against a Bedrock Knowledge Base containing SRA guidance.

### Configuration

These are the environment variables this package reads, and what each one
changes. Where the values come from in a deployment (stack outputs, the operator
role) is in the repository README's setup and environment sections; this table is
the library's contract with whatever process sets them:

| Variable | Required | Description |
|---|---|---|
| `SRA_KNOWLEDGE_BASE_ID` | Yes | Bedrock Knowledge Base ID (e.g. `ABCDEF1234`) |
| `SRA_CONTENT_BUCKET` | Yes | S3 bucket name for KB content (used by `list_ingested_context` and `ingest_custom_context`) |
| `SRA_KB_REGION` | Conditional | Region where the KB lives. Falls back to `AWS_REGION`. One of the two must be set — tools return a validation error if neither is (there is no hardcoded default) |
| `SRA_KB_DATA_SOURCE_ID` | Conditional | The id of the data source on the KB that indexes `content/custom/`. Required by `ingest_custom_context` — it is not discovered from the KB, because discovery needs `bedrock:ListDataSources`, which the ingestion role is not granted. It is not an argument, so the model cannot point the ingestion job at another data source; unset, ingestion returns a validation error before uploading anything |
| `SRA_KB_MIN_SCORE` | No | The relevance floor a retrieval applies when the caller names none. Defaults to `0.4`, which was tuned against this corpus as this deployment embeds it — scores are not comparable across embedding models or corpora, so a customer running their own KB may need to move it. Set it too high and every passage is filtered, which the tools report as matches below the threshold, not as the SRA being silent; a value that is not a number is logged and ignored rather than failing the retrieval |
| `SRA_KB_STALE_AFTER_DAYS` | No | How old the corpus may be before a retrieval says so, defaulting to `7`. Measured from the provenance document's `synced_at`. Past it, `data.corpus.stale` is true and `next_actions` tells the model to report the age, and to load a newer corpus release with `scripts/upload_corpus.py` if one is available. The failure this catches is a corpus nobody has reloaded, which still answers, confidently, out of date. A re-run of the same release does not reset it, since nothing was reloaded. `stale` is `null` when the age is unknown, which is deliberately not `false` |
| `SRA_KB_PROVENANCE_PARAMETER` | No, but without it an empty retrieval makes no coverage claim, and a story citing a gap the knowledge base returns nothing for is refused at save. The same holds while the parameter cannot be read (`access_denied`, `unreadable`) | Name of the SSM parameter carrying corpus provenance, from the KB stack's `SraProvenanceParameterName` output. This is the only provenance input. It holds one JSON document, `{"status", "corpus_version", "synced_at", "knowledge_base_id"}`, plus `data_source_id` from the script, which the agent does not read, written by whatever loads the corpus, such as `scripts/upload_corpus.py`. Reported on every retrieval as `data.corpus`, with `age_days` and `stale` derived from `synced_at`. Only a `complete` status reports a version and time; `in_progress`, `failed`, or no status reports both as `"unknown"`, because the knowledge base then holds something other than the corpus the document names. A document naming another knowledge base than the one queried (the `knowledge_base_id` argument, else `SRA_KNOWLEDGE_BASE_ID`), as one left from a deleted stack would, is reported as `"unknown"` too. `data.corpus.state` says what is known about the load: the status, or why it is unknown (`not_loaded` when the parameter does not exist or names another knowledge base, `not_configured` when this variable is unset, `access_denied` when the read is refused, `unreadable` otherwise). Only a `complete` state lets an empty retrieval be reported as the SRA not covering a topic. Every other state gets its own remedy in `next_actions` instead, and plan guidance records no silence for it. Read at retrieval time and cached for five minutes when complete and about the knowledge base queried, thirty seconds otherwise. Best-effort: a parameter that is missing or cannot be read never fails a retrieval. Needs `ssm:GetParameter` on that one parameter in the agent's own execution policy, never in the customer role |
| `SRA_KB_GUARDRAIL_ID` | With `SRA_KNOWLEDGE_BASE_ID` | Id of the Bedrock guardrail to apply to knowledge base retrievals, from the KB stack's `SraGuardrailId` output. **Must be set together with `SRA_KB_GUARDRAIL_VERSION`** — an id alone is not a usable configuration and is ignored with a warning rather than completed by guessing a version, which would apply a filter the deployment never asked for. A knowledge base is not used without both: `retrieve_knowledge`, `retrieve_plan_guidance` and `ingest_custom_context` refuse the call, before any AWS call, with an error that names the variable that is not set (`ungrounded` for a retrieval, `validation` for the upload), whether the knowledge base comes from `SRA_KNOWLEDGE_BASE_ID` or from the call's `knowledge_base_id`. When the query is blocked or a passage is withheld, `data.guardrail_intervened` is true and the cause has its own field and its own `next_actions` text: `data.query_blocked_by_guardrail` is true when the query was blocked, and `data.results_withheld_by_guardrail` counts the passages the screen withheld. Both are deliberately distinct from an empty result, because reporting a block as "the SRA does not cover this" is a false statement about the corpus. `data.guardrail_flagged_passages_only_together` is true when the guardrail flagged the passages screened together but none on its own, and the passages are then returned with `data.guardrail_intervened` true and a `next_actions` warning, unless the flag is a prompt attack, which withholds every passage as an unreadable screen does. `retrieve_plan_guidance` carries it onto the topic item and names the topic in its `next_actions`, so the plan path reports it as well. A passage that is only masked leaves `data.guardrail_intervened` false. Bedrock applies the guardrail to the query as the knowledge base's service role, which the KB stack grants `bedrock:ApplyGuardrail` and `kms:Decrypt` on it. The passages are screened by calling `ApplyGuardrail` with the agent's own credentials, so the agent's execution policy needs `bedrock:Retrieve` on the knowledge base and `bedrock:ApplyGuardrail` on the guardrail, plus `kms:Decrypt` on its key when the guardrail uses a customer managed key. Without `bedrock:ApplyGuardrail`, every guarded retrieval that returns passages fails closed as ungrounded, and the error names the guardrail by id and version. A `ValidationException` from `ApplyGuardrail`, or an access denied on `kms:Decrypt`, also points at `pGuardrailKeyId`, the usual cause being a wrong key |
| `SRA_KB_GUARDRAIL_VERSION` | With `SRA_KNOWLEDGE_BASE_ID` | Version of that guardrail, from the KB stack's `SraGuardrailVersion` output. See `SRA_KB_GUARDRAIL_ID`; both are required together |
| `SRA_AGENT_ROLE_STACK_SET` | No | Name of the StackSet that deployed `SraAgentCustomerRole`, defaulting to `SraAgentCustomerRole`, the default of the org template's `pRoleStackSetName` parameter (`template-org.yaml`, deployed as the `SraAgentCustomerRoleOrg` stack), so a customer who kept it configures nothing. Read once per assessment so that an account the rollout has not reached is reported as needing a deployment rather than a policy fix; see "Telling a missing role from a refusing one". Needs `cloudformation:ListStackInstances` and `cloudformation:DescribeStackSet` in the agent's own execution policy, never in the customer role. Without those grants, or for a customer who deployed the role per-account and has no StackSet, every unreadable account reports `access_denied` exactly as it did before — the distinction is an improvement to a message, never a prerequisite for a run. The StackSet always lives in the management account. From there it is read as `SELF`; from any other account it is read with `CallAs=DELEGATED_ADMIN`, worked out from the caller rather than configured, which needs that account registered as a delegated administrator for `member.org.stacksets.cloudformation.amazonaws.com`. That registration is optional and much broader than this read: it also lets the account deploy StackSets into every member account, so see the repository README's assessment-role setup before adding it. Without it, refusals from the audit account report `access_denied` |
| `SRA_MAX_ACCOUNTS_PER_RUN` | No | How many accounts one assessment run assumes a role in, defaulting to `100`. An account past it is still graded for every check readable from a delegated administrator; it loses only the account-local checks, and the run's report names those accounts and those checks rather than dropping them silently. Raise it to assume a role in every account of a larger organization. The time a run takes grows with regions times accounts, which is why a run assesses one Region ([One Region per run, under a deadline](#one-region-per-run-under-a-deadline)). A value that is not a whole number of at least 1 is logged and ignored, falling back to `100` rather than to a smaller run |
| `SRA_ASSESSMENT_DEADLINE_SECONDS` | No | How long one assessment run may read AWS before it records what it has and returns, defaulting to `100`, measured from the start of the run. Set below the 120 seconds Kiro gives an MCP tool call, so the answer arrives before the client gives up on it. Past the deadline no AWS call is made and no account pass is waited for; the checks not reached are reported unassessed with `skip_type` `deadline_exceeded`, their recorded findings are left as they were, and the rest is recorded as usual. Raise it only for a client whose limit on a tool call is longer. A value that is not a number greater than 0 is logged and ignored, falling back to `100` |
| `SRA_AGENT_MANAGEMENT_ROLE` | No | Set to `none` when the agent runs from the audit account and the management account deliberately has no `SraAgentCustomerRole`. The management account's Organizations reads and `SRA-CONFIG-07/08` still run with the agent's own credentials; its other checks are not attempted and SKIP as `role_not_deployed` with a reason naming this setting. Ignored when the agent runs from the management account. Any other value is ignored with a warning; see "Running from the audit account" |

### Credential Model

KB queries use the caller's credentials (no cross-account assume-role needed
for KB access). The caller needs `bedrock:Retrieve` on the knowledge base, and
`bedrock:ApplyGuardrail` on the guardrail when `SRA_KB_GUARDRAIL_ID` is set, which
the `SraAgentOperatorRole` template grants when it is deployed with the knowledge
base's ARN and the guardrail (see the repository README's setup steps).

For customer account assessment tools, the library assumes
`SraAgentCustomerRole` in the target account via STS with an external ID of
`sra-agent-<account_id>`, derived from the target account's own id. The role's
trust policy requires exactly that value, so there is nothing to configure.
`SRA_AGENT_EXTERNAL_ID` overrides it for a role deployed outside the shipped
templates with a different trust condition, and applies to every account.

### Usage Example

```python
from sra_agent_core.tools.retrieve_knowledge import retrieve_knowledge

# Direct tool invocation
result = retrieve_knowledge(
    query="What are SRA best practices for S3 bucket encryption?",
    knowledge_base_id="ABCDEF1234",  # or set SRA_KNOWLEDGE_BASE_ID env var
    region="us-west-2",              # or set SRA_KB_REGION env var
    max_results=5,
    min_score=0.4,
)

# Success response:
# {
#     "status": "success",
#     "data": {
#         "results": [
#             {"content": "...", "score": 0.92, "source": "doc-id-1"},
#             ...
#         ],
#         "query": "What are SRA best practices for S3 bucket encryption?"
#     }
# }

# Error response (missing config):
# {"status": "error", "error_type": "validation", "message": "..."}
```

## Gated writes and untrusted text

Every tool that writes customer-facing state takes `customer_confirmed` (see `helpers/gating.py`).
A call without it is a dry run, which records what the write would be and returns it as the
message. A confirmed call writes only when it matches a dry run of the last 30 minutes and a person
approves it through the `HumanApprover` the host installs with `human_approver`. The MCP host asks
through MCP elicitation, so the answer comes from the client and not from the model. With no
approver installed, or one that cannot ask or fails, nothing is written.

Text a tool returns from outside this package, such as AWS names, knowledge base passages, staged
file names and saved answers, is wrapped by `helpers/untrusted.label_tool_result` between
`[[UD <id>]]` markers with a random id per response, and the response carries an
`untrusted_data_notice` saying what the markers mean. `strip_markers` removes them from a tool's
arguments. The MCP host does both, so a caller of the tool functions gets neither unless it calls
them itself. Such a caller does get the `\x02` and `\x03` sentinels that mark each outside value
in an error message, a dry run's summary or a server-written reason: pass the response through
`label_tool_result`, or a string through `unquote`, before showing it.

The package's own text stays bare: `next_actions` and the other guidance keys, the check catalog and
its service echo from `list_sra_checks`, the registry fields of a check's item in
`retrieve_plan_guidance` (`check_id`, `topic`, `title`, `service`, `severity`, `query` and, when it
comes from the registry, `remediation`), the reasons in `record_findings` rejections, and the
diagram export's `skip_reason`. Where such text names a value the caller sent, only that value is
wrapped. Everything else, including the summary `message` of every AWS read tool and a skipped
file's reason, is wrapped as a whole.

The sentences a check writes are read from the source of `sra_agent_core/assess` by
`helpers/untrusted_resolver.py`, one file at a time. A call to `failed()` resolves to the functions
and module-level names its own file can see: one defined in that file, else the one it imports under
that name, or for `module.name(...)` the one in the module it imports as `module`. A same-named
function in another file is not read. A function contributes only the values it returns itself, so
the returns and assignments of a function defined inside it, a lambda or a class body do not count
as its own. A sentence the resolver cannot attribute to the check code is wrapped like any other
value.

Every top-level key of a response other than `status` and `error_type` is labelled, so a tool
that returns a dict of its own shape, such as `run_gap_analysis`, is covered too. In that result the
registry's `title` stays bare, and a gap description or observation stays bare only when it is
exactly a sentence the check code writes, so a value read from AWS inside one is wrapped. A dict key
stays bare only when the package's own source uses it as a key (`helpers/_server_keys.py`) and it
has the shape of a key the server writes. Every key in the answers `load_sra_context` reads back
from `.sra/context.json` is wrapped. Elsewhere, a key read from outside, such as an AWS tag key,
that is spelled like a server key stays bare, so it can only be one of the server's own keys.
A key read from outside is shown with its control, format and line-separator characters written
out, so `a` and `a` followed by a zero-width space are two names (`a` and `a\u200b`). Other
invisible marks, such as a variation selector, U+034F or U+2800, are left as they are, because the
same category holds the vowel signs of Hindi and Thai, and the host's JSON escaping shows them as
`\uXXXX`. Keys that are still the same text after that, such as a fullwidth spelling and its ASCII
form, are each shown as
`a (duplicate 1)`, `a (duplicate 2)` and so on inside their envelopes, the first one too, so a
value is never replaced by another under one name and the key a file lists first cannot pass for
the real one. The notice says what the suffix and a `\uXXXX` mean, and that the tool's own
reading of a field is reported under its exact name.

## Error Response Contract

Every `@tool` function returns a `ToolResponse` (defined in
`sra_agent_core.helpers.contracts`). The agent reasons about these responses to
decide whether to retry, skip, or surface a failure to the user.

### Success

```json
{
  "status": "success",
  "data": { "...service-specific fields..." }
}
```

### Error

```json
{
  "status": "error",
  "error_type": "<category>",
  "message": "<human-readable description>"
}
```

Through the MCP server, an AWS failure's `message` is `service.operation: Code: <summary>`, or
`service.operation: Code; <remedy>` when `safe_call` names what to fix. The code is quoted as text
from AWS, so it arrives in an `[[UD <id>]]` envelope. An exception other than an AWS
error names the exception's class in place of the code, as in
`guardduty.list_detectors: NoCredentialsError: an unexpected error occurred`, with the class in an
envelope the same way. A call that returned
nothing names the operation and the summary, and an account the role could not be assumed in names
the account and the remedy; `helpers.response.sanitized_message` lists every shape. AWS's own
message text is in the server's stderr log only.

`error_type` values and their meanings:

| `error_type` | Meaning | Agent behavior |
|---|---|---|
| `access_denied` | Credentials lack permission or have expired | Report permission gap to user |
| `confirmation_required` | Nothing was written. Either a gated write was called without `customer_confirmed=true` and the message is the dry run, or a confirmed call was refused: it matched no usable dry run, the person declined the server's approval prompt, the client cannot show that prompt at all, or this one could not be shown, was dismissed, was not answered in time, or its answer could not be read. Only the message tells these cases apart | Follow the message. After a dry run, present it to the customer and call again with `customer_confirmed=true` once they approve. After a decline, call again only if the customer asks for the write again. When no prompt can be shown, tell the customer and do not call again with `customer_confirmed=true` in that session. After a prompt that could not be shown, was dismissed, was not answered in time, or its answer could not be read, make a new dry run if the customer still wants the write |
| `deadline_exceeded` | The assessment reached its deadline (`SRA_ASSESSMENT_DEADLINE_SECONDS`) before this AWS call, so the call was not made. Seen as a `skip_type` on a gap analysis's `unassessed` entries | Run the gap analysis again for that Region with `services` narrowed to the ones cut off |
| `not_enabled` | Service/feature not active in the target account | Note as "not configured" |
| `not_found` | The requested resource does not exist | Skip or report to user |
| `role_not_deployed` | `SraAgentCustomerRole` was never created in the account being read | Report the account as needing a deployment, not a policy fix |
| `throttled` | Rate limit exceeded, after botocore's adaptive retries were spent | Back off and retry later |
| `ungrounded` | The knowledge base could not be consulted at all (not configured, or the retrieval failed), so no guidance is available to ground an answer in | Tell the user the SRA guidance could not be retrieved; do not answer from memory |
| `unexpected` | Unclassified error | Log and surface to user |
| `validation` | Invalid tool input parameters | Fix input and retry |

### Paginated Success

`helpers.paginate_all`, which the tools use for list calls, returns an extended
success shape that indicates whether results were truncated at the safety cap:

```json
{
  "status": "success",
  "data": [ "...list of items..." ],
  "truncated": true
}
```

When `truncated` is `true`, the result set was capped at `max_items` (default
1000) and additional items exist.

### Partial Failures in Success Responses

Some tools succeed overall but encounter errors on individual sub-calls (e.g.
listing Config rules across multiple regions). These return a success response
with an `error_detail` field:

```json
{
  "status": "success",
  "data": {
    "configured": true,
    "region": "us-east-1",
    "message": "Config is enabled with 12 rules",
    "error_detail": "organizations.list_accounts [us-east-1]: [ThrottlingException] Rate exceeded"
  }
}
```

Consumers should check for `error_detail` in success responses and treat the
result as incomplete when present.

## Assessment

`sra_agent_core.assess` decides whether an environment satisfies each catalogued
check. It is the half the tools package does not do: `sra_agent_core.tools`
retrieves evidence, `sra_agent_core.checks` says what each check is and how to
remediate it, and neither says whether the account passes.

```python
from sra_agent_core.assess import run_assessment

report, error = run_assessment(region="us-east-1", services=["config"])
report.fails    # became findings
report.passes   # looked, found nothing — write nothing
report.skips    # did NOT look, each carrying the reason
```

Three verdicts, and the distinction between the last two is what the package is
built around:

| Verdict | Meaning | Effect |
|---|---|---|
| `PASS` | evaluated, environment satisfies it | writes nothing |
| `FAIL` | evaluated, environment does not satisfy it | becomes a finding |
| `SKIP` | **not evaluated** wrong account, failed evidence call, no predicate | recorded as unassessed |

A `SKIP` is never allowed to look like a `PASS`. Both write no finding, but
resolution reads "absent from the batch" as "the gap is fixed", so applying that
to a check nobody looked at reports a customer's real gap as closed, which is
worse than the false pass, because a customer acts on `resolved`. Every SKIP
therefore travels to `record_findings` in its `unassessed` argument, which exempts
those identities from resolution. `reason` is mandatory on a SKIP for the same
reason.

`unassessed` was inserted as `record_findings`' **third** parameter, ahead of
`working_directory` and `region`, so it reads next to the `assessed` scope it
qualifies. That is a positional break for any caller passing those two by
position; there are none, every call site in and out of the package uses keyword
arguments, and a test asserts the signature, but a new caller should keep to
keywords.

A SKIP is reported once per assessed region for a regional check, and once
against `global` for a global one. Not once per check: an exemption is keyed by
`(check_id, account_id, region)` and every assessed region is declared as scope,
so a single SKIP against the first region would leave the others' recorded gaps
resolved by a run that never looked at them.

### What decides a verdict

One predicate per check, registered as data:

```python
PREDICATES: PredicateTable = (
    PredicateEntry("SRA-CONFIG-01", _recorder_exists),
    PredicateEntry("SRA-CONFIG-02", _recorder_running),
    ...
)
```

A check with no entry in its service's table is simply absent from the
assessment, never defaulted to a pass, which is why registration is explicit
data rather than a naming convention over the module's functions.

Evidence is gathered once per `(service, region)`, not once per check: the
Config predicates share one recorder lookup and one delivery-channel lookup. Every
call goes through the existing `@tool` functions, so the client cache and its retries,
`safe_call`'s error classification and the `ToolResponse` contract all still apply.

A predicate reports facts, never prose. When it fails a check it names the
remediation branch it hit (`variant`) and the real recorder, trail or region names
it observed (`remediation_context`); the registry still owns the remediation text,
and `record_findings` substitutes into it.

### Account-role gating

Every registry row carries an `account_type`. Evaluating a management-account
check from a member account produces a permission error that looks exactly like a
real gap, so `_scope.py` gates on it instead:

| `account_type` | Evaluated when |
|---|---|
| `application` | always |
| `management` | the caller is `describe_organization`'s management account |
| `audit` | the caller is `organization.security_tooling_account_id` from `.sra/context.json` |

A gated-out check SKIPs naming both accounts, or when no security tooling
account is recorded, saying to run `save_sra_context`.

#### Running from the audit account

The agent can run from the management account or from the audit account. From the
audit account, the management account gets two passes (`assess/_plan.py`):

- **The Organizations reads**, with the agent's own credentials: the
  `SRA-ORGANIZATIONS-*` checks and `SRA-CONFIG-07/08`, which read only
  `organizations:ListDelegatedAdministrators`. AWS grants every delegated
  administrator these read-only Organizations calls
  ([Permissions granted to delegated administrator accounts](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html)),
  so they need no role in the management account.
- **Everything else about the management account**: the `SRA-CLOUDTRAIL-*` checks,
  `SRA-SECURITYHUB-03/06/07`, `SRA-GUARDDUTY-13/14`, and the account's own
  application checks. These read APIs that answer only inside the management account,
  so they assume `SraAgentCustomerRole` there.

A customer who leaves the management account without that role sets
`SRA_AGENT_MANAGEMENT_ROLE=none`. The second pass is then never attempted, and its
checks SKIP as `role_not_deployed` with a reason naming the setting. Without the
setting, a refused AssumeRole into the management account names both remedies:
deploy the role there, or set the variable.

Two other reads change with the caller. The role-deployment StackSet is read with
`CallAs=DELEGATED_ADMIN`, which needs the audit account registered as a StackSets
delegated administrator. The registration is optional. Without it the read fails, refusals
classify `access_denied` as they do for a customer with no StackSet, and the agent logs it
once at `info`, naming the registration; the report has no error for it. Any other failure of
that read (a refused grant, throttling) is reported once in the report's errors. With `SRA_AGENT_MANAGEMENT_ROLE=none` the management account is
also left out of the deployment record rather than marked as holding a role. The interview's
audit-account proposal falls back to `ListDelegatedAdministrators` for
`guardduty.amazonaws.com` and `securityhub.amazonaws.com`, because their own
`ListOrganizationAdminAccounts` answer only the management account. If the
organization cannot be listed at all, the report's first error says so and names the
registration that fixes it.

#### An account the organization does not have

"We don't have one" and "I'd rather not say" both leave the account id null, so the
interview records which it was in a sibling key, the same way it records provenance:

```json
"organization": {
  "log_archive_account_id": null,
  "log_archive_account_absent": true
}
```

| `context.json` holds | Read as | SRA-ORGANIZATIONS-08 / -09 | Checks that need the account |
|---|---|---|---|
| an account id | recorded | graded | graded |
| a null id and `*_absent: true` | absent | **FAIL**, remediation: create the account in the Security OU | SKIP, one shared reason naming the -08/-09 finding |
| a null id and no absent key | declined | SKIP | SKIP, one shared reason: the customer chose not to identify it |
| no key, or a malformed id | not recorded | SKIP | SKIP, saying to run `save_sra_context` |

While the security tooling account is recorded absent, the assessment also lists the GuardDuty
and Security Hub delegated administrators, and SRA-ORGANIZATIONS-08's evidence names any account
they register as one the customer may mean. A list that cannot be read names nobody.
SRA-ORGANIZATIONS-08 or -09 is evaluated for an account recorded absent in the home Region's
run (the first approved Region), including one scoped to other services, so the finding the
shared SKIP reason names exists once that run has been made. Such a run reads only those two
delegated administrator lists from Organizations. Both checks are recorded against `global`, so
a run for another Region neither evaluates them nor lists them in `summary.owed_checks`.
A null written before the absent key existed reads as declined, so an ambiguous old answer
never invents a finding. An absence is withdrawn by saving the account id, or, for a customer
who would now rather not say, a null id with `*_absent: false`; false is removed on write and
never stored. Every check skipped for one account and one of those two reasons
carries the same sentence, and `run_gap_analysis` adds one `next_actions` line per reason
listing those checks, so the report says it once rather than once per check. The
"create the account" remediation is this package's own text, added to the two rows when
the registry loads (`_REMEDIATION_ADDITIONS` in `checks/_registry.py`) rather than written
into `checks.json`, which is regenerated.

An open SRA-ORGANIZATIONS-01, or an -08/-09 failed because the account does not exist, is a
**prerequisite finding**: `retrieve_plan_guidance` marks its item `prerequisite: true` and
asks for that epic to get the customer's highest priority. `save_user_stories` refuses a plan
that cites a prerequisite outside its first epic, naming the stories to move, and refuses a
plan citing every other open gap unless its first epic covers every open prerequisite. A plan
scoped to other gaps is saved without them, with a `next_actions` note naming them, and a
`retrieve_plan_guidance(check_ids=...)` call that leaves one out says so too. An -08/-09 finding counts
as one while `context.json` records the account as absent, so it stops counting as soon as the
customer names the account.

#### A designation the interview proposed is not a designation

The interview can *derive* the security tooling account: GuardDuty and Security Hub
both record which account administers them for the organization, and `load_sra_context`
puts that value to the customer to confirm rather than asking cold. But four rows —
`SRA-GUARDDUTY-14`, `SRA-SECURITYHUB-07`, `SRA-CONFIG-08`, `SRA-CLOUDTRAIL-13` —
compare the *delegated administrator* against the *designated audit account*, so an id
derived from that registration makes all four compare a thing to itself and report a
PASS that establishes nothing.

Prose in the interview guidance cannot prevent that, because the file outlives the
conversation: whoever reads `context.json` later has no way to tell an account the
customer named from one this package suggested. So the provenance is recorded beside
the value:

```json
"organization": {
  "security_tooling_account_id": "222222222222",
  "security_tooling_account_source": "customer"
}
```

`customer` means it was named or confirmed by a human and the four comparisons mean
something. `proposed` means this package derived it and nobody has confirmed it, and
those four SKIP with a reason saying to confirm the account and re-save it. **Absent
reads as `customer`** — every value written before this existed was an answer, and
reading a project's history as unattested would skip four checks for customers who
did nothing wrong.

The default is what makes it hold rather than the prose. `save_sra_context` remembers
what this process proposed, so an agent that saves a suggestion without putting it to
the customer records `proposed` whether it meant to or not; an agent that does ask
records `customer` in the same call. The account id itself stays in play either way:
what an unconfirmed designation makes unusable is the comparison, not the account, so
the audit account is still routed to and its other checks still run.

### Reading the organization instead of every account

Coverage used to scale with role deployments. A check about a member account was
read inside that account, so assessing it needed `SraAgentCustomerRole` deployed
there and a pass run there, and `MAX_ACCOUNTS_PER_RUN` capped that at 20 —
which is why that cap is now 100: what it bounds costs eight checks per account
rather than all 76.

Most of those checks are answerable from a delegated administrator instead. One
`ListMembers` and one `GetMemberDetectors` describe every member's detector, so
**68 of the 76 rows now cost the same whether the organization has three accounts
or three hundred**, and they reach accounts no role was ever deployed to. Which
source grounds each row is `checks/_evidence_sources.py`; which of those this
package can actually read end to end is `assess/_sources.py`.

Eight rows still need a principal inside the account, and each for its own reason:

| Check | Why it stays account-local |
|---|---|
| `SRA-CONFIG-01/02/03` | an organization aggregator reports one source status for the *organization*, not one per member, so there is no per-account answer to attribute |
| `SRA-CONFIG-06` | Config does not record its own delivery channel as a resource type |
| `SRA-CONFIG-10` | no aggregator API reports a recorder's recording group, only that data arrives or that resources were recorded |
| `SRA-SECURITYHUB-01/12` | their central-configuration path needs the organization to use central configuration, and names targets that may be OUs rather than accounts |
| `SRA-SECURITYHUB-14` | `DescribeSecurityHubV2` answers only for the account that calls it |

`SRA-GUARDDUTY-02` left this set: `GetMemberDetectors` does not report
`FindingPublishingFrequency`, but only the administrator can set it and every
enrolled member uses the administrator's, so the administrator's own detector
answers for its members. Like `SRA-GUARDDUTY-01` it is still graded inside every
account a pass runs in (`assess._sources.GRADED_IN_EACH_ACCOUNT`), since an
account that is not an enrolled member has a frequency of its own.

That set is derived from the routing by `assess._sources.account_local_checks`, not
listed, so it shrinks on its own as sources are promoted. It is also exactly what
`MAX_ACCOUNTS_PER_RUN` costs now: an account past the cap is still graded for the
other 68, and the run says so by name rather than claiming the account was not
assessed.

That is what makes a cap of 100 cheap rather than reckless. One member pass is
those eight checks and the two graded in each account, and nothing else — the gate turns off every organization-wide
lookup, and CloudTrail and Organizations are not read at all — so it is one
cached `AssumeRole` and six to eight describe calls per region. Wall clock is
bounded by two pools whose **product** is what AWS sees: `MAX_ACCOUNT_WORKERS`
(8) accounts at a time, each reading `MAX_REGION_WORKERS` (4) of its regions at
once. `AssessmentReport.pass_seconds` times each pass separately, because a run
that is slow everywhere wants a wider pool and a run that is slow in one account
wants that account looked at, and a single total cannot tell those apart.

### Memory is bounded on the same product, and has to be

Wall clock is not the only thing that scales with `accounts × regions`. So does the boto3 client
cache in `helpers/client.py`, because its key is `(service, region, credential key)` and the
credential key names the account. An entry is a client carrying its own service model, endpoint
resolver and connection pool — measured at roughly 2.2 MB resident — and three services get a client
per account, so the population is `3 × accounts × regions`.

Left unbounded that is the largest structure in the process, and large enough to end a run: an
assessment of a synthetic 300-account organization in five Regions reached 4,509 entries and ~15 GB
peak RSS, and the kernel killed it before it could write its findings. `MAX_CACHED_CLIENTS` (512)
caps it, evicting least-recently-used, and the same assessment then completed at 6.7 GB.

The bound costs nothing, which is why 512 rather than something larger. A pass finishes with an
account and never returns to it, so the working set at any moment is
`MAX_ACCOUNT_WORKERS × 3 services × regions` — the bound is sized to hold it. On that assessment:
4,209 evictions and 4,509 misses, where 4,509 is exactly the number of *distinct* clients the run
needs, so **not one evicted client was rebuilt**. Eviction closes the client rather than dropping the
reference, because a forgotten client keeps its sockets; see `_close_all`.

What this does not bound is `helpers/credentials.py`'s session cache, one `boto3.Session` per
account, which is unbounded in the same shape. Neither cache is cleared between assessments either,
so a long-lived server accumulates across requests rather than only within a run.

Two mechanisms make that safe. A verdict can name the account it is *about* through
`Verdict.subject_account`, set only via `Verdict.about` and only by a predicate the
table registers as `MemberPredicateEntry`, `_engine` rejects a subject account from
any other predicate, and rejects a member predicate that names none, the same way it
rejects a verdict reporting the wrong region. And a predicate answering for members
returns one verdict per account, which the engine fans out and the writer files
against each.

### Ported services

All five services the package has tools for are ported — 76 predicates over the
registry's 76 checks:

| Service | Checks | Predicates |
|---|---|---|
| Config | 10 | 10 |
| CloudTrail | 14 | 14 |
| Organizations | 12 | 12 |
| GuardDuty | 26 | 26 |
| SecurityHub | 14 | 14 |

Every registry row has a predicate. A service that ever cannot grade one of its own
declares it in an `UNASSESSABLE` map, so it is reported as unassessed naming the API
that is missing rather than the generic "not ported" reason, "no tool retrieves
this evidence" and "we have not written this yet" are different facts and a reader
of the report should not have to guess which one they are looking at. Both maps are
empty today; `SRA-ORGANIZATIONS-06` and `-07` were the last entries, waiting on
`ListPolicies`.

A service the caller filtered out is also declared unassessed, naming the filter.
Leaving it out of the batch silently would have its open gaps reported fixed, for
exactly the reason the SKIP rule exists.

Each service is a package in the shape the `tools/` packages use,
`assess/_<service>/{__init__,_evidence,_checks}.py`, the `__init__` a re-export
façade. The split is there because what an AWS response looks like and what a
check concludes from it change for different reasons.

**Retries are botocore's, not `safe_call`'s.** Clients are built with
`retries={"mode": "adaptive", "total_max_attempts": 6}`, six attempts counting the first, so a
throttle is retried with
backoff *and* the client-side limiter slows the caller before AWS has to refuse,
the half a custom loop cannot reproduce, and the half an organization-wide run needs,
since the throttling it provokes is self-inflicted. `safe_call` keeps error
classification and the one retry botocore cannot make (a credential it has already
resolved will not become valid by being retried), and no longer loops on throttles:
a loop wrapping an adaptive one multiplies both attempt budgets and both sleeps.

A throttle that survives all of that says so. The SKIP reads "… could not be read
(rate limited): …", and the message says it is a rate limit rather than anything
missing in the account. Both a throttle and a refusal leave a check unassessed with
no data, and they need opposite responses, wait, or change a policy, so the
difference is stated rather than left as an AWS error code buried in free text.

A SKIP caused by a refused call names what to add. `safe_call` appends the IAM
action to an `access_denied` message when that action is one
`helpers.actions.required_actions` says `SraAgentCustomerRole` should allow, so the
reason reads "… guardduty.get_member_detectors: AccessDeniedException; SraAgentCustomerRole must
allow `guardduty:GetMemberDetectors`" rather than leaving "the customer has not enabled
this" and "we forgot to ask for this permission" indistinguishable.

When IAM's message names the policy type that refused the call (a service control policy,
resource control policy, permissions boundary, session policy, resource-based policy, VPC
endpoint policy or identity-based policy), the reason names it too: "…; an explicit deny in a
service control policy refused it", or "…; no permissions boundary allows it". The reason names
the action to allow only when the role's own policy is missing it: the action is in
`required_actions`; IAM's message names no refused action, or names that action; and IAM's message
names no policy type, or says "no identity-based policy allows it". After an explicit deny, or
"no <policy> allows it" for any other policy type, the reason names no action to allow: an allow
does not override an explicit deny, and a grant on the role alone does not lift a refusal by a
policy other than the role's own, which is fixed where it is set. IAM names one refusing policy
type when several refuse, so once that policy is fixed the next run's reason can name another
policy type, or the action to allow. When IAM refused an action the operation's name does not
give, such as `kms:Decrypt` behind an encrypted resource or `s3:ListBucket` for
`list_objects_v2`, the reason names it ("…; AWS refused kms:Decrypt"). An action named after the
call itself, such as `cloudformation:ListStackInstances` for `list_stack_instances`, is not
repeated. The policy clause comes last, so its "it" is the action named just before it, or the
call when none is. After the clause for a refused `sts:AssumeRole` of the agent's own
credentials, which ends on those credentials, it names the action instead: "…; no
identity-based policy allows sts:AssumeRole".

The error text of a failed AWS call never reaches a reason, or a tool response sent through the
MCP server, because it can carry the caller's and the resource's ARNs or an endpoint URL. The
reason names the operation, the AWS error code and `safe_call`'s remedy, and the full AWS message
goes to the log: the MCP server's stderr, or the e2e script's output with `--verbose`. Two status
fields that AWS returns in a successful response are passed on as AWS reports them: the Config
status tools' `last_error_message`, and CloudTrail's latest delivery errors, which the CloudTrail
checks quote and which AWS documents as the Amazon S3 or CloudWatch Logs error the delivery hit.
A Config check's reason gives only `last_error_code`. A `@tool` function called directly returns
`safe_call`'s raw error; `helpers.response.sanitized_call_error` gives the message the MCP server
sends.

Besides an explicit deny and an implicit deny by a policy other than the role's own (above), three
refusals are excluded, each because a grant is the wrong answer:

| Refusal | What it means | What the message says |
|---|---|---|
| `OrganizationAccessDeniedException` | the caller is not the service's delegated administrator | register a delegation and run from that account |
| an action outside `required_actions` | not `SraAgentReadOnly`'s to hold | the policy type that refused it, and the refused action unless it is named after the call, when IAM's message names them |
| `AssumeRoleFailed` | the role is not there to assume | nothing added |

The first classifies as `access_denied` like any other refusal, but the call can fail
with the role's policy complete — the refusal is about which account made the call —
so the message names the delegation rather than an action.

The three refusals are not one branch.
The delegation clause is `safe_call`'s `_NOT_DELEGATED_ADMIN` branch, checked ahead of
the grant clause because that code classifies as `access_denied` too. The
second exclusion is not in `safe_call` at all: `required_action_for_method` returns `""`
for anything outside `required_actions`, and the grant clause is gated on a non-empty
result. Outside it are a `NO_CUSTOMER_GRANT` action; a `CUSTOM_CONTEXT_GRANTS` action,
which the operator role's conditional `SraAgentOperatorCustomContextUpload` policy carries
scoped to one bucket prefix, one KMS key and one knowledge base ARN; and a
`_COMPOSITE_METHODS` method, which authorizes under more
than one action and so has no single name to return. The third exclusion,
`AssumeRoleFailed`, never reaches that handler, being a separate `except` clause, because
the missing thing there is the role rather than a permission on it.

#### Telling a missing role from a refusing one

AWS answers both with the same `AccessDenied`: assuming `SraAgentCustomerRole` is
itself an authorized call, so an account with no role and an account whose role
declines us are indistinguishable from the error alone. Reported as one kind, an
organization mid-rollout reads as dozens of accounts with broken permissions, and the
report tells the customer to fix a role that is not there.

So the run asks the deployment itself. `assess._coverage` makes one
`cloudformation:ListStackInstances` call before any account is read — against the
StackSet `SraAgentCustomerRoleOrg` creates — and publishes the result through
`helpers.role_deployment`, which `safe_call` consults at the two points a refused
AssumeRole surfaces. A refusal from an account the StackSet never reached classifies
`role_not_deployed` and its message says to deploy the role; everything else keeps
`access_denied`.

Three properties matter more than the mechanism:

- **The claim needs authority, and every uncertain state declines to make it.** No
  StackSet, a refused `ListStackInstances`, a truncated instance list, an empty one, a
  run that never resolved: all keep `access_denied`. Telling a customer their role is
  missing when it is deployed sends them to redeploy something already in place and
  discredits the rest of the report, so the bias runs one way only.
- **It is a read of the customer's management account made with the agent's own
  credentials**, never a customer-role grant — `cloudformation:ListStackInstances` is
  in `NO_CUSTOMER_GRANT` for a sharper reason than the wrong account: the role is what
  this StackSet deploys, so granting the role permission to read it would make "was
  this role deployed here?" depend on the role being deployed here.
- **A better description of why a check could not be read is not a licence to conclude
  anything from it.** Both values are still a SKIP, and neither is ever a PASS.

A customer who deployed the role per-account has no StackSet and gets exactly the
behaviour that predates this: one `access_denied` skip per unreadable check.

Three service-specific rules are worth knowing before reading a predicate:

- **One missing subject produces one finding.** A region with no recorder, no
  trail or no detector fails the check that says so and skips the rest, rather
  than restating the same absence a dozen times. Whether the dependents skip or
  fail depends on which it is: `describe_trails` succeeding and reporting nothing
  is *evidence* of no trail, so CloudTrail's dependents FAIL; a hub or detector
  that could not be read is *ignorance*, so Security Hub's and GuardDuty's SKIP.
- **CloudTrail delivery is judged on 24-hour freshness**, not on the absence of
  an error — `-08`/`-09`/`-10` read `latest_*_delivery_time` against a 24h window,
  which is how upstream judges CloudTrail delivery.
- **Two administrator records, and they can disagree.** `_delegation.py` carries
  both: the service's own registration (per region, with its status) and the
  Organizations view of the same delegation (global, fetched once). The
  "is the administrator the audit account" checks exist because those two are not
  the same fact, so neither stands in for the other.
- **Organization intent is not member state.** A verdict read from an auto-enable
  setting or from central configuration's mode says what the organization intends
  for its members, not what any member is actually configured to do. An account
  that predates the setting, or that turned the feature off for itself, is neither
  covered by it nor reported by it. Those verdicts carry
  `_evidence.organization_intent`'s qualification so the text says which of the two
  it is. GuardDuty's and Security Hub's member-account limits are read from the
  same responses and are direct facts about the organization, so they carry no
  such note.

## Running a gap analysis

`run_gap_analysis` is the adapter over the assessment, exposed as
`sra_run_gap_analysis`. It records what it finds as it goes, so the analysis
leaves a durable record rather than only a return value.

With AWS credentials in your environment for the account to assess (the local
profile the repository README sets up, which assumes the operator role), from this
directory:

```bash
aws sts get-caller-identity          # confirm which account the run will read from
AWS_REGION=us-west-2 uv run --python 3.12 python bin/gap_analysis_e2e_script.py --services config
```

No Knowledge Base id, no `MODEL_ID` and no Bedrock access: nothing here calls a
model. Read access to the services being assessed is the only prerequisite. Pass
`--region` to assess another Region, `--json` for the full result, and `--verbose`
for the same run with the assessment's own INFO logging turned on, which also
prints AWS's own message for each failed call. An
`ExpiredTokenException` means the credentials have expired; refresh them and run
again.

### One Region per run, under a deadline

A run assesses one Region. With approved regions in `.sra/context.json`, `region`
must be one of them, and an empty `region` means the first. Without any, it means
`AWS_REGION`. A Region outside the approved list is refused before any AWS call.
`summary.regions_remaining` lists the approved Regions after the run's own, in
approved order, and `next_actions` says to run once for each. The first Region's
run lists every other approved Region, each later run lists fewer, and the last
one's list is empty, so following each run's list makes one run per Region. Each
run records its own Region and leaves the other Regions' findings as they were.

The 22 organization-wide checks, the ones recorded against `global`, are graded
only in the run for the home Region, the first approved one. A run in any other
Region neither grades nor declares them, so it cannot resolve the findings the
home Region's run recorded. That run also searches every approved Region for the
Config aggregator and for Security Hub central configuration, because either can
live in any of them.

Why one Region: a run is one MCP tool call, and Kiro gives a tool call 120
seconds. One Region of a large organization fits in that time and several do
not, as the timing beside `ASSESSMENT_DEADLINE_SECONDS` in `assess/_deadline.py`
shows.

The deadline is the second half (`SRA_ASSESSMENT_DEADLINE_SECONDS`, default 100).
Past it, `safe_call` makes no further AWS call and returns `deadline_exceeded`,
and the runner stops waiting for account passes still running. Their checks are
reported unassessed with that `skip_type`, so their recorded findings are left as
they were, and `errors` and `next_actions` say which services to run again.
Recording is not under the deadline, because a write refused for lack of time
would throw away every verdict the run reached. The deadline bounds when the run
returns, not when an abandoned pass stops: a pass already inside an AWS call
finishes that call in the background, and its result is discarded.

### Expected output

```
============================================================
GAP ANALYSIS REPORT
============================================================

Account: 111122223333
Regions assessed: us-west-2
Services checked: Config, CloudTrail, Organizations, GuardDuty, SecurityHub

Total gaps: 9
  HIGH:   5
  MEDIUM: 3
  LOW:    1
Passed: 34
Not evaluated: 24

------------------------------------------------------------
FINDINGS
------------------------------------------------------------

[HIGH] SRA-CONFIG-01 (us-west-2)
  AWS Config recorder is configured in this region
  Current state: no configuration recorder exists in us-west-2
  Gap: without a recorder, no resource configuration history is captured

[HIGH] SRA-CLOUDTRAIL-03 (us-west-2)
  CloudTrail trail is an organization trail
  Current state: trail 'audit-trail' is not an organization trail
  Gap: member account activity is not captured by this trail

------------------------------------------------------------
NOT EVALUATED -- these are not passes
------------------------------------------------------------
  SRA-CONFIG-06 [us-west-2]: this check must run from the account being assessed, and no role could be assumed in 444455556666
  SRA-SECURITYHUB-04 [us-west-2]: this check is evaluated from the security tooling account 777788889999, and this run is from 111122223333

------------------------------------------------------------
RECORDED
------------------------------------------------------------
  /path/to/.sra/findings.json
  recorded=9 updated=0 resolved=0 left open as unassessed=24
```

`Total gaps + Passed + Not evaluated` is always the whole registry for the run —
76 in the home Region's run, and the 54 regional checks in a run for any other
approved Region — so the report accounts for every check rather than only the
ones it reached a verdict on. Most of the not-evaluated count in a run like this
one is account-role gating: 20 of the 76 rows are audit-account rows, and this run
is not from the audit account.

### The result shape

```python
result["findings"]    # [{check_id, …, account_count, accounts, regions, current_state, states}]
result["passes"]      # [{check_id, title, service, account_count, accounts, regions, evidence_source}]
result["unassessed"]  # [{check_id, accounts, regions, reason, skip_type, evidence_source}]
result["summary"]     # total_gaps + distinct_gaps + passed + unassessed + regions_remaining + elapsed_seconds
result["recorded"]    # {recorded, updated, resolved, unassessed, rejected, path}
result["errors"]      # run-level: the deadline, a dropped region, an unknown service name, a failed write
```

`severity` comes from the registry, not from the analysis.

**Every block is one entry per check, not one per (check, account, region).** A
hundred-account organization failing the same check everywhere is one fact about a
hundred accounts, and reporting it a hundred times over, repeating the title,
service, severity and gap description each time, is a report no model can read.
So `findings` groups on `(check_id, gap, remediation_variant, evidence_source)`,
`passes` on `(check_id, evidence_source)`, and `unassessed` on
`(check_id, skip_type, evidence_source)`. The variant is in the first key because two
accounts failing one check for different reasons need different remediations, and
merging them would hand a reader one instruction for two problems.

`unassessed` keys on `skip_type` — a machine-readable kind, from `ErrorType`'s
vocabulary (including `role_not_deployed`, which AWS does not report and the run
establishes from the role deployment's own record) plus `incomplete` and
`not_looked_up` — rather than on the reason, and falls back to the reason only for a
skip nothing classified. AWS's refusal names the
account and often the role ARN inside its own text, so keying on that text split one
deployment mistake into one row per account: fifty accounts with no customer role
produced fifty rows per check, every one of them calling for the same next step. An
unclassified skip is the case where the reason *is* the distinguishing fact ("must run
from the audit account" versus "no tool retrieves this evidence yet"), so there it
stays in the key.

A finding's observation survives that grouping rather than being summarised away.
`current_state` carries it when every account observed the same thing and `states`
is empty; when they differ `current_state` is empty and `states` names each
account's own observation, keyed by account for a global check and by
`account in region` for a regional one. Exactly one of the two is populated.

`passes` exists because a count could not answer the question. `summary.passed` says
412 whether a check holds everywhere or only in the two accounts a run could reach,
and since one delegated read can answer for a hundred accounts those are now
different facts. No observation is carried on a pass: there is nothing to fix, and
the value is knowing where it holds.

The summary carries both units, and they are not interchangeable. `total_gaps`,
`passed` and `unassessed` count verdicts, so the three add up to every
check-and-region the run spoke for and all three grow with the account count.
`distinct_gaps` is the length of the `findings` list — one row per distinct gap.
A hundred-account organization failing twenty checks everywhere reports
`total_gaps: 2000` against `distinct_gaps: 20`: twenty is the size of the
problem, two thousand is the size of the work.

`summary.elapsed_seconds` is the wall clock for evaluating and recording. It is
reported because the cost of assessing an organization is a design constraint now —
reading a source once for every member is only worth doing if it is genuinely
cheaper than reaching into each, and a run that says what it took is the only thing
that settles that.

Every finding and every unassessed entry carries `evidence_source`, which says
where the answer was read from and therefore how far it reaches: `org_admin` and
`aggregator` were read once for the organization, `account_local` was read inside
the account named. It decides what a reader does about a SKIP, deploy the role to
more accounts, or fix one delegation and it is stamped by the engine from the
same `select_source` call the scope routes on, never by a predicate, so a verdict
cannot claim to speak for an organization it never read.

`recorded["rejected"]` should always be empty. A rejection means a predicate
produced something unrecordable, which is a bug in the predicate rather than a
fact about the environment, and it is logged at ERROR for that reason. Recording
never fails the analysis: a write error is appended to `result["errors"]` and the
report is still returned.

`model_id` remains in the signature and is accepted and ignored, logged rather
than silently dropped. The MCP endpoint passes none.

## Design notes: registry, Knowledge Base, and drift

Why the check registry is built the way it is, kept here because the questions recur.

### Why not source checks from the Knowledge Base

Three artifacts, three jobs: the KB **describes** the SRA target state, the
registry **enumerates testable assertions** about it, and predicates **compare**
an account against them. They are not interchangeable implementations of one
interface — measured against the corpus, the KB holds no `SRA-*` ids, no
severity vocabulary and no upstream check source. Its documents are deployment
narratives.

Storing the registry's rows *in* the KB fails on the access pattern rather than
the content. `get_check(id)` is a total function — exactly one row or `None`,
resolved into a dict at import — where retrieval is a ranked, thresholded,
semantically chunked top-5 with no `None`. Four registry fields are dispatch
inputs, not prose a human reads: `scope` decides fanout, `account_type` decides
evaluate-or-SKIP, `severity` grades the gap, and `remediation_variants` is
selected by integer index (73 of 76 rows have more than one). A neighbouring
check's passage answering any of those is a wrong finding, and the
registry-owned-key rejection in `record_findings` stops being enforceable
because there is no authoritative row to fill them from.

Having the agent author findings from best-practice prose is the path this
package replaced, and it *had* KB access — retrieval was not the missing piece.
Model-authored gap text varies between runs, so the `(check_id, account_id,
region)` key changes and a re-run resolves every prior finding while
re-recording the same gaps: the customer watches their whole backlog close
falsely. Prescriptive text also cannot yield a verdict without the API response
and a comparison, and a model that could not gather evidence tends to omit the
check, which resolution reads as fixed. See [Assessment](#assessment) for why
PASS and SKIP must stay distinct.

Where the KB does belong: guidance answers, recommendations and the Target State
diagram. `coverage.py` declares `retrieve_knowledge` evidence-only — "no check's
verdict may depend on it" — and nothing in `assess/` calls it.

## Limitations

The layering above is durable. What follows is what this package does not do, or
does not yet detect, stated here because a customer reading an assessment should
know the edges of it.

| Limitation | What it means for an assessment |
|---|---|
| **Coverage.** 76 of 167 checks, 5 of 18 services, as of upstream commit `121271f`. | A clean report says the organization satisfies the checks this package carries for Config, CloudTrail, GuardDuty, Security Hub and Organizations. It says nothing about the other 13 services upstream checks (Access Analyzer, Account, Audit Manager, EC2, Firewall Manager, IAM, Inspector, Macie, S3, Security Incident Response, Security Lake, Shield and WAF). "Not assessed" is reported for every check in the registry; a service outside the registry is not reported at all. |
| **Upstream drift is not detected.** The registry is a snapshot of `awslabs/sra-verify`; nothing re-reads upstream when it changes. | A check upstream has since added, retired or re-graded is not reflected until the registry is regenerated and this package is released. `checks.json` carries the commit it was extracted from, and every finding carries it as `checks_version`, so the vintage of a verdict is always stated. |
| **The predicates are a port, not the upstream code.** Metadata is extracted mechanically; the logic that grades a check is written here to match upstream's. | A divergence between the two is possible and would read as a wrong verdict rather than an error. Parity is checked by hand, not continuously. The last comparison, against same-day SRA Verify runs at upstream commit `121271f` in synthetic 7-account and 300-account organizations, agreed on 3,125 of the 3,146 checks both graded. The 21 disagreements are one known divergence: SRA Verify passes a Security Hub standards check for a standard that is enabled but has not reached `READY`, and this package fails it. |
| **`check_id` is upstream's, not ours.** It keys every finding and the customer's assessment history. | If upstream renumbers a check, the history for that check is orphaned: the old id's findings stay open and the new id starts fresh. There is no alias mechanism yet. |
| **Scope inference during extraction can fail silently.** Whether a check is regional or global is inferred from upstream's code. | A wrong inference changes finding identity (a regional check recorded once as `global`, or the reverse). Known cases are corrected by an explicit override table in the registry loader, and the registry tests pin each one. |
| **The registry's age is not surfaced to the agent.** `checks.json` records when it was extracted, but no tool reports it. | The agent cannot tell a customer the registry is a year old. The date is in this file and in `checks.json`. |

## Running the tests

`test/` ships with the source, and the `test` extra in `pyproject.toml` declares what it needs,
so the suite runs from a plain clone:

```bash
uv run --python 3.12 --extra test pytest
```

It must pass on Linux, macOS and Windows. A skip is expected only for these reasons:

- **File not in this repository:** the test reads a file the published tree does not include.
- **Script absent:** `test_upload_corpus.py` skips when `scripts/upload_corpus.py` is in neither
  place it looks, which does not happen in a clone of this repository.
- **POSIX-only:** the behaviour under test does not exist on Windows: umask, the POSIX
  directory fsync, the macOS `/private/etc` denylist entry.
- **Permission not enforced:** a test that denies read or write access skips when the denial
  does not bite, which in practice means running as root (most CI containers).

When writing tests, keep them portable:

- Read and write text with `encoding="utf-8"`; Windows defaults to cp1252.
- Check absolute paths with `os.path.isabs`, and build expected paths with `os.sep`.
- In `patch.dict(os.environ, ..., clear=True)`, spread `conftest.PLATFORM_ENV` into the dict.
  Without `SYSTEMROOT`, OpenSSL, and so every boto3 client, fails on Windows.
- To make a file unreadable or a directory unwritable, use `conftest.unreadable(path)` /
  `conftest.unwritable(directory)`, not chmod. They use chmod on POSIX and an ACL deny on
  Windows, and skip only if the denial did not take effect. For a system directory the
  working-directory guard must refuse, use `conftest.system_directory()`.
- Use `conftest.posix_only(reason)` only when the behaviour itself is POSIX-specific. If just
  the setup is, make the setup portable instead.

## Run metrics: `.sra/metrics.jsonl`

Every assessment writes what it cost, so a wall-clock or scale claim can be checked after the run
rather than only watched during it. Two record shapes share the file, told apart by `record_type`
and joined by `session_id`. Both also carry `run_id`, which separates one assessment from the next
when a long-lived session runs several (it is null on a record written outside an assessment):

| `record_type` | Written by | One per |
|---|---|---|
| `tool_metric` | the metric sink, installed at MCP startup | tool call |
| `run_summary` | the assessment runner | assessment |

A `tool_metric` carries `tool_name`, `status`, `error_type`, `region` and `latency_ms`. A
`run_summary` carries the whole-run totals below.

### The two clocks, and why there are two

An assessment is timed in two phases because they grow with different things and have different
fixes:

- **`scope_seconds`** — resolving who the caller is and which accounts the organization holds. This
  is an `sts:GetCallerIdentity`, a `DescribeOrganization` and a `ListAccounts`, and `ListAccounts`
  pages twenty accounts at a time, so this grows with the **organization**. A three-hundred-account
  organization spends fifteen sequential requests here.
- **`elapsed_seconds`** — evaluating the plan and recording the findings. This grows with the
  **plan**: accounts assumed into, times regions, times services.
- **`total_seconds`** — their sum, which is what a customer's stopwatch measures.

A single total cannot tell those apart, and they lead to opposite actions: slow enumeration is
Organizations being slow at a size, slow evaluation is usually the worker pools or a throttle.

### Checking a run against its budget

```bash
# Did the assessment finish inside its wall-clock budget, and which phase spent it?
jq -r 'select(.record_type=="run_summary")
  | "\(.total_seconds)s total = \(.scope_seconds)s scope + \(.elapsed_seconds)s evaluate"' \
  .sra/metrics.jsonl

# Did it actually assess everything, or finish quickly by assessing less?
jq -r 'select(.record_type=="run_summary")
  | {accounts_planned, accounts_assessed, accounts_dropped, regions_assessed, regions_remaining,
     regions_dropped, deadline_seconds, deadline_skips}' \
  .sra/metrics.jsonl

# What did it spend at the AWS API, and did anything actually go wrong?
jq -r 'select(.record_type=="run_summary")
  | "\(.api_calls) calls, \(.throttled_calls) throttled, \(.faulted_calls) faulted"' \
  .sra/metrics.jsonl

# Why did calls return no data? Negative answers and faults, side by side
jq -r 'select(.record_type=="run_summary") | .calls_by_error_type' .sra/metrics.jsonl

# The slowest individual lookups, to attribute a slow run to a service or a region
jq -r 'select(.record_type=="tool_metric") | [.latency_ms, .tool_name, .region] | @tsv' \
  .sra/metrics.jsonl | sort -rn | head -20
```

`accounts_dropped` is the one to read alongside any timing claim: a run that meets its budget by
silently hitting `MAX_ACCOUNTS_PER_RUN` (or `SRA_MAX_ACCOUNTS_PER_RUN`) has met a number and answered a
smaller question.

### Comparing one agent against another

The figures above measure the tools. None of them moves when the calling model changes: the
assessment invokes no model (`model_id` is accepted and ignored), and knowledge base retrieval is
Bedrock's Retrieve API rather than the caller. What *does* change is the orchestration — which tools
the model chose to call, how many times, whether its writes passed on the first attempt, and whether
the plan it produced covered the assessment. These four answer that.

```bash
# How many tools did the model decide to call? Null invoked_by means the caller called it directly;
# the assessment's own lookups name it, because they emit metrics of their own by design.
jq -r 'select(.record_type=="tool_metric" and .invoked_by == null) | .tool_name' \
  .sra/metrics.jsonl | sort | uniq -c | sort -rn

# How many writes were actually rejected? `validation` is now only genuine bad input: a
# confirmation dry run reports `confirmation_required` instead, so the two no longer share a
# value and this counts the model's mistakes rather than the confirmation pattern.
jq -r 'select(.record_type=="tool_metric" and .error_type=="validation")
  | [.tool_name, .timestamp] | @tsv' .sra/metrics.jsonl

# The confirmation dry runs, counted separately. Every confirmed write is preceded by exactly one,
# so this should track the number of writes and is not an error signal.
jq -r 'select(.record_type=="tool_metric" and .error_type=="confirmation_required") | .tool_name' \
  .sra/metrics.jsonl | sort | uniq -c

# Did the plan cover the assessment?
jq -r 'select(.event_type=="plan_saved")
  | "\(.covered_gap_count) covered, \(.uncovered_gap_count) uncovered"' .sra/activity-log.jsonl

# Assessment to plan: the span a customer waits through for a plan.
jq -r 'select(.event_type=="plan_saved") | "\(.assessment_timestamp) -> \(.timestamp)"' \
  .sra/activity-log.jsonl
```

What none of these capture is the model's own authoring time, which is the dominant term in
assessment-to-plan time and is invisible from inside this process: no model is invoked here and MCP exposes no
usage field. That has to come from the client's telemetry or from driving the tools through a
Strands `Agent` whose `result.metrics` a harness can read.

### `faulted_calls` is not "calls that returned no data"

It is narrower, and the difference is the whole point of the field. An assessment reads a service in
order to find out that it is not enabled: `SRA-GUARDDUTY-01` is graded on GuardDuty answering "no
detector here", and that finding is the product. So a healthy run over a bare organization returns
no data on a large fraction of its calls, and counting those as failures put roughly a fifth of a
correct five-account run in the failure column — a health signal that cannot be used is worse than
none.

`faulted_calls` counts `throttled` and `unexpected` only. The four kinds it excludes stay visible in
`calls_by_error_type`, and split into two groups worth reading differently:

- **`not_enabled` and `not_found` are evidence.** They are how checks get graded. A run with many of
  these is assessing an environment with a lot missing, which is a finding about the customer and
  not about the run.
- **`access_denied` and `role_not_deployed` are coverage.** No evidence was obtained, so the check
  became a SKIP rather than a finding. That is bad news, but it is bad news about the environment —
  a role rollout still in progress must not read as a broken assessment. Read these against
  `unassessed` rather than against `faulted_calls`.

### Two things these numbers deliberately do not say

**`throttled_calls` understates what AWS refused.** botocore retries a throttle up to
`MAX_ATTEMPTS_PER_CALL` times inside a single call and reports none of it, so each count stands for a
call refused at least that many times. Read it as "calls that could not be served" — and do not
compute a throttle *rate* from it, because that would look better than reality.

**There is no cost figure, and none can be produced here.** Every `Describe`/`List` the assessment
makes against Organizations, Config, GuardDuty and Security Hub is free, so a large `api_calls` on a
`run_summary` is a latency signal rather than a cost one — and the assessment is forbidden from
reading the knowledge base at all, so its `calls_by_service` never carries a billable entry.

The billable units visible to this process are two entries of `calls_by_service` on a
**`guidance_summary`** record, written once per `retrieve_plan_guidance` call:

- `calls_by_service["bedrock-agent-runtime"]`: each entry is one knowledge base retrieval, billed as
  an S3 Vectors query plus the Titan embedding of the query text.
- `calls_by_service["bedrock-runtime"]`: each entry is one ApplyGuardrail call screening the
  retrieved passages' text, billed per text unit it screens for each policy the guardrail
  configures. A retrieval makes one such call, and one more per passage unless the guardrail
  reports that call's action as `NONE`.

```bash
# What did producing a plan cost, in billable units?
jq -r 'select(.record_type=="guidance_summary")
  | "\(.topics_retrieved) topics, \(.calls_by_service["bedrock-agent-runtime"]) KB retrievals, \(.calls_by_service["bedrock-runtime"] // 0) guardrail screens in \(.elapsed_seconds)s"' \
  .sra/metrics.jsonl
```

Bounded by the check registry rather than by the environment: one retrieval per distinct failing
check, so at most 76 per plan whether the organization has five accounts or three hundred. Measured
on synthetic organizations across six scopes from 5 to 1,500 account-regions — 5×1, 5×5, 100×1,
100×5, 300×1 and 300×5 — the count was **30 every time**, and elapsed stayed between 1.98 s and
2.69 s, measured with 8 workers before the passages were screened. 7,586 findings cost the same
retrieval volume as 51, because what drives it is the number of *distinct failing checks* and that
was also 30 at every scope. Retrieval runs at most `_MAX_RETRIEVAL_WORKERS` (8) topics at a time,
and fewer where the guardrail's quota is smaller (below), so for 30 topics elapsed is about 4 round
trips of 0.83 s with 8 workers and about 15 with 2, rather than the sum of thirty.

The pool is sized by the Classic guardrail tier's ApplyGuardrail quota in the knowledge base's
Region: 200 text units a second in us-east-1 and us-west-2, and 25 (with a 25 unit burst) in every
other Region. A topic screens up to 3 passages of about 2,000 characters in one call and Retrieve
screens its query, which is 7 units counted against the same quota to be safe, and one worker's
cycle is about 0.83 s (470 ms retrieve, 363 ms screen), so a worker offers about 8.4 units a second.
In the two large Regions the ceiling of 8 workers offers about 67 units a second, under 200.
Elsewhere the quota allows 25 × 0.83 / 7 = 2.96, so 2 workers, about 16.9 units a second. Three
would offer 25.3, over it, and the old 8 workers offered about 67, 2.7 times the quota. The
registry's 76 topics take about 8 s in the large Regions and about 32 s elsewhere, against a floor
of 21 s from the quota. A topic AWS still throttles after the client's retries does not fail the
plan: it comes back with `throttled: true`, no guidance and nothing recorded, is named in
`throttled_topics` and in a next action, and is retrieved again by check id. Only when every topic
is throttled is the call the retryable `throttled` error. The passage screen still reads the whole
passage, not the excerpt returned.

The dominant cost of a session is the **calling model's tokens**, and no code in this process can see
them: `run_gap_analysis` invokes no model, MCP has no field for usage, and the inference happens
entirely outside any exchange this server participates in. A cost number computed here would omit the
largest line item. So units are reported and pricing is left to whoever has current rates; token
accounting has to come from the MCP client's own telemetry, or from driving the tools through a
Strands `Agent` whose `result.metrics` a harness can read.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE), and [NOTICE](NOTICE) for the material
derived from [SRA Verify](https://github.com/awslabs/sra-verify): the check registry and the
verdict logic ported from its check modules.
