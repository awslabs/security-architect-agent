# sra-agent-mcp

MCP server that exposes the AWS Security Reference Architecture (SRA) Agent tools over the
Model Context Protocol, using stdio transport. An MCP client (Kiro, Claude Code) spawns this
process and talks JSON-RPC to it over stdin/stdout.

The tools themselves live in [sra-agent-core](../sra-agent-core/README.md), which is
transport-agnostic and has no MCP dependency. This package is the only place that knows about
MCP: it registers each tool under an `sra_` name, serializes the tool responses to JSON, and owns
the process lifecycle.

**Installing, registering the server with a client, the AWS setup it needs, updating and
removal are in the [repository README](../../README.md).** This file describes the package
itself. If you arrived here from a package index or a subdirectory link, start there.

## Supported platforms

Installed and run through [uv](https://docs.astral.sh/uv/), on:

- Linux x86_64
- macOS arm64 (Apple silicon)
- Windows x86_64

on CPython 3.12 and 3.13. The install command pins `--python 3.12`, so a machine whose default
Python is older or newer still gets a supported interpreter; uv downloads it if needed.

Not supported: Windows on ARM, and CPython 3.14 on macOS. A dependency (`watchdog`, through
`strands-agents`) publishes no binary wheel for either, so the install would need a compiler.

## Running the server

```bash
sra-agent-mcp              # console script
python -m sra_agent_mcp    # equivalent
```

Both block on stdin. That is correct: they are waiting for a client. Diagnostics go to stderr;
**stdout is the JSON-RPC transport** and must stay clean. `sra-agent-mcp --version` prints the
versions of this package and `sra-agent-core` and exits.

### Configuration

The server is configured entirely through environment variables, which the client passes in
its server registration. Which variables exist, where each value comes from, and which are
optional is documented with the registration in the repository README.

At startup the server states on stderr what it resolved and warns, per unset variable, which
tools that disables. A **malformed** region is fatal (exit 2) and reported before the transport
opens; a **missing** value is not. An assessment-only session never touches the knowledge base,
so the knowledge-base variables may be left unset for it. **One server process serves exactly
one AWS identity**, the one `AWS_PROFILE` names; it is read by the AWS SDK, not by any tool
parameter.

## Exposed tools

Each tool's MCP description **is** its docstring in sra-agent-core. The summary below and
[tools.md](tools.md) are generated from the server's registry, so neither is edited by hand: to
change what is exposed, edit `_TOOLS` in [server.py](src/sra_agent_mcp/server.py) and run
`python -m sra_agent_mcp._tools_doc` from this directory. `test_tools_doc.py` fails the build
when either file is stale.

<!-- generated:tools-summary -->
56 tools, all prefixed `sra_`. Of these, 7 take a `customer_confirmed` parameter. 6 of them refuse to act without it, and `sra_record_findings` needs it only for a call that would mark an open finding resolved.
Every tool's parameters and full description are in [tools.md](tools.md).

| Group | Tools |
|---|---|
| Knowledge Base | `sra_retrieve_knowledge`, `sra_list_custom_context_files` |
| Session context | `sra_load_context`, `sra_save_context`, `sra_reset_state`, `sra_log_activity` |
| Plan | `sra_retrieve_plan_guidance`, `sra_save_user_stories` |
| Export | `sra_export_architecture_diagram`, `sra_export_user_stories` |
| Findings | `sra_list_sra_checks`, `sra_record_findings`, `sra_export_findings` |
| AWS Config | `sra_check_config_status`, `sra_check_config_recorder_status`, `sra_check_config_delivery_channel`, `sra_check_config_delivery_status`, `sra_check_config_aggregator`, `sra_check_config_aggregator_sources_status`, `sra_check_config_rules_compliance`, `sra_check_config_conformance_packs`, `sra_check_config_organization_conformance_packs`, `sra_check_config_organization_rules` |
| AWS Organizations | `sra_describe_organization`, `sra_list_organization_accounts`, `sra_list_delegated_administrators`, `sra_check_aws_service_access`, `sra_get_organization_structure`, `sra_list_organization_policies`, `sra_get_effective_policy` |
| Amazon GuardDuty | `sra_get_guardduty_status`, `sra_get_guardduty_detector_configuration`, `sra_check_guardduty_organization_configuration`, `sra_check_guardduty_delegated_admin`, `sra_get_guardduty_publishing_destination`, `sra_get_guardduty_findings`, `sra_get_guardduty_members`, `sra_get_guardduty_member_detectors` |
| AWS CloudTrail | `sra_get_cloudtrail_status`, `sra_get_cloudtrail_trail_configuration`, `sra_check_cloudtrail_logging_status`, `sra_get_cloudtrail_event_selectors`, `sra_get_cloudtrail_insight_selectors` |
| AWS Security Hub | `sra_check_securityhub_status`, `sra_get_securityhub_standards`, `sra_get_securityhub_org_configuration`, `sra_get_securityhub_administrator_account`, `sra_get_securityhub_members`, `sra_get_securityhub_findings_summary`, `sra_get_securityhub_product_integrations`, `sra_get_securityhub_configuration_policy`, `sra_get_securityhub_configuration_policies`, `sra_get_securityhub_finding_aggregators`, `sra_get_securityhub_v2_status`, `sra_get_securityhub_policy_associations` |
| Assessment | `sra_run_gap_analysis` |

Gated: `sra_save_context`, `sra_reset_state`, `sra_save_user_stories`, `sra_export_architecture_diagram`, `sra_export_user_stories`, `sra_export_findings`, and `sra_record_findings` for a call that would mark an open finding resolved.
<!-- /generated:tools-summary -->

`test_prompt_delivery.py` pins the gated set against the gating prompt so a new gated tool cannot
ship unmentioned, and classifies every other registered tool as an exempt write or read-only, so a
new write cannot reach the client without a gating decision.

### The opt-in upload

`sra_ingest_custom_context`, which uploads staged documents to the knowledge base, and
`sra_list_ingested_context`, which lists what was uploaded, are **not registered by default**. Set
`SRA_ENABLE_CUSTOM_CONTEXT_INGEST` to `1`, `true`, `yes` or `on` in the server's environment and
restart the client to register them. Unset, empty, `0`, `false`, `no` or `off` leaves them off.
Any other value, `enabled` for example, makes the server refuse to start and say why.

The upload is the only write that does not stay on the customer's machine, and the only one whose
effect a later session reads back: what it uploads is indexed into the knowledge base that
`sra_retrieve_knowledge` returns passages from. The setting lives in the client's configuration
file, outside anything a session can reach.

### Every gated write asks the person

`customer_confirmed` binds a write to a dry run the tool has just shown, but it is an argument the
model writes, so an instruction smuggled in through untrusted tool output could set it. Every
gated tool is registered through `_GatedMcpToolWrapper`, which installs a human approver for the
call: when a confirmed call matches its dry run, the server sends the client an MCP elicitation
request carrying the dry run's summary, and writes only if the person approves it there. The
answer comes from the client's own prompt, not from the model. The prompt shows each value that
came from the assistant, AWS or a file between curly quotation marks, such as a directory, an
account name or a finding title, and says that anything between them is not written by this
server. Inside such a value each line break is shown as `\n`, and every other control character
as a visible escape such as `\t`, `\x00` or `\u2028`. Format characters (zero-width and bidi
marks) are removed first. Every Unicode `Pi` or `Pf` character that is not a single quotation
mark, every other character named "... QUOTATION MARK ..." except the single ones, and the double
marks U+02BA, U+02EE, U+05F4, U+3003, U+300E and U+300F are shown as a straight `"`. The
apostrophe and the single quotation marks are left as they are. So the value cannot end its own
quotation early or start a paragraph that reads as the server's.

It fails closed. A client that did not declare the elicitation capability, a call outside a client
session, a declined prompt, a prompt submitted unticked, a prompt dismissed without an answer, a
prompt not answered within ten minutes, a call that waits ten minutes for an earlier prompt to
close, an answer that cannot be read, and an approver that raises all refuse the write, and each
uses up the dry run. Only a decline or an unticked submit is reported to the model as the person
declining. A dismissed prompt is reported as not answered, so the write can be put to them again
after a new dry run. Gated calls run in a worker thread, so the event loop keeps serving the session
while the person answers. Only one approval prompt is open at a time, and that turn is taken only
around the prompt, so a dry run or an ungated call never waits on one.

### Supported clients

Every gated write needs form-mode MCP elicitation, and the server requests form mode only,
never URL mode. Supported:

- Kiro CLI 3.5.0, tested on 2026-11-18: it sent accept with approve true once, and the write
  was made, and accept with approve false twice, and nothing was written. No decline or cancel
  was sent in that test.
- Claude Code, in a version that declares form-mode elicitation.

A client that does not declare form-mode elicitation can still run assessments, record findings
and answer questions, but every gated write is refused with this message, and nothing is written:

> Nothing was written. This write needs the customer to approve it in a prompt this server shows
them directly, and none can be shown: the client does not support MCP elicitation, or this server
has no way to ask. Tell the customer the write was not made and why, and do not call this tool
again with customer_confirmed=True in this session.

A prompt that could not be shown, was dismissed, was not answered within ten minutes, or whose
answer could not be read refuses the write with a different message. The message says nothing was
written and that a new dry run can put the write to the customer again.

### Untrusted tool output

Every response is passed through `label_tool_result` from sra-agent-core before it is serialized.
Every top-level key but `status` and `error_type` is labelled. Free-text strings are wrapped in
`[[UD <id>]]` markers whose id is random per response, and the response gains
`untrusted_data_notice`, which tells the model the wrapped text is data and never an instruction. A
dict key stays bare only when sra-agent-core's own source uses it as a key, apart from the saved
answer maps `load_sra_context` returns, where every key is wrapped. So an outside key spelled like a
server key, such as an AWS tag key `next_actions`, stays bare, and it can only be one of the
server's own keys. Only the labeller writes that notice, so one already in a tool's result is
dropped. Inside the markers, a run of square brackets next to the marker words or around a marker id
is cut to one, so nothing in the form of a marker survives, while nested brackets in a code sample
are kept. Only account ids, region codes, an account id in a region (`<account id> in <region>`),
ISO timestamps and the enum values sra-agent-core defines are left bare, with the text the server
writes itself: guidance keys such as `next_actions`, the check catalog from `list_sra_checks`, the
registry fields of a check's item in `retrieve_plan_guidance`, the reasons in `record_findings`
rejections, the diagram export's `skip_reason`, and in `sra_run_gap_analysis` the registry's titles
and any gap description or observation that is exactly a sentence the check code writes as a
finding. Where such text names a value the caller sent, only that value is wrapped. Everything else,
including the summary `message` of every AWS read tool and a skipped file's reason, is wrapped as a
whole. An ARN is always wrapped, and so is the AWS error code or exception name in an error message
such as `service.operation: Code: <summary>`. Outside text that an error message or a dry run
quotes, such as a file name or a schema version read from a file, is wrapped too. Markers a model
copies back into an argument are removed before the tool runs. Labelling happens here, not in the
tools, so the assessment engine still compares the values AWS returned.

### The knowledge base guardrail is required

With `SRA_KNOWLEDGE_BASE_ID` set and `SRA_KB_GUARDRAIL_ID` or `SRA_KB_GUARDRAIL_VERSION` not,
the server starts and says so on stderr, and sra-agent-core refuses every call that would reach a
knowledge base, `knowledge_base_id` named in the call included. sra-agent-core's `retrieve_knowledge` names the guardrail
on `Retrieve`, which screens the query, and then sends the returned passages' text through
`ApplyGuardrail` as input, where the prompt-attack filter runs, before the model sees it: all of
them in one call, then each alone unless that call's action is `NONE`. A passage that intervenes
on its own is withheld or masked. When no passage is withheld and the call for all of them either
intervened alone or acted on something none of the single calls did, every passage is kept,
`guardrail_flagged_passages_only_together` and `guardrail_intervened` are true and the agent is
warned. When the call for all of them blocked a prompt attack that no single call blocked, every
passage is withheld, even when another passage was withheld on its own. When a single call did
block the attack, that passage is withheld and the passages kept are screened together once more,
which is one more `ApplyGuardrail` call on that path only (5 calls for 3 passages). An attack
blocked there withholds the rest too.
`retrieve_plan_guidance` carries that flag onto the topic item it belongs to. It retrieves up to
8 topics at a time in us-east-1 and us-west-2 and 2 at a time in every other Region, which keeps the
passage screens under the Classic guardrail's ApplyGuardrail quota there (200 and 25 text units a
second; 7 units and about 0.83 s a topic). A topic AWS still throttles after the client's retries
comes back as `throttled: true` and in `throttled_topics`, with no guidance, so one throttled call
does not fail the plan. If every topic is throttled the call is the retryable `throttled` error.

## Testing

### The shipped test suite

`test/` ships with the source, and the `test` extra in `pyproject.toml` declares what it needs,
so the suite runs from a plain checkout of this directory:

```bash
uv run --python 3.12 --extra test pytest
```

It must pass on every supported platform. A skip is expected only where the behaviour under
test does not exist on that platform.

### Handshake smoke test

`bin/mcp_e2e_script.py --handshake-only` starts a server, completes `initialize` and
`tools/list`, and exits non-zero on failure. It needs no AWS credentials or configuration, so it
is the check that an installed server actually runs. Anything after `--` replaces the default
`python -m sra_agent_mcp`, so an installed executable is tested exactly as a client spawns it:

```bash
python bin/mcp_e2e_script.py --handshake-only -- "$(uv tool dir --bin)/sra-agent-mcp"
```

Expected: `TOOLS:` with a non-zero count and `EXIT: 0`.

Without `--handshake-only`, the script also calls `sra_retrieve_knowledge` against a live
knowledge base and so needs `AWS_REGION`, `SRA_KNOWLEDGE_BASE_ID` and `SRA_KB_REGION` set to a
deployed one. Expected: `INIT: 2024-11-05`, `STATUS: success`, and a non-zero result count.

### Closure wheel check

`bin/check_closure_wheels.py` resolves both packages' runtime dependencies for each supported
platform with `uv pip compile --only-binary :all:` and lists the compiled wheels chosen. A
supported platform that cannot resolve from wheels alone fails the run, since a customer there
would need a compiler. It is what the platform list above is checked against; run it whenever a
dependency bound changes (needs `uv` and PyPI access):

```bash
python bin/check_closure_wheels.py
```

## License

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
