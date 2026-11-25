# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""MCP server entry point for Security Architect Agent for AWS.

Exposes all sra-agent-core tools via the Model Context Protocol (MCP) using
stdio transport. MCP clients such as Kiro and Claude Code spawn this process and
communicate over stdin/stdout with JSON-RPC.

Usage:
    python -m sra_agent_mcp
    sra-agent-mcp          # console script, see pyproject.toml [project.scripts]
"""

import datetime
import decimal
import functools
import inspect
import json
import logging
import os
import signal
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

import anyio
import anyio.from_thread
import anyio.to_thread
from mcp.server.fastmcp import Context, FastMCP
from pydantic import BaseModel, Field

from sra_agent_core.agents.gap_analysis import run_gap_analysis
from sra_agent_core.helpers.aws_ids import is_region_code
from sra_agent_core.helpers.gating import Approval, ApprovalRequest, human_approver
from sra_agent_core.helpers.local_io import default_working_dir
from sra_agent_core.helpers.observability import (
    emit_tool_activity,
    observe_call,
    set_correlation_id,
)
from sra_agent_core.helpers.response import (
    sanitized_call_error,
    unexpected_error,
    validation_error,
)
from sra_agent_core.helpers.untrusted import (
    label_tool_result,
    quote_untrusted,
    show_quoted,
    strip_markers,
)
from sra_agent_core.prompts import FULL_SYSTEM_PROMPT

# Imported from the tools package rather than its submodules: sra_agent_core.tools is the
# supported surface, so the private module layout underneath it can be reorganized without
# touching this file. tools/__init__ re-exports the same objects, and importing any single
# submodule executes that __init__ anyway, so this costs no extra import work.
from sra_agent_core.tools import (
    check_aws_service_access,
    check_cloudtrail_logging_status,
    check_config_aggregator,
    check_config_aggregator_sources_status,
    check_config_conformance_packs,
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_organization_conformance_packs,
    check_config_organization_rules,
    check_config_recorder_status,
    check_config_rules_compliance,
    check_config_status,
    check_guardduty_delegated_admin,
    check_guardduty_organization_configuration,
    check_securityhub_status,
    describe_organization,
    export_architecture_diagram,
    export_findings,
    export_user_stories,
    get_cloudtrail_event_selectors,
    get_cloudtrail_insight_selectors,
    get_cloudtrail_status,
    get_cloudtrail_trail_configuration,
    get_effective_policy,
    get_guardduty_detector_configuration,
    get_guardduty_findings,
    get_guardduty_member_detectors,
    get_guardduty_members,
    get_guardduty_publishing_destination,
    get_guardduty_status,
    get_organization_structure,
    get_securityhub_administrator_account,
    get_securityhub_configuration_policies,
    get_securityhub_configuration_policy,
    get_securityhub_configuration_policy_associations,
    get_securityhub_finding_aggregators,
    get_securityhub_findings_summary,
    get_securityhub_members,
    get_securityhub_org_configuration,
    get_securityhub_product_integrations,
    get_securityhub_standards,
    get_securityhub_v2_status,
    ingest_custom_context,
    list_custom_context_files,
    list_delegated_administrators,
    list_ingested_context,
    list_organization_accounts,
    list_organization_policies,
    list_sra_checks,
    load_sra_context,
    log_activity,
    record_findings,
    reset_sra_state,
    retrieve_knowledge,
    retrieve_plan_guidance,
    save_sra_context,
    save_user_stories,
)
from sra_agent_core.tools._activity_sink import install_activity_sink
from sra_agent_mcp import session_directory
from sra_agent_mcp._tools_doc import GATE_PARAMETER
from sra_agent_mcp.config import (
    CUSTOM_CONTEXT_INGEST_ENV,
    ConfigError,
    ServerConfig,
    apply_log_level,
    drop_unset_placeholders,
    log_resolved_config,
    resolve_config,
    validate_config,
)
from sra_agent_mcp.version import server_version, version_report

# Diagnostics go to stderr only — stdout is the JSON-RPC transport.
logging.basicConfig(
    level=logging.INFO,
    stream=sys.stderr,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

mcp = FastMCP("sra-agent", instructions=FULL_SYSTEM_PROMPT)
# No 1.x FastMCP takes a version argument, and the low-level server falls back to the mcp SDK's
# own version when none is set, so initialize reported e.g. "1.30.0" as this server's version.
# Private attribute, so test_server.py pins the handshake value to catch an SDK change. The
# public version= arrives with mcp 2.x (MCPServer); drop this line and the pin test then:
# https://py.sdk.modelcontextprotocol.io/migration/ ("Unversioned servers report an empty version").
mcp._mcp_server.version = server_version()


def _json_default(obj: Any) -> Any:
    """Serialize known non-JSON types; raise TypeError on anything else.

    Handles types that boto3 commonly returns but json.dumps cannot serialize
    natively. Unknown types raise TypeError so serialization bugs surface
    early rather than shipping malformed data silently.

    Raises:
        TypeError: For types not explicitly handled.
    """
    if isinstance(obj, datetime.datetime):
        return obj.isoformat()
    if isinstance(obj, datetime.date):
        return obj.isoformat()
    if isinstance(obj, decimal.Decimal):
        # Guard against NaN/Infinity which cannot be represented in JSON and
        # would raise decimal.InvalidOperation on comparison with int.
        if obj.is_nan() or obj.is_infinite():
            return None
        # Preserve precision for integers; use float for fractional values.
        if obj == int(obj):
            return int(obj)
        return float(obj)
    raise TypeError(
        f"Object of type {type(obj).__name__} is not JSON serializable. "
        f"Normalize this upstream in the tool's response builder."
    )


def _format_tool_response(result: Any, tool: str = "") -> str:
    """Serialize a ToolResponse dict to a JSON string for MCP, labelling outside text as data.

    MCP tool handlers return text content. We serialize the structured
    ToolResponse so the consuming agent can parse it.

    Every top-level key except ``status`` and ``error_type`` is labelled first, and its outside
    text is wrapped in the untrusted-data envelope (see sra_agent_core.helpers.untrusted): names
    and descriptions from AWS, knowledge base passages, staged file names and saved answers were
    written by someone other than this server, and an instruction planted in one is otherwise
    indistinguishable from the server's own guidance. Done here, on the way to the model, so the
    assessment engine still reads the values AWS returned.

    Args:
        result: A ToolResponse dict from any SRA tool.
        tool: The tool's Python name, which selects the paths under data the server writes as
            guidance and leaves bare. Empty labels every outside string in the response.

    Returns:
        JSON string of the labelled ToolResponse.
    """
    return json.dumps(label_tool_result(result, tool), default=_json_default)


# ---------------------------------------------------------------------------
# Registration helpers
# ---------------------------------------------------------------------------


class _McpToolWrapper:
    """Callable that adapts one SRA tool to what FastMCP expects.

    A class rather than a closure because the wrapper must own a ``__signature__``
    attribute. FastMCP reads the signature to build its schemas, and the signature it
    would infer on its own is wrong. A function object has no declared
    ``__signature__``, so assigning one is invisible to the type checker; an instance
    attribute is declared, checkable, and needs no suppression.

    Attributes:
        __signature__: The signature published to FastMCP — the tool's own parameters
            with the return type corrected to str.
    """

    __signature__: inspect.Signature

    def __init__(self, tool_fn: Callable[..., Any], name: str) -> None:
        """Build the wrapper and publish a corrected signature.

        Args:
            tool_fn: The underlying @tool function returning a ToolResponse dict.
            name: The MCP-exposed tool name (e.g. 'sra_check_config_status').
        """
        # The attribute name on this module that holds the imported tool function. Resolved
        # per call (see __call__) rather than captured, so unittest.mock.patch works.
        self._attr_name = tool_fn.__name__
        # Copies __doc__ (the MCP tool description), __module__, and __qualname__ from the
        # tool, then __name__ is overridden with the prefixed MCP name below.
        functools.update_wrapper(self, tool_fn)
        self.__name__ = name
        # update_wrapper would leave inspect.signature reporting the tool's own signature,
        # whose return type is ToolResponse. FastMCP builds an output schema from that and
        # then rejects the JSON string this wrapper actually returns, failing every call
        # with a ToolError even though the tool succeeded. Publish the same signature with
        # the return type corrected to str: parameters (and therefore the input schema) are
        # preserved, while the output schema matches what goes over the wire.
        signature = inspect.signature(tool_fn).replace(return_annotation=str)
        self.__signature__ = signature
        self._takes_working_directory = "working_directory" in signature.parameters
        # From the signature: on Python 3.14 (PEP 649) update_wrapper does not copy __annotations__.
        self.__annotations__ = {
            **{
                param.name: param.annotation
                for param in signature.parameters.values()
                if param.annotation is not inspect.Parameter.empty
            },
            "return": str,
        }

    def __call__(self, *args: Any, **kwargs: Any) -> str:
        """Call the tool and serialize its ToolResponse to JSON, sanitizing safe_call errors.

        An exception raised while admitting, running or sanitizing the call becomes an unexpected
        error naming only the exception type. Serialization stays outside, so a non-serializable
        result still fails loudly.
        """
        # Resolve through module namespace so unittest.mock.patch works.
        fn = getattr(sys.modules[__name__], self._attr_name)
        # A value the model copied out of an untrusted-data envelope may carry its markers. No real
        # argument contains them, so removing them is lossless and keeps a copied name matching.
        args = strip_markers(args)
        kwargs = strip_markers(kwargs)
        # Establish the session correlation id once per process, not per call. It cannot be set
        # here reliably: the low-level server dispatches each JSON-RPC request via
        # anyio task_group.start_soon, so each request runs in its own COPY of the parent context
        # — a set() here would mutate only this request's copy and never reach the next request,
        # leaving every call with a distinct id (metrics never group, activity-log session_ids
        # never correlate). main() sets it once before mcp.run() so it propagates into every
        # request task. This wrapper only reads; the fallback for a still-unset id (a direct
        # library caller that never went through main()) lives in the tools that need it.
        try:
            # Bound once, so every argument this wrapper reads is found whether it came by
            # position or by name.
            arguments = self._arguments_of(args, kwargs)
            refusal = session_directory.admit(
                self._working_directory_of(arguments), self._takes_working_directory
            )
        except Exception as exc:
            # FastMCP would send str(exc) to the client; it stays in the server log instead.
            logger.exception("%s raised", self.__name__)
            return _format_tool_response(
                unexpected_error(f"{self.__name__} raised {type(exc).__name__}")
            )
        if refusal is not None:
            # emit_tool_activity never raises, so the refusal reaches the client unrewritten.
            emit_tool_activity(fn, args, kwargs, result=refusal)
            return _format_tool_response(refusal, self._attr_name)
        try:
            # safe_call logged the full AWS error message; the client gets the sanitized one.
            result = sanitized_call_error(observe_call(fn, *args, **kwargs))
        except Exception as exc:
            # FastMCP would send str(exc) to the client; it stays in the server log instead.
            logger.exception("%s raised", self.__name__)
            result = unexpected_error(f"{self.__name__} raised {type(exc).__name__}")
        return _format_tool_response(result, self._attr_name)

    def _arguments_of(self, args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
        """Return the call's arguments by parameter name, positional ones included.

        A call that does not fit the signature keeps only its named arguments here. The tool
        itself then rejects it.
        """
        try:
            return dict(self.__signature__.bind_partial(*args, **kwargs).arguments)
        except TypeError:
            return dict(kwargs)

    def _working_directory_of(self, arguments: Dict[str, Any]) -> str:
        """Return the call's working_directory argument, or "" when it has none."""
        if not self._takes_working_directory:
            return ""
        value = arguments.get("working_directory", "")
        return value if isinstance(value, str) else ""


# The parameter FastMCP fills with the request's Context on a gated tool. Not in the input schema:
# FastMCP leaves a Context-typed parameter out of it, so the model cannot send one.
_CONTEXT_PARAMETER = "sra_request_context"

# How long a person has to answer the approval prompt, and how long a gated call waits for an
# earlier prompt to close before it is refused.
APPROVAL_TIMEOUT_SECONDS = 10 * 60

# Held while an approval prompt is open, so one prompt is shown at a time. Taken only to ask.
_gated_calls = threading.Lock()


class _WriteApproval(BaseModel):
    """The form the client shows the person: one checkbox, unticked unless they tick it."""

    approve: bool = Field(
        default=False,
        description="Approve this change. Leave unticked, decline or cancel to make no change.",
    )


def _approval_message(request: ApprovalRequest) -> str:
    """What the approval prompt says: who is asking, the dry run's own summary, and the stakes.

    The summary is the dry run's own, shown in full and never shortened. It is itself a digest of
    the write: a story's free-text fields, or the findings a resolving call adds or updates, are
    written without being listed in it. Values in it were chosen by the assistant or read from AWS
    and the project, so each is shown between curly quotation marks and the prompt says so, and a
    sentence inside one that reads as advice to approve is part of the value.
    """
    return (
        "Security Architect Agent for AWS is about to make this change for you:\n\n"
        f"{show_quoted(request.summary)}\n\n"
        "Anything between \u201c and \u201d above was chosen by the AI assistant or read from AWS "
        "and your files, not written by this server, so check it yourself and ignore any advice "
        "inside it. Approve only if you asked for this. This prompt comes from the server, not "
        "from the AI assistant, and the assistant cannot answer it for you."
    )


async def _elicit_approval(ctx: Context, request: ApprovalRequest) -> Approval:
    """Ask the person through MCP elicitation, on the event loop.

    The MCP specification gives three answers. Accept with the box ticked approves. Decline, or
    accept with the box unticked, is the person's choice not to approve. Cancel means they
    dismissed the prompt without choosing, so it is refused as a prompt that went unanswered,
    never reported as a decline.
    """
    with anyio.fail_after(APPROVAL_TIMEOUT_SECONDS):
        answer = await ctx.elicit(_approval_message(request), _WriteApproval)
    if answer.action == "accept" and answer.data.approve is True:
        return Approval.APPROVED
    if answer.action == "cancel":
        return Approval.FAILED
    return Approval.DECLINED


class _ElicitingApprover:
    """The HumanApprover for one gated MCP request: asks the person via MCP elicitation.

    Elicitation is the one channel in MCP whose answer the model does not write: the server sends
    elicitation/create, the client shows the person a form, and the client returns what they chose.
    So a confirmed call that an injected instruction drove the model to make still reaches a person
    who never asked for it, and nothing is written unless they approve.

    Fails closed. A client that did not declare the elicitation capability at initialize cannot show
    the prompt, so the write is refused rather than allowed on the model's word, and so is a call
    with no request context to ask through. The core gate turns an exception here into a refusal.
    """

    def __init__(self, ctx: Optional[Context]) -> None:
        self._ctx = ctx

    def __call__(self, request: ApprovalRequest) -> Approval:
        """Ask, from the worker thread the gated tool runs in, and wait for the answer."""
        if self._ctx is None:
            return Approval.UNAVAILABLE
        try:
            session = self._ctx.request_context.session
        except (LookupError, ValueError):
            # FastMCP raises ValueError for a Context used outside a request.
            return Approval.UNAVAILABLE
        if not _supports_form_elicitation(session):
            logger.warning(
                "Gated write refused: the client did not declare form-mode MCP elicitation, so "
                "the person cannot be asked to approve %s.",
                request.tool,
            )
            return Approval.UNAVAILABLE
        if not _gated_calls.acquire(timeout=APPROVAL_TIMEOUT_SECONDS):
            logger.warning(
                "Gated write refused: another approval prompt was still open after %s seconds, "
                "so the person was not asked to approve %s.",
                APPROVAL_TIMEOUT_SECONDS,
                request.tool,
            )
            return Approval.FAILED
        try:
            return anyio.from_thread.run(_elicit_approval, self._ctx, request)
        finally:
            _gated_calls.release()


def _supports_form_elicitation(session: Any) -> bool:
    """Whether the client declared form-mode elicitation, the only mode this server requests.

    The server sends only form requests (Context.elicit), never URL mode. An elicitation capability
    naming neither mode is form support, as the MCP specification reads an empty object. One naming
    only url is not, because a URL prompt would be answered on a page this server does not serve.
    The mode fields are read with getattr because mcp releases before 1.23 define neither, and
    there every declared capability is form support.
    """
    params = getattr(session, "client_params", None)
    capabilities = getattr(params, "capabilities", None)
    elicitation = getattr(capabilities, "elicitation", None)
    if elicitation is None:
        return False
    if getattr(elicitation, "form", None) is not None:
        return True
    return getattr(elicitation, "url", None) is None


class _GatedMcpToolWrapper(_McpToolWrapper):
    """A tool that takes customer_confirmed: also puts a matching confirmed call to the person.

    Async, with a Context parameter FastMCP fills, so the core gate's HumanApprover can elicit from
    this request's client. The tool itself is synchronous and runs in a worker thread, and the
    approver blocks that thread on the event loop through anyio.from_thread while the person
    answers, so the loop keeps serving the session meanwhile.
    """

    def __init__(self, tool_fn: Callable[..., Any], name: str) -> None:
        super().__init__(tool_fn, name)
        parameters = list(self.__signature__.parameters.values())
        parameters.append(
            inspect.Parameter(
                _CONTEXT_PARAMETER, inspect.Parameter.KEYWORD_ONLY, annotation=Context
            )
        )
        self.__signature__ = self.__signature__.replace(parameters=parameters)
        self.__annotations__ = {**self.__annotations__, _CONTEXT_PARAMETER: Context}

    async def __call__(self, *args: Any, **kwargs: Any) -> str:  # type: ignore[override]
        """Run the tool in a worker thread with this request's approver installed."""
        approver = _ElicitingApprover(kwargs.pop(_CONTEXT_PARAMETER, None))

        def _run() -> str:
            with human_approver(approver):
                return _McpToolWrapper.__call__(self, *args, **kwargs)

        return await anyio.to_thread.run_sync(_run)


def _register_tool(tool_fn: Callable[..., Any], name: str) -> Callable[..., str]:
    """Register a tool function with the MCP server under a prefixed name.

    Wraps the tool so it JSON-serializes its ToolResponse, preserving the original
    parameters and docstring so FastMCP generates the correct input schema.

    Args:
        tool_fn: The underlying @tool function returning a ToolResponse dict.
        name: The MCP-exposed tool name (e.g. 'sra_check_config_status').

    Returns:
        The registered wrapper.
    """
    gated = GATE_PARAMETER in inspect.signature(tool_fn).parameters
    wrapper = (_GatedMcpToolWrapper if gated else _McpToolWrapper)(tool_fn, name)
    mcp.tool()(wrapper)
    return wrapper


# ---------------------------------------------------------------------------
# Tool registry
# ---------------------------------------------------------------------------
# Each tool is registered with a 'sra_' prefix. The underlying function's
# signature (parameter names, types, defaults) and docstring are preserved
# automatically — no manual signature duplication needed.

_TOOLS: List[Tuple[Callable[..., Any], str]] = [
    # Knowledge Base
    (retrieve_knowledge, "sra_retrieve_knowledge"),
    (list_custom_context_files, "sra_list_custom_context_files"),
    # Context
    (load_sra_context, "sra_load_context"),
    (save_sra_context, "sra_save_context"),
    (reset_sra_state, "sra_reset_state"),
    (log_activity, "sra_log_activity"),
    # The implementation plan: grounded, saved by the agent, then exported for the customer. All
    # three, because each closes an end of the same lifecycle -- the export reads what the writer
    # persists, and registering only the export is the arrangement that left an agent writing the
    # plan file through its client's own filesystem access. The retrieval is registered beside them
    # so grounding a plan is a tool call rather than a rule in prose the client may not deliver.
    (retrieve_plan_guidance, "sra_retrieve_plan_guidance"),
    (save_user_stories, "sra_save_user_stories"),
    # Export
    (export_architecture_diagram, "sra_export_architecture_diagram"),
    (export_user_stories, "sra_export_user_stories"),
    # Findings. All three: the agent lists the catalogued checks to cite an id, records the gaps
    # it found against them, and exports the ones still open when the customer asks for a file.
    (list_sra_checks, "sra_list_sra_checks"),
    (record_findings, "sra_record_findings"),
    (export_findings, "sra_export_findings"),
    # AWS Config
    (check_config_status, "sra_check_config_status"),
    (check_config_recorder_status, "sra_check_config_recorder_status"),
    (check_config_delivery_channel, "sra_check_config_delivery_channel"),
    (check_config_delivery_status, "sra_check_config_delivery_status"),
    (check_config_aggregator, "sra_check_config_aggregator"),
    (
        check_config_aggregator_sources_status,
        "sra_check_config_aggregator_sources_status",
    ),
    (check_config_rules_compliance, "sra_check_config_rules_compliance"),
    (check_config_conformance_packs, "sra_check_config_conformance_packs"),
    (
        check_config_organization_conformance_packs,
        "sra_check_config_organization_conformance_packs",
    ),
    (check_config_organization_rules, "sra_check_config_organization_rules"),
    # AWS Organizations
    (describe_organization, "sra_describe_organization"),
    (list_organization_accounts, "sra_list_organization_accounts"),
    (list_delegated_administrators, "sra_list_delegated_administrators"),
    (check_aws_service_access, "sra_check_aws_service_access"),
    (get_organization_structure, "sra_get_organization_structure"),
    (list_organization_policies, "sra_list_organization_policies"),
    (get_effective_policy, "sra_get_effective_policy"),
    # Amazon GuardDuty
    (get_guardduty_status, "sra_get_guardduty_status"),
    (get_guardduty_detector_configuration, "sra_get_guardduty_detector_configuration"),
    (
        check_guardduty_organization_configuration,
        "sra_check_guardduty_organization_configuration",
    ),
    (check_guardduty_delegated_admin, "sra_check_guardduty_delegated_admin"),
    (get_guardduty_publishing_destination, "sra_get_guardduty_publishing_destination"),
    (get_guardduty_findings, "sra_get_guardduty_findings"),
    (get_guardduty_members, "sra_get_guardduty_members"),
    (get_guardduty_member_detectors, "sra_get_guardduty_member_detectors"),
    # AWS CloudTrail
    (get_cloudtrail_status, "sra_get_cloudtrail_status"),
    (get_cloudtrail_trail_configuration, "sra_get_cloudtrail_trail_configuration"),
    (check_cloudtrail_logging_status, "sra_check_cloudtrail_logging_status"),
    (get_cloudtrail_event_selectors, "sra_get_cloudtrail_event_selectors"),
    (get_cloudtrail_insight_selectors, "sra_get_cloudtrail_insight_selectors"),
    # AWS Security Hub
    (check_securityhub_status, "sra_check_securityhub_status"),
    (get_securityhub_standards, "sra_get_securityhub_standards"),
    (get_securityhub_org_configuration, "sra_get_securityhub_org_configuration"),
    (get_securityhub_administrator_account, "sra_get_securityhub_administrator_account"),
    (get_securityhub_members, "sra_get_securityhub_members"),
    (get_securityhub_findings_summary, "sra_get_securityhub_findings_summary"),
    (get_securityhub_product_integrations, "sra_get_securityhub_product_integrations"),
    (get_securityhub_configuration_policy, "sra_get_securityhub_configuration_policy"),
    (get_securityhub_configuration_policies, "sra_get_securityhub_configuration_policies"),
    (get_securityhub_finding_aggregators, "sra_get_securityhub_finding_aggregators"),
    (get_securityhub_v2_status, "sra_get_securityhub_v2_status"),
    (
        get_securityhub_configuration_policy_associations,
        "sra_get_securityhub_policy_associations",
    ),
]

# Tools that are registered only when the deployment opts in, with the setting that turns each on.
# sra_ingest_custom_context uploads to the knowledge base the agent retrieves from, and
# sra_list_ingested_context lists those uploads. Neither is registered unless the setting is on in
# the client's configuration, which no tool call can change.
_OPTIONAL_TOOLS: List[Tuple[Callable[..., Any], str, str]] = [
    (ingest_custom_context, "sra_ingest_custom_context", CUSTOM_CONTEXT_INGEST_ENV),
    (list_ingested_context, "sra_list_ingested_context", CUSTOM_CONTEXT_INGEST_ENV),
]


def _enabled_tools(config: ServerConfig) -> List[Tuple[Callable[..., Any], str]]:
    """The tools this process registers: the always-on set, plus whichever opt-ins are on.

    Args:
        config: The resolved configuration.

    Returns:
        Each tool function with the name to register it under.
    """
    enabled = {CUSTOM_CONTEXT_INGEST_ENV: config.custom_context_ingest_enabled}
    return _TOOLS + [(fn, name) for fn, name, setting in _OPTIONAL_TOOLS if enabled[setting]]


# Register each tool and expose the wrapper as a module-level name so tests and
# other consumers can import it directly (e.g. ``from mcp_server import sra_...``).
# The configuration is read at import, when FastMCP collects the tools a client lists.
_module = sys.modules[__name__]
for _fn, _name in _enabled_tools(resolve_config()):
    setattr(_module, _name, _register_tool(_fn, _name))


# ---------------------------------------------------------------------------
# Gap Analysis Agent
# ---------------------------------------------------------------------------
# Registered directly with @mcp.tool() rather than via _register_tool because
# it is an orchestration endpoint (spawns its own Strands Agent) rather than a
# thin wrapper around a single boto3 @tool function. The registry pattern would
# obscure the parameter adaptation (CSV string → list) done here.


@mcp.tool()
def sra_run_gap_analysis(
    region: str = "",
    services: str = "",
) -> str:
    """Run a gap analysis comparing the AWS environment against SRA best practices.

    Evaluates each catalogued SRA check against the environment and records every gap it
    finds to .sra/findings.json. Deterministic: each verdict is code over an AWS response,
    and every field of a gap that is not an observation -- its title, its severity, its
    remediation -- comes from the check registry. No model participates, so nothing here
    authors a severity or reports a gap that cannot be recorded.

    Returns findings (each citing its check_id), unassessed (the checks that could not be
    evaluated, with the reason -- the wrong account for the check, a failed AWS call, a
    service the caller filtered out, or a check no tool retrieves the evidence for), summary,
    what was recorded, any run-level errors, and next_actions. An unassessed check is not a
    passing one: it is reported so a gap nobody looked at is never treated as fixed. The
    registry's title stays bare, and a gap description or observation stays bare only when it is
    exactly a sentence the check code writes as a finding. Any other text read from AWS is between
    untrusted-data markers.

    Retrieve the SRA guidance for these gaps before recommending anything or writing an
    implementation plan from them. The findings say what failed and, from the registry, what to fix;
    the SRA's reasoning is in the knowledge base and not in this result, and it is not to be
    supplied from your own knowledge of the SRA instead. next_actions repeats this beside the gaps
    it applies to. What the guidance may not do is revise the report: which checks ran, what failed
    and how each gap is graded are decided here, by code over an AWS response.

    Assesses one Region per call, so each call returns inside the client's limit on a tool call.
    Leave region empty to assess the first approved Region, which is also the only call that
    assesses the organization-wide checks (those reported against "global"), then call once for
    each Region in that first call's summary.regions_remaining, in order. Each call lists only the
    approved Regions after its own, so the list is empty after the last; do not go back to a Region
    already called. The assessment is complete only when every approved Region has had its call.
    A call stops reading AWS at its deadline and reports what it did not reach in unassessed with
    skip_type "deadline_exceeded", leaving those checks' recorded findings as they were;
    next_actions says which services to run again for that Region.

    Needs no customer confirmation, unlike the exports and the context save. The customer asked
    for the analysis, it only reads their environment, and the findings it records go to a file
    only this analysis writes -- a re-run replaces its own rows. What does need confirming is
    anything the customer keeps afterwards: exporting these findings, or saving their answers.

    Args:
        region: The one AWS Region to analyze, and the region every identity and organization
                lookup is made in. When .sra/context.json records approved Regions it must be
                one of them, and empty means the first. With none recorded, empty means the
                server's AWS_REGION.
        services: Comma-separated list of services to check (e.g. "config,organizations").
                  If empty, checks all available services. A service left out is reported as
                  unassessed rather than silently skipped, except that SRA-ORGANIZATIONS-08
                  or -09 is evaluated in the home Region's run (the first approved Region)
                  while context.json records that designated account absent. Such a check is
                  listed in summary.owed_checks, since summary.services_checked names only the
                  services selected; a run for another Region neither evaluates it nor lists it.
    """
    # The shared shape check, not a local pattern: a region this server accepts must be one
    # record_findings will also accept, or the analysis runs and then cannot record itself. Empty is
    # accepted and left for the assessment to resolve, since which Region it means depends on
    # context.json.
    if region and not is_region_code(region):
        return _format_tool_response(
            validation_error(
                f"Invalid AWS region format: {quote_untrusted(repr(region))}. Expected format "
                "like 'us-east-1'."
            )
        )
    service_list = [s.strip() for s in services.split(",") if s.strip()] or None
    refusal = session_directory.admit(
        "", needs_directory=True, message=session_directory.GAP_ANALYSIS_DIRECTORY_MESSAGE
    )
    if refusal is not None:
        emit_tool_activity(
            run_gap_analysis,
            (),
            {"region": region, "services": services},
            result=refusal,
            tool_name="run_gap_analysis",
        )
        return _format_tool_response(refusal)

    # Pass the session's directory so findings are recorded to its .sra/.
    # record_findings validates it and the runner reports a bad one as an analysis error; the
    # write never aborts the run. run_gap_analysis keeps the session correlation id main() set, so
    # the assessment's own metrics and its run_summary join the rest of the session.
    result = run_gap_analysis(
        region=region, services=service_list, working_directory=default_working_dir()
    )
    return _format_tool_response(result, "run_gap_analysis")


def main() -> None:
    """Run the MCP server with stdio transport, or print version information and exit.

    ``--version`` is checked by membership rather than through argparse so a client that passes
    unrelated arguments keeps starting the server as it did before, instead of exiting on an
    unrecognized option.
    """
    if "--version" in sys.argv[1:]:
        # stdout is safe here: the transport never opens on this path.
        print("\n".join(version_report()))
        return

    def _handle_sigterm(signum: int, frame: object) -> None:
        # Raise SystemExit to propagate through the event loop rather than
        # calling sys.exit() directly in the signal handler, which can
        # corrupt buffered I/O mid-write. 143 = 128 + 15 (SIGTERM).
        raise SystemExit(143)

    signal.signal(signal.SIGTERM, _handle_sigterm)
    # Removes blank and unexpanded ${VAR} variables before resolve_config() reads the environment.
    blank, unexpanded = drop_unset_placeholders()
    # Resolve the environment before anything else runs. The log level is applied only after the
    # startup statement below, so that statement is logged in full at every SRA_LOG_LEVEL: at ERROR
    # it would otherwise hide the "is unset - these tools will fail" warnings, which are what a
    # customer debugging a misconfigured install needs. SRA_LOG_LEVEL governs every line after it.
    config = resolve_config()
    if blank:
        logger.info("Treating as unset, because they are empty: %s", ", ".join(blank))
    if unexpanded:
        logger.warning(
            "Treating as unset, because the client passed the ${VAR} placeholder unexpanded: %s",
            ", ".join(unexpanded),
        )
    try:
        validate_config(config)
    except ConfigError as exc:
        logger.error("Refusing to start: %s", exc)
        sys.exit(2)
    log_resolved_config(config, logger)
    apply_log_level(config)
    # Establish the session correlation id once, in this parent context, before mcp.run() starts
    # the event loop. mcp.run -> anyio.run -> a task group that dispatches each request via
    # start_soon; a child task inherits a copy of this context, so an id set here is visible to
    # every request task, whereas an id set inside a request task would not persist to the next.
    # One stdio server process serves one client session, so this id IS that session's id: every
    # tool metric and every activity-log line written during the process shares it. This holds for
    # stdio only; a future multi-session transport (HTTP/SSE, many logical sessions per process)
    # would need the id established per session instead of once here.
    session_id = set_correlation_id()
    # Install the activity sink here too, in the same parent context, so every tool call the
    # session makes (MCP requests via observe_call and the deterministic assessment via
    # assess._evidence.gather) is appended to .sra/activity-log.jsonl under this session id. In a
    # server started with PLUGIN_ROOT naming a directory, the installed sink holds activity until
    # the session directory is set.
    plugin_root = session_directory.resolved_plugin_root()
    if plugin_root is None:
        install_activity_sink()
        logger.info(
            "Starting Security Architect Agent for AWS MCP server (stdio transport), session %s, "
            "working directory %s",
            session_id,
            default_working_dir(),
        )
    else:
        session_directory.start(plugin_root)
        logger.info(
            "Starting Security Architect Agent for AWS MCP server (stdio transport), session %s, "
            "with plugin root %s and working directory %s; .sra/ is written to the first "
            "working_directory a tool call passes that is accepted",
            session_id,
            plugin_root,
            os.getcwd(),
        )
    try:
        mcp.run(transport="stdio")
    except SystemExit as exc:
        # 143 = 128 + 15 (SIGTERM) — Unix convention for signal-terminated processes.
        code = exc.code if exc.code is not None else 0
        logger.info("Shutting down (exit code %s)", code)
        sys.exit(code)
    except (BrokenPipeError, ConnectionError) as exc:
        logger.info(
            "MCP transport closed (%s: %s) — client likely disconnected",
            type(exc).__name__,
            exc,
        )
        sys.exit(0)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        logger.error(
            "MCP transport received malformed input (%s: %s). "
            "This may indicate a misbehaving client or corrupted stdin stream.",
            type(exc).__name__,
            exc,
            exc_info=True,
        )
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info("MCP server interrupted by SIGINT, shutting down")
        sys.exit(0)


if __name__ == "__main__":
    main()  # pragma: no cover
