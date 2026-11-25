# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The environment this server was started with, resolved and stated once.

Every setting here is already read inside sra-agent-core at the point of use: ``AWS_REGION`` in
helpers/response.py, ``SRA_KNOWLEDGE_BASE_ID`` in tools/retrieve_knowledge.py,
``SRA_CONTENT_BUCKET`` in tools/list_ingested_context.py, and the two ``SRA_KB_GUARDRAIL_*``
variables in helpers/response.py. ``AWS_PROFILE`` is consumed ambiently by boto3, which is why
there is no profile parameter anywhere in the tool surface. Nothing is passed down.

The guardrail rule is not repeated here: a guardrail applies only when both of its variables are
set, which ``resolve_kb_guardrail`` decides, and the tools in sra-agent-core refuse to reach a
knowledge base without one. This server only reports the setting at startup.

What is added is the statement. A server is spawned by a client, with an environment the
customer wrote into an mcp.json and cannot see the effect of; before this module, a missing
``SRA_KNOWLEDGE_BASE_ID`` surfaced as one tool returning a validation error several turns into
a session, and the wrong ``AWS_PROFILE`` surfaced as an assessment of the wrong account that
looked exactly like an assessment of the right one. Both are startup facts, so both are
reported at startup, to stderr, before the transport opens.

Only a malformed value is fatal. A missing one is not: the assessment tools take an explicit
``region`` argument and the knowledge-base tools already return a ``validation`` error, so a
session that never touches the KB is a working session and must not be refused one.
"""

import logging
import os
import re
from dataclasses import dataclass
from typing import Dict, List, MutableMapping, Optional, Tuple

from sra_agent_core.helpers.aws_ids import is_region_code

# The tools that stop working when a given variable is unset, keyed by variable name and carrying
# the ServerConfig field that holds it, and what losing them means where the names alone do not say
# it. Kept as data so the startup warning names them, rather than telling the customer a variable
# is missing and leaving them to work out what they have lost. The field name is here so the
# warning reads the resolved snapshot rather than re-reading os.environ: one source of truth means
# the statement and the warnings below it cannot contradict each other.
_REQUIRED_BY = {
    "SRA_KNOWLEDGE_BASE_ID": (
        "kb_id",
        (
            "sra_retrieve_knowledge",
            "sra_retrieve_plan_guidance",
            "sra_ingest_custom_context",
            # Fails without calling the knowledge base itself: a story must cite guidance that was
            # retrieved, and nothing can be.
            "sra_save_user_stories",
        ),
        "no implementation plan or user stories can be written",
    ),
    "SRA_CONTENT_BUCKET": (
        "content_bucket",
        ("sra_list_ingested_context", "sra_ingest_custom_context"),
        "",
    ),
}


# How much the agent itself logs to stderr, from SRA_LOG_LEVEL. Applied to the agent's own
# loggers only: botocore logs signed request headers, the session token among them, at DEBUG, so
# every other logger stays at INFO or above whatever this is set to. Applied after the startup
# statement (log_resolved_config), which is logged in full at every level.
LOG_LEVEL_ENV = "SRA_LOG_LEVEL"
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
DEFAULT_LOG_LEVEL = "INFO"
AGENT_LOGGERS = ("sra_agent_core", "sra_agent_mcp")


def tools_disabled_without() -> Dict[str, Tuple[str, ...]]:
    """Return the tools that fail while each required variable is unset.

    Returns:
        Each required variable's name, mapped to the tools its absence disables.
    """
    return {name: tools for name, (_field, tools, _consequence) in _REQUIRED_BY.items()}


# Said at startup when a knowledge base is configured without both guardrail variables.
UNGUARDED_KNOWLEDGE_BASE_WARNING = (
    "SRA_KNOWLEDGE_BASE_ID is set without both SRA_KB_GUARDRAIL_ID and SRA_KB_GUARDRAIL_VERSION, "
    "so retrieve_knowledge, retrieve_plan_guidance and ingest_custom_context will refuse every "
    "call until both are set to the knowledge base stack's SraGuardrailId and SraGuardrailVersion."
)

# Said when the knowledge base is configured and its provenance parameter is not.
PROVENANCE_UNSET_WARNING = (
    "SRA_KB_PROVENANCE_PARAMETER is unset - the agent cannot tell an empty or failed corpus load "
    "from a topic the SRA does not cover, so an empty retrieval makes neither claim, and a story "
    "citing a gap the knowledge base returns nothing for is refused at save. Set it to the "
    "knowledge base stack's SraProvenanceParameterName output"
)


# The prefixes of the settings this server and sra-agent-core read; only these are cleaned.
_OWN_PREFIXES = ("AWS_", "SRA_")
# An unexpanded placeholder, such as "${AWS_PROFILE}".
_UNEXPANDED = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")


def drop_unset_placeholders(
    environ: MutableMapping[str, str] = os.environ,
) -> Tuple[List[str], List[str]]:
    """Remove the variables that are blank or hold an unexpanded ``${VAR}`` placeholder.

    Deletes them from *environ*, so this server, sra-agent-core and boto3 all read them as unset.
    Only variables starting with ``AWS_`` or ``SRA_`` are touched.

    Args:
        environ: The environment to clean.

    Returns:
        The names removed for being blank, and the names removed for holding an unexpanded
        placeholder, each sorted.
    """
    blank: List[str] = []
    unexpanded: List[str] = []
    for name, value in list(environ.items()):
        if not name.startswith(_OWN_PREFIXES):
            continue
        if not value.strip():
            blank.append(name)
        elif _UNEXPANDED.fullmatch(value.strip()):
            unexpanded.append(name)
        else:
            continue
        del environ[name]
    return sorted(blank), sorted(unexpanded)


class ConfigError(Exception):
    """A configuration value is present but malformed.

    Raised rather than exited on so main() owns the process's exit code and tests can assert
    the message without trapping SystemExit.
    """


@dataclass(frozen=True)
class ServerConfig:
    """The resolved environment of one server process.

    Frozen because it is read once at startup and describes a process that cannot be
    reconfigured without respawning -- an mcp.json edit takes effect on the next spawn, so a
    mutable snapshot would only ever be able to drift from the truth.

    Attributes:
        aws_profile: AWS_PROFILE, or None. Informational only -- boto3 reads the environment
            itself, so this is here to be reported, not applied.
        aws_region: AWS_REGION, or None. The default region for tool calls that omit one.
        kb_id: SRA_KNOWLEDGE_BASE_ID, or None.
        kb_region: The region the knowledge base is in: SRA_KB_REGION, else AWS_REGION.
        kb_region_explicit: The raw SRA_KB_REGION, or None when kb_region was inherited from
            AWS_REGION. Carried so validation can name the variable the reader actually set,
            without reading the environment a second time.
        content_bucket: SRA_CONTENT_BUCKET, or None.
        provenance_parameter: SRA_KB_PROVENANCE_PARAMETER, or None.
        log_level: The level SRA_LOG_LEVEL names, upper-cased, or INFO when it is unset or names
            no level.
        log_level_rejected: SRA_LOG_LEVEL as given when it named no level, or None.
        guardrail_id: SRA_KB_GUARDRAIL_ID, or None. The Bedrock guardrail applied to knowledge
            base retrieval queries and to each returned passage, together with guardrail_version.
        guardrail_version: SRA_KB_GUARDRAIL_VERSION, or None. The guardrail version to apply.
            Without it, the guardrail is not applied at all.
        custom_context_ingest_enabled: Whether SRA_ENABLE_CUSTOM_CONTEXT_INGEST is on.
        custom_context_ingest_raw: SRA_ENABLE_CUSTOM_CONTEXT_INGEST as given, or None when it is
            unset. Carried so validation can name a value that is neither on nor off without
            reading the environment a second time.
    """

    aws_profile: Optional[str]
    aws_region: Optional[str]
    kb_id: Optional[str]
    kb_region: Optional[str]
    kb_region_explicit: Optional[str]
    content_bucket: Optional[str]
    provenance_parameter: Optional[str] = None
    # The level the agent's loggers run at, one of LOG_LEVELS.
    log_level: str = DEFAULT_LOG_LEVEL
    # What SRA_LOG_LEVEL held when it named no level, which falls back to the default.
    log_level_rejected: Optional[str] = None
    guardrail_id: Optional[str] = None
    guardrail_version: Optional[str] = None
    custom_context_ingest_enabled: bool = False
    custom_context_ingest_raw: Optional[str] = None


# The one setting that turns the knowledge base write tool on. Off by default. It is read from the
# process environment at startup, so only an edit to the client's mcp.json and a restart turn it on.
CUSTOM_CONTEXT_INGEST_ENV = "SRA_ENABLE_CUSTOM_CONTEXT_INGEST"

# The tools that setting registers: the upload, and the listing of what was uploaded, which has
# nothing to list while uploads are off.
CUSTOM_CONTEXT_TOOLS = ("sra_ingest_custom_context", "sra_list_ingested_context")

# Spellings accepted as "on" and as "off". validate_config reports any other value.
_TRUTHY = ("1", "true", "yes", "on")
_FALSY = ("", "0", "false", "no", "off")


def _is_enabled(raw: Optional[str]) -> bool:
    """Whether an opt-in setting is one of the "on" spellings. Any other value reads as off.

    Args:
        raw: The setting's value, or None when it is unset.

    Returns:
        True when it is set to one of the accepted "on" spellings.
    """
    return (raw or "").strip().lower() in _TRUTHY


def unrecognized_opt_in(name: str, raw: Optional[str]) -> Optional[str]:
    """The problem with an opt-in setting's value, or None when it is on, off or unset.

    Args:
        name: The environment variable name, used only to name it in the message.
        raw: The setting's value, or None when it is unset.

    Returns:
        A message naming the variable and its value, or None.
    """
    if raw is None or raw.strip().lower() in _TRUTHY + _FALSY:
        return None
    return (
        f"{name}={raw!r} is neither on nor off, so the server will not start. Use one of "
        f"{', '.join(_TRUTHY)} to enable it, or leave it unset or set one of "
        f"{', '.join(v for v in _FALSY if v)} to leave it off"
    )


def _env(name: str) -> Optional[str]:
    """Read an environment variable, treating blank and whitespace-only as unset.

    ``AWS_PROFILE=`` in an mcp.json is how a client serializes "no value", and an empty string
    that reached boto3 or a KB call would be a harder error to read than a missing one.

    Args:
        name: The environment variable name.

    Returns:
        The stripped value, or None if unset or blank.
    """
    return os.environ.get(name, "").strip() or None


def resolve_config() -> ServerConfig:
    """Read the server's configuration from the environment.

    The kb_region fallback (SRA_KB_REGION, else AWS_REGION) mirrors what
    ``sra_agent_core.helpers.response`` already does, so what is reported at startup is what
    the tools will actually use rather than a second opinion about it.

    Returns:
        The resolved ServerConfig.
    """
    aws_region = _env("AWS_REGION")
    kb_region_explicit = _env("SRA_KB_REGION")
    log_level = _env(LOG_LEVEL_ENV)
    # Case-insensitive, unlike Python's own level names, so it is upper-cased before the check.
    # Any other value falls back to INFO and is reported at startup: a log level is not worth
    # refusing a session over.
    valid = log_level is not None and log_level.upper() in LOG_LEVELS
    # Read once, so the enabled flag and the value validate_config checks cannot disagree.
    ingest_raw = os.environ.get(CUSTOM_CONTEXT_INGEST_ENV)
    return ServerConfig(
        aws_profile=_env("AWS_PROFILE"),
        aws_region=aws_region,
        kb_id=_env("SRA_KNOWLEDGE_BASE_ID"),
        kb_region=kb_region_explicit or aws_region,
        kb_region_explicit=kb_region_explicit,
        content_bucket=_env("SRA_CONTENT_BUCKET"),
        provenance_parameter=_env("SRA_KB_PROVENANCE_PARAMETER"),
        log_level=log_level.upper() if valid and log_level is not None else DEFAULT_LOG_LEVEL,
        log_level_rejected=None if valid else log_level,
        guardrail_id=_env("SRA_KB_GUARDRAIL_ID"),
        guardrail_version=_env("SRA_KB_GUARDRAIL_VERSION"),
        custom_context_ingest_enabled=_is_enabled(ingest_raw),
        custom_context_ingest_raw=ingest_raw,
    )


def apply_log_level(config: ServerConfig) -> None:
    """Set the agent's loggers to the configured level, and nothing else below INFO.

    At the default nothing is changed, so the server logs exactly as it did before the setting
    existed. Above it, every logger is raised, so WARNING and ERROR quiet the libraries too.
    Below it, only the agent's own loggers go to DEBUG: botocore's DEBUG output includes signed
    request headers.

    Called after ``log_resolved_config``, so the startup statement is not filtered by it: at
    ERROR, the warnings naming the tools a missing variable disables would otherwise be dropped.

    Args:
        config: The resolved configuration.
    """
    if config.log_level == DEFAULT_LOG_LEVEL:
        return
    level = logging.getLevelName(config.log_level)
    for name in AGENT_LOGGERS:
        logging.getLogger(name).setLevel(level)
    logging.getLogger().setLevel(max(level, logging.INFO))


def validate_config(config: ServerConfig) -> None:
    """Reject region values that are present but not region codes.

    Uses the same shape check the tools use, so a region this server accepts at startup is one
    ``record_findings`` will also accept -- the failure mode being avoided is a session that
    starts cleanly, assesses, and then cannot record what it found.

    A region set to something like 'us-west' or 'US-WEST-2' is a typo in a config file the
    customer is not watching, and every tool call that defaults to it will fail identically.
    Reporting it once at startup is the only place it reads as one problem.

    An opt-in value that is neither on nor off is rejected too. A knowledge base configured without
    both guardrail variables is not: sra-agent-core refuses each call that would reach it.

    Args:
        config: The resolved configuration.

    Raises:
        ConfigError: If AWS_REGION or SRA_KB_REGION is set but malformed, or the opt-in value is
            neither on nor off.
    """
    problems: List[str] = []
    # kb_region_explicit rather than kb_region, which falls back to AWS_REGION. Naming
    # SRA_KB_REGION for a value it inherited would point the reader at a variable they never set,
    # and nothing is lost: when the fallback is in play the only setting to fix is AWS_REGION,
    # which is already named. Read from the snapshot, not os.environ, so this stays a function of
    # its argument -- a caller's ServerConfig is validated as given.
    for name, value in (
        ("AWS_REGION", config.aws_region),
        ("SRA_KB_REGION", config.kb_region_explicit),
    ):
        # `is not None` rather than a truth test: _env already collapsed blank to None, and an
        # unset region is legal here -- only a set-and-malformed one is not.
        if value is not None and not is_region_code(value):
            problems.append(
                f"{name}={value!r} is not an AWS region code (expected e.g. 'us-east-1')"
            )
    # From the snapshot too, for the same reason.
    opt_in_problem = unrecognized_opt_in(
        CUSTOM_CONTEXT_INGEST_ENV, config.custom_context_ingest_raw
    )
    if opt_in_problem is not None:
        problems.append(opt_in_problem)
    if problems:
        raise ConfigError("; ".join(problems))


def log_resolved_config(config: ServerConfig, logger: logging.Logger) -> None:
    """State the resolved configuration on stderr, naming what each gap costs.

    Logged, not printed: stdout is the JSON-RPC transport and any byte written to it corrupts
    the protocol. The logger passed in is the server's, already configured to stderr.

    Args:
        config: The resolved configuration.
        logger: The logger to write to.
    """
    logger.info(
        "Configuration: AWS_PROFILE=%s AWS_REGION=%s SRA_KNOWLEDGE_BASE_ID=%s "
        "SRA_KB_REGION=%s SRA_KB_PROVENANCE_PARAMETER=%s SRA_KB_GUARDRAIL_ID=%s "
        "SRA_KB_GUARDRAIL_VERSION=%s SRA_CONTENT_BUCKET=%s SRA_LOG_LEVEL=%s",
        config.aws_profile or "(unset, boto3 default chain)",
        config.aws_region or "(unset)",
        config.kb_id or "(unset)",
        config.kb_region or "(unset)",
        config.provenance_parameter or "(unset)",
        config.guardrail_id or "(unset)",
        config.guardrail_version or "(unset)",
        config.content_bucket or "(unset)",
        config.log_level,
    )
    if config.log_level_rejected is not None:
        logger.warning(
            "%s=%r is not one of %s; logging at %s",
            LOG_LEVEL_ENV,
            config.log_level_rejected,
            ", ".join(LOG_LEVELS),
            DEFAULT_LOG_LEVEL,
        )
    for name, (field, tools, consequence) in _REQUIRED_BY.items():
        # Only the tools this process registers: warning that an unregistered tool will fail names
        # a tool the client does not list.
        if not config.custom_context_ingest_enabled:
            tools = tuple(tool for tool in tools if tool not in CUSTOM_CONTEXT_TOOLS)
        # From the snapshot, not the environment: reading os.environ again here would let this
        # function report a value on the line above and warn that it is unset on the line below.
        if tools and getattr(config, field) is None:
            logger.warning(
                "%s is unset - these tools will fail: %s%s",
                name,
                ", ".join(tools),
                f", so {consequence}" if consequence else "",
            )
    if config.kb_id is not None and config.provenance_parameter is None:
        logger.warning(PROVENANCE_UNSET_WARNING)
    if config.kb_id is not None and not (config.guardrail_id and config.guardrail_version):
        # A warning, not a refusal: the refusal is in sra-agent-core, which will not reach the
        # knowledge base without a guardrail, so this says so once at startup.
        logger.warning(UNGUARDED_KNOWLEDGE_BASE_WARNING)
    if not config.custom_context_ingest_enabled:
        logger.info(
            "%s is not on, so %s are not registered and nothing this session does can write to "
            "the knowledge base. Set it to 1 to turn them on.",
            CUSTOM_CONTEXT_INGEST_ENV,
            " and ".join(CUSTOM_CONTEXT_TOOLS),
        )
