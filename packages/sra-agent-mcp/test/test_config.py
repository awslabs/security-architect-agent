# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the resolved server configuration.

The unit under test is small; what these assert is the two decisions in it that are easy to
get backwards. A *malformed* region must stop the process, because every tool call that
defaults to it fails the same way and a started server cannot report why. A *missing* value
must not, because an assessment-only session never touches the knowledge base and refusing it
one would be a regression against how the tools already behave.
"""

import logging
import os
from unittest.mock import patch

import pytest
from conftest import flat

from sra_agent_mcp.config import (
    _REQUIRED_BY,
    AGENT_LOGGERS,
    CUSTOM_CONTEXT_TOOLS,
    PROVENANCE_UNSET_WARNING,
    UNGUARDED_KNOWLEDGE_BASE_WARNING,
    ConfigError,
    ServerConfig,
    apply_log_level,
    drop_unset_placeholders,
    log_resolved_config,
    resolve_config,
    validate_config,
)

# The variables this module owns. Cleared per test so a developer's real shell (which very
# plausibly has AWS_REGION and AWS_PROFILE exported) cannot make a test pass or fail by accident.
_VARS = (
    "AWS_PROFILE",
    "AWS_REGION",
    "SRA_KNOWLEDGE_BASE_ID",
    "SRA_KB_REGION",
    "SRA_CONTENT_BUCKET",
    "SRA_LOG_LEVEL",
    "SRA_KB_PROVENANCE_PARAMETER",
    "SRA_KB_GUARDRAIL_ID",
    "SRA_KB_GUARDRAIL_VERSION",
)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Remove every variable this module reads, so each test states its own environment."""
    for name in _VARS:
        monkeypatch.delenv(name, raising=False)


class TestResolveConfig:
    """Tests for reading the environment."""

    def test_all_unset_resolves_to_all_none(self):
        """An empty environment is legal and yields no values, not empty strings."""
        assert resolve_config() == ServerConfig(
            aws_profile=None,
            aws_region=None,
            kb_id=None,
            kb_region=None,
            kb_region_explicit=None,
            content_bucket=None,
        )

    def test_every_variable_is_read(self, monkeypatch):
        """Each variable lands in its own field — catches a copy-paste swap between them."""
        monkeypatch.setenv("AWS_PROFILE", "mgmt")
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_KB_REGION", "us-west-2")
        monkeypatch.setenv("SRA_CONTENT_BUCKET", "sra-content")

        assert resolve_config() == ServerConfig(
            aws_profile="mgmt",
            aws_region="us-east-1",
            kb_id="FAKEKBID01",
            kb_region="us-west-2",
            kb_region_explicit="us-west-2",
            content_bucket="sra-content",
        )

    def test_kb_region_falls_back_to_aws_region(self, monkeypatch):
        """Mirrors the fallback in sra_agent_core.helpers.response.

        The point of the fallback living here too is that what startup reports is what the
        tools will use; reporting kb_region as unset while the tools resolve it to us-west-2
        would make the log actively misleading.
        """
        monkeypatch.setenv("AWS_REGION", "us-west-2")

        assert resolve_config().kb_region == "us-west-2"

    def test_explicit_kb_region_wins_over_aws_region(self, monkeypatch):
        """A KB in a different region than the assessment is the reason the variable exists."""
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("SRA_KB_REGION", "us-west-2")

        assert resolve_config().kb_region == "us-west-2"

    @pytest.mark.parametrize("blank", ["", "   ", "\t"])
    def test_blank_is_treated_as_unset(self, monkeypatch, blank):
        """`"AWS_PROFILE": ""` is how a client serializes 'no value' into an mcp.json.

        An empty string that reached boto3 would fail as a profile lookup for the profile named
        '', which is a materially harder error to read than an unset profile.
        """
        monkeypatch.setenv("AWS_PROFILE", blank)
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", blank)

        config = resolve_config()

        assert config.aws_profile is None
        assert config.kb_id is None

    def test_surrounding_whitespace_is_stripped(self, monkeypatch):
        """A trailing space in a hand-edited JSON string must not become part of the id."""
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "  FAKEKBID01  ")

        assert resolve_config().kb_id == "FAKEKBID01"


class TestValidateConfig:
    """Tests for what stops the process and what does not."""

    def test_nothing_set_is_valid(self):
        """The floor: an empty environment must start. Assessment tools take a region argument."""
        validate_config(resolve_config())

    def test_valid_regions_pass(self, monkeypatch):
        """Region codes with the ordinary shape are accepted."""
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("SRA_KB_REGION", "ap-southeast-2")

        validate_config(resolve_config())

    @pytest.mark.parametrize("bad", ["us-west", "US-WEST-2", "usw2", "us_west_2", "us-west-2a"])
    def test_malformed_aws_region_is_rejected(self, monkeypatch, bad):
        """Each of these is a plausible typo in a config file nobody is watching."""
        monkeypatch.setenv("AWS_REGION", bad)

        with pytest.raises(ConfigError) as exc:
            validate_config(resolve_config())

        assert "AWS_REGION" in str(exc.value)

    def test_malformed_kb_region_is_rejected(self, monkeypatch):
        """SRA_KB_REGION is checked too, and named as itself rather than as AWS_REGION."""
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("SRA_KB_REGION", "not-a-region")

        with pytest.raises(ConfigError) as exc:
            validate_config(resolve_config())

        message = str(exc.value)
        assert "SRA_KB_REGION" in message
        assert "AWS_REGION=" not in message

    def test_both_malformed_regions_are_reported_together(self, monkeypatch):
        """Both problems in one message: fixing one and restarting to find the other is worse.

        This is why validate_config accumulates instead of raising on the first failure.
        """
        monkeypatch.setenv("AWS_REGION", "nope")
        monkeypatch.setenv("SRA_KB_REGION", "also-nope")

        with pytest.raises(ConfigError) as exc:
            validate_config(resolve_config())

        message = str(exc.value)
        assert "AWS_REGION" in message
        assert "SRA_KB_REGION" in message

    def test_a_bad_aws_region_names_only_aws_region_when_kb_region_is_unset(self, monkeypatch):
        """An inherited value must not be reported against the variable that did not set it.

        config.kb_region falls back to AWS_REGION, so validating that resolved field once blamed
        SRA_KB_REGION for a value the reader never assigned to it, sending them to look for a
        variable absent from their mcp.json. Nothing is lost by dropping it: when the fallback is
        in play, AWS_REGION is the only setting to fix, and it is still named. validate_config
        now reads kb_region_explicit, which is None exactly when the fallback applied.
        """
        monkeypatch.setenv("AWS_REGION", "bad")

        with pytest.raises(ConfigError) as exc:
            validate_config(resolve_config())

        message = str(exc.value)
        assert "AWS_REGION='bad'" in message
        assert "SRA_KB_REGION" not in message

    def test_the_config_passed_in_is_what_gets_validated(self):
        """The verdict must come from the argument, not from the live environment.

        The autouse fixture leaves every variable unset, so a validate_config that read
        os.environ for SRA_KB_REGION would pass this malformed config as clean -- and the one
        caller that does not come from resolve_config() is a test or a library embedder, which
        is exactly who a silent pass would mislead.
        """
        config = ServerConfig(
            aws_profile=None,
            aws_region="us-east-1",
            kb_id=None,
            kb_region="not-a-region",
            kb_region_explicit="not-a-region",
            content_bucket=None,
        )

        with pytest.raises(ConfigError) as exc:
            validate_config(config)

        assert "SRA_KB_REGION='not-a-region'" in str(exc.value)

    @pytest.mark.parametrize(
        ("given", "environment", "refused"),
        [("ture", "1", True), ("1", "ture", False), (None, "ture", False)],
        ids=["bad-given-good-env", "good-given-bad-env", "unset-given-bad-env"],
    )
    def test_the_opt_in_is_validated_from_the_config_passed_in(
        self, monkeypatch, given, environment, refused
    ):
        """The opt-in verdict follows the argument whatever the environment holds."""
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", environment)
        config = ServerConfig(
            aws_profile=None,
            aws_region=None,
            kb_id=None,
            kb_region=None,
            kb_region_explicit=None,
            content_bucket=None,
            custom_context_ingest_raw=given,
        )

        if refused:
            with pytest.raises(ConfigError) as exc:
                validate_config(config)
            assert f"SRA_ENABLE_CUSTOM_CONTEXT_INGEST={given!r}" in str(exc.value)
        else:
            validate_config(config)

    def test_resolve_config_carries_the_raw_opt_in(self, monkeypatch):
        """The value validate_config checks is the one the environment held at resolve time."""
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", " TRUE ")

        config = resolve_config()

        assert config.custom_context_ingest_raw == " TRUE "
        assert config.custom_context_ingest_enabled is True


class TestLogResolvedConfig:
    """Tests for the startup statement."""

    def test_every_value_is_reported(self, monkeypatch, caplog):
        """The configured values appear in the log, so a wrong-account session is visible."""
        monkeypatch.setenv("AWS_PROFILE", "mgmt")
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_CONTENT_BUCKET", "sra-content")
        logger = logging.getLogger("test_log_resolved_config")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        text = caplog.text
        for expected in ("mgmt", "us-east-1", "FAKEKBID01", "sra-content"):
            assert expected in text

    def test_unset_variables_warn_and_name_the_tools_that_will_fail(self, caplog, monkeypatch):
        """A missing KB id is not fatal, so the warning has to carry the consequence itself."""
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", "1")
        logger = logging.getLogger("test_log_resolved_config_warn")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
        text = " ".join(r.getMessage() for r in warnings)
        assert "SRA_KNOWLEDGE_BASE_ID" in text
        assert "sra_retrieve_knowledge" in text
        # Saving stories fails too, though it never calls the knowledge base, and with it planning.
        assert "sra_save_user_stories" in text
        assert "no implementation plan or user stories can be written" in text
        assert "SRA_CONTENT_BUCKET" in text
        assert "sra_list_ingested_context" in text

    def test_tools_that_are_not_registered_are_not_named(self, caplog, monkeypatch):
        """With uploads off, the upload tools are not listed, so a warning must not name them."""
        monkeypatch.delenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", raising=False)
        logger = logging.getLogger("test_log_resolved_config_unregistered")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        warnings = " ".join(r.getMessage() for r in caplog.records if r.levelno == logging.WARNING)
        assert "SRA_KNOWLEDGE_BASE_ID" in warnings
        for name in CUSTOM_CONTEXT_TOOLS:
            assert name not in warnings
        # SRA_CONTENT_BUCKET disables only the upload tools, so with them off it is not named.
        assert "SRA_CONTENT_BUCKET" not in warnings

    @pytest.mark.parametrize("value", [None, "", "0", "off"], ids=["unset", "empty", "0", "off"])
    def test_uploads_left_off_are_reported_as_off_whatever_the_value(
        self, caplog, monkeypatch, value
    ):
        if value is None:
            monkeypatch.delenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", raising=False)
        else:
            monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", value)
        logger = logging.getLogger("test_log_resolved_config_uploads_off")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        expected = (
            "SRA_ENABLE_CUSTOM_CONTEXT_INGEST is not on, so sra_ingest_custom_context and "
            "sra_list_ingested_context are not registered and nothing this session does can write "
            "to the knowledge base. Set it to 1 to turn them on."
        )
        assert expected in [r.getMessage() for r in caplog.records]
        assert "SRA_ENABLE_CUSTOM_CONTEXT_INGEST is not set" not in caplog.text

    @pytest.mark.parametrize(
        ("provenance", "warned"),
        [(None, True), ("/sra/my-knowledge-base/corpus-provenance", False)],
        ids=["unset", "set"],
    )
    def test_a_knowledge_base_without_its_provenance_parameter_is_warned_about(
        self, monkeypatch, caplog, provenance, warned
    ):
        """Without it an empty retrieval cannot be told apart from a topic the SRA does not
        cover."""
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        if provenance:
            monkeypatch.setenv("SRA_KB_PROVENANCE_PARAMETER", provenance)
        logger = logging.getLogger("test_log_resolved_config_provenance")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert f"SRA_KB_PROVENANCE_PARAMETER={provenance or '(unset)'}" in caplog.text
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert (PROVENANCE_UNSET_WARNING in warnings) is warned

    def test_no_provenance_warning_without_a_knowledge_base(self, monkeypatch, caplog):
        # The knowledge base warning already says planning is unavailable.
        monkeypatch.delenv("SRA_KNOWLEDGE_BASE_ID", raising=False)
        logger = logging.getLogger("test_log_resolved_config_no_kb")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert PROVENANCE_UNSET_WARNING not in caplog.text

    @pytest.mark.parametrize(
        ("guardrail_id", "guardrail_version"),
        [(None, None), (None, "1"), ("gr-fake01", None), ("  ", "1")],
        ids=["both-unset", "id-unset", "version-unset", "id-blank"],
    )
    def test_a_knowledge_base_without_its_guardrail_starts_and_warns(
        self, monkeypatch, caplog, guardrail_id, guardrail_version
    ):
        """The refusal is in sra-agent-core, which will not reach the knowledge base, so startup
        says so once and does not stop."""
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv(
            "SRA_KB_PROVENANCE_PARAMETER", "/sra/my-knowledge-base/corpus-provenance"
        )
        for name, value in (
            ("SRA_KB_GUARDRAIL_ID", guardrail_id),
            ("SRA_KB_GUARDRAIL_VERSION", guardrail_version),
        ):
            if value:
                monkeypatch.setenv(name, value)
        logger = logging.getLogger("test_unguarded_knowledge_base")

        validate_config(resolve_config())
        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert UNGUARDED_KNOWLEDGE_BASE_WARNING in caplog.text
        assert "SraGuardrailId" in UNGUARDED_KNOWLEDGE_BASE_WARNING

    def test_a_knowledge_base_with_its_guardrail_does_not_warn(self, monkeypatch, caplog):
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_KB_GUARDRAIL_ID", "gr-fake01")
        monkeypatch.setenv("SRA_KB_GUARDRAIL_VERSION", "1")
        logger = logging.getLogger("test_guarded_knowledge_base")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert UNGUARDED_KNOWLEDGE_BASE_WARNING not in caplog.text

    def test_no_knowledge_base_does_not_warn_about_its_guardrail(self, monkeypatch, caplog):
        for name in ("SRA_KNOWLEDGE_BASE_ID", "SRA_KB_GUARDRAIL_ID", "SRA_KB_GUARDRAIL_VERSION"):
            monkeypatch.delenv(name, raising=False)
        logger = logging.getLogger("test_no_knowledge_base")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert UNGUARDED_KNOWLEDGE_BASE_WARNING not in caplog.text

    @pytest.mark.parametrize("value", ["ture", "maybe", "enabled"])
    def test_an_opt_in_that_is_neither_on_nor_off_refuses_to_start(self, monkeypatch, value):
        """A typo would otherwise read as off and leave the upload missing with nothing said."""
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", value)

        with pytest.raises(ConfigError) as raised:
            validate_config(resolve_config())

        message = str(raised.value)
        assert "SRA_ENABLE_CUSTOM_CONTEXT_INGEST" in message
        assert value in message
        assert "neither on nor off" in message

    @pytest.mark.parametrize("value", ["", "0", "off", "1", " TRUE "])
    def test_an_opt_in_that_is_on_or_off_starts(self, monkeypatch, value):
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", value)

        validate_config(resolve_config())

    def test_the_readme_says_what_the_server_does_with_each_spelling(self, monkeypatch):
        """Off for the off spellings, a refusal to start for anything else, as the README says."""
        from pathlib import Path

        from sra_agent_mcp.config import _FALSY

        readme = flat((Path(__file__).parents[1] / "README.md").read_text(encoding="utf-8"))
        assert (
            "Unset, empty, 0, false, no or off leaves them off. Any other value, enabled for "
            "example, makes the server refuse to start and say why."
        ) in readme
        assert set(_FALSY) == {"", "0", "false", "no", "off"}
        monkeypatch.setenv("SRA_ENABLE_CUSTOM_CONTEXT_INGEST", "enabled")
        with pytest.raises(ConfigError):
            validate_config(resolve_config())

    def test_a_knowledge_base_with_its_guardrail_starts(self, monkeypatch):
        """The companion case, so the refusal above cannot pass by refusing every knowledge base."""
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_KB_GUARDRAIL_ID", "gr-fake01")
        monkeypatch.setenv("SRA_KB_GUARDRAIL_VERSION", "1")

        validate_config(resolve_config())

    def test_no_knowledge_base_needs_no_guardrail(self, monkeypatch):
        """Nothing retrieves, so there is nothing for the guardrail to filter. The knowledge base
        warning already says retrieval is unavailable."""
        for name in ("SRA_KNOWLEDGE_BASE_ID", "SRA_KB_GUARDRAIL_ID", "SRA_KB_GUARDRAIL_VERSION"):
            monkeypatch.delenv(name, raising=False)

        validate_config(resolve_config())

    def test_the_warnings_read_the_snapshot_not_the_environment(self, caplog):
        """A configured value must never be reported and then warned about in the same call.

        The environment is left empty and the config is built by hand, which is the one case that
        separates the two sources: re-reading os.environ here would log the kb id on the statement
        line and then claim it is unset on the next, leaving no way to tell which is true. main()
        resolves once and passes the snapshot down, so the snapshot is the only source that can be
        right.
        """
        logger = logging.getLogger("test_log_resolved_config_snapshot")
        config = ServerConfig(
            aws_profile=None,
            aws_region="us-west-2",
            kb_id="FAKEKBID01",
            kb_region="us-west-2",
            kb_region_explicit=None,
            content_bucket="sra-content",
            provenance_parameter="/sra/my-knowledge-base/corpus-provenance",
            guardrail_id="gr-fake01",
            guardrail_version="1",
        )

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(config, logger)

        assert "FAKEKBID01" in caplog.text
        assert [r for r in caplog.records if r.levelno == logging.WARNING] == []

    def test_a_missing_snapshot_value_warns_even_when_the_environment_has_one(
        self, monkeypatch, caplog
    ):
        """The mirror case: the snapshot is authoritative when the environment disagrees."""
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_CONTENT_BUCKET", "sra-content")
        logger = logging.getLogger("test_log_resolved_config_stale")
        config = ServerConfig(
            aws_profile=None,
            aws_region=None,
            kb_id=None,
            kb_region=None,
            kb_region_explicit=None,
            content_bucket=None,
            custom_context_ingest_enabled=True,
        )

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(config, logger)

        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert any("SRA_KNOWLEDGE_BASE_ID" in message for message in warnings), warnings
        assert any("SRA_CONTENT_BUCKET" in message for message in warnings), warnings

    def test_a_fully_configured_server_warns_about_nothing(self, monkeypatch, caplog):
        """The warnings must be actionable, so a correct environment must emit none of them."""
        monkeypatch.setenv("AWS_REGION", "us-west-2")
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "FAKEKBID01")
        monkeypatch.setenv("SRA_CONTENT_BUCKET", "sra-content")
        monkeypatch.setenv(
            "SRA_KB_PROVENANCE_PARAMETER", "/sra/my-knowledge-base/corpus-provenance"
        )
        monkeypatch.setenv("SRA_KB_GUARDRAIL_ID", "gr-fake01")
        monkeypatch.setenv("SRA_KB_GUARDRAIL_VERSION", "1")
        logger = logging.getLogger("test_log_resolved_config_clean")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert [r for r in caplog.records if r.levelno == logging.WARNING] == []

    def test_nothing_is_written_to_stdout(self, capsys, caplog):
        """stdout is the JSON-RPC transport: one stray byte corrupts the protocol.

        caplog captures the log records, so what capsys sees is only what escaped the logger.
        """
        logger = logging.getLogger("test_log_resolved_config_stdout")

        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)

        assert capsys.readouterr().out == ""


class TestConfigIsHonouredByMain:
    """The wiring: resolve/validate/log must actually run, and in the right order."""

    def test_malformed_region_exits_2_without_starting_the_transport(self, monkeypatch):
        """Exit 2 distinguishes a config error from the transport exits (0/1/143) in main().

        mcp.run is asserted un-called: a server that opened the transport has told the client
        it is ready, and can no longer report the reason it is not.
        """
        monkeypatch.setenv("AWS_REGION", "not-a-region")

        with patch("sra_agent_mcp.server.mcp") as mock_mcp:
            from sra_agent_mcp.server import main

            with pytest.raises(SystemExit) as exc:
                main()

        assert exc.value.code == 2
        mock_mcp.run.assert_not_called()

    def test_valid_config_is_logged_and_the_transport_starts(self, monkeypatch, caplog):
        """The happy path: a good region is reported and mcp.run() is reached."""
        monkeypatch.setenv("AWS_REGION", "us-west-2")

        with patch("sra_agent_mcp.server.install_activity_sink"):
            with patch("sra_agent_mcp.server.mcp") as mock_mcp:
                from sra_agent_mcp.server import main

                with caplog.at_level(logging.INFO):
                    main()

        mock_mcp.run.assert_called_once_with(transport="stdio")
        assert "us-west-2" in caplog.text
        assert f"working directory {os.getcwd()}" in caplog.text


class TestUnsetPlaceholdersAreDropped:
    """Blank and unexpanded ``${VAR}`` values are removed from the environment."""

    def test_blank_and_unexpanded_values_are_removed(self):
        environ = {
            "AWS_PROFILE": "",
            "AWS_REGION": "${AWS_REGION}",
            "SRA_KB_REGION": "  ",
            "SRA_KNOWLEDGE_BASE_ID": "${SRA_KNOWLEDGE_BASE_ID}",
            "SRA_CONTENT_BUCKET": "my-bucket",
        }
        blank, unexpanded = drop_unset_placeholders(environ)
        assert blank == ["AWS_PROFILE", "SRA_KB_REGION"]
        assert unexpanded == ["AWS_REGION", "SRA_KNOWLEDGE_BASE_ID"]
        assert environ == {"SRA_CONTENT_BUCKET": "my-bucket"}

    def test_a_placeholder_naming_another_variable_is_removed_too(self):
        environ = {"AWS_PROFILE": "${MY_PROFILE}"}
        assert drop_unset_placeholders(environ) == ([], ["AWS_PROFILE"])
        assert environ == {}

    @pytest.mark.parametrize(
        "value", ["prod", "us-east-1", "kb-${1}", "${A}${B}", "$AWS_PROFILE", "${not a name}"]
    )
    def test_a_real_value_is_kept(self, value):
        environ = {"AWS_PROFILE": value}
        assert drop_unset_placeholders(environ) == ([], [])
        assert environ == {"AWS_PROFILE": value}

    def test_variables_the_server_does_not_read_are_left_alone(self):
        environ = {"HOME": "", "OTHER": "${OTHER}"}
        assert drop_unset_placeholders(environ) == ([], [])
        assert environ == {"HOME": "", "OTHER": "${OTHER}"}

    def test_main_starts_with_unexpanded_placeholders_and_a_blank_profile(
        self, monkeypatch, caplog
    ):
        """main() starts with ``AWS_REGION="${AWS_REGION}"`` and ``AWS_PROFILE=""`` set."""
        import boto3

        monkeypatch.setenv("AWS_PROFILE", "")
        monkeypatch.setenv("AWS_REGION", "${AWS_REGION}")
        monkeypatch.setenv("SRA_KB_REGION", "${SRA_KB_REGION}")
        monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "${SRA_KNOWLEDGE_BASE_ID}")

        with patch("sra_agent_mcp.server.install_activity_sink"):
            with patch("sra_agent_mcp.server.mcp") as mock_mcp:
                from sra_agent_mcp.server import main

                with caplog.at_level(logging.INFO):
                    main()

        mock_mcp.run.assert_called_once_with(transport="stdio")
        for name in ("AWS_PROFILE", "AWS_REGION", "SRA_KB_REGION", "SRA_KNOWLEDGE_BASE_ID"):
            assert name not in os.environ
        assert "unexpanded: AWS_REGION, SRA_KB_REGION, SRA_KNOWLEDGE_BASE_ID" in caplog.text
        assert "because they are empty: AWS_PROFILE" in caplog.text
        # Raises ProfileNotFound if AWS_PROFILE="" is still set.
        boto3.session.Session()


class TestRequiredByRegistrationInvariant:
    """Every tool name cited in _REQUIRED_BY must be registered with the MCP server.

    _REQUIRED_BY drives the startup warnings ('SRA_KNOWLEDGE_BASE_ID is unset — these tools
    will fail: ...'). If a name there drifts from the registry it names a tool the server
    cannot actually call, so the warning becomes wrong and the user is misdirected.
    """

    def test_every_required_by_tool_name_is_registered(self):
        """Rename a registered tool without updating _REQUIRED_BY → this test fails.

        Anchored on the live registry rather than the _TOOLS source list: the registry is
        what the client sees, and it also holds the tools registered directly with
        @mcp.tool() that _TOOLS does not.
        """
        from _mcp_registry import registered_tools

        from sra_agent_mcp.server import mcp

        assert _REQUIRED_BY, "_REQUIRED_BY is empty — test would pass vacuously"
        # The opt-in tools are known to the server even while they are not registered, and
        # log_resolved_config leaves them out of its warning when they are not.
        registered = set(registered_tools(mcp)) | set(CUSTOM_CONTEXT_TOOLS)
        unregistered = [
            name
            for _field, tool_names, _consequence in _REQUIRED_BY.values()
            for name in tool_names
            if name not in registered
        ]
        assert (
            not unregistered
        ), f"tool names in _REQUIRED_BY not registered with the MCP server: {unregistered}"


@pytest.mark.parametrize(
    "value, expected", [("/sra/Kb/corpus-provenance", "/sra/Kb/corpus-provenance"), (None, None)]
)
def test_the_provenance_parameter_is_read_from_the_environment(monkeypatch, value, expected):
    """The startup statement and its warning read this field, so it must carry the variable."""
    if value is not None:
        monkeypatch.setenv("SRA_KB_PROVENANCE_PARAMETER", value)

    assert resolve_config().provenance_parameter == expected


@pytest.fixture
def _restore_log_levels():
    """Put back every logger level a test changes, so no test's level leaks into the next."""
    names = ("", *AGENT_LOGGERS, "botocore")
    saved = {name: logging.getLogger(name).level for name in names}
    yield
    for name, level in saved.items():
        logging.getLogger(name).setLevel(level)


class TestLogLevel:
    """SRA_LOG_LEVEL sets how much the agent logs to stderr."""

    def test_unset_is_info(self):
        config = resolve_config()
        assert (config.log_level, config.log_level_rejected) == ("INFO", None)

    @pytest.mark.parametrize("value", ["debug", "DEBUG", " Warning ", "error"])
    def test_a_level_name_is_read_in_any_case(self, monkeypatch, value):
        monkeypatch.setenv("SRA_LOG_LEVEL", value)
        assert resolve_config().log_level == value.strip().upper()

    @pytest.mark.parametrize("value", ["verbose", "10", "CRITICAL", "TRACE"])
    def test_anything_else_falls_back_to_info_and_is_reported(self, monkeypatch, caplog, value):
        monkeypatch.setenv("SRA_LOG_LEVEL", value)
        config = resolve_config()
        assert (config.log_level, config.log_level_rejected) == ("INFO", value)
        logger = logging.getLogger("test_log_level_rejected")
        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(config, logger)
        assert f"SRA_LOG_LEVEL={value!r} is not one of DEBUG, INFO, WARNING, ERROR" in caplog.text

    def test_the_level_is_in_the_startup_statement(self, monkeypatch, caplog):
        monkeypatch.setenv("SRA_LOG_LEVEL", "warning")
        logger = logging.getLogger("test_log_level_reported")
        with caplog.at_level(logging.INFO, logger=logger.name):
            log_resolved_config(resolve_config(), logger)
        assert "SRA_LOG_LEVEL=WARNING" in caplog.text

    @pytest.mark.usefixtures("_restore_log_levels")
    def test_debug_reaches_the_agents_loggers_and_no_others(self, monkeypatch):
        # botocore logs signed request headers at DEBUG, the session token among them, so the
        # libraries stay at INFO whatever the agent's own loggers are set to.
        monkeypatch.setenv("SRA_LOG_LEVEL", "DEBUG")
        logging.getLogger().setLevel(logging.INFO)
        apply_log_level(resolve_config())
        for name in AGENT_LOGGERS:
            assert logging.getLogger(name).isEnabledFor(logging.DEBUG), name
        assert not logging.getLogger("botocore").isEnabledFor(logging.DEBUG)
        assert logging.getLogger().level == logging.INFO

    @pytest.mark.usefixtures("_restore_log_levels")
    def test_warning_quiets_the_libraries_too(self, monkeypatch):
        monkeypatch.setenv("SRA_LOG_LEVEL", "WARNING")
        apply_log_level(resolve_config())
        for name in (*AGENT_LOGGERS, "botocore"):
            assert not logging.getLogger(name).isEnabledFor(logging.INFO), name

    @pytest.mark.usefixtures("_restore_log_levels")
    def test_the_default_changes_nothing(self):
        before = {name: logging.getLogger(name).level for name in ("", *AGENT_LOGGERS)}
        apply_log_level(resolve_config())
        assert {name: logging.getLogger(name).level for name in ("", *AGENT_LOGGERS)} == before


@pytest.mark.parametrize("raw, resolved", [(" gr-fake01 ", "gr-fake01"), ("", None), ("  ", None)])
@pytest.mark.parametrize(
    "variable, field",
    [("SRA_KB_GUARDRAIL_ID", "guardrail_id"), ("SRA_KB_GUARDRAIL_VERSION", "guardrail_version")],
)
def test_the_guardrail_settings_are_read_from_the_environment(
    monkeypatch, variable, field, raw, resolved
):
    # Stripped, and blank read as unset, as sra-agent-core's resolve_kb_guardrail reads them.
    monkeypatch.setenv(variable, raw)

    assert getattr(resolve_config(), field) == resolved
