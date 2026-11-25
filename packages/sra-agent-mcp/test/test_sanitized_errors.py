# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests that the MCP tools return sanitized AWS errors.

Each tool runs for real down to safe_call, with only the boto3 client replaced by one whose every
call raises, so the response checked is the one the client receives over MCP. The activity log
the server writes for each call is checked the same way.
"""

import inspect
import json
import logging
from pathlib import Path
from typing import Any, Callable, Dict, List
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

import sra_agent_mcp.server as server
from sra_agent_core.checks import known_check_ids
from sra_agent_core.helpers import set_activity_sink
from sra_agent_core.helpers.response import error_summary
from sra_agent_core.helpers.untrusted import NOTICE_KEY, strip_markers
from sra_agent_core.tools import _approved_regions
from sra_agent_core.tools._activity_sink import install_activity_sink

ARN = "arn:aws:sts::111122223333:assumed-role/SraAgentCustomerRole/sra-session"
ENDPOINT = "https://vpce-0abc.internal.example.amazonaws.com"

# One tool per service, the ``service.operation`` its first AWS call makes, and the IAM action the
# permissions manifest lists for that call.
_TOOLS = [
    (
        "sra_check_config_recorder_status",
        "config.describe_configuration_recorders",
        "config:DescribeConfigurationRecorders",
    ),
    (
        "sra_describe_organization",
        "organizations.describe_organization",
        "organizations:DescribeOrganization",
    ),
    ("sra_get_guardduty_status", "guardduty.list_detectors", "guardduty:ListDetectors"),
    ("sra_get_cloudtrail_status", "cloudtrail.describe_trails", "cloudtrail:DescribeTrails"),
    ("sra_check_securityhub_status", "securityhub.describe_hub", "securityhub:DescribeHub"),
]


class _FailingClient:
    """A boto3 client stand-in whose every method raises the given exception, counting the calls."""

    def __init__(self, exc: Exception) -> None:
        self._exc = exc
        self.calls = 0

    def __getattr__(self, name: str) -> Callable[..., Any]:
        def fail(*args: Any, **kwargs: Any) -> Any:
            self.calls += 1
            raise self._exc

        return fail


# What the caller-identity stub returns beyond the account id, which no response or log may carry.
_CALLER_ARN = "arn:aws:sts::444455556666:assumed-role/SraAgentOperatorRole/s"
_CALLER_USER_ID = "AROAEXAMPLE:s"


class _IdentifiedFailingClient(_FailingClient):
    """A failing client whose get_caller_identity and describe_organization calls succeed.

    The gap analysis stops at its caller-identity read when that fails, before any check runs, so
    only with this does a sweep reach the per-check SKIP reasons, record_findings and the activity
    record of a failing run. The organization's management account resolves, so the checks about
    it make their own calls instead of being skipped by scope.
    """

    def get_caller_identity(self, **kwargs: Any) -> Dict[str, str]:
        return {
            "Account": "444455556666",
            "Arn": _CALLER_ARN,
            "UserId": _CALLER_USER_ID,
        }

    def describe_organization(self, **kwargs: Any) -> Dict[str, Any]:
        return {
            "Organization": {
                "Id": "o-exampleorgid",
                "MasterAccountId": "444455556666",
                "FeatureSet": "ALL",
            }
        }


# The checks graded from describe_organization alone, which _IdentifiedFailingClient answers.
_ORGANIZATION_CHECKS = {"SRA-ORGANIZATIONS-01", "SRA-ORGANIZATIONS-05"}


def _call(tool_name: str, exc: Exception, **kwargs: Any) -> dict:
    """Call a registered MCP tool with every AWS call raising exc, and parse its JSON response."""
    with patch("sra_agent_core.helpers.safe_call.get_client", return_value=_FailingClient(exc)):
        return json.loads(getattr(server, tool_name)(**kwargs))


def _access_denied() -> ClientError:
    return ClientError(
        {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": f"User: {ARN} is not authorized to perform this operation",
            }
        },
        "Operation",
    )


@pytest.fixture
def activity_log(tmp_path) -> Any:
    """Write the activity log under tmp_path for the test, and return its path."""
    install_activity_sink(str(tmp_path))
    yield tmp_path / ".sra" / "activity-log.jsonl"
    set_activity_sink(None)


def _activity_records(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


@pytest.mark.parametrize("tool_name, operation, action", _TOOLS)
class TestAssessmentToolErrors:
    """The error response names the operation, AWS code and remedy, and drops the AWS message."""

    def test_a_client_error_carrying_an_arn(
        self, tool_name, operation, action, caplog, activity_log
    ):
        with caplog.at_level(logging.INFO, logger="sra_agent_core.helpers.safe_call"):
            response = _call(tool_name, _access_denied(), region="us-east-1")

        message = (
            f"{operation}: AccessDeniedException; the identity this server runs as "
            f"(SraAgentOperatorRole, in the documented setup) must allow {action}"
        )
        # The AWS code is outside text, so it arrives in an envelope with the notice.
        assert response.pop(NOTICE_KEY)
        assert strip_markers(response) == {
            "status": "error",
            "error_type": "access_denied",
            "message": message,
        }
        assert ARN in caplog.text
        (record,) = _activity_records(activity_log)
        assert record["error"] == f"access_denied: {message}"

    def test_an_unexpected_exception(self, tool_name, operation, action, caplog, activity_log):
        with caplog.at_level(logging.WARNING, logger="sra_agent_core.helpers.safe_call"):
            response = _call(
                tool_name, ConnectionError(f"could not reach {ENDPOINT}"), region="us-east-1"
            )

        message = f"{operation}: ConnectionError: {error_summary('unexpected')}"
        assert response.pop(NOTICE_KEY)
        assert strip_markers(response) == {
            "status": "error",
            "error_type": "unexpected",
            "message": message,
        }
        assert ENDPOINT in caplog.text
        (record,) = _activity_records(activity_log)
        assert record["error"] == f"unexpected: {message}"


class TestErrorsBuiltByTheTool:
    """An error the tool builds itself reaches the client with its own message."""

    def test_a_validation_error_keeps_its_message(self):
        response = _call(
            "sra_get_cloudtrail_trail_configuration",
            _access_denied(),
            trail_name="",
            region="us-east-1",
        )

        assert response == {
            "status": "error",
            "error_type": "validation",
            "message": "trail_name is required and must be a non-empty string.",
        }


class TestEveryRegisteredToolIsSanitized:
    """The sanitizing is in the wrapper every registered tool goes through."""

    def test_every_registered_tool_is_wrapped(self):
        wrappers = [getattr(server, name) for _, name in server._TOOLS]
        assert all(isinstance(wrapper, server._McpToolWrapper) for wrapper in wrappers)

    def test_the_wrapper_sanitizes_a_safe_call_error(self):
        raw = {
            "status": "error",
            "error_type": "access_denied",
            "message": f"svc.op [us-east-1]: [AccessDenied] {ARN}",
            "operation": "svc.op",
            "code": "AccessDenied",
        }
        with patch.object(server, "list_custom_context_files", return_value=raw):
            response = json.loads(server.sra_list_custom_context_files())

        assert NOTICE_KEY in response
        assert strip_markers(response["message"]) == (
            f"svc.op: AccessDenied: {error_summary('access_denied')}"
        )
        assert "svc.op: AccessDenied:" not in response["message"]

    def test_an_exception_the_tool_raises_names_only_its_type(self, caplog):
        with patch.object(server, "list_custom_context_files", side_effect=OSError(f"open {ARN}")):
            response = json.loads(server.sra_list_custom_context_files())

        assert response == {
            "status": "error",
            "error_type": "unexpected",
            "message": "sra_list_custom_context_files raised OSError",
        }
        assert ARN in caplog.text


_ASSESSMENT_MODULES = (
    "sra_agent_core.tools.cloudtrail",
    "sra_agent_core.tools.config_service",
    "sra_agent_core.tools.guardduty",
    "sra_agent_core.tools.organizations",
    "sra_agent_core.tools.securityhub",
)
_ASSESSMENT_TOOLS = [
    name
    for _, name in server._TOOLS
    if getattr(server, name).__module__.startswith(_ASSESSMENT_MODULES)
]

# The registered tools outside the assessment modules that call AWS. sra_ingest_custom_context and
# sra_list_ingested_context are not registered by default (SRA_ENABLE_CUSTOM_CONTEXT_INGEST).
# test_opt_in_server.py sweeps them on a server started with that setting on.
_OTHER_AWS_TOOLS = [
    "sra_retrieve_knowledge",
    "sra_retrieve_plan_guidance",
    "sra_load_context",
]

# Tools left out of the sweep, and why they cannot reach AWS with arguments made up here.
_SKIPPED: Dict[str, str] = {}

# Arguments a tool needs to reach AWS that the defaults in _arguments do not supply.
_ARGUMENTS: Dict[str, Dict[str, Any]] = {
    "sra_list_delegated_administrators": {"service_principal": "guardduty.amazonaws.com"},
    "sra_list_organization_policies": {"policy_type": "SERVICE_CONTROL_POLICY"},
    "sra_get_effective_policy": {"policy_type": "BEDROCK_POLICY", "account_id": "123456789012"},
    "sra_retrieve_plan_guidance": {"capabilities": ["GuardDuty delegated administrator"]},
}

_SWEPT_TOOLS = [name for name in _ASSESSMENT_TOOLS + _OTHER_AWS_TOOLS if name not in _SKIPPED]

_FAILURES = [_access_denied(), ConnectionError(f"could not reach {ENDPOINT}")]


def _arguments(tool_name: str, working_directory: str) -> dict:
    """Plausible values for every parameter of a tool that has no default, plus _ARGUMENTS."""
    parameters = getattr(server, tool_name).__signature__.parameters
    arguments: Dict[str, Any] = {"region": "us-east-1"}
    if "working_directory" in parameters:
        arguments["working_directory"] = working_directory
    for parameter in parameters.values():
        if parameter.default is not inspect.Parameter.empty:
            continue
        name = parameter.name
        if "account" in name:
            arguments[name] = "123456789012"
        elif "region" in name:
            arguments[name] = "us-east-1"
        else:
            arguments[name] = "sra-test"
    arguments.update(_ARGUMENTS.get(tool_name, {}))
    return arguments


@pytest.fixture
def aws_environment(monkeypatch, tmp_path):
    """Configure the knowledge base tools and resolvable credentials, in tmp_path.

    The credentials are resolved from the environment, so nothing waits on the metadata endpoint.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SRA_KNOWLEDGE_BASE_ID", "KBTEST1234")
    # The knowledge base tools refuse before any AWS call without the guardrail, so the sweep
    # configures one and reaches the client.
    monkeypatch.setenv("SRA_KB_GUARDRAIL_ID", "gr0123456789")
    monkeypatch.setenv("SRA_KB_GUARDRAIL_VERSION", "1")
    monkeypatch.setenv("SRA_CONTENT_BUCKET", "sra-test-bucket")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDTESTINGTESTINGTEST")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing-session-token")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)
    _approved_regions.forget_billing_cache()
    yield
    _approved_regions.forget_billing_cache()


@pytest.mark.usefixtures("aws_environment")
class TestNoToolLeaksTheAwsMessage:
    """Every tool that calls AWS, failing at every call, returns and logs nothing of its message."""

    def test_the_sweep_covers_every_service(self):
        modules = {getattr(server, name).__module__.rsplit(".", 1)[0] for name in _ASSESSMENT_TOOLS}
        assert modules == set(_ASSESSMENT_MODULES)

    def test_every_named_tool_is_registered(self):
        registered = {name for _, name in server._TOOLS}
        assert set(_OTHER_AWS_TOOLS) <= registered
        assert set(_SKIPPED) | set(_ARGUMENTS) <= registered

    @pytest.mark.parametrize("tool_name", _SWEPT_TOOLS)
    @pytest.mark.parametrize("exc", _FAILURES, ids=repr)
    def test_the_serialized_response(self, tool_name, exc, tmp_path, activity_log):
        client = _FailingClient(exc)
        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=client):
            text = getattr(server, tool_name)(**_arguments(tool_name, str(tmp_path)))

        assert client.calls > 0
        assert ARN not in text
        assert ENDPOINT not in text
        logged = activity_log.read_text(encoding="utf-8")
        assert ARN not in logged
        assert ENDPOINT not in logged

    @pytest.mark.parametrize("exc", _FAILURES, ids=repr)
    def test_the_gap_analysis(self, exc, tmp_path, activity_log):
        # Recording both designated accounts lets the checks about them reach their own calls.
        (tmp_path / ".sra").mkdir(exist_ok=True)
        (tmp_path / ".sra" / "context.json").write_text(
            json.dumps(
                {
                    "organization": {
                        "security_tooling_account_id": "111111111111",
                        "log_archive_account_id": "222222222222",
                    }
                }
            ),
            encoding="utf-8",
        )
        client = _IdentifiedFailingClient(exc)
        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=client):
            text = server.sra_run_gap_analysis(region="us-east-1")

        result = json.loads(text)
        assert result["findings"] == []
        assert {entry["check_id"] for entry in result["passes"]} == _ORGANIZATION_CHECKS
        unassessed = {entry["check_id"] for entry in result["unassessed"]}
        assert unassessed == known_check_ids() - _ORGANIZATION_CHECKS
        # Every other check was SKIPped on a failed call, not by a scope gate.
        code = exc.response["Error"]["Code"] if isinstance(exc, ClientError) else type(exc).__name__
        for entry in result["unassessed"]:
            assert code in entry["reason"], entry
            assert not entry["reason"].startswith("this check is about"), entry
            assert ".sra/context.json" not in entry["reason"], entry
        assert activity_log.exists()
        logged = activity_log.read_text(encoding="utf-8")
        for leaked in (ARN, ENDPOINT, _CALLER_ARN, _CALLER_USER_ID):
            assert leaked not in text
            assert leaked not in logged


class TestAnExceptionBeforeTheToolRuns:
    """An exception from admitting the call is reported by type, like one from the tool."""

    def test_admit_raising(self, caplog):
        with patch.object(server.session_directory, "admit", side_effect=OSError(f"open {ARN}")):
            response = json.loads(server.sra_list_custom_context_files())

        assert response == {
            "status": "error",
            "error_type": "unexpected",
            "message": "sra_list_custom_context_files raised OSError",
        }
        assert ARN in caplog.text
