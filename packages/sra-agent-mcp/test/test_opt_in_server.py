# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The server as it starts with SRA_ENABLE_CUSTOM_CONTEXT_INGEST on.

The registry is built when the server module is imported, and conftest.py clears the setting
before the suite imports it. So these tests load a second copy of the module with the setting on,
and check what that copy registers and how its upload tool behaves.
"""

import asyncio
import importlib.util
import json
import sys
from types import ModuleType
from unittest.mock import patch

import pytest
from _mcp_registry import registered_tools
from mcp import types
from test_sanitized_errors import _FAILURES, ARN, ENDPOINT, _FailingClient

from sra_agent_core.helpers.gating import Approval
from sra_agent_mcp import server
from sra_agent_mcp.config import CUSTOM_CONTEXT_INGEST_ENV, CUSTOM_CONTEXT_TOOLS

_MODULE_NAME = "sra_agent_mcp._server_opted_in"


@pytest.fixture
def opted_in(monkeypatch) -> ModuleType:
    """A fresh copy of the server module, imported with the opt-in setting on."""
    monkeypatch.setenv(CUSTOM_CONTEXT_INGEST_ENV, "1")
    spec = importlib.util.spec_from_file_location(_MODULE_NAME, server.__file__)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, _MODULE_NAME, module)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def upload_environment(monkeypatch, tmp_path):
    """The settings the upload needs, and one file staged for it."""
    for name, value in {
        "SRA_CONTENT_BUCKET": "sra-content-bucket",
        "SRA_KNOWLEDGE_BASE_ID": "KBID123456",
        "SRA_KB_DATA_SOURCE_ID": "DSID123456",
        "SRA_KB_REGION": "us-east-1",
        "SRA_KB_GUARDRAIL_ID": "gr-123",
        "SRA_KB_GUARDRAIL_VERSION": "1",
    }.items():
        monkeypatch.setenv(name, value)
    staged = tmp_path / ".sra" / "custom-context"
    staged.mkdir(parents=True)
    (staged / "policy.md").write_text("# Policy\n", encoding="utf-8")
    return tmp_path


def test_the_opt_in_registers_both_tools(opted_in):
    registered = set(registered_tools(opted_in.mcp))

    assert set(CUSTOM_CONTEXT_TOOLS) <= registered
    assert not set(CUSTOM_CONTEXT_TOOLS) & set(registered_tools(server.mcp))


def test_the_upload_goes_through_the_gated_wrapper(opted_in):
    upload = getattr(opted_in, "sra_ingest_custom_context")
    listing = getattr(opted_in, "sra_list_ingested_context")

    assert isinstance(upload, opted_in._GatedMcpToolWrapper)
    assert type(listing) is opted_in._McpToolWrapper


def test_a_declined_upload_uploads_nothing(opted_in, upload_environment, real_approver):
    """A confirmed repeat of the dry run still reaches the person, and a decline writes nothing."""
    from mcp.shared.memory import create_connected_server_and_client_session

    asked = []

    async def _decline(context, params):
        asked.append(params)
        return types.ElicitResult(action="decline")

    arguments = {"files": ["policy.md"], "working_directory": str(upload_environment)}

    async def _run():
        async with create_connected_server_and_client_session(
            opted_in.mcp, elicitation_callback=_decline
        ) as client:
            responses = []
            for extra in ({}, {"customer_confirmed": True}):
                result = await client.call_tool("sra_ingest_custom_context", {**arguments, **extra})
                responses.append(json.loads(result.content[0].text))
            return responses

    with patch("sra_agent_core.helpers.safe_call.get_client") as get_client:
        dry_run, confirmed = asyncio.run(_run())

    assert dry_run["error_type"] == "confirmation_required", dry_run
    assert confirmed["status"] == "error", confirmed
    assert len(asked) == 1
    assert "policy.md" in asked[0].message
    get_client.assert_not_called()


@pytest.mark.parametrize("exc", _FAILURES, ids=repr)
def test_the_listing_returns_no_aws_message(opted_in, upload_environment, exc):
    client = _FailingClient(exc)
    with patch("sra_agent_core.helpers.safe_call.get_client", return_value=client):
        text = opted_in.sra_list_ingested_context()

    assert client.calls > 0
    assert ARN not in text
    assert ENDPOINT not in text


@pytest.mark.parametrize("exc", _FAILURES, ids=repr)
def test_an_approved_upload_returns_no_aws_message(opted_in, upload_environment, monkeypatch, exc):
    monkeypatch.setattr(
        opted_in._ElicitingApprover, "__call__", lambda self, request: Approval.APPROVED
    )
    arguments = {"files": ["policy.md"], "working_directory": str(upload_environment)}
    client = _FailingClient(exc)

    async def _run():
        await opted_in.sra_ingest_custom_context(**arguments)
        return await opted_in.sra_ingest_custom_context(**arguments, customer_confirmed=True)

    with patch("sra_agent_core.helpers.safe_call.get_client", return_value=client):
        text = asyncio.run(_run())

    assert client.calls > 0
    assert ARN not in text
    assert ENDPOINT not in text
