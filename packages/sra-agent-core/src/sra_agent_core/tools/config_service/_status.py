# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The composite AWS Config status @tool function.

check_config_status aggregates the individual recorder/delivery-channel/delivery-status
checks into one section-keyed response. Unlike the individual tools it does not carry a
top-level ``configured``/``message``; each section is the corresponding tool's data (or an
error_type/message if that one check failed), so a single failed sub-check does not fail
the overall call.
"""

from typing import Any, Dict

from strands import tool

from sra_agent_core.helpers import (
    REGION_REQUIRED_MSG,
    ToolResponse,
    resolve_region,
    sanitized_call_error,
    success_response,
    validation_error,
)
from sra_agent_core.tools.config_service._checks import (
    check_config_delivery_channel,
    check_config_delivery_status,
    check_config_recorder_status,
)


def _section(resp: ToolResponse) -> Dict[str, Any]:
    """Reduce a sub-tool's ToolResponse to a section for the combined status tool.

    Args:
        resp: A ToolResponse from one of the individual check tools.

    Returns:
        The response data on success, or a dict with error_type/message on failure. The message of
        an error safe_call produced is the ``sanitized_call_error`` one.
    """
    if resp["status"] == "success":
        return resp["data"]
    error = sanitized_call_error(resp)
    return {"error_type": error.get("error_type"), "message": error.get("message")}


@tool
def check_config_status(region: str = "") -> ToolResponse:
    """Get a combined AWS Config posture: recorder, delivery channel, and delivery health.

    Use this tool for a single-call overview of whether Config is set up and healthy in a
    region. It aggregates check_config_recorder_status, check_config_delivery_channel, and
    check_config_delivery_status. Call the individual tools when you need only one aspect.

    Args:
        region: AWS region to check. Falls back to AWS_REGION env var if omitted.

    Returns:
        On success, data has region plus recorder, delivery_channel, and delivery_status
        sections. Each section is that tool's data, or an error_type/message if that
        specific check failed (the other sections are still returned).
    """
    region = resolve_region(region)
    if not region:
        return validation_error(REGION_REQUIRED_MSG)

    return success_response(
        {
            "region": region,
            "recorder": _section(check_config_recorder_status(region)),
            "delivery_channel": _section(check_config_delivery_channel(region)),
            "delivery_status": _section(check_config_delivery_status(region)),
        }
    )
