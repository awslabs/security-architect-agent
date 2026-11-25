# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared AWS service-identifier constants."""

import boto3

from sra_agent_core.helpers import (
    SERVICE_CLOUDTRAIL,
    SERVICE_CONFIG,
    SERVICE_GUARDDUTY,
    SERVICE_ORGANIZATIONS,
    SERVICE_SECURITYHUB,
)


def test_service_identifiers_are_real_boto3_services():
    """Each SERVICE_* must be a boto3-recognized client name, or get_client() would fail.

    Pins the real invariant (the string names a service boto3 can create a client for) rather
    than restating the literal, so a typo fails here with the offending name.
    """
    available = set(boto3.Session().get_available_services())
    for service in (
        SERVICE_CONFIG,
        SERVICE_GUARDDUTY,
        SERVICE_CLOUDTRAIL,
        SERVICE_SECURITYHUB,
        SERVICE_ORGANIZATIONS,
    ):
        assert service in available, f"{service!r} is not a valid boto3 service name"
