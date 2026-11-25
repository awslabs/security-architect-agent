# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.contracts - the ErrorType enum and response shapes."""

from sra_agent_core.helpers import ErrorType


class TestErrorType:
    """Tests for ErrorType enum."""

    def test_string_compatibility(self):
        """Test that ErrorType values work as plain strings."""
        assert ErrorType.ACCESS_DENIED == "access_denied"
        assert ErrorType.NOT_ENABLED == "not_enabled"
        assert ErrorType.NOT_FOUND == "not_found"
        assert ErrorType.THROTTLED == "throttled"
        assert ErrorType.UNEXPECTED == "unexpected"
        assert ErrorType.VALIDATION == "validation"
        assert ErrorType.DEADLINE_EXCEEDED == "deadline_exceeded"

    def test_usable_in_dict(self):
        """Test that ErrorType can be used as dict value and serializes cleanly."""
        response = {"error_type": ErrorType.ACCESS_DENIED}
        assert response["error_type"] == "access_denied"

    def test_all_values_are_lowercase_snake_case(self):
        """Test naming convention consistency."""
        for member in ErrorType:
            assert member.value == member.value.lower()
            assert " " not in member.value
