# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.safe_call - safe_call and paginate_all.

Error-injection paths (throttle retries, expired creds, partial failures) use @patch rather
than moto: they require precise control over the error codes boto3 raises, which moto cannot
simulate. See test/README.md for the package-wide mocking strategy.
"""

import logging
import time
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, NoCredentialsError
from botocore.retries.standard import ThrottledRetryableChecker
from conftest import LEAKED_ARN

from sra_agent_core.helpers import (
    ErrorType,
    count_calls,
)
from sra_agent_core.helpers import credentials as credentials_module
from sra_agent_core.helpers import (
    current_counters,
    paginate_all,
    safe_call,
)
from sra_agent_core.helpers._client_config import MAX_ATTEMPTS_PER_CALL
from sra_agent_core.helpers.call_deadline import call_deadline, no_call_deadline
from sra_agent_core.helpers.credentials import (
    AssumeRoleFailed,
    AssumeRoleNotAttempted,
    AssumeRoleRefused,
    target_account,
)
from sra_agent_core.helpers.response import error_summary, sanitized_message
from sra_agent_core.helpers.role_deployment import MANAGEMENT_ROLE_ENV, record_role_deployments
from sra_agent_core.helpers.safe_call import (
    _EXPIRED_CREDS_CODES,
    GRANT_CLAUSE_MARKER,
    grant_fixes_refusal,
)
from sra_agent_core.helpers.untrusted import unquote

# The @tool-style shadowing again: helpers exports the safe_call *function*, so the submodule cannot
# be reached by attribute access. Patch targets inside it are spelled as import paths instead.
_SAFE_CALL_MODULE = "sra_agent_core.helpers.safe_call"

# The codes botocore's retry layer backs off on as throttles. Private to botocore, so read only
# here, where a rename fails the build instead of the import of safe_call.
_BOTOCORE_THROTTLE_CODES = sorted(ThrottledRetryableChecker._THROTTLED_ERROR_CODES)

# A well-formed account id for the tests that route a call to another account.
AUDIT = "222222222222"
# The refusal tests' two accounts: the identity that asked, and the account the refused role is in.
CALLER = "111122223333"
ROLE_ACCOUNT = "444455556666"


class TestSafeCall:
    """Tests for safe_call function."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_success_returns_data(self, mock_boto3_client):
        """Test that a successful call returns status=success with data."""
        mock_boto3_client.return_value = MagicMock()

        result = safe_call(
            "securityhub", "us-east-1", "describe_hub", lambda client: {"HubArn": "arn"}
        )

        assert result["status"] == "success"
        assert result["data"] == {"HubArn": "arn"}

    @pytest.mark.parametrize(
        "error_code",
        ["AccessDeniedException", "AccessDenied", "UnauthorizedAccess"],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_access_denied_errors(self, mock_boto3_client, error_code):
        """Test that access denied error codes map to access_denied error_type."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": error_code, "Message": "Not allowed"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("securityhub", "us-east-1", "describe_hub", raise_it)

        assert result["status"] == "error"
        assert result["error_type"] == "access_denied"
        assert error_code in result["message"]

    @staticmethod
    def _fail_with(code, message, caplog):
        """Make one call that fails with an AWS error, counting it and capturing the logs.

        Args:
            code: The AWS error code.
            message: The AWS error message.
            caplog: pytest's log capture.

        Returns:
            The result, the call-counter snapshot, and the records at WARNING or above.
        """

        def raise_it(client):
            """Raise the configured error.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError({"Error": {"Code": code, "Message": message}}, "Op")

        with caplog.at_level(logging.INFO), count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("cloudformation", "us-east-1", "describe_stack_set", raise_it)
        loud = [r for r in caplog.records if r.levelno >= logging.WARNING]
        return result, counters.snapshot(), loud

    def test_a_stacksets_not_registered_caller_is_access_denied_and_quiet(self, caplog):
        # The registration is optional, so its absence is not a defect: classified like
        # OrganizationAccessDeniedException, logged at info, and not counted as unexpected.
        result, snapshot, loud = self._fail_with(
            "ValidationError", "Account used is not a delegated administrator", caplog
        )
        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert result["code"] == "ValidationError"
        assert snapshot["by_error_type"] == {"access_denied": 1}
        assert loud == []

    def test_an_unrelated_validation_error_is_still_unexpected(self, caplog):
        result, snapshot, loud = self._fail_with(
            "ValidationError", "1 validation error detected", caplog
        )
        assert result["error_type"] == ErrorType.UNEXPECTED
        assert snapshot["by_error_type"] == {"unexpected": 1}
        assert loud

    def test_a_missing_stackset_is_not_found_and_quiet(self, caplog):
        # The named StackSet does not exist.
        result, snapshot, loud = self._fail_with(
            "StackSetNotFoundException", "StackSet SraAgentCustomerRole not found", caplog
        )
        assert result["error_type"] == ErrorType.NOT_FOUND
        assert snapshot["by_error_type"] == {"not_found": 1}
        assert loud == []

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_not_found_resource_not_found(self, mock_boto3_client):
        """Test that ResourceNotFoundException maps to not_found."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "ResourceNotFoundException", "Message": "Not found"}}

        result = safe_call(
            "securityhub",
            "us-east-1",
            "describe_hub",
            lambda client: (_ for _ in ()).throw(ClientError(error_response, "Op")),
        )
        assert result["error_type"] == "not_found"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_not_enabled_invalid_access(self, mock_boto3_client):
        """Test that InvalidAccessException maps to not_enabled."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "InvalidAccessException", "Message": "Hub not enabled"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("securityhub", "us-east-1", "describe_hub", raise_it)
        assert result["error_type"] == "not_enabled"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_not_enabled_insight_not_enabled(self, mock_boto3_client):
        """Test that CloudTrail's InsightNotEnabledException maps to not_enabled."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "InsightNotEnabledException", "Message": "off"}}

        def raise_it(client):
            raise ClientError(error_response, "GetInsightSelectors")

        result = safe_call("cloudtrail", "us-east-1", "get_insight_selectors", raise_it)
        assert result["error_type"] == "not_enabled"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_bad_request_with_not_enabled_message(self, mock_boto3_client):
        """Test that BadRequestException with service-disabled message maps to not_enabled."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {
            "Error": {"Code": "BadRequestException", "Message": "Service not enabled in region"}
        }

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("guardduty", "us-east-1", "get_detector", raise_it)
        assert result["error_type"] == "not_enabled"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_non_administrator_reading_guardduty_org_configuration_is_not_enabled(
        self, mock_boto3_client
    ):
        """Classified by operation and code, not by GuardDuty's wording.

        The message is the one GuardDuty returns to an account that is not the delegated
        administrator, captured from a live organization. Its "not been enabled" is not the
        heuristic's "not enabled", which is how eight organization-configuration checks were
        skipped as unexpected.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {
            "Error": {
                "Code": "BadRequestException",
                "Message": "The request failed because a delegated administrator account has not "
                "been enabled.",
            }
        }

        def raise_it(client):
            raise ClientError(error_response, "DescribeOrganizationConfiguration")

        result = safe_call(
            "guardduty", "us-east-1", "describe_organization_configuration", raise_it
        )
        assert result["error_type"] == "not_enabled"
        assert "register a delegated administrator" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_administrator_only_rule_is_scoped_to_its_operation(self, mock_boto3_client):
        """The same code from another GuardDuty operation still goes through the message."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "BadRequestException", "Message": "Invalid filter"}}

        def raise_it(client):
            raise ClientError(error_response, "ListFindings")

        result = safe_call("guardduty", "us-east-1", "list_findings", raise_it)
        assert result["error_type"] == "unexpected"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_administrator_only_rule_is_scoped_to_its_code(self, mock_boto3_client):
        """Another code from the administrator-only operation is not read as not_enabled."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "InternalServerErrorException", "Message": "oops"}}

        def raise_it(client):
            raise ClientError(error_response, "DescribeOrganizationConfiguration")

        result = safe_call(
            "guardduty", "us-east-1", "describe_organization_configuration", raise_it
        )
        assert result["error_type"] == "unexpected"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_bad_request_without_known_message_maps_to_unexpected(self, mock_boto3_client):
        """Test that BadRequestException with generic message maps to unexpected."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {
            "Error": {"Code": "BadRequestException", "Message": "Invalid filter criteria"}
        }

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("securityhub", "us-east-1", "get_findings", raise_it)
        assert result["error_type"] == "unexpected"

    @pytest.mark.parametrize("error_code", _BOTOCORE_THROTTLE_CODES)
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_throttled_errors(self, mock_boto3_client, error_code):
        """Every code botocore backs off on as a throttle classifies as throttled here too.

        Read from botocore rather than restated, so a code it adds fails this test instead of
        reaching the agent as unexpected after botocore has already retried it as a throttle.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": error_code, "Message": "Slow down"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("securityhub", "us-east-1", "get_findings", raise_it)
        assert result["error_type"] == "throttled"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_unlisted_code_on_http_429_is_throttled(self, mock_boto3_client):
        mock_boto3_client.return_value = MagicMock()
        error_response = {
            "Error": {"Code": "ConcurrentResourcesLimitExceeded", "Message": "Too many"},
            "ResponseMetadata": {"HTTPStatusCode": 429},
        }

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("cloudformation", "us-east-1", "describe_stack_set", raise_it)
        assert result["error_type"] == "throttled"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_throttle_is_not_retried_here_any_more(self, mock_boto3_client):
        """Test that safe_call makes one attempt on a throttle and reports it.

        Retrying is botocore's now, in adaptive mode, and the two cannot both be on: a loop here
        wrapping an adaptive one multiplies both attempt budgets and both sleeps. A ClientError
        raised by the callable is past botocore's retry layer by definition, so reaching this
        function means the attempts are already spent.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "ThrottlingException", "Message": "Slow down"}}
        call_count = [0]

        def always_throttled(client):
            call_count[0] += 1
            raise ClientError(error_response, "Op")

        result = safe_call("organizations", "us-east-1", "list_roots", always_throttled)

        assert result["error_type"] == "throttled"
        assert call_count[0] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_throttle_says_it_was_rate_limited_rather_than_refused(self, mock_boto3_client):
        """Test that a throttled read says it was rate limited and says what to do about it.

        A throttle and a refusal both arrive as a SKIP whose reason is the only thing a human reads,
        and they need opposite responses: one says wait and run again, the other says change a
        policy. Nothing is exhausted here -- botocore owns the retrying now, and safe_call makes one
        attempt at a throttle -- so what is being asserted is the wording a reader acts on.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        assert "rate limit" in result["message"]
        assert str(MAX_ATTEMPTS_PER_CALL) in result["message"]
        assert "re-run" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_transient_5xx_is_not_retried_here_any_more(self, mock_boto3_client):
        """Test that safe_call makes one attempt on a transient 5xx and surfaces it.

        Transient 5xx used to share the throttle backoff path here, because botocore's retries were
        disabled and a code this file did not name was retried nowhere. Adaptive mode retries them
        now, and by the time a ClientError reaches this function those attempts are spent -- so one
        attempt is the whole of what is left to make, and a second would be retrying past the point
        botocore already gave up at.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "InternalServerException", "Message": "down"}}
        call_count = [0]

        def always_5xx(client):
            call_count[0] += 1
            raise ClientError(error_response, "StartIngestionJob")

        result = safe_call("bedrock-agent", "us-west-2", "start_ingestion_job", always_5xx)

        assert result["error_type"] == "unexpected"
        assert call_count[0] == 1

    @pytest.mark.parametrize(
        ("error_code", "expected_type"),
        [
            ("InternalError", "unexpected"),
            ("SlowDown", "throttled"),
            ("RequestTimeout", "unexpected"),
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_s3_transient_codes_are_classified_not_retried(
        self, mock_boto3_client, error_code, expected_type
    ):
        """Test that S3's transient codes reach the caller classified, each on its own terms.

        Retrying them is botocore's, and it does not need this file to name them: InternalError is
        S3's 500 and reaches adaptive mode's transient checker as a status code, while
        RequestTimeout is in its own transient list by name. What is left here is classification,
        and the three do not classify alike -- SlowDown is S3's 503 rate limit and says wait, the
        other two say something went wrong -- which is the distinction a retry loop hid by treating
        them as one path.
        """
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": error_code, "Message": "transient"}}
        call_count = [0]

        def always_transient(client):
            call_count[0] += 1
            raise ClientError(error_response, "PutObject")

        result = safe_call("s3", "us-east-1", "put_object", always_transient)

        assert result["error_type"] == expected_type
        assert call_count[0] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_expired_creds_gets_fresh_client_on_retry(self, mock_boto3_client):
        """Test that expired creds retry gets a fresh client (not the stale one)."""
        stale_client = MagicMock(name="stale")
        fresh_client = MagicMock(name="fresh")
        mock_boto3_client.side_effect = [stale_client, fresh_client]

        error_response = {"Error": {"Code": "ExpiredTokenException", "Message": "Expired"}}
        clients_seen = []

        def track_client(client):
            clients_seen.append(client)
            if len(clients_seen) == 1:
                raise ClientError(error_response, "Op")
            return {"data": "ok"}

        result = safe_call("securityhub", "us-east-1", "describe_hub", track_client)

        assert result["status"] == "success"
        assert len(clients_seen) == 2
        assert clients_seen[0] is stale_client
        assert clients_seen[1] is fresh_client

    @pytest.mark.parametrize(
        "error_code",
        [
            "ExpiredTokenException",
            "ExpiredToken",
            "RequestExpired",
            "InvalidToken",
            "InvalidIdentityToken",
        ],
    )
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_expired_creds_codes_trigger_retry(self, mock_boto3_client, error_code):
        """Test that all expired/invalid credential codes trigger cache clear + retry."""
        mock_boto3_client.side_effect = [MagicMock(), MagicMock()]
        error_response = {"Error": {"Code": error_code, "Message": "Token issue"}}
        call_count = [0]

        def succeeds_on_retry(client):
            call_count[0] += 1
            if call_count[0] == 1:
                raise ClientError(error_response, "Op")
            return {"refreshed": True}

        result = safe_call("securityhub", "us-east-1", "describe_hub", succeeds_on_retry)
        assert result["status"] == "success"
        assert call_count[0] == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_expired_creds_returns_access_denied_after_retry_exhausted(self, mock_boto3_client):
        """Test that persistent expired creds returns access_denied after retry."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "ExpiredTokenException", "Message": "Token expired"}}

        def always_expired(client):
            raise ClientError(error_response, "Op")

        result = safe_call("securityhub", "us-east-1", "describe_hub", always_expired)
        assert result["status"] == "error"
        assert result["error_type"] == "access_denied"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_the_credential_retry_survives_a_throttle_on_the_second_attempt(
        self, mock_boto3_client
    ):
        """Test that the one retry this function still owns is spent on the credential, not lost.

        The retry botocore cannot make: a credential it has already resolved will not become valid
        by being retried, so clearing the cache and going again is this function's job. What changed
        is that the second attempt is the last one -- a throttle on it is reported rather than
        retried again here.
        """
        mock_boto3_client.side_effect = [MagicMock(), MagicMock()]
        expired_resp = {"Error": {"Code": "ExpiredTokenException", "Message": "Expired"}}
        throttle_resp = {"Error": {"Code": "ThrottlingException", "Message": "Slow"}}
        call_count = [0]

        def expired_then_throttled(client):
            call_count[0] += 1
            if call_count[0] == 1:
                raise ClientError(expired_resp, "Op")
            raise ClientError(throttle_resp, "Op")

        result = safe_call("securityhub", "us-east-1", "describe_hub", expired_then_throttled)

        assert result["error_type"] == "throttled"
        assert call_count[0] == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_unexpected_client_error(self, mock_boto3_client):
        """Test that unknown ClientError codes map to unexpected."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "InternalServerError", "Message": "Oops"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("config", "us-east-1", "describe_recorders", raise_it)
        assert result["error_type"] == "unexpected"
        assert "InternalServerError" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_unexpected_generic_exception(self, mock_boto3_client):
        """Test that non-ClientError exceptions map to unexpected."""
        mock_boto3_client.return_value = MagicMock()

        def raise_it(client):
            raise ValueError("something broke")

        result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "ValueError" in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_message_format_includes_service_and_operation(self, mock_boto3_client):
        """Test that error messages include service.operation prefix."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "SomeError", "Message": "Details"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("myservice", "us-east-1", "myop", raise_it)
        assert result["message"].startswith("myservice.myop [us-east-1]:")

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_client_error_carries_structured_operation_and_code(self, mock_boto3_client):
        """A ClientError result carries caller-safe operation/code for sanitized_error."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "AccessDeniedException", "Message": "nope"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("bedrock-agent-runtime", "us-east-1", "retrieve", raise_it)
        assert result["operation"] == "bedrock-agent-runtime.retrieve"
        assert result["code"] == "AccessDeniedException"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_error_type_is_string_compatible(self, mock_boto3_client):
        """Test that ErrorType enum values compare equal to plain strings."""
        mock_boto3_client.return_value = MagicMock()
        error_response = {"Error": {"Code": "AccessDeniedException", "Message": "No"}}

        def raise_it(client):
            raise ClientError(error_response, "Op")

        result = safe_call("s3", "us-east-1", "get_object", raise_it)
        assert result["error_type"] == "access_denied"
        assert result["error_type"] == ErrorType.ACCESS_DENIED

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_malformed_client_error_handled(self, mock_boto3_client):
        """Test that ClientError with missing keys falls to generic exception handler."""
        mock_boto3_client.return_value = MagicMock()

        def raise_malformed(client):
            exc = ClientError({"Error": {}}, "Op")
            raise exc

        result = safe_call("securityhub", "us-east-1", "describe_hub", raise_malformed)
        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_callable_returning_none(self, mock_boto3_client):
        """Test that callable_fn returning None produces an error, not success with null."""
        mock_boto3_client.return_value = MagicMock()

        result = safe_call("securityhub", "us-east-1", "describe_hub", lambda client: None)

        assert result["status"] == "error"
        assert result["error_type"] == "unexpected"
        assert "returned None" in result["message"]


class TestAnUnreachableAccount:
    """A call routed to an account whose role cannot be assumed, with nothing to say which reason.

    One story, whichever way the assume fails. An AssumeRole that AWS refuses is deferred to the
    first signed request, so it arrives here as a ClientError and is classified by its code. What is
    left -- a malformed account id, no ambient credentials to assume from -- fails before STS is
    reached and arrives as AssumeRoleFailed, and is classified the same way on purpose: the evidence
    layer turns access_denied into a SKIP naming the reason, so "the role is not there" and "the
    role refused" cost the same checks and never produce a pass.

    Every test in this class runs with no deployment authority recorded, which is the default and
    the state of a customer who deployed the role per-account. Given authority the two do separate
    -- that is ``TestARefusalWithADeploymentRecordBehindIt`` below -- and access_denied remains
    what both collapse to without it.

    A malformed account id is the cheapest way to reach the AssumeRoleFailed path -- it needs no
    patching, because ``session_for`` rejects it before looking at any credentials -- so the two
    tests that only care about the classification use one. The test that compares the two failures
    against each other does not: it patches ``session_for`` instead, so that the failure it calls a
    missing role is one that a well-formed account id actually produced.
    """

    def test_an_account_whose_role_cannot_be_assumed_is_access_denied(self):
        called = []

        def never(client):
            """Fail the test if the call is attempted without credentials.

            Args:
                client: The client that could not be built.
            """
            called.append(client)

        with target_account("the audit account"):
            result = safe_call("config", "us-east-1", "describe_configuration_recorders", never)

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert called == []

    def test_the_failure_names_the_account_and_the_role(self):
        # A run over an organization reports one reason per unassessed check, so a reason that does
        # not say which account it was about, or which role was missing, is not actionable.
        with target_account("the audit account"):
            result = safe_call(
                "config", "us-east-1", "describe_configuration_recorders", lambda c: {}
            )

        assert "the audit account" in result["message"]
        assert "SraAgentCustomerRole" in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_missing_role_and_a_refusing_role_are_classified_alike(
        self, mock_boto3_client, mock_session_for
    ):
        # The invariant the SKIP wording rests on. If these diverged, the same customer situation
        # would be reported differently depending on whether the role was absent or present and
        # unwilling, and one of the two would fall through to "unexpected".
        mock_boto3_client.return_value = MagicMock()
        # A well-formed account id, so the failure under test is the one a customer who has not
        # deployed the role gets rather than the one a mistyped id gets.
        mock_session_for.side_effect = AssumeRoleFailed(AUDIT, "the role is not deployed there")

        def refuse(client):
            """Refuse the call the way an AssumeRole AWS declines eventually does.

            Args:
                client: The client.

            Raises:
                ClientError: Always.
            """
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Op")

        refused = safe_call("config", "us-east-1", "describe_configuration_recorders", refuse)
        with target_account(AUDIT):
            unassumable = safe_call(
                "config", "us-east-1", "describe_configuration_recorders", lambda c: {}
            )

        assert refused["error_type"] == unassumable["error_type"] == ErrorType.ACCESS_DENIED
        assert AUDIT in unassumable["message"]


class TestPaginateAll:
    """Tests for paginate_all function."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_single_page(self, mock_boto3_client):
        """Test pagination with a single page of results."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"Accounts": [{"Id": "111"}, {"Id": "222"}]}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")

        assert result["status"] == "success"
        assert result["data"] == [{"Id": "111"}, {"Id": "222"}]
        assert result["truncated"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_multiple_pages(self, mock_boto3_client):
        """Test pagination across multiple pages."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"Standards": [{"Arn": "arn1"}]},
            {"Standards": [{"Arn": "arn2"}, {"Arn": "arn3"}]},
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all("securityhub", "us-east-1", "get_enabled_standards", "Standards")

        assert result["status"] == "success"
        assert len(result["data"]) == 3
        assert result["truncated"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_empty_results(self, mock_boto3_client):
        """Test pagination with no results."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"DetectorIds": []}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all("guardduty", "us-east-1", "list_detectors", "DetectorIds")

        assert result["status"] == "success"
        assert result["data"] == []
        assert result["truncated"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_passes_kwargs_to_paginator(self, mock_boto3_client):
        """Test that extra kwargs are forwarded to paginate()."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"DelegatedAdministrators": []}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        paginate_all(
            "organizations",
            "us-east-1",
            "list_delegated_administrators",
            "DelegatedAdministrators",
            ServicePrincipal="securityhub.amazonaws.com",
        )

        mock_paginator.paginate.assert_called_once_with(
            ServicePrincipal="securityhub.amazonaws.com"
        )

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_client_error_during_pagination(self, mock_boto3_client):
        """Test that ClientError during pagination is caught by safe_call."""
        mock_client = MagicMock()
        error_response = {"Error": {"Code": "AccessDeniedException", "Message": "Denied"}}
        mock_paginator = MagicMock()
        mock_paginator.paginate.side_effect = ClientError(error_response, "Op")
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all(
            "config", "us-east-1", "describe_aggregators", "ConfigurationAggregators"
        )

        assert result["status"] == "error"
        assert result["error_type"] == "access_denied"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_every_page_is_counted_as_a_call(self, mock_boto3_client):
        """Each page is one AWS request and one CloudTrail event, so the tally must say so.

        Counted as one, a hundred-account ListAccounts (five pages of twenty) reported a fifth of
        what the customer's trail shows for the same minutes, which is the reconciliation the
        counters exist for.
        """
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"Accounts": [{"Id": "111"}]},
            {"Accounts": [{"Id": "222"}]},
            {"Accounts": [{"Id": "333"}]},
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        with count_calls() as counters:
            result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")

        assert result["status"] == "success"
        totals = counters.snapshot()
        assert totals["calls"] == 3
        assert totals["by_service"] == {"organizations": 3}
        assert totals["faulted"] == 0

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_single_page_is_still_one_call(self, mock_boto3_client):
        # The boundary of the per-page rule: the first page is safe_call's own record, so a
        # one-page list must not come out as two.
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"Accounts": [{"Id": "111"}]}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        with count_calls() as counters:
            paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")

        assert counters.snapshot()["calls"] == 1

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_pages_fetched_before_a_mid_walk_failure_stay_on_the_books(self, mock_boto3_client):
        """A throttle on page three does not erase the two requests that were served.

        Counted at the end, a failed walk would record one error and nothing else, and the served
        pages would vanish from the total; counted as each page arrives, they stay. The failed
        request and the first page share the one record safe_call makes for the callable, so the
        tally is one short of the trail on this path -- three requests, two records -- and that is
        the accepted imprecision.
        """
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        throttle = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "Op")

        def pages():
            yield {"Accounts": [{"Id": "111"}]}
            yield {"Accounts": [{"Id": "222"}]}
            raise throttle

        mock_paginator.paginate.return_value = pages()
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        with count_calls() as counters:
            result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")

        assert result["status"] == "error"
        totals = counters.snapshot()
        assert totals["calls"] == 2
        assert totals["throttled"] == 1
        assert totals["by_error_type"] == {"throttled": 1}

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_missing_result_key_returns_empty(self, mock_boto3_client):
        """Test that a missing result_key in page returns empty items gracefully."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [{"SomethingElse": []}]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")

        assert result["status"] == "success"
        assert result["data"] == []
        assert result["truncated"] is False

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_max_items_truncates_results(self, mock_boto3_client):
        """Test that max_items caps the number of returned items."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"Findings": [{"id": str(i)} for i in range(600)]},
            {"Findings": [{"id": str(i)} for i in range(600, 1200)]},
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all("securityhub", "us-east-1", "get_findings", "Findings", max_items=5)

        assert result["status"] == "success"
        assert len(result["data"]) == 5
        assert result["truncated"] is True

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_max_items_none_returns_all(self, mock_boto3_client):
        """Test that max_items=None disables truncation."""
        mock_client = MagicMock()
        mock_paginator = MagicMock()
        mock_paginator.paginate.return_value = [
            {"Accounts": [{"Id": str(i)} for i in range(1500)]},
        ]
        mock_client.get_paginator.return_value = mock_paginator
        mock_boto3_client.return_value = mock_client

        result = paginate_all(
            "organizations", "us-east-1", "list_accounts", "Accounts", max_items=None
        )

        assert result["status"] == "success"
        assert len(result["data"]) == 1500
        assert result["truncated"] is False


class TestARefusedCallNamesTheGrantItNeeds:
    """An access_denied message says which action the customer role is missing.

    The failure this closes: a forgotten grant and a service the customer never enabled arrive at
    the report as the same SKIP, so "we could not see this" and "there is nothing here to see" read
    alike. One is a finding they act on and the other is a bug we fix, and only the message can tell
    them apart.
    """

    @staticmethod
    def deny(service, method, code="AccessDeniedException", routed_to="222222222222"):
        """Make one call that AWS refuses.

        Args:
            service: The boto3 service name.
            method: The boto3 method name, as the tools pass it.
            code: The error code to raise.
            routed_to: The account the call is routed into, as an assessment's member pass is, so
                the refusal is SraAgentCustomerRole's. "" for an unrouted call on the server's own
                credentials, as the management account's own pass is.

        Returns:
            The ToolResponse.
        """
        error = {"Error": {"Code": code, "Message": "Not allowed"}}

        def raise_it(client):
            """Raise the refusal.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        with patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock()):
            with target_account(routed_to):
                return safe_call(service, "us-east-1", method, raise_it)

    def test_an_unrouted_refusal_names_the_servers_own_identity_not_the_customer_role(self):
        # The management account's own pass assumes nothing: it reads with the operator role's
        # credentials. Naming SraAgentCustomerRole there sent the reader to edit a role the call
        # never touched, in the one account where the operator role is what lacks the grant.
        result = self.deny("guardduty", "list_detectors", routed_to="")
        assert result["error_type"] == "access_denied"
        assert "SraAgentCustomerRole" not in result["message"]
        assert (
            "the identity this server runs as (SraAgentOperatorRole, in the documented setup) "
            "must allow guardduty:ListDetectors"
        ) in result["message"]

    @pytest.mark.parametrize(
        ("service", "method", "action"),
        [
            ("guardduty", "get_member_detectors", "guardduty:GetMemberDetectors"),
            (
                "config",
                "describe_configuration_aggregator_sources_status",
                "config:DescribeConfigurationAggregatorSourcesStatus",
            ),
        ],
    )
    def test_the_message_names_the_action_for_the_method_that_was_refused(
        self, service, method, action
    ):
        # Also the gap the lookup crosses: the manifest is keyed on botocore's PascalCase operation
        # names and the tools pass boto3's method names, so a lookup that skipped the transform
        # would find nothing and silently never suggest anything.
        result = self.deny(service, method)
        assert result["error_type"] == "access_denied"
        assert f"SraAgentCustomerRole must allow {action}" in result["message"]

    def test_an_action_the_role_is_not_meant_to_grant_is_not_suggested(self):
        # sts:GetCallerIdentity cannot be granted usefully or denied by omission, so naming it
        # would send a reader to a policy that has nothing to do with the failure.
        result = self.deny("sts", "get_caller_identity")
        assert "SraAgentCustomerRole" not in result["message"]

    def test_an_undeclared_method_gets_no_suggestion_rather_than_a_guess(self):
        result = self.deny("guardduty", "delete_detector")
        assert "SraAgentCustomerRole" not in result["message"]

    def test_the_original_aws_message_survives_alongside_the_suggestion(self):
        # The AWS code and text are what identify the call; the suggestion is added, never
        # substituted.
        result = self.deny("securityhub", "describe_hub")
        assert "securityhub.describe_hub" in result["message"]
        assert "AccessDeniedException" in result["message"]
        assert "Not allowed" in result["message"]

    def test_only_a_refusal_carries_it(self):
        result = self.deny("securityhub", "describe_hub", code="ResourceNotFoundException")
        assert result["error_type"] == "not_found"
        assert "SraAgentCustomerRole" not in result["message"]

    def test_a_non_administrator_account_is_told_to_register_a_delegation_not_a_grant(self):
        # The refusal whose remediation is not a permission. An organization-scoped describe from an
        # account that is not the delegated administrator fails however complete the role's policy
        # is, so naming an action would send a reader to add a grant they already have.
        result = self.deny(
            "guardduty",
            "describe_organization_configuration",
            code="OrganizationAccessDeniedException",
        )
        assert result["error_type"] == "access_denied"
        assert "delegated administrator" in result["message"]
        assert "SraAgentCustomerRole must allow" not in result["message"]

    def test_a_plain_refusal_of_the_same_call_still_names_the_grant(self):
        # The other side of that branch: the same operation denied by an ordinary AccessDenied is a
        # missing permission, and the two must not collapse into one message.
        result = self.deny("guardduty", "describe_organization_configuration")
        assert (
            "SraAgentCustomerRole must allow guardduty:DescribeOrganizationConfiguration"
            in result["message"]
        )
        assert "delegated administrator" not in result["message"]

    def test_a_refused_assume_role_is_not_answered_with_the_operations_grant(self):
        # Found by running a real assessment against an organization whose member accounts have no
        # customer role: assuming it is itself an authorized call, so every operation in that
        # account fails with an AccessDenied naming sts:AssumeRole. The run never reached GuardDuty,
        # so "SraAgentCustomerRole must allow guardduty:ListDetectors" describes a permission on a
        # role that was never assumed, repeated for every check in the account.
        error = {
            "Error": {
                "Code": "AccessDenied",
                "Message": (
                    f"User: arn:aws:sts::{CALLER}:assumed-role/ReadOnly/x is not authorized to "
                    "perform: sts:AssumeRole on resource: "
                    f"arn:aws:iam::{ROLE_ACCOUNT}:role/SraAgentCustomerRole"
                ),
            }
        }

        def raise_it(client):
            """Raise the refusal.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        with patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-west-2", "list_detectors", raise_it)
        assert result["error_type"] == "access_denied"
        assert "sts:AssumeRole" in result["message"]
        assert "SraAgentCustomerRole must allow" not in result["message"]

    def test_a_refusal_of_the_operation_itself_is_still_answered(self):
        # The other side of that gate: when AWS names the operation's own action as the one it
        # refused, that is the missing grant this was written to report.
        error = {
            "Error": {
                "Code": "AccessDenied",
                "Message": (
                    f"User: arn:aws:sts::{ROLE_ACCOUNT}:assumed-role/SraAgentCustomerRole/x is not "
                    "authorized to perform: guardduty:ListDetectors"
                ),
            }
        }

        def raise_it(client):
            """Raise the refusal.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        # Routed into the account the refused role lives in, which is the situation the message
        # describes: the call was made as SraAgentCustomerRole there.
        with patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock()):
            with target_account(ROLE_ACCOUNT):
                result = safe_call("guardduty", "us-west-2", "list_detectors", raise_it)
        assert "SraAgentCustomerRole must allow guardduty:ListDetectors" in result["message"]

    @pytest.mark.parametrize("error_code", sorted(_EXPIRED_CREDS_CODES))
    def test_an_expired_token_is_not_answered_with_a_grant_to_add(self, error_code):
        # The trap in gating on ErrorType rather than the code: _classify_error maps the expired
        # credential codes to access_denied as well, so a token still expired after the one-shot
        # refresh would be told to add an IAM action. The credentials are stale; the policy is
        # whatever it was, and naming an action states the wrong fix with full confidence.
        result = self.deny("securityhub", "describe_hub", code=error_code)
        assert result["error_type"] == "access_denied"
        assert "SraAgentCustomerRole" not in result["message"]

    def test_a_role_that_cannot_be_assumed_names_no_action(self):
        # Classified access_denied like the rest, but the missing thing is the role itself, so
        # naming an action it should allow would point at a policy that does not exist yet.
        def raise_it(client):
            """Raise the assume-role failure.

            Args:
                client: The boto3 client, unused.

            Raises:
                AssumeRoleFailed: Always.
            """
            raise AssumeRoleFailed(AUDIT, "no such role")

        with patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-east-1", "get_member_detectors", raise_it)
        assert result["error_type"] == "access_denied"
        assert "SraAgentCustomerRole must allow" not in result["message"]


class TestAnAssumeRoleRefusalArrivingAsAClientError:
    """What an sts:AssumeRole refusal means when it reaches the ClientError branch.

    The customer role's own AssumeRole cannot arrive here: credentials.py makes it, types a refusal
    as AssumeRoleRefused, and resolves the ambient credentials before asking. So a ClientError
    naming sts:AssumeRole is the ambient credentials' own configured role being refused, and
    nothing about it may be charged to the account being routed to, whatever its message names.
    That used to be decided by a regex over the resource ARN.
    """

    ASSUME_REFUSAL = {
        "Error": {
            "Code": "AccessDenied",
            "Message": (
                "User: arn:aws:sts::111111111111:assumed-role/Caller/session is not authorized "
                "to perform: sts:AssumeRole on resource: "
                f"arn:aws:iam::{AUDIT}:role/SraAgentCustomerRole"
            ),
        }
    }

    def raise_it(self, client):
        """Raise the refusal.

        Args:
            client: The boto3 client, unused.

        Raises:
            ClientError: Always.
        """
        raise ClientError(self.ASSUME_REFUSAL, "GetDetector")

    @patch("sra_agent_core.helpers.client.session_for")
    def test_it_is_not_remembered_even_when_the_message_names_the_routed_account(
        self, mock_session_for
    ):
        # The regex would have charged this one: the ARN names the routed account. It is still the
        # ambient chain's refusal, because the routed account's AssumeRole never reaches here.
        mock_session_for.return_value.client.return_value = MagicMock()
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-east-1", "get_detector", self.raise_it)

        assert result["error_type"] == "access_denied"
        assert credentials_module._remembered_refusal(AUDIT) == ""

    @patch("sra_agent_core.helpers.client.session_for")
    def test_it_is_never_reported_as_a_missing_role(self, mock_session_for):
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-east-1", "get_detector", self.raise_it)

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "deploy it there" not in result["message"]

    @patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock())
    def test_it_says_the_agents_own_credentials_are_what_to_fix(self, _):
        result = safe_call("guardduty", "us-east-1", "get_detector", self.raise_it)

        assert "the agent's own credentials" in result["message"]
        # And names no grant: the operation's action is not what was refused.
        assert "must allow" not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_missing_grant_on_the_role_is_not_remembered_as_a_missing_role(
        self, mock_session_for
    ):
        # The role exists and is missing an action. Remembering that would stop every other read in
        # the account, including the ones the role does allow.
        mock_session_for.return_value.client.return_value = MagicMock()
        error_response = {
            "Error": {
                "Code": "AccessDeniedException",
                "Message": (
                    f"User: arn:aws:sts::{AUDIT}:assumed-role/SraAgentCustomerRole/s is not "
                    "authorized to perform: guardduty:GetDetector"
                ),
            }
        }

        def raise_it(client):
            raise ClientError(error_response, "GetDetector")

        with target_account(AUDIT):
            result = safe_call("guardduty", "us-east-1", "get_detector", raise_it)

        assert credentials_module._remembered_refusal(AUDIT) == ""
        assert "must allow guardduty:GetDetector" in result["message"]


# Signed requests, which is what triggers the deferred AssumeRole. Neither reaches the network: the
# refusal is raised while signing.
_LIST_DETECTORS = lambda client: client.list_detectors()  # noqa: E731
_DESCRIBE_RULES = lambda client: client.describe_config_rules()  # noqa: E731


class TestARefusedAssumeRoleEndToEnd:
    """The typed refusal, from the fetch that makes it to the classification a report groups by.

    Nothing between the two is patched except the AssumeRole itself, so this is the path a routed
    read into an account with no role takes: the client signs, the deferred fetch runs, STS refuses.
    """

    @pytest.fixture
    def refusing_sts(self, monkeypatch):
        """Make every AssumeRole for the customer role come back AccessDenied.

        Args:
            monkeypatch: The pytest fixture.
        """
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDAMBIENT")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
        credentials_module.clear_credential_caches()

        def refuse(self):
            raise ClientError(
                {"Error": {"Code": "AccessDenied", "Message": "not authorized: sts:AssumeRole"}},
                "AssumeRole",
            )

        monkeypatch.setattr(
            "sra_agent_core.helpers.credentials.AssumeRoleCredentialFetcher.fetch_credentials",
            refuse,
        )
        yield
        credentials_module.clear_credential_caches()

    def test_an_account_the_stackset_never_reached_says_deploy_the_role(self, refusing_sts):
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", _LIST_DETECTORS)

        assert result["error_type"] == ErrorType.ROLE_NOT_DEPLOYED
        assert "deploy it there rather than adjusting permissions" in result["message"]
        assert "SraAgentCustomerRole must allow" not in result["message"]

    def test_the_first_refusal_and_the_replay_read_alike(self, refusing_sts):
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            first = safe_call("guardduty", "us-west-2", "list_detectors", _LIST_DETECTORS)
            second = safe_call("config", "us-west-2", "describe_config_rules", _DESCRIBE_RULES)

        assert first["error_type"] == second["error_type"] == ErrorType.ROLE_NOT_DEPLOYED
        assert "not authorized: sts:AssumeRole" in credentials_module._remembered_refusal(AUDIT)

    def test_where_the_stackset_did_reach_it_stays_access_denied(self, refusing_sts):
        record_role_deployments({AUDIT: True})
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", _LIST_DETECTORS)

        assert result["error_type"] == ErrorType.ACCESS_DENIED


class TestARefusalWithADeploymentRecordBehindIt:
    """The one case where an unreachable account is told apart from a refusing one.

    Both arrive as an AccessDenied that AWS words identically, so the split is never inferred from
    the error: it comes from ``role_deployment``, populated once per assessment from the StackSet's
    own instance list. What these tests pin is that the authority is *required* -- the interesting
    assertions are the ones where a refusal keeps access_denied because nothing established the
    stronger claim.

    Reclassification and not merely rewording, because the value is what the report groups by. A
    hundred accounts a rollout has not reached counted in the same row as one genuine permissions
    defect is the outcome this exists to prevent.
    """

    ASSUME_REFUSAL = {
        "Error": {
            "Code": "AccessDenied",
            "Message": (
                "User: arn:aws:sts::111111111111:assumed-role/ReadOnly/x is not authorized to "
                f"perform: sts:AssumeRole on resource: arn:aws:iam::{AUDIT}:role/"
                "SraAgentCustomerRole"
            ),
        }
    }

    def refuse_assume(self):
        """Refuse a call the way an account with no role to assume does.

        Returns:
            A callable for safe_call that raises the deferred AssumeRole refusal.
        """

        def raise_it(client):
            """Raise the refusal as the deferred fetch types it.

            Args:
                client: The boto3 client, unused.

            Raises:
                AssumeRoleRefused: Always.
            """
            raise AssumeRoleRefused(AUDIT, self.ASSUME_REFUSAL["Error"]["Message"])

        return raise_it

    def refuse_naming(self, account_id):
        """Refuse the way a role in some *other* account does.

        Args:
            account_id: The account AWS names in the resource ARN, which is not the routed one.

        Returns:
            A callable for safe_call that raises a refusal about that account.
        """
        error = {
            "Error": {
                "Code": "AccessDenied",
                "Message": (
                    "User: arn:aws:sts::111111111111:assumed-role/ReadOnly/x is not authorized to "
                    f"perform: sts:AssumeRole on resource: arn:aws:iam::{account_id}:role/"
                    "SomeOtherRole"
                ),
            }
        }

        def raise_it(client):
            """Raise the refusal.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        return raise_it

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_refusal_about_another_account_is_not_charged_here(self, mock_session_for):
        # A ClientError naming sts:AssumeRole is the ambient chain's refusal, since the customer
        # role's own arrives typed as AssumeRoleRefused. So it never reads as a missing role here,
        # whatever the deployment record says.
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments({"555555555555": True})
        with target_account(AUDIT):
            result = safe_call(
                "guardduty", "us-west-2", "list_detectors", self.refuse_naming("999999999999")
            )

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "deploy it there" not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_refusal_from_an_account_the_stackset_never_reached_says_deploy_the_role(
        self, mock_session_for
    ):
        # session_for is patched for the reason the neighbouring classes patch it: a routed call
        # resolves the ambient credential chain first, and what this test is about is what happens
        # after that succeeds. Left real, the result would depend on whether the host running the
        # test happens to have credentials.
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", self.refuse_assume())

        assert result["error_type"] == ErrorType.ROLE_NOT_DEPLOYED
        assert "deploy it there rather than adjusting permissions" in result["message"]
        # And emphatically not the other advice. Sending a reader to add an action to a role that
        # does not exist is the failure this value was added to stop.
        assert "SraAgentCustomerRole must allow" not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_the_same_refusal_stays_access_denied_where_the_stackset_did_reach(
        self, mock_session_for
    ):
        # The role is deployed, so what is left is a trust policy or an SCP refusing us -- which is
        # a permissions problem and must keep reading as one.
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments({AUDIT: True})
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", self.refuse_assume())

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "deploy it there" not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_the_same_refusal_stays_access_denied_with_no_record_at_all(self, mock_session_for):
        # No authority is the common case, not an edge: it is every customer who deployed the role
        # per-account and every run whose agent lacks cloudformation:ListStackInstances.
        mock_session_for.return_value.client.return_value = MagicMock()
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", self.refuse_assume())

        assert result["error_type"] == ErrorType.ACCESS_DENIED

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_refusal_from_the_management_account_names_both_remedies(self, mock_session_for):
        # A run from the audit account may leave the management account without a role on purpose.
        # Which of the two the customer meant is theirs to say, so both are named. Still
        # access_denied: the refusal cannot tell a missing role from one that does not trust us.
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments(None, management_account_id=AUDIT)
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", self.refuse_assume())

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "organization management account" in result["message"]
        assert "deploy SraAgentCustomerRole there" in result["message"]
        assert f"{MANAGEMENT_ROLE_ENV}=none" in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_remembered_management_refusal_names_both_remedies_too(self, mock_session_for):
        # Every read after the first arrives through the remembered refusal, and must say the same.
        mock_session_for.side_effect = AssumeRoleRefused(AUDIT, "refused a moment ago")
        record_role_deployments(None, management_account_id=AUDIT)
        with target_account(AUDIT):
            result = safe_call("config", "us-east-1", "describe_config_rules", lambda c: {})

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert f"{MANAGEMENT_ROLE_ENV}=none" in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_another_accounts_refusal_gets_no_management_advice(self, mock_session_for):
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments(None, management_account_id="999999999999")
        with target_account(AUDIT):
            result = safe_call("guardduty", "us-west-2", "list_detectors", self.refuse_assume())

        assert MANAGEMENT_ROLE_ENV not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_refusal_naming_some_other_role_gets_no_management_advice(self, mock_session_for):
        # The same agreement test as the stronger claim: AWS has to be talking about the account.
        mock_session_for.return_value.client.return_value = MagicMock()
        record_role_deployments(None, management_account_id=AUDIT)
        with target_account(AUDIT):
            result = safe_call(
                "guardduty", "us-west-2", "list_detectors", self.refuse_naming("999999999999")
            )

        assert MANAGEMENT_ROLE_ENV not in result["message"]

    @patch("sra_agent_core.helpers.client.session_for")
    def test_a_remembered_refusal_is_reclassified_too(self, mock_session_for):
        # The second and every later read of an unreachable account short-circuits in session_for
        # and arrives as AssumeRoleRefused, the subclass that means the target account. It is the
        # branch above already classified, so it has to reach the same answer -- otherwise one
        # account's first check would report a missing role and every check after it a permissions
        # problem.
        mock_session_for.side_effect = AssumeRoleRefused(AUDIT, "refused a moment ago")
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            result = safe_call("config", "us-east-1", "describe_config_rules", lambda c: {})

        assert result["error_type"] == ErrorType.ROLE_NOT_DEPLOYED

    @patch("sra_agent_core.helpers.client.session_for")
    def test_no_ambient_credentials_is_never_reported_as_a_missing_role(self, mock_session_for):
        # Found by a test that failed rather than by reading the code: in a sandbox with no ambient
        # credentials, *every* routed call fails here, and keyed on the account id alone the run
        # would have told the customer that the role was missing from every account in their
        # organization while the actual fault was that the agent had no credentials at all.
        reason = "no ambient credentials resolved to assume from"
        mock_session_for.side_effect = AssumeRoleNotAttempted(AUDIT, reason, reason)
        record_role_deployments({AUDIT: False})
        with target_account(AUDIT):
            result = safe_call("config", "us-east-1", "describe_config_rules", lambda c: {})

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "deploy it there" not in result["message"]
        assert sanitized_message(result).endswith(
            "; the agent could not attempt the assume: no ambient credentials resolved to assume "
            "from"
        )

    def test_a_malformed_account_id_is_never_reported_as_a_missing_role(self):
        # The other half of why the two subclasses exist. A malformed account id is a defect in
        # this package's own routing, and it is absent from any real deployment map by construction
        # -- so keyed on the map alone it would read as an undeployed role and send the customer to
        # deploy a template into an account that does not exist. Needs no patching: session_for
        # rejects the id before it looks at any credentials.
        record_role_deployments({AUDIT: True})
        with target_account("not-an-account"):
            result = safe_call("config", "us-east-1", "describe_config_rules", lambda c: {})

        assert result["error_type"] == ErrorType.ACCESS_DENIED

    @patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock())
    def test_an_unrouted_call_is_never_reported_as_a_missing_role(self, _):
        # Outside any routing block the call used the agent's own credentials and assumed nothing,
        # so no customer role is in the question. A map that happens not to mention the agent's own
        # account must not turn its refusals into a claim about a role never involved.
        record_role_deployments({AUDIT: True})
        result = safe_call(
            "guardduty", "us-west-2", "list_detectors", self.refuse_naming("111111111111")
        )

        assert result["error_type"] == ErrorType.ACCESS_DENIED

    @patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock())
    def test_a_plain_operation_refusal_is_untouched_by_the_record(self, _):
        # The gate is AWS's own refused action, not the deployment record. An account whose role is
        # missing one grant still gets the grant named, even where the record says the role is
        # absent -- because if AWS refused the operation rather than the AssumeRole, the role was
        # reached.
        error = {
            "Error": {
                "Code": "AccessDenied",
                "Message": (
                    f"User: arn:aws:sts::{AUDIT}:assumed-role/SraAgentCustomerRole/x is not "
                    "authorized to perform: guardduty:ListDetectors"
                ),
            }
        }

        def raise_it(client):
            """Raise the refusal.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        record_role_deployments({AUDIT: False})
        with patch("sra_agent_core.helpers.client.session_for") as mock_session_for:
            mock_session_for.return_value.client.return_value = MagicMock()
            with target_account(AUDIT):
                result = safe_call("guardduty", "us-west-2", "list_detectors", raise_it)

        assert result["error_type"] == ErrorType.ACCESS_DENIED
        assert "must allow guardduty:ListDetectors" in result["message"]


class TestCallCounting:
    """safe_call is the one chokepoint every boto3 call passes through, so it is where the AWS
    call totals behind the wall-clock claims are counted.

    What these protect is the accounting rather than the plumbing: a total that counted attempts as
    calls, or that put a throttle in the wrong tally, would still look like a working counter.
    """

    def test_a_served_call_is_counted_against_the_run(self):
        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                safe_call("securityhub", "us-east-1", "describe_hub", lambda c: {"HubArn": "arn"})
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["faulted"] == 0
        assert snapshot["by_service"] == {"securityhub": 1}
        assert snapshot["by_error_type"] == {}

    def test_a_throttle_is_counted_as_throttled(self):
        """The tally AWS refusals land in, which ``elapsed_seconds`` alone cannot distinguish."""
        error = {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}

        def raise_it(client):
            """Raise a throttle.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("guardduty", "us-east-1", "get_detector", raise_it)
        assert result["error_type"] == ErrorType.THROTTLED
        snapshot = counters.snapshot()
        assert snapshot["throttled"] == 1
        assert snapshot["faulted"] == 1
        assert snapshot["calls"] == 1
        assert snapshot["by_error_type"] == {"throttled": 1}

    def test_security_hubs_429_is_counted_as_throttled(self):
        """Security Hub throttles with LimitExceededException, not ThrottlingException."""
        error = {
            "Error": {"Code": "LimitExceededException", "Message": "Rate exceeded"},
            "ResponseMetadata": {"HTTPStatusCode": 429},
        }

        def raise_it(client):
            raise ClientError(error, "GetFindings")

        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                safe_call("securityhub", "us-east-1", "get_findings", raise_it)
        assert counters.snapshot()["throttled"] == 1

    def test_an_expired_credential_refresh_reports_one_call_not_two(self):
        """The refresh retries a call rather than ending one, so the logical call is counted once.

        This is the accounting mistake a naive counter makes, and it would inflate every long run's
        total by however many times its credentials rotated.
        """
        expired = {"Error": {"Code": sorted(_EXPIRED_CREDS_CODES)[0], "Message": "expired"}}
        calls = {"n": 0}

        def fail_then_succeed(client):
            """Raise an expired-credential error once, then succeed.

            Args:
                client: The boto3 client, unused.

            Returns:
                A minimal successful payload on the second attempt.

            Raises:
                ClientError: On the first attempt only.
            """
            calls["n"] += 1
            if calls["n"] == 1:
                raise ClientError(expired, "Op")
            return {"ok": True}

        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("config", "us-east-1", "describe_x", fail_then_succeed)
        assert result["status"] == "success"
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["credential_refreshes"] == 1
        assert snapshot["faulted"] == 0

    def test_an_unreachable_role_is_counted_under_its_classification(self):
        """Counted as the error type the report shows, which for this is access_denied.

        Not a fault, and that is the point: an account the run cannot assume into is a coverage
        problem, and a role rollout still in progress would otherwise report a fault per check per
        account. The tally the reader goes to for it is ``by_error_type``, read against
        ``unassessed``.

        Whether access_denied is the right classification for a malformed account id is a question
        about ``_role_refusal`` and not about the counter -- the counter's job is to agree with what
        the report says, so that a fault total and a findings file never tell different stories.
        """

        def raise_it(client):
            """Raise a role failure.

            Args:
                client: The boto3 client, unused.

            Raises:
                AssumeRoleNotAttempted: Always.
            """
            raise AssumeRoleNotAttempted(
                AUDIT, "not a 12-digit AWS account id", "not a 12-digit AWS account id"
            )

        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("guardduty", "us-west-2", "list_detectors", raise_it)
        assert result["error_type"] == ErrorType.ACCESS_DENIED
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["faulted"] == 0
        assert snapshot["throttled"] == 0
        assert snapshot["by_error_type"] == {"access_denied": 1}

    def test_a_service_that_is_not_enabled_is_not_counted_as_a_fault(self):
        """The read that grades SRA-GUARDDUTY-01, and the reason ``faulted`` was narrowed.

        A bare organization answers not_enabled to a large share of an assessment's calls, and every
        one of those answers becomes a finding. Counted as failures they made a correct run look
        broken.
        """
        error = {"Error": {"Code": "InvalidAccessException", "Message": "not subscribed"}}

        def raise_it(client):
            """Raise a not-enabled error.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "Op")

        with count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)
        assert result["error_type"] == ErrorType.NOT_ENABLED
        snapshot = counters.snapshot()
        assert snapshot["calls"] == 1
        assert snapshot["faulted"] == 0
        assert snapshot["by_error_type"] == {"not_enabled": 1}

    def test_counting_off_an_assessment_path_costs_nothing(self):
        """A direct MCP tool call is not inside a run, and must not accumulate into one."""
        with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
            result = safe_call("securityhub", "us-east-1", "describe_hub", lambda c: {"ok": True})
        assert result["status"] == "success"
        assert current_counters() is None


class TestEveryErrorNamesItsOperation:
    """Every error safe_call returns carries ``operation``; one raised also carries ``code``."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_generic_exception_carries_its_class_name_as_code(self, mock_boto3_client):
        mock_boto3_client.return_value = MagicMock()

        def raise_it(client):
            raise ValueError("connect to https://guardduty.internal.example failed")

        result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        assert result["operation"] == "guardduty.list_detectors"
        assert result["code"] == "ValueError"

    def test_a_botocore_exception_names_its_class_and_not_its_text(self):
        def raise_it(client):
            raise NoCredentialsError()

        with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        assert unquote(sanitized_message(result)) == (
            f"guardduty.list_detectors: NoCredentialsError: {error_summary('unexpected')}"
        )
        assert "Unable to locate credentials" in result["message"]

    def test_a_class_name_not_in_aws_code_shape_is_not_passed_on(self):
        odd = type("Odd Name", (Exception,), {})

        def raise_it(client):
            raise odd("x")

        with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        assert result["code"] == "UnknownError"

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_callable_returning_none_carries_operation(self, mock_boto3_client):
        mock_boto3_client.return_value = MagicMock()

        result = safe_call("securityhub", "us-east-1", "describe_hub", lambda client: None)

        assert result["operation"] == "securityhub.describe_hub"
        assert "code" not in result

    @patch("sra_agent_core.helpers.client.session_for")
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_an_unassumable_account_carries_operation(self, mock_boto3_client, mock_session_for):
        mock_boto3_client.return_value = MagicMock()
        mock_session_for.side_effect = AssumeRoleFailed(AUDIT, "the role is not deployed there")

        with target_account(AUDIT):
            result = safe_call(
                "config", "us-east-1", "describe_configuration_recorders", lambda c: {}
            )

        assert result["status"] == "error"
        assert result["operation"] == "config.describe_configuration_recorders"
        assert "code" not in result


class TestAnUnassumableAccountsSafeMessage:
    """An unassumable account's caller-safe message keeps the account and safe_call's advice."""

    LEAKED = f"An error occurred (AccessDenied): User {LEAKED_ARN} is not authorized"
    PREFIX = f"config.describe_config_rules: cannot assume SraAgentCustomerRole in {AUDIT}"

    def _read(self, exc):
        with patch("sra_agent_core.helpers.client.session_for", side_effect=exc):
            with target_account(AUDIT):
                return safe_call("config", "us-east-1", "describe_config_rules", lambda c: {})

    def test_a_management_account_refusal_names_both_remedies(self):
        record_role_deployments(None, management_account_id=AUDIT)

        message = sanitized_message(self._read(AssumeRoleRefused(AUDIT, self.LEAKED)))

        assert message.startswith(f"{self.PREFIX}; this is the organization management account")
        assert f"{MANAGEMENT_ROLE_ENV}=none" in message
        assert LEAKED_ARN not in message

    def test_an_undeployed_role_says_to_deploy(self):
        record_role_deployments({AUDIT: False})

        message = sanitized_message(self._read(AssumeRoleRefused(AUDIT, self.LEAKED)))

        assert message == (
            f"{self.PREFIX}; the role deployment reports no assessment role in this account, so "
            "deploy it there rather than adjusting permissions"
        )

    def test_a_refusal_with_no_record_names_a_missing_role_and_its_trust_not_a_grant(self):
        message = sanitized_message(self._read(AssumeRoleRefused(AUDIT, self.LEAKED)))

        assert message == (
            f"{self.PREFIX}; SraAgentCustomerRole is not deployed there, or its trust does not "
            "name the operator role, or a policy denies sts:AssumeRole"
        )

    def test_a_refusal_by_a_recorded_role_points_at_its_trust_only(self):
        # The record says the role is there, so the message does not say it may be missing.
        record_role_deployments({AUDIT: True})

        message = sanitized_message(self._read(AssumeRoleRefused(AUDIT, self.LEAKED)))

        assert message == (
            f"{self.PREFIX}; SraAgentCustomerRole there refused this agent's identity, so check "
            "that its trust names the operator role and that no policy denies sts:AssumeRole"
        )

    def test_a_malformed_account_id_is_kept_out_of_the_message(self):
        reason = "not a 12-digit AWS account id"
        message = sanitized_message(
            self._read(AssumeRoleNotAttempted(f"acct {LEAKED_ARN}", reason, reason))
        )

        assert message == (
            "config.describe_config_rules: cannot assume SraAgentCustomerRole in a malformed "
            "account id; the agent could not attempt the assume: not a 12-digit AWS account id"
        )

    def test_an_assume_not_attempted_sends_its_safe_reason_not_botocores_text(self):
        exc = AssumeRoleNotAttempted(
            AUDIT,
            f"cannot resolve ambient credentials: {LEAKED_ARN}",
            "cannot resolve ambient credentials (CredentialRetrievalError)",
        )
        message = sanitized_message(self._read(exc))

        assert message == (
            f"{self.PREFIX}; the agent could not attempt the assume: cannot resolve ambient "
            "credentials (CredentialRetrievalError)"
        )


class TestTheDocumentedRemediesSurviveSanitizing:
    """The remedies the README's "What AccessDenied means" lists reach the caller-safe message."""

    def _sanitized(self, service, operation, code, message):
        def raise_it(client):
            raise ClientError({"Error": {"Code": code, "Message": message}}, "Op")

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            return sanitized_message(safe_call(service, "us-east-1", operation, raise_it))

    def test_a_missing_grant_names_the_action(self):
        message = self._sanitized(
            "guardduty",
            "list_detectors",
            "AccessDeniedException",
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors",
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; the identity this server runs as "
            "(SraAgentOperatorRole, in the documented setup) must allow guardduty:ListDetectors"
        )

    def test_a_routed_missing_grant_names_the_customer_role(self):
        with patch("sra_agent_core.helpers.client.session_for") as session_for:
            session_for.return_value.client.return_value = MagicMock()
            with target_account(AUDIT):
                message = self._sanitized(
                    "guardduty",
                    "list_detectors",
                    "AccessDeniedException",
                    f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors",
                )

        assert message.endswith("; SraAgentCustomerRole must allow guardduty:ListDetectors")
        assert LEAKED_ARN not in message

    def test_a_missing_delegation_says_to_register_one(self):
        message = self._sanitized(
            "guardduty",
            "list_organization_admin_accounts",
            "OrganizationAccessDeniedException",
            f"{LEAKED_ARN} is not the delegated administrator",
        )

        assert "this account is not the delegated administrator" in message
        assert "check the agent's IAM permissions" not in message
        assert LEAKED_ARN not in message

    def test_a_throttle_says_it_is_a_rate_limit(self):
        message = self._sanitized(
            "guardduty", "list_detectors", "ThrottlingException", f"Rate exceeded for {LEAKED_ARN}"
        )

        assert "this is a rate limit rather than anything missing in the account" in message
        assert LEAKED_ARN not in message

    def test_a_refused_ambient_assume_says_to_fix_the_agents_credentials(self):
        message = self._sanitized(
            "guardduty",
            "list_detectors",
            "AccessDenied",
            f"User: {LEAKED_ARN} is not authorized to perform: sts:AssumeRole on resource: x",
        )

        assert message.endswith("so fix the credentials the agent runs as")
        assert LEAKED_ARN not in message

    def test_a_refused_ambient_assume_names_the_action_in_the_policy_clause(self):
        # The ambient clause ends on the credentials, so "it" after it would read as them.
        message = self._sanitized(
            "guardduty",
            "list_detectors",
            "AccessDenied",
            f"User: {LEAKED_ARN} is not authorized to perform: sts:AssumeRole on resource: x "
            "because no identity-based policy allows the sts:AssumeRole action",
        )

        assert unquote(message).startswith(
            "guardduty.list_detectors: AccessDenied; the refused sts:AssumeRole is the one"
        )
        assert message.endswith(
            "so fix the credentials the agent runs as; "
            "no identity-based policy allows sts:AssumeRole"
        )

    def test_a_refusal_of_another_action_names_that_action_not_the_grant(self):
        message = self._sanitized(
            "guardduty",
            "list_detectors",
            "AccessDeniedException",
            f"User: {LEAKED_ARN} is not authorized to perform: kms:Decrypt on resource: "
            f"{LEAKED_ARN}",
        )

        assert (
            unquote(message)
            == "guardduty.list_detectors: AccessDeniedException; AWS refused kms:Decrypt"
        )

    def test_a_refused_action_longer_than_iam_allows_is_not_passed_on(self):
        message = self._sanitized(
            "guardduty",
            "list_detectors",
            "AccessDeniedException",
            f"User: {LEAKED_ARN} is not authorized to perform: kms:{'D' * 129} on resource: x",
        )

        assert "AWS refused" not in message
        assert "D" * 129 not in message

    @pytest.mark.parametrize("code", [f"Denied for {LEAKED_ARN}", "", "x" * 129])
    def test_an_error_code_not_in_aws_shape_is_not_passed_on(self, code):
        def raise_it(client):
            raise ClientError({"Error": {"Code": code, "Message": "m"}}, "Op")

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            result = safe_call("example", "us-east-1", "describe_thing", raise_it)

        assert result["code"] == "UnknownError"
        assert LEAKED_ARN not in sanitized_message(result)

    def test_a_refusal_with_no_remedy_keeps_the_summary(self):
        # An operation the permissions manifest does not list gets no grant suggestion.
        message = self._sanitized(
            "example", "describe_thing", "AccessDeniedException", f"User: {LEAKED_ARN} denied"
        )

        assert unquote(message) == (
            f"example.describe_thing: AccessDeniedException: "
            f"{error_summary(ErrorType.ACCESS_DENIED.value)}"
        )


class TestARefusalNamesThePolicyTypeThatRefused:
    """An AccessDenied names the policy type IAM says refused; only the role's own gets a grant."""

    def _sanitized(self, message, code="AccessDeniedException"):
        def raise_it(client):
            raise ClientError({"Error": {"Code": code, "Message": message}}, "Op")

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)
        return sanitized_message(result)

    @pytest.mark.parametrize(
        "policy, article",
        [
            ("service control policy", "a"),
            ("resource control policy", "a"),
            ("permissions boundary", "a"),
            ("session policy", "a"),
            ("resource-based policy", "a"),
            ("VPC endpoint policy", "a"),
            ("identity-based policy", "an"),
        ],
    )
    def test_an_explicit_deny_names_the_policy_type_and_no_grant(self, policy, article):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors on "
            f"resource: {LEAKED_ARN} with an explicit deny in {article} {policy}"
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; an explicit deny in "
            f"{article} {policy} refused it"
        )

    def test_an_implicit_deny_names_the_policy_type_and_keeps_the_grant(self):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors because "
            "no identity-based policy allows the guardduty:ListDetectors action"
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; the identity this server runs as "
            "(SraAgentOperatorRole, in the documented setup) must allow guardduty:ListDetectors; "
            "no identity-based policy allows it"
        )

    def test_the_policy_clause_follows_the_refused_action_it_is_about(self):
        # "it" is the action named just before the clause, not the operation.
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: kms:Decrypt on resource: "
            f"{LEAKED_ARN} because no identity-based policy allows the kms:Decrypt action"
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; AWS refused kms:Decrypt; "
            "no identity-based policy allows it"
        )

    def test_an_explicit_deny_follows_the_refused_action_it_is_about(self):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: kms:Decrypt on resource: "
            f"{LEAKED_ARN} with an explicit deny in a service control policy"
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; AWS refused kms:Decrypt; "
            "an explicit deny in a service control policy refused it"
        )

    def test_another_policy_type_follows_the_refused_action_it_is_about(self):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: kms:Decrypt on resource: "
            f"{LEAKED_ARN} because no service control policy allows the kms:Decrypt action"
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDeniedException; AWS refused kms:Decrypt; "
            "no service control policy allows it"
        )

    def test_a_refused_action_named_differently_from_the_call_is_named(self):
        # list_objects_v2 authorizes as s3:ListBucket, which the operation name does not give, and
        # it is a custom-context grant, so no grant clause names it either.
        def raise_it(client):
            raise ClientError(
                {
                    "Error": {
                        "Code": "AccessDenied",
                        "Message": (
                            f"User: {LEAKED_ARN} is not authorized to perform: s3:ListBucket on "
                            f"resource: {LEAKED_ARN} because no identity-based policy allows the "
                            "s3:ListBucket action"
                        ),
                    }
                },
                "ListObjectsV2",
            )

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            result = safe_call("s3", "us-east-1", "list_objects_v2", raise_it)

        assert unquote(sanitized_message(result)) == (
            "s3.list_objects_v2: AccessDenied; AWS refused s3:ListBucket; "
            "no identity-based policy allows it"
        )

    def test_a_refusal_of_the_calls_own_action_is_not_repeated_without_a_grant(self):
        # cloudformation:ListStackInstances is NO_CUSTOMER_GRANT, so there is no grant clause, and
        # "AWS refused cloudformation:ListStackInstances" would only repeat the operation.
        def raise_it(client):
            raise ClientError(
                {
                    "Error": {
                        "Code": "AccessDenied",
                        "Message": (
                            f"User: {LEAKED_ARN} is not authorized to perform: "
                            "cloudformation:ListStackInstances with an explicit deny in a service "
                            "control policy"
                        ),
                    }
                },
                "ListStackInstances",
            )

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            result = safe_call("cloudformation", "us-east-1", "list_stack_instances", raise_it)

        assert unquote(sanitized_message(result)) == (
            "cloudformation.list_stack_instances: AccessDenied; an explicit deny in a service "
            "control policy refused it"
        )

    @pytest.mark.parametrize(
        "policy",
        [
            "service control policy",
            "resource control policy",
            "permissions boundary",
            "session policy",
            "resource-based policy",
            "VPC endpoint policy",
        ],
    )
    def test_an_implicit_deny_outside_the_role_names_the_policy_type_and_no_grant(self, policy):
        # The role may already hold the action: the policy that allows nothing is the one to fix.
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors because "
            f"no {policy} allows the guardduty:ListDetectors action"
        )

        assert (
            unquote(message)
            == f"guardduty.list_detectors: AccessDeniedException; no {policy} allows it"
        )

    def test_the_policy_type_is_matched_whatever_its_case(self):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors with an "
            "explicit deny in a Service Control Policy",
            code="AccessDenied",
        )

        assert unquote(message) == (
            "guardduty.list_detectors: AccessDenied; an explicit deny in a service control policy "
            "refused it"
        )

    def test_a_policy_type_outside_the_list_is_not_passed_on(self):
        message = self._sanitized(
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors with an "
            f"explicit deny in a policy named {LEAKED_ARN}"
        )

        assert "explicit deny" not in message
        assert message.endswith("must allow guardduty:ListDetectors")
        assert LEAKED_ARN not in message

    @pytest.mark.parametrize(
        "refusal, fixes",
        [
            ("with an explicit deny in a service control policy", False),
            ("with an explicit deny in an identity-based policy", False),
            ("because no permissions boundary allows the guardduty:ListDetectors action", False),
            ("because no identity-based policy allows the guardduty:ListDetectors action", True),
            ("", True),
        ],
    )
    def test_grant_fixes_refusal_agrees_with_safe_calls_grant_clause(self, refusal, fixes):
        aws_message = (
            f"User: {LEAKED_ARN} is not authorized to perform: guardduty:ListDetectors {refusal}"
        )

        def raise_it(client):
            raise ClientError(
                {"Error": {"Code": "AccessDeniedException", "Message": aws_message}}, "Op"
            )

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            result = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        assert grant_fixes_refusal(aws_message, {"guardduty:ListDetectors"}) is fixes
        # A failed safe_call keeps AWS's message in "message", which is what callers pass.
        assert grant_fixes_refusal(result["message"], {"guardduty:ListDetectors"}) is fixes
        # The grant clause is there exactly when a grant to the role can fix the refusal.
        assert (GRANT_CLAUSE_MARKER in result["safe_message"]) is fixes

    @pytest.mark.parametrize(
        "aws_message, fixes",
        [
            ("User: u is not authorized to perform: guardduty:ListDetectors on x", True),
            ("User: u is not authorized to perform: sts:AssumeRole on x", False),
            ("User: u is not authorized to perform: kms:Decrypt on x", False),
            ("Access denied", True),
        ],
    )
    def test_grant_fixes_refusal_only_for_a_refused_action_in_the_grant(self, aws_message, fixes):
        assert grant_fixes_refusal(aws_message, {"guardduty:ListDetectors"}) is fixes


class TestTheAssessmentDeadline:
    """safe_call is where the assessment's deadline stops AWS calls being made."""

    def test_no_call_is_made_once_the_deadline_has_passed(self):
        called = []
        with call_deadline(0), count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", side_effect=AssertionError("called")):
                result = safe_call("config", "us-east-1", "describe", called.append)
        assert result["status"] == "error"
        assert result["error_type"] == ErrorType.DEADLINE_EXCEEDED
        assert "deadline" in result["message"]
        # Shaped like every other safe_call error, so sanitized_error passes it on unchanged.
        assert result["operation"] == "config.describe"
        assert result["safe_message"] == result["message"]
        assert called == []
        # Not counted: nothing was sent, and the counters reconcile with CloudTrail.
        assert counters.snapshot()["calls"] == 0

    def test_a_call_inside_the_deadline_is_made_as_usual(self):
        with call_deadline(60):
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("config", "us-east-1", "describe", lambda c: {"ok": True})
        assert result == {"status": "success", "data": {"ok": True}}

    @staticmethod
    def paging_client(requested, delay=0.0):
        """Build a client whose paginator records each page it is asked for.

        Args:
            requested: The list each requested page number is appended to.
            delay: How long the first page takes to arrive, in seconds.

        Returns:
            The client.
        """

        def pages(**kwargs):
            """Yield three pages, recording each as it is requested.

            Args:
                **kwargs: The paginator arguments, unused.

            Yields:
                Each page.
            """
            for number in (1, 2, 3):
                requested.append(number)
                if number == 1:
                    time.sleep(delay)
                yield {"Accounts": [{"Id": str(number)}]}

        client = MagicMock()
        client.get_paginator.return_value.paginate.side_effect = pages
        return client

    def test_a_walk_stops_requesting_pages_once_the_deadline_has_passed(self):
        # One safe_call makes every request of a walk, so the deadline is checked between pages,
        # and the pages already read are not returned as if they were the whole list.
        requested = []
        client = self.paging_client(requested, delay=0.2)
        with call_deadline(0.1), count_calls() as counters:
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=client):
                result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")
        assert requested == [1]
        assert result["status"] == "error"
        assert result["error_type"] == ErrorType.DEADLINE_EXCEEDED
        assert "stopped after 1 page(s)" in result["message"]
        assert result["operation"] == "organizations.list_accounts"
        assert result["safe_message"] == result["message"]
        assert "data" not in result
        assert counters.snapshot()["calls"] == 1

    def test_a_walk_inside_the_deadline_reads_every_page(self):
        requested = []
        with call_deadline(60):
            with patch(
                f"{_SAFE_CALL_MODULE}.get_client", return_value=self.paging_client(requested)
            ):
                result = paginate_all("organizations", "us-east-1", "list_accounts", "Accounts")
        assert requested == [1, 2, 3]
        assert result == {
            "status": "success",
            "data": [{"Id": "1"}, {"Id": "2"}, {"Id": "3"}],
            "truncated": False,
        }

    def test_lifting_the_deadline_lets_the_call_through(self):
        with call_deadline(0), no_call_deadline():
            with patch(f"{_SAFE_CALL_MODULE}.get_client", return_value=MagicMock()):
                result = safe_call("config", "us-east-1", "describe", lambda c: {"ok": True})
        assert result["status"] == "success"
