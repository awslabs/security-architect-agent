# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.assess._evidence, turning a tool call into readable evidence.

The distinction the whole assessment turns on lives here: a lookup that *failed* is not evidence
of anything, and a lookup that *succeeded reporting nothing configured* is a real gap. Collapsing
them is how an assessment reports gaps in an environment it was never allowed to look at, so
``ok`` and ``configured`` are tested separately and against each other.

``gather`` is also the only place the assessment's tool calls are measured, since deleting the
Strands Agent deleted the hook that used to measure them. The metric tests assert the emission
happens and that a failure inside it changes nothing about the lookup.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from conftest import LEAKED_ARN, safe_call_error, sanitized

from sra_agent_core.assess._evidence import (
    Lookup,
    gather,
    not_looked_up,
    organization_intent,
    tool_name_of,
)
from sra_agent_core.assess._verdict import (
    SKIP_INCOMPLETE,
    SKIP_NOT_LOOKED_UP,
    Unassessable,
    skipped,
)
from sra_agent_core.helpers import error_summary, safe_call
from sra_agent_core.helpers.contracts import (
    STATUS_ERROR,
    STATUS_EXCEPTION,
    STATUS_SUCCESS,
    ErrorType,
)
from sra_agent_core.helpers.untrusted import unquote
from sra_agent_core.tools.config_service import check_config_recorder_status

EVIDENCE_MODULE = "sra_agent_core.assess._evidence"


def success(**data):
    """Build a successful ToolResponse.

    Args:
        **data: The response's data payload.

    Returns:
        The ToolResponse.
    """
    return {"status": "success", "data": data}


def failure(error_type="access_denied", message="AccessDenied"):
    """Build a failed ToolResponse.

    Args:
        error_type: The response's error_type.
        message: The response's message.

    Returns:
        The ToolResponse.
    """
    return {"status": "error", "error_type": error_type, "message": message}


class TestLookupOf:
    """Reducing a ToolResponse to a Lookup."""

    def test_a_success_carries_its_data(self):
        lookup = Lookup.of(success(configured=True, name="default"))
        assert lookup.ok
        assert lookup.get("name") == "default"

    def test_a_success_with_non_dict_data_carries_nothing_rather_than_guessing(self):
        lookup = Lookup.of({"status": "success", "data": ["a", "b"]})
        assert lookup.ok
        assert lookup.data == {}

    def test_an_error_carries_its_message_and_no_data(self):
        lookup = Lookup.of(failure(message="not authorized to perform config:Describe"))
        assert not lookup.ok
        assert "not authorized" in lookup.error
        assert lookup.data == {}

    def test_an_error_with_no_message_still_explains_itself(self):
        # A SKIP whose reason is empty explains nothing to the human reading it.
        lookup = Lookup.of({"status": "error", "error_type": "throttled"})
        assert not lookup.ok
        assert "throttled" in lookup.error

    def test_an_error_with_neither_message_nor_type_still_explains_itself(self):
        lookup = Lookup.of({"status": "error"})
        assert lookup.error
        assert "no reason reported" in lookup.error

    def test_a_lookups_data_cannot_be_edited(self):
        lookup = Lookup.of(success(name="default"))
        with pytest.raises(TypeError):
            lookup.data["name"] = "other"


class TestALookupBuiltFromWhatSafeCallActuallyReturns:
    """The one Lookup test that does not hand-build its ToolResponse.

    Every other test here fabricates ``error_type`` as a plain string, which is what a reader
    assumes safe_call stores. It does not: it stores the ``ErrorType`` *member*, and because
    ErrorType is a ``(str, Enum)``, reading that with ``str()`` yields ``"ErrorType.ACCESS_DENIED"``
    rather than ``"access_denied"``.

    That spelling matched nothing. ``rate_limited`` compares against ``ErrorType.THROTTLED.value``,
    so it was false for every real throttle and the "(rate limited)" prefix had never once appeared
    outside a test. And once the classification was promoted into ``Verdict.skip_type``, which
    validates against the skip vocabulary, the mismatch raised ValueError *inside* the handler
    building the SKIP so one refused read cost that service's entire check set for the account
    and reported an internal defect where AWS had said "access denied".

    A hand-built response cannot see any of that. This class exists so that the classification is
    tested against the thing that produces it, and it drives the whole path a predicate takes: an
    AWS error, through safe_call, into a Lookup, out of ``require`` and into a recorded verdict.
    """

    def _refused(self, code, message):
        """Reduce one AWS failure to the Lookup a predicate would read.

        Args:
            code: The AWS error code to raise.
            message: The AWS error message.

        Returns:
            The Lookup, built from safe_call's own response rather than from a literal.
        """

        def denied(client):
            """Fail the way AWS does.

            Args:
                client: The client safe_call built, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError({"Error": {"Code": code, "Message": message}}, "DescribeSomething")

        # session_for is patched for the same reason test_safe_call patches it: the failure under
        # test is the AWS one, not the absence of credentials to sign with.
        with patch("sra_agent_core.helpers.client.session_for"):
            return Lookup.of(safe_call("config", "us-east-1", "DescribeSomething", denied))

    def test_a_refusal_carries_the_vocabularys_spelling_of_access_denied(self):
        lookup = self._refused("AccessDeniedException", "User is not authorized")
        assert lookup.error_type == ErrorType.ACCESS_DENIED.value

    def test_a_refusal_produces_a_verdict_that_can_be_recorded(self):
        # The assertion that fails when the classification is spelled wrong: skipped() validates
        # skip_type, and this is the call the engine makes inside its except Unassessable handler,
        # where a raise costs every check of the service rather than this one.
        lookup = self._refused("AccessDeniedException", "User is not authorized")
        with pytest.raises(Unassessable) as raised:
            lookup.require("the Config recorder")
        verdict = skipped("SRA-CONFIG-01", "us-east-1", str(raised.value), raised.value.skip_type)
        assert verdict.skip_type == ErrorType.ACCESS_DENIED.value

    def test_a_throttle_is_recognised_as_one(self):
        # What was silently untrue before: a throttle asks the reader to run again, and everything
        # that says so keys off this comparison.
        lookup = self._refused("ThrottlingException", "Rate exceeded")
        assert lookup.rate_limited
        with pytest.raises(Unassessable) as raised:
            lookup.require("the Config recorder")
        assert "(rate limited)" in str(raised.value)
        assert raised.value.skip_type == ErrorType.THROTTLED.value


class TestOkVersusConfigured:
    """The distinction between "could not look" and "looked, nothing there"."""

    def test_a_successful_lookup_reporting_configured_is_both(self):
        lookup = Lookup.of(success(configured=True))
        assert lookup.ok
        assert lookup.configured

    def test_a_successful_lookup_reporting_not_configured_is_evidence_of_absence(self):
        # ok and not configured: a real FAIL, because AWS answered and said there is nothing.
        lookup = Lookup.of(success(configured=False))
        assert lookup.ok
        assert not lookup.configured

    def test_a_failed_lookup_is_not_evidence_of_absence(self):
        # not ok and not configured: a SKIP. AccessDenied says nothing about whether the
        # customer configured the resource, and reporting it as a gap is a false FAIL.
        lookup = Lookup.of(failure())
        assert not lookup.ok
        assert not lookup.configured

    def test_configured_alone_cannot_distinguish_the_two(self):
        # Which is exactly why a predicate must branch on ok first. Asserted so the pairing is
        # documented by a test rather than only by a comment.
        denied = Lookup.of(failure())
        absent = Lookup.of(success(configured=False))
        assert denied.configured == absent.configured
        assert denied.ok != absent.ok


class TestLookupFailed:
    """A failure whose reason did not come from a ToolResponse."""

    def test_it_carries_the_supplied_reason(self):
        assert Lookup.failed("the tool returned a list").error == "the tool returned a list"

    def test_an_empty_reason_is_replaced_rather_than_left_blank(self):
        assert Lookup.failed("").error == "the call failed"


class TestReaders:
    """The accessors a predicate uses instead of touching the data dict."""

    def test_get_returns_the_default_when_the_field_is_absent(self):
        assert Lookup.of(success()).get("name", "default") == "default"

    def test_text_treats_null_and_absent_alike(self):
        lookup = Lookup.of(success(name=None))
        assert lookup.text("name") == ""
        assert lookup.text("missing") == ""

    def test_text_stringifies_a_non_string_value(self):
        assert Lookup.of(success(count=3)).text("count") == "3"

    def test_section_returns_a_nested_object(self):
        lookup = Lookup.of(success(recording_status={"last_status": "SUCCESS"}))
        assert lookup.section("recording_status")["last_status"] == "SUCCESS"

    @pytest.mark.parametrize("value", [None, "SUCCESS", 3, ["a"]], ids=str)
    def test_section_never_returns_none_so_a_predicate_can_chain_get(self, value):
        lookup = Lookup.of(success(recording_status=value))
        assert lookup.section("recording_status").get("last_status") is None

    def test_section_of_an_absent_field_is_empty(self):
        assert Lookup.of(success()).section("recording_status") == {}


class TestRequire:
    """The one line every predicate needs before it reads a lookup."""

    def test_a_readable_lookup_passes_through_silently(self):
        assert Lookup.of(success(name="default")).require("the recorder") is None

    def test_a_failed_lookup_raises_the_skip_the_predicate_owes(self):
        # Raising rather than returning False: a predicate that read {} from a failed lookup would
        # conclude the customer configured nothing, which is the false FAIL this all exists to
        # prevent.
        with pytest.raises(Unassessable) as raised:
            Lookup.of(failure(message="not authorized")).require("the AWS Config recorder")
        assert "the AWS Config recorder" in str(raised.value)
        assert "not authorized" in str(raised.value)

    def test_a_lookup_reporting_nothing_configured_is_still_readable(self):
        # The other half of the distinction: "looked, nothing there" is evidence, so require must
        # not stop a predicate from reporting the gap.
        assert Lookup.of(success(configured=False)).require("the recorder") is None

    @pytest.mark.parametrize(
        ("error_type", "expected"),
        [
            (ErrorType.ACCESS_DENIED.value, "access_denied"),
            (ErrorType.NOT_ENABLED.value, "not_enabled"),
            (ErrorType.THROTTLED.value, "throttled"),
        ],
    )
    def test_the_kind_of_failure_rides_on_the_exception(self, error_type, expected):
        # The last point it is known. The engine catching this cannot tell which of a bundle's
        # dozen lookups the predicate required, so a kind left off here is a kind nothing
        # downstream can group, count or act on and "we were refused" and "the service is off"
        # are the same missing verdict with opposite next steps.
        with pytest.raises(Unassessable) as raised:
            Lookup.of(failure(message="no", error_type=error_type)).require("the recorder")
        assert raised.value.skip_type == expected

    def test_a_lookup_nobody_made_says_so_rather_than_reporting_a_failure(self):
        # A deliberate non-call is its own kind of absence: nothing went wrong, the call was not
        # this run's to make, and the remedy is to run from an account that can see it.
        with pytest.raises(Unassessable) as raised:
            Lookup.not_looked_up("this check runs from the audit account").require("the recorder")
        assert raised.value.skip_type == SKIP_NOT_LOOKED_UP

    def test_a_failure_from_outside_a_tool_response_classifies_as_nothing(self):
        # Lookup.failed carries a reason someone wrote rather than an AWS error code, so there is
        # no classification to claim. "" means unclassified, which is honest, where borrowing
        # unexpected would file our own bug as a fact about the environment.
        with pytest.raises(Unassessable) as raised:
            Lookup.failed("the gatherer raised").require("the recorder")
        assert raised.value.skip_type == ""


class TestRequireComplete:
    """The same line for a predicate about to quantify over a bounded list."""

    def test_a_whole_list_passes_through_silently(self):
        assert Lookup.of(success(members=[])).require_complete("the member list") is None

    def test_a_truncated_list_cannot_support_a_conclusion_about_every_entry(self):
        # The failure this guards is a wrong verdict rather than a missing one: the entries past
        # the cap are where the gap would be, so a prefix reports the environment clean.
        with pytest.raises(Unassessable) as raised:
            Lookup.of(success(members=[], truncated=True)).require_complete("the member list")
        assert "the member list" in str(raised.value)
        assert "incomplete" in str(raised.value)

    def test_the_partial_failure_detail_reaches_the_skip_reason(self):
        with pytest.raises(Unassessable) as raised:
            Lookup.of(
                success(truncated=True, error_detail="10000 member cap reached")
            ).require_complete("the member list")
        assert "10000 member cap reached" in str(raised.value)

    def test_a_failed_lookup_still_raises_on_the_reason_it_failed(self):
        # Completeness is the second question. A denial has to keep reporting the denial, not be
        # reworded into a truncation the caller would go looking for a cap to explain.
        with pytest.raises(Unassessable) as raised:
            Lookup.of(failure(message="not authorized")).require_complete("the member list")
        assert "not authorized" in str(raised.value)
        assert "incomplete" not in str(raised.value)

    def test_a_truncation_classifies_as_incomplete_rather_than_as_an_aws_error(self):
        # None of AWS's error types fits: the call succeeded. What is missing is the tail of a list
        # a cap cut off, so the remedy is a higher ceiling or a narrower question, which is not
        # what any of access_denied, not_enabled or throttled would send a reader after.
        with pytest.raises(Unassessable) as raised:
            Lookup.of(success(members=[], truncated=True)).require_complete("the member list")
        assert raised.value.skip_type == SKIP_INCOMPLETE

    def test_a_failed_lookup_keeps_its_own_kind_through_the_completeness_check(self):
        with pytest.raises(Unassessable) as raised:
            Lookup.of(
                failure(message="no", error_type=ErrorType.ACCESS_DENIED.value)
            ).require_complete("the member list")
        assert raised.value.skip_type == ErrorType.ACCESS_DENIED.value

    @pytest.mark.parametrize("flag", [False, None])
    def test_an_untruncated_flag_is_not_read_as_truncation(self, flag):
        # ToolResponseBuilder.truncated omits the key when the result was whole, so both the
        # absent and the explicitly-false spelling have to pass.
        assert Lookup.of(success(truncated=flag)).require_complete("the member list") is None


class TestToolNameOf:
    """The name a call is measured under, derived rather than typed."""

    def test_a_strands_tool_is_named_by_its_tool_name(self):
        assert tool_name_of(check_config_recorder_status) == "check_config_recorder_status"

    def test_a_plain_function_is_named_by_its_function_name(self):
        # What a test substitutes for a tool. Both attributes are read because both reach gather.
        def check_something(region):
            return success()

        assert tool_name_of(check_something) == "check_something"

    def test_something_with_neither_name_still_gets_one(self):
        # An unnamed metric correlates with nothing and an unnamed SKIP reason explains nothing,
        # so there is no path to "".
        class Callable_:
            def __call__(self):
                return success()

        assert tool_name_of(Callable_()) == "Callable_"


def tool(name, result):
    """Build a stand-in for a @tool object that records the arguments it was called with.

    Args:
        name: The name the tool is measured under.
        result: What calling it returns, or an exception instance to raise.

    Returns:
        The callable, carrying a ``calls`` list of the argument tuples it received.
    """

    def call(*args):
        """Record this call and produce the configured result.

        Args:
            *args: Whatever gather forwarded.

        Returns:
            The configured result.

        Raises:
            BaseException: When the configured result is an exception.
        """
        call.calls.append(args)
        if isinstance(result, BaseException):
            raise result
        return result

    call.calls = []
    call.__name__ = name
    return call


class TestGather:
    """Calling a tool, measuring it, and surviving anything it does."""

    def test_a_successful_call_becomes_a_readable_lookup(self):
        lookup = gather(tool("check_config_recorder_status", success(name="default")))
        assert lookup.ok
        assert lookup.get("name") == "default"

    def test_a_failed_call_becomes_a_failed_lookup(self):
        lookup = gather(tool("check_config_recorder_status", failure()))
        assert not lookup.ok
        assert "AccessDenied" in lookup.error

    def test_the_arguments_are_forwarded_to_the_tool(self):
        # Passed through rather than closed over in a thunk at the call site, which is what
        # removes the lambda-with-a-default-argument every loop over regions needed.
        called = tool("list_delegated_administrators", success())
        gather(called, "config.amazonaws.com", "us-west-2")
        assert called.calls == [("config.amazonaws.com", "us-west-2")]

    def test_the_region_keyword_is_not_forwarded_as_an_argument(self):
        # region and detail describe the call for the log line; they are not the tool's arguments.
        called = tool("check_config_recorder_status", success())
        gather(called, "us-west-2", region="us-west-2", detail="config.amazonaws.com")
        assert called.calls == [("us-west-2",)]

    def test_a_raising_tool_costs_this_lookup_and_nothing_more(self):
        # A tool is not supposed to raise, but a predicate must not lose an entire service
        # because one unexpected exception escaped safe_call.
        lookup = gather(tool("check_config_recorder_status", RuntimeError("connection reset")))
        assert not lookup.ok
        assert lookup.error == "check_config_recorder_status raised RuntimeError"

    def test_a_raise_names_the_tool_and_region_in_the_log(self, caplog):
        gather(
            tool("check_config_recorder_status", RuntimeError("connection reset")),
            region="us-west-2",
        )
        logged = " ".join(r.getMessage() for r in caplog.records)
        assert "check_config_recorder_status" in logged
        assert "us-west-2" in logged
        assert "connection reset" in logged

    def test_a_detail_names_which_of_several_calls_failed(self):
        # Two calls to one tool differ only by argument, so the reason has to say which.
        lookup = gather(
            tool("list_delegated_administrators", RuntimeError("reset")),
            detail="config-multiaccountsetup.amazonaws.com",
        )
        assert "config-multiaccountsetup.amazonaws.com" in lookup.error

    def test_a_non_dict_return_is_refused_rather_than_read_as_evidence(self):
        # Calling a @tool object delegates to the undecorated function, which the contract says
        # returns a dict but that passthrough is not documented contract, and guessing at the
        # payload would fabricate evidence.
        lookup = gather(tool("check_config_recorder_status", ["not", "a", "response"]))
        assert not lookup.ok
        assert "not a ToolResponse" in lookup.error
        assert "list" in lookup.error

    def test_a_none_return_is_refused(self):
        lookup = gather(tool("check_config_recorder_status", None))
        assert not lookup.ok
        assert "NoneType" in lookup.error


class TestGatherMetrics:
    """Every assessment lookup lands on the same metric path as the MCP server's."""

    def test_a_successful_call_emits_a_success_metric_under_the_tools_real_name(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(tool("check_config_recorder_status", success(region="us-west-2")))
        kwargs = emit.call_args.kwargs
        # The real tool name, so the metric correlates with the same tool called through MCP.
        assert kwargs["tool_name"] == "check_config_recorder_status"
        assert kwargs["status"] == STATUS_SUCCESS
        assert kwargs["error_type"] is None
        assert kwargs["region"] == "us-west-2"
        assert kwargs["latency_ms"] >= 0

    def test_a_detail_stays_out_of_the_metric_name(self):
        # A tool_name carrying an argument splits one tool's calls across as many metric names as
        # it has arguments, so the dimension stops aggregating.
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(
                tool("list_delegated_administrators", success()),
                detail="config.amazonaws.com",
            )
        assert emit.call_args.kwargs["tool_name"] == "list_delegated_administrators"

    def test_a_failed_call_emits_the_responses_error_type(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(tool("check_config_aggregator", failure(error_type="throttled")))
        kwargs = emit.call_args.kwargs
        assert kwargs["status"] == STATUS_ERROR
        assert kwargs["error_type"] == "throttled"

    def test_a_raising_call_emits_an_exception_metric_naming_the_exception(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(tool("check_config_recorder_status", RuntimeError("connection reset")))
        kwargs = emit.call_args.kwargs
        assert kwargs["status"] == STATUS_EXCEPTION
        assert kwargs["error_type"] == "RuntimeError"

    def test_a_non_dict_return_is_measured_rather_than_going_unrecorded(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(tool("check_config_recorder_status", "surprise"))
        assert emit.call_count == 1

    def test_a_broken_metric_path_does_not_change_what_the_lookup_returned(self):
        # Guarded for the same reason observe_call guards its emit: observability never alters
        # behavior.
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric", side_effect=RuntimeError("no emf")):
            lookup = gather(tool("check_config_recorder_status", success(name="default")))
        assert lookup.ok
        assert lookup.get("name") == "default"

    def test_a_broken_metric_path_does_not_hide_a_failed_lookup(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric", side_effect=RuntimeError("no emf")):
            lookup = gather(tool("check_config_recorder_status", failure()))
        assert not lookup.ok

    def test_a_broken_metric_path_does_not_hide_a_raising_tool(self):
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric", side_effect=RuntimeError("no emf")):
            lookup = gather(tool("check_config_recorder_status", RuntimeError("reset")))
        assert not lookup.ok
        assert "RuntimeError" in lookup.error

    def test_the_metric_region_comes_from_the_response_not_the_argument(self):
        # As on every other call path: the response says where the call actually landed.
        with patch(f"{EVIDENCE_MODULE}.emit_tool_metric") as emit:
            gather(tool("check_config_aggregator", success(region="eu-west-1")), region="us-east-1")
        assert emit.call_args.kwargs["region"] == "eu-west-1"


class TestOrganizationIntent:
    """How a verdict read from an organization-wide setting says that is what it read."""

    def test_it_keeps_the_observation_and_adds_what_the_reading_does_not_cover(self):
        marked = organization_intent("GuardDuty auto-enables S3 protection for ALL accounts")
        assert marked.startswith("GuardDuty auto-enables S3 protection for ALL accounts")
        assert "not from any member account" in marked

    def test_one_literal_serves_every_call_site(self):
        # The reason it is a function and not a phrase copied into eight predicates: two sites
        # wording it differently is two facts a reader has to reconcile, and this is the fact that
        # decides whether they take the verdict as covering their accounts.
        first = organization_intent("a")
        second = organization_intent("b")
        assert first.removeprefix("a") == second.removeprefix("b")

    def test_it_is_distinguishable_from_a_lookup_nobody_made(self):
        # Both qualify a verdict, and they mean opposite things: "we read the organization instead
        # of the member" against "we did not read this at all".
        assert organization_intent("x") != not_looked_up("x")
        assert "not looked up" not in organization_intent("x")


class TestAThrottleIsNotARefusal:
    """The two failures that mean opposite things, told apart.

    Both leave a check unassessed with no data, and the reason string is the only thing a human
    gets. A refusal says change a policy; a throttle says the run asked for more than the service
    would give it, nothing in the account is wrong, and running again would answer the check. The
    difference used to survive only as an AWS error code inside a two-hundred-character message.
    """

    @staticmethod
    def failed(error_type, message):
        """Build a failed Lookup as a tool would return one.

        Args:
            error_type: The ToolResponse error_type.
            message: The AWS message.

        Returns:
            The Lookup.
        """
        return Lookup.of({"status": "error", "error_type": error_type, "message": message})

    def test_the_kind_survives_onto_the_lookup(self):
        lookup = self.failed("throttled", "guardduty.list_detectors: [ThrottlingException] Rate")
        assert lookup.error_type == "throttled"
        assert lookup.rate_limited

    def test_a_refusal_is_not_rate_limited(self):
        assert not self.failed("access_denied", "not authorized").rate_limited

    def test_a_successful_lookup_carries_no_kind(self):
        lookup = Lookup.of({"status": "success", "data": {"configured": True}})
        assert lookup.error_type == ""
        assert not lookup.rate_limited

    @pytest.mark.parametrize("member", list(ErrorType), ids=lambda m: m.value)
    def test_every_kind_the_contract_defines_survives_the_vocabulary_check(self, member):
        # Over ErrorType itself rather than a hand-picked three, because the skip vocabulary is
        # derived from this enum: a member added to the contract must reach a verdict without
        # anyone remembering to widen anything, and a check that dropped a real kind would be
        # worse than no check -- it would silently unclassify every skip of that kind.
        assert self.failed(member.value, "no").error_type == member.value

    def test_a_kind_the_vocabulary_does_not_know_is_dropped_rather_than_promoted(self, caplog):
        """Where the string enters, because of what promoting it costs.

        ``Verdict.skip_type`` validates against the vocabulary, and the promotion happens inside an
        ``except Unassessable`` handler -- where a raise is not caught by the sibling
        ``except Exception`` of the same try, so it escapes ``run_service`` instead of becoming the
        SKIP that handler exists to build. Nothing produces an unrecognized value today; what makes
        this worth a guard is that its blast radius is a service's whole pass rather than the one
        lookup that failed (see test_assess_engine.py, which asserts the containment end to end).
        """
        with caplog.at_level(logging.WARNING):
            lookup = self.failed("NotAnErrorType", "something went wrong")

        assert lookup.error_type == ""
        assert not lookup.rate_limited
        # Named in the log, because the coercion is the quiet half of the trade: an unclassified
        # skip is grouped on its reason, and the reasons built from a Lookup carry AWS's sentence
        # about one account, so silently unclassifying one would put every affected check back to a
        # row per account with nothing anywhere saying why.
        assert "NotAnErrorType" in " ".join(record.getMessage() for record in caplog.records)

    def test_an_error_with_no_kind_at_all_is_not_reported_as_a_defect(self, caplog):
        # "" is unclassified and legitimate -- an error response carrying no error_type -- so it
        # must pass through without the warning, which is reserved for a value some tool invented.
        with caplog.at_level(logging.WARNING):
            lookup = Lookup.of({"status": "error", "message": "no error_type on this one"})

        assert lookup.error_type == ""
        assert caplog.records == []

    def test_a_lookup_nobody_made_is_not_rate_limited(self):
        # Lookup.failed and not_looked_up carry no ToolResponse, so there is no kind to read. They
        # must not read as throttled by default, or a deliberate skip would tell a customer to
        # re-run for evidence nobody was ever going to fetch.
        assert not Lookup.failed("no detector in this region").rate_limited
        assert not Lookup.not_looked_up("wrong account for these checks").rate_limited

    def test_the_skip_reason_says_rate_limited_before_the_aws_message(self):
        # Leading with it, because the reason is one line in a report and the AWS text is most of
        # its length.
        lookup = self.failed("throttled", "guardduty.list_detectors: [ThrottlingException] Rate")
        with pytest.raises(Unassessable, match=r"could not be read \(rate limited\)"):
            lookup.require("the GuardDuty detector list")

    def test_a_refused_read_says_nothing_about_rate_limiting(self):
        lookup = self.failed("access_denied", "not authorized to perform: guardduty:ListDetectors")
        with pytest.raises(Unassessable) as raised:
            lookup.require("the GuardDuty detector list")
        assert "rate limited" not in str(raised.value)

    def test_a_real_safe_call_error_round_trips_rather_than_only_a_handwritten_one(self):
        """Test that a throttle reaches the Lookup as throttled when safe_call built the response.

        Every other test in this class hands ``Lookup.of`` the string ``"throttled"``, and that is
        not what a tool returns: ``safe_call`` puts the ``ErrorType`` member itself in the response.
        ``ErrorType`` is ``(str, Enum)``, so its ``__str__`` is still ``Enum``'s and ``str()`` of a
        member yields ``"ErrorType.THROTTLED"`` rather than the wire value. Converting it that way
        made ``rate_limited`` always False in production while all six tests above passed, so what
        this pins is the seam between the two -- the only assertion here that a hand-built response
        cannot make.
        """
        error = {"Error": {"Code": "ThrottlingException", "Message": "Rate exceeded"}}

        def raise_it(client):
            """Raise the throttle.

            Args:
                client: The boto3 client, unused.

            Raises:
                ClientError: Always.
            """
            raise ClientError(error, "ListDetectors")

        with patch("sra_agent_core.helpers.client.boto3.client", return_value=MagicMock()):
            response = safe_call("guardduty", "us-east-1", "list_detectors", raise_it)

        # The response as it actually leaves safe_call: the member, not its value.
        assert response["error_type"] is ErrorType.THROTTLED
        lookup = Lookup.of(response)
        assert lookup.error_type == ErrorType.THROTTLED.value
        assert lookup.rate_limited
        with pytest.raises(Unassessable, match=r"could not be read \(rate limited\)"):
            lookup.require("the GuardDuty detector list")


class TestLookupOfASafeCallError:
    """A failed lookup carries the sanitized message of an error safe_call produced."""

    def test_a_client_error_carrying_an_arn(self):
        lookup = Lookup.of(safe_call_error("config.describe_configuration_recorders"))

        assert lookup.error == sanitized("config.describe_configuration_recorders")
        assert lookup.error_type == ErrorType.ACCESS_DENIED.value
        assert lookup.code == "AccessDeniedException"

    def test_an_unexpected_exception_through_safe_call(self):
        def raise_it(client):
            raise ConnectionError(f"https://config.internal.example refused {LEAKED_ARN}")

        with patch("sra_agent_core.helpers.safe_call.get_client", return_value=MagicMock()):
            response = safe_call("config", "us-east-1", "describe_delivery_channels", raise_it)

        assert unquote(Lookup.of(response).error) == (
            "config.describe_delivery_channels: ConnectionError: "
            f"{error_summary(ErrorType.UNEXPECTED.value)}"
        )
