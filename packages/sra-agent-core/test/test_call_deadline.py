# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.call_deadline and the assessment's deadline setting."""

import contextvars
import logging
import threading

import pytest

from sra_agent_core.assess._deadline import (
    ASSESSMENT_DEADLINE_ENV,
    ASSESSMENT_DEADLINE_SECONDS,
    resolve_assessment_deadline_seconds,
)
from sra_agent_core.helpers.call_deadline import (
    call_deadline,
    deadline_passed,
    no_call_deadline,
    seconds_left,
)


class TestCallDeadline:
    """The deadline itself: set, read, lifted, and carried into worker threads."""

    def test_outside_a_deadline_nothing_has_passed(self):
        assert seconds_left() is None
        assert deadline_passed() is False

    def test_inside_one_the_time_left_counts_down_and_never_goes_negative(self):
        with call_deadline(60):
            left = seconds_left()
            assert left is not None and 0 < left <= 60
            assert deadline_passed() is False
        with call_deadline(0):
            assert seconds_left() == 0.0
            assert deadline_passed() is True

    def test_leaving_the_block_restores_what_was_there(self):
        with call_deadline(0):
            with no_call_deadline():
                assert deadline_passed() is False
            assert deadline_passed() is True
        assert seconds_left() is None

    def test_a_worker_given_a_copy_of_the_context_sees_it(self):
        # The account and region pools submit through copy_context().run, so this is how the
        # deadline reaches every pass.
        seen = []
        with call_deadline(0):
            context = contextvars.copy_context()
        worker = threading.Thread(
            target=context.run, args=(lambda: seen.append(deadline_passed()),)
        )
        worker.start()
        worker.join()
        assert seen == [True]


class TestResolveAssessmentDeadlineSeconds:
    """The setting, read at call time."""

    def test_unset_is_the_default(self, monkeypatch):
        monkeypatch.delenv(ASSESSMENT_DEADLINE_ENV, raising=False)
        assert resolve_assessment_deadline_seconds() == ASSESSMENT_DEADLINE_SECONDS == 100.0

    def test_a_positive_number_is_used(self, monkeypatch):
        monkeypatch.setenv(ASSESSMENT_DEADLINE_ENV, " 240.5 ")
        assert resolve_assessment_deadline_seconds() == 240.5

    @pytest.mark.parametrize("value", ["0", "-5", "soon", "nan", "inf"])
    def test_a_value_that_is_no_deadline_falls_back_with_a_warning(
        self, monkeypatch, caplog, value
    ):
        # Zero would refuse every call the run makes; NaN and infinity would refuse none.
        monkeypatch.setenv(ASSESSMENT_DEADLINE_ENV, value)
        with caplog.at_level(logging.WARNING):
            assert resolve_assessment_deadline_seconds() == ASSESSMENT_DEADLINE_SECONDS
        assert any(ASSESSMENT_DEADLINE_ENV in record.getMessage() for record in caplog.records)
