# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pins the remedy each policy-clause entry of "What AccessDenied means" gives."""

import pytest
from conftest import flat, published_readme

_EXPLICIT_DENY = '"an explicit deny in a `<policy type>` refused it":**'
_NO_POLICY = '"no `<policy type>` allows it", for a type other than the identity-based policy:**'
_AWS_REFUSED = '"AWS refused `<action>`":**'

_ONE_POLICY_TYPE = (
    "IAM names one refusing policy type when several refuse, so after that fix the next run's "
    "reason can name another policy type, or the grant the role lacks."
)


def _entry(heading: str) -> str:
    """The entry of "What AccessDenied means" that opens with heading, up to the next entry."""
    text = published_readme()
    start = text.index(f"- **{heading}")
    return flat(text[start : text.index("\n- **", start + 1)])


@pytest.mark.parametrize(
    "heading, remedy",
    [
        pytest.param(
            _EXPLICIT_DENY,
            "A grant on the role alone does not fix it; change that policy, or run the assessment "
            "where it does not apply.",
            id="explicit-deny",
        ),
        pytest.param(_EXPLICIT_DENY, _ONE_POLICY_TYPE, id="explicit-deny-one-policy-type"),
        pytest.param(
            _NO_POLICY,
            "so a grant on the role alone does not fix it. Allow the read in that policy, or run "
            "the assessment where it does not apply.",
            id="no-policy",
        ),
        pytest.param(_NO_POLICY, _ONE_POLICY_TYPE, id="no-policy-one-policy-type"),
        pytest.param(
            _AWS_REFUSED,
            "With no policy clause after it, allow that action to the role that made the read.",
            id="aws-refused",
        ),
        pytest.param(
            _AWS_REFUSED,
            'Followed by "no <policy type> allows it", allow that action in a policy of that type.',
            id="aws-refused-no-policy",
        ),
        pytest.param(
            _AWS_REFUSED,
            'Followed by "an explicit deny in a <policy type> refused it", change that policy; an '
            "allow does not lift the deny.",
            id="aws-refused-explicit-deny",
        ),
    ],
)
def test_the_entry_gives_the_remedy(heading, remedy):
    assert remedy in _entry(heading)
