# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""How long one assessment may spend reading AWS before it records what it has and returns.

NOT exposed as @tool functions. ``run_assessment`` reads this once per run and sets it with
``helpers.call_deadline``, which is where the mechanism and its limits are described.

The number is set by the client, not by AWS. An assessment is one MCP tool call, and Kiro gives a
tool call 120 seconds by default before it reports the call failed. The server goes on running when
that happens, so the findings are still written, but the model is left with an error in place of the
report and nothing to tell the customer. A deadline that ends the reading short of the client's
limit turns that into a partial report: the checks it did not reach are SKIPs with the
``deadline_exceeded`` type, their recorded findings are left as they were, and the rest is graded
and recorded as usual.
"""

import logging
import os

logger = logging.getLogger(__name__)

# One hundred seconds of the client's 120, measured from the start of ``run_assessment``, so
# resolving the scope counts against it. The twenty left over are for what comes after the reading:
# recording, which is not bounded because a write refused for lack of time would throw away every
# verdict the run reached, then building the payload and the MCP round trip. One Region fits: a
# synthetic 300-account organization took about 90 seconds in one Region and about 350 in five,
# which is why an assessment covers one Region per call.
ASSESSMENT_DEADLINE_SECONDS = 100.0

# Overrides ASSESSMENT_DEADLINE_SECONDS for a deployment. Raise it only for a client whose own limit
# on a tool call is longer: a deadline past the client's limit is no deadline at all. Lower it for a
# client with a shorter one.
ASSESSMENT_DEADLINE_ENV = "SRA_ASSESSMENT_DEADLINE_SECONDS"


def resolve_assessment_deadline_seconds() -> float:
    """Resolve how many seconds one assessment may spend before it stops making AWS calls.

    Returns:
        SRA_ASSESSMENT_DEADLINE_SECONDS when it is a number greater than zero, otherwise
        ASSESSMENT_DEADLINE_SECONDS. Read at call time rather than import time, so a deployment's
        setting and a test's patch of the default both take effect. A value that cannot be read
        falls back to the default rather than to zero, which would refuse every call the run makes;
        the warning names what was ignored.
    """
    configured = os.environ.get(ASSESSMENT_DEADLINE_ENV, "").strip()
    if not configured:
        return ASSESSMENT_DEADLINE_SECONDS
    try:
        seconds = float(configured)
    except ValueError:
        seconds = 0.0
    # ``seconds > 0`` is False for NaN as well as for zero and below, so a value of "nan" falls back
    # too rather than becoming a deadline every comparison says has not passed.
    if not seconds > 0 or seconds == float("inf"):
        logger.warning(
            "%s is not a number of seconds greater than 0 (%r); using %g",
            ASSESSMENT_DEADLINE_ENV,
            configured,
            ASSESSMENT_DEADLINE_SECONDS,
        )
        return ASSESSMENT_DEADLINE_SECONDS
    return seconds
