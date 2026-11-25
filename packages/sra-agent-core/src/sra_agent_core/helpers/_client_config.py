# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The one botocore Config every client in this package is built with.

NOT exposed as @tool functions. Its own module rather than living beside the client cache, because
two modules need it and they cannot import each other: ``helpers.client`` imports
``helpers.credentials`` for the assumed-role session, and ``helpers.credentials`` needs this for the
STS client its credential fetcher builds. A third module both depend on is what keeps one source of
truth for the number and the timeouts; duplicating either would leave the fetcher's copy free to
drift from the one ``test_client`` pins.

The STS client matters more than its one call family suggests. Without this it took botocore's own
defaults -- standard-mode retries and 60 second timeouts against this package's 10 and 30 -- so a
hung AssumeRole blocked for a minute, once per account, on the path every member account's
assessment starts with.
"""

from botocore.config import Config

# Total attempts botocore makes per call, the first one included. Six rather than the default three
# because the run this has to survive is an organization-wide one: reading a hundred accounts turns
# a handful of sequential calls into thousands against the same per-service rate limits, and the
# calls that throttle are the ones with the most accounts behind them.
#
# Set as ``total_max_attempts``, which counts the first attempt; botocore's ``max_attempts`` counts
# retries only.
#
# Public because ``safe_call`` names the number when it reports a throttle that exhausted it, and a
# message claiming a count the config does not set would be worse than one claiming none.
MAX_ATTEMPTS_PER_CALL = 6


def build_client_config() -> Config:
    """Build the boto3 Config used for every client: timeouts, and adaptive retries.

    ``mode=adaptive`` is standard mode's backoff plus a client-side rate limiter that learns from
    the throttles it sees and slows the caller down before AWS has to. That second half is what an
    organization-wide run needs, because the throttling it provokes is self-inflicted -- a hundred
    accounts' worth of calls issued as fast as the pool can make them and a limiter that adapts
    to it costs less wall clock than retrying into a rate limit that is already saturated.

    This replaces ``max_attempts=1``, which disabled botocore's retries entirely so that
    ``safe_call`` could own backoff itself. That was the right call when a run made tens of calls
    from one account and predictable latency mattered more than throughput; it is the wrong one at
    a hundred accounts, and the two cannot both be on, a custom loop wrapping an adaptive one
    multiplies their attempt budgets and their sleeps. ``safe_call`` keeps error classification and
    the credential refresh, and no longer retries throttles.

    Built fresh per client rather than shared as a module singleton: botocore normalizes
    the Config's retries dict in place while constructing a client, so a shared instance
    would accumulate that mutation across clients. A factory keeps each client's config
    independent.

    Returns:
        A botocore Config with connect/read timeouts and adaptive retries.
    """
    return Config(
        connect_timeout=10,
        read_timeout=30,
        retries={"mode": "adaptive", "total_max_attempts": MAX_ATTEMPTS_PER_CALL},
    )
