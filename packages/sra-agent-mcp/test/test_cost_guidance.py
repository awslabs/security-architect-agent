# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The published README's plan guidance cost, priced from list prices."""

import math
from decimal import ROUND_CEILING, Decimal

from conftest import flat, published_readme

from sra_agent_core.checks import get_check, known_check_ids
from sra_agent_core.tools.plan import MAX_TOPICS, RESULTS_PER_TOPIC, query_for_check
from sra_agent_core.tools.retrieve_knowledge import MAX_QUERY_LENGTH

# List prices behind the README's plan cost, from the AWS Price List API. The guardrail bills its
# content filter at $0.15 and its sensitive information filter at $0.10 per 1,000 text units, and
# its word filter is free. A text unit is up to 1,000 characters, and a returned passage is at
# most two.
_GUARDRAIL_PER_UNIT = (Decimal("0.15") + Decimal("0.10")) / 1000
_TEXT_UNIT_CHARS = 1000
_PASSAGE_UNITS = 2
# Titan Text Embeddings V2 bills $0.00002 per 1,000 input tokens and takes at most 8,192 tokens.
_EMBEDDING_PER_TOKEN = Decimal("0.00002") / 1000
_EMBEDDING_MAX_TOKENS = 8192
# One S3 Vectors query: $2.50 per million requests, plus $0.004 per TB processed over the index,
# taken at 100,000 vectors of 6 KB, the top of the first price tier.
_SEARCH_PER_RETRIEVAL = Decimal("2.50") / 1_000_000 + 100_000 * 6_000 * Decimal("0.004") / 10**12


def _up(amount: Decimal, places: str) -> str:
    """``amount`` rounded up to ``places``, so a rounded figure is still an upper bound."""
    return str(amount.quantize(Decimal(places), rounding=ROUND_CEILING))


def _gap_queries():
    return [query_for_check(get_check(c).title, get_check(c).service) for c in known_check_ids()]


def _gap_retrieval_extra() -> Decimal:
    """Embedding and search for a gap query: ASCII text, so no more tokens than characters."""
    queries = _gap_queries()
    assert all(query.isascii() for query in queries)
    return max(map(len, queries)) * _EMBEDDING_PER_TOKEN + _SEARCH_PER_RETRIEVAL


def _capability_retrieval_extra() -> Decimal:
    """Embedding and search for a capability, which is the caller's text, at Titan's token cap."""
    return _EMBEDDING_MAX_TOKENS * _EMBEDDING_PER_TOKEN + _SEARCH_PER_RETRIEVAL


def _query_units(chars: int) -> int:
    return math.ceil(chars / _TEXT_UNIT_CHARS)


def _retrieval(query_units: int, intervened: bool) -> Decimal:
    """The guardrail's cost for one retrieval: the query and every passage, screened again when
    the guardrail intervened."""
    passages = RESULTS_PER_TOPIC * _PASSAGE_UNITS * (2 if intervened else 1)
    return (query_units + passages) * _GUARDRAIL_PER_UNIT


def test_the_readme_prices_a_plan_at_the_retrieval_cap():
    # The plan cost is an upper bound, so it is priced at the most retrievals one call makes,
    # each a gap query of one text unit with every passage returned.
    assert max(map(len, _gap_queries())) <= _TEXT_UNIT_CHARS
    retrieval = _retrieval(1, intervened=False)
    plan = MAX_TOPICS * (retrieval + _gap_retrieval_extra())
    readme = flat(published_readme())
    assert (
        "Each sra_retrieve_plan_guidance call, each topic retrieved once: at most about "
        f"${_up(plan, '0.01')} for"
    ) in readme
    assert f"and covers at most {MAX_TOPICS} of them." in readme
    # A below-threshold retry or a second batch of topics is another call, billed again, so
    # the figure is per call and not per plan.
    assert "a topic retrieved again with a lower min_score, takes another call" in readme
    assert "per plan" not in readme
    assert f"at about ${_up(retrieval, '0.0001')} per retrieval for a gap." in readme
    assert "cost well under a hundredth of a cent for a gap" in readme
    assert _gap_retrieval_extra() < Decimal("0.0001") / 2


def test_the_readme_prices_a_plan_of_capabilities_at_the_query_limit():
    # A capability is the caller's text, so each is priced at the longest query
    # retrieve_knowledge accepts and the most tokens the embedding model takes.
    units = _query_units(MAX_QUERY_LENGTH)
    passed, intervened = _retrieval(units, False), _retrieval(units, True)
    extra = _capability_retrieval_extra()
    plans = [_up(MAX_TOPICS * (cost + extra), "0.01") for cost in (passed, intervened)]
    readme = flat(published_readme())
    headline = f"includes capabilities you name costs at most about ${plans[0]}, or ${plans[1]}."
    assert headline in readme
    heading = (
        "plus about $0.06 per ingestion and at most about "
        f"${plans[1]} per sra_retrieve_plan_guidance call."
    )
    assert heading in readme
    assert "billed one text unit per 1,000 characters" in readme
    limit = f"{MAX_QUERY_LENGTH:,}-character query limit"
    per = f"${_up(passed, '0.0001')}, or ${_up(intervened, '0.0001')}."
    assert f"so the guardrail on one at the {limit} costs at most about {per}" in readme
    assert "under two hundredths of a cent for a capability at the query limit" in readme
    assert extra < Decimal("0.0002")


def test_the_readme_prices_a_plan_whose_every_retrieval_intervenes():
    # An intervention screens each passage again, so the passages are billed twice.
    retrieval = _retrieval(1, intervened=True)
    plan = MAX_TOPICS * (retrieval + _gap_retrieval_extra())
    readme = flat(published_readme())
    assert "screens its passages again, one at a time" in readme
    assert f"doubles its passage cost, to about ${_up(retrieval, '0.0001')}." in readme
    assert f"or ${_up(plan, '0.01')} if the guardrail intervenes on every retrieval." in readme
