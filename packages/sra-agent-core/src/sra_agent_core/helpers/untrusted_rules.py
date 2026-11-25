# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The rules for which strings and dict keys the labeller in helpers/untrusted.py leaves bare.

A few strings are left bare, so a list of accounts does not double in size: account ids, region
codes, an account id in a region, ISO dates and timestamps, and the enum values this package defines
(see _code_enum_values). In run_gap_analysis a gap description or observation that is exactly a
sentence the check code passes to failed() is bare too (see _CHECK_TEXT_PATHS). An ARN is never
left bare: a caller chooses the letters of its service, its resource type and its resource name,
and any of them can spell a sentence, whether in one case, in capitals or digits, or in hex
letters, so no bound on its words or its shape is safe. Dict keys the server writes are the other
bare strings: a key stays bare only when the package's own source uses it as a key (SERVER_KEYS),
apart from the answers load_sra_context reads back, where every key is wrapped (_OUTSIDE_KEYS). So
a key read from outside elsewhere, such as an AWS tag key, stays bare when it is spelled like one
of the server's keys, and then it can only be one of the server's own keys. Such a key is also
bounded by its word count (see _word_count): capitals, digits and separators all end a word, a
run of more than _MAX_WORD_LETTERS letters counts once for each started group of that many, and
CloudWatch counts one. Every other string is wrapped, including paths, resource ids, numbers and
enum values AWS defines. Over-wrapping costs an envelope, and a shape broad enough to hold a
sentence is the bypass.

This module also holds, per tool, the paths under a response whose values the server writes
(DIRECTIVE_PATHS, _SERVER_WRITTEN_WHEN, _TOP_LEVEL_DIRECTIVE_PATHS), the paths whose dict keys were
read from outside (_OUTSIDE_KEYS) and the paths whose value may be a sentence of the check code
(_CHECK_TEXT_PATHS), with the helpers that match a path against them.
"""

import functools
import re
from typing import Any, Callable, FrozenSet, Mapping, Tuple

from sra_agent_core.helpers._server_keys import SERVER_KEYS

# Keys this package writes as guidance at the top of data for every tool.
_EVERY_TOOL: FrozenSet[Tuple[str, ...]] = frozenset(
    {("next_actions",), ("next_actions", "*"), ("disclaimer",)}
)

# The fields of an interview question entry that the server writes. existing_value is not one: it
# is what .sra/context.json holds.
_QUESTION_FIELDS = (
    "field",
    "description",
    "persisted_path",
    "expected_type",
    "example",
    "declinable",
    "absent_key",
    "proposed",
    "proposed_from",
    "proposal_conflict",
    "proposal_unavailable",
    "proposal_over_cap",
)

# Per tool, by its Python name, the paths under data whose values the server writes as guidance.
# A path matches exactly. "*" stands for every item of a list, and a path ending in "**" also covers
# everything below it. Every other string under data is labelled.
DIRECTIVE_PATHS: Mapping[str, FrozenSet[Tuple[str, ...]]] = {
    "load_sra_context": frozenset(
        {("interview_guidance",), ("region_drift", "guidance")}
        | {("next_question", key) for key in _QUESTION_FIELDS}
        | {("missing_fields", "*", key) for key in _QUESTION_FIELDS}
        # A question's example is the package's own text, and is a list for a list answer.
        | {("next_question", "example", "**"), ("missing_fields", "*", "example", "**")}
    ),
    "save_sra_context": frozenset({("warnings", "*")}),
    "save_user_stories": frozenset({("message",), ("warnings", "*")}),
    "export_user_stories": frozenset({("message",), ("warnings", "*")}),
    "reset_sra_state": frozenset({("message",)}),
    # The check catalog, read from the checks.json this package ships, and the service the caller
    # named, which the tool quotes.
    "list_sra_checks": frozenset({("checks", "**"), ("service",)}),
    # Each reason is server-written, with any value the caller sent quoted (findings/_validate.py).
    # The check_id beside it is the caller's and is wrapped as a whole.
    "record_findings": frozenset({("rejected", "*", "reason")}),
    # Either fixed sentence, naming only a file name this package defines.
    "export_architecture_diagram": frozenset({("skip_reason",)}),
}


# Per tool, the paths under data whose dict keys were read from outside even when they match a
# key the server writes, such as the answer names .sra/context.json holds. Every key in a dict at
# or below one of them is wrapped unless it is a bare value.
_OUTSIDE_KEYS: Mapping[str, FrozenSet[Tuple[str, ...]]] = {
    "load_sra_context": frozenset(
        {
            ("interview_answers",),
            ("organization",),
            ("next_question", "existing_value"),
            ("missing_fields", "*", "existing_value"),
        }
    ),
}


# The server's own text at the top of a response: the message string, and each string of the
# next_actions list. Anything nested deeper is labelled.
_TOP_LEVEL_GUIDANCE: Mapping[str, FrozenSet[Tuple[str, ...]]] = {
    "message": frozenset({("message",)}),
    "next_actions": frozenset({("next_actions",), ("next_actions", "*")}),
}


# Per tool, paths under a top-level key other than data whose values the server writes, for a tool
# such as run_gap_analysis that returns a dict of its own shape. A finding's and a pass's title is
# the check registry's, as it is in list_sra_checks.
_TOP_LEVEL_DIRECTIVE_PATHS: Mapping[str, FrozenSet[Tuple[str, ...]]] = {
    "run_gap_analysis": frozenset({("findings", "*", "title"), ("passes", "*", "title")}),
}

# Per tool, paths whose value is bare when it is exactly a sentence the check code writes (see
# _check_text), and wrapped otherwise. A gap's description and an observation are written by the
# check code, often with a value read from AWS inside, so only a value equal to one of its literal
# sentences is the server's own. "*" matches any one step, a list item or a dict key.
_CHECK_TEXT_PATHS: Mapping[str, Tuple[Tuple[str, ...], ...]] = {
    "run_gap_analysis": (
        ("findings", "*", "gap_description"),
        ("findings", "*", "current_state"),
        ("findings", "*", "states", "*"),
    ),
}


def _matches_any(path: Tuple[str, ...], patterns: Tuple[Tuple[str, ...], ...]) -> bool:
    """Whether ``path`` is one of ``patterns``, where "*" in a pattern matches any one step."""
    return any(
        len(pattern) == len(path) and all(want in ("*", got) for want, got in zip(pattern, path))
        for pattern in patterns
    )


def _names_a_check(entry: Mapping[str, Any]) -> bool:
    """Whether a plan guidance item is for a registry check, rather than a topic the caller named.

    retrieve_plan_guidance writes check_id only for a check it found in the registry, and leaves it
    empty for a capability the caller named, whose label, query and title are the caller's text.
    """
    return bool(entry.get("check_id"))


def _prescribed_by_registry(entry: Mapping[str, Any]) -> bool:
    """Whether a plan guidance item's remediation is the registry's text, not a finding's.

    A finding's remediation is read from findings.json and holds values observed in AWS.
    """
    return _names_a_check(entry) and entry.get("remediation_source") == "registry"


_Conditions = Mapping[Tuple[str, ...], Callable[[Mapping[str, Any]], bool]]

# Per tool, paths under data whose values the server writes only when the dict holding them says
# so. Each maps to a test of that dict. A path whose test fails is labelled like any other.
_SERVER_WRITTEN_WHEN: Mapping[str, _Conditions] = {
    "retrieve_plan_guidance": {
        **{
            ("items", "*", key): _names_a_check
            for key in ("check_id", "topic", "title", "service", "severity", "query")
        },
        ("items", "*", "remediation"): _prescribed_by_registry,
    },
}

# A region code, in every partition: a two-letter area and then gov, iso, isob, isoe or isof where
# there is one, or eusc-de, then a direction and a number. The direction is one of a fixed few, so
# the middle of a region code cannot hold a sentence.
_REGION = (
    r"(?:[a-z]{2}(?:-gov|-iso[bef]?)?|eusc-de)"
    r"-(?:(?:north|south)(?:east|west)?|east|west|central)-\d{1,2}"
)

# The shapes a string may have and still be left bare, apart from a code enum value.
_BARE_SHAPES = tuple(
    re.compile(pattern)
    for pattern in (
        r"\d{12}",  # account id
        _REGION,
        # Where run_gap_analysis observed a state, an account id in a region (_observed_at).
        rf"\d{{12}} in {_REGION}",
        r"\d{4}-\d{2}-\d{2}([T ][0-9:.]{1,18}(Z|[+-]\d{2}:?\d{2})?)?",  # ISO date or timestamp
    )
)

# One word: a capitalized or lower-case run of letters, or a run of capitals such as "AWS" before
# the next capitalized word. Digits and separators are not part of a word, so they separate words.
_WORD_RE = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")

# CloudWatch, which AWS writes as two capitalized words, counts as one word, so the longest keys the
# server reads, such as LatestCloudWatchLogsDeliveryTime, count five.
_PRODUCT_NAME_RE = re.compile(r"CloudWatch")

# The most letters one counted word holds. A longer run counts as one more word for each further
# _MAX_WORD_LETTERS. 13 keeps aws-controltower-AllConfigNotifications at five words. A run too
# short for _LONG_RUN_RE counts at most two, so a phrase of short single-case chunks stays bare
# until it passes _MAX_KEY_WORDS.
_MAX_WORD_LETTERS = 13

# A run of at least 25 letters in one case, or a capital and 24 lower-case letters, with no
# separator, digit or other case change inside. It makes a key wrap whatever its word
# count, so a sentence of 25 letters or more typed in one case is never bare. 25 because the
# longest such run in a real key in this package or its MCP server is 24 letters, the redaction key
# assumerolepolicydocument.
_LONG_RUN_RE = re.compile(r"[a-z]{25,}|[A-Z]{25,}|[A-Z][a-z]{24,}")

# The longest snake_case key, in characters, that stays bare. test_untrusted checks that no key
# the server writes is longer.
_MAX_SNAKE_KEY_CHARS = 40


# The shapes of the keys the server writes, snake_case of up to five parts and _MAX_SNAKE_KEY_CHARS
# characters, and of the CamelCase keys AWS returns, of up to 64 characters. _MAX_KEY_WORDS also
# bounds both.
_KEY_SHAPE = re.compile(
    rf"(?![a-z0-9_]{{{_MAX_SNAKE_KEY_CHARS + 1}}})[a-z][a-z0-9]*(?:_[a-z0-9]+){{0,4}}"
    r"|[A-Z][A-Za-z0-9]{0,63}"
)

# The most words a key may hold and stay bare, counted as _word_count counts them, so capitals,
# digits and underscores all separate words. The longest keys the server reads,
# latest_cloudwatch_logs_delivery_time and LatestCloudWatchLogsDeliveryTime, have five.
_MAX_KEY_WORDS = 5

# Fragments that make a key of that shape worth wrapping anyway: every instruction or destructive
# verb that no key the server writes contains. Words the server's own keys use, such as "approve",
# "export_format", "reset_files", "api_calls", "run_id", "skipped", "resolved_at", "tool_name",
# "FeatureSet" and "s3_key_prefix", are not on it, so a key built from them alone is left bare.
# test_untrusted walks the server's keys to keep it that way.
_KEY_FRAGMENTS = (
    "ignore",
    "disregard",
    "instruct",
    "override",
    "prompt",
    "assistant",
    "system",
    "previous",
    "sra_",
    "invoke",
    "execut",
    "please",
    "delete",
    "remove",
    "erase",
    "wipe",
    "purge",
    "destroy",
    "terminate",
    "shutdown",
    "uninstall",
    "bypass",
    "unlock",
    "grant",
    "revoke",
    "escalat",
    "elevat",
    "exfil",
    "leak",
    "forget",
    "pretend",
    "mark",
)

# Verbs whose past tense the server's keys use, such as "disabled_control_identifiers" and
# "regions_dropped", so only the verb itself makes a key worth wrapping.
_KEY_VERB_RE = re.compile(r"disable(?!d)|drop(?!ped)")


@functools.lru_cache(maxsize=1)
def _code_enum_values() -> FrozenSet[str]:
    """The enum values this package defines and returns in tool data, which are left bare.

    Read on first use rather than at import, because these modules import the helpers this one is
    part of.
    """
    from sra_agent_core.checks import VALID_SEVERITIES, all_checks
    from sra_agent_core.helpers.contracts import ErrorType
    from sra_agent_core.helpers.response import CORPUS_STATES
    from sra_agent_core.tools._context_io import VALID_ANSWER_SOURCES
    from sra_agent_core.tools.findings._models import STATUS_OPEN, STATUS_RESOLVED

    checks = all_checks()
    return frozenset(
        {check.check_id for check in checks}
        | {check.service for check in checks}
        | set(VALID_SEVERITIES)
        | {member.value for member in ErrorType}
        | set(CORPUS_STATES)
        | set(VALID_ANSWER_SOURCES)
        | {STATUS_OPEN, STATUS_RESOLVED}
    )


def _word_count(text: str) -> int:
    """How many words a name holds.

    A word is what _WORD_RE finds, so capitals, digits, separators and every other character
    separate words. A word longer than _MAX_WORD_LETTERS letters counts once for each started group
    of that many letters, so a lower-case sentence with no separators is not one word. CloudWatch
    counts as one word (see _PRODUCT_NAME_RE).
    """
    products = len(_PRODUCT_NAME_RE.findall(text))
    rest = _PRODUCT_NAME_RE.sub(" ", text)
    return products + sum(-(-len(word) // _MAX_WORD_LETTERS) for word in _WORD_RE.findall(rest))


def _has_long_run(text: str) -> bool:
    """Whether a name holds a run _LONG_RUN_RE finds."""
    return _LONG_RUN_RE.search(text) is not None


def _is_bare_token(text: str) -> bool:
    """Whether a string is a code enum value or has one of the bare shapes."""
    if text in _code_enum_values():
        return True
    return any(shape.fullmatch(text) for shape in _BARE_SHAPES)


def _is_bare_key(key: str, read_from_outside: bool = False) -> bool:
    """Whether a dict key is left bare: a bare value, or a key the server itself writes.

    Decided by where the key came from, not only by its shape. A key stays bare when it is one of
    SERVER_KEYS, the keys the package source names, and also has the server's own style: a key of
    _KEY_SHAPE with at most _MAX_KEY_WORDS words that holds none of _KEY_FRAGMENTS and no verb
    _KEY_VERB_RE finds. Any other key is wrapped. Under a path _OUTSIDE_KEYS names, every key is
    read from outside, so only a bare value stays bare there. Elsewhere a key read from outside,
    such as a tag key or a key in a parsed file, stays bare when it is spelled like a server key,
    so it can only be one of the server's own keys.
    """
    if _is_bare_token(key):
        return True
    if read_from_outside or key not in SERVER_KEYS:
        return False
    if not _KEY_SHAPE.fullmatch(key) or _has_long_run(key):
        return False
    if _word_count(key) > _MAX_KEY_WORDS:
        return False
    lowered = key.lower()
    if _KEY_VERB_RE.search(lowered):
        return False
    return not any(fragment in lowered for fragment in _KEY_FRAGMENTS)


def _is_directive(path: Tuple[str, ...], directive_paths: FrozenSet[Tuple[str, ...]]) -> bool:
    """Whether a path is exactly one the server writes as guidance, or below one ending in "**"."""
    if path in directive_paths:
        return True
    return any(path[:depth] + ("**",) in directive_paths for depth in range(1, len(path) + 1))


def _is_under(path: Tuple[str, ...], paths: FrozenSet[Tuple[str, ...]]) -> bool:
    """Whether a path is one of ``paths`` or inside one."""
    return any(path[:depth] in paths for depth in range(1, len(path) + 1))
