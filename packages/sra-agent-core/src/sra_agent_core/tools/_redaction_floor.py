# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The floor: the userinfo, pair and flag rules _redaction used before its own were rewritten, run
on the same text as _redaction's own rules and merged with what they find, so nothing these rules
hide is shown. A copy that imports nothing from _redaction, so a later change there cannot weaken
it. Pure functions only: no I/O, no clock, no strands dependency.
"""

import re
from bisect import bisect_right
from typing import Dict, FrozenSet, Iterator, List, Optional, Tuple

__all__ = [
    "floor_spans",
    "merge_spans",
    "pair_and_flag_spans",
    "scrub_pairs_and_flags",
    "spans_before",
]

_REDACTED = "[REDACTED]"

# Key-name substrings (normalized) that mark a value as a credential. Auth-token forms are spelled
# out in full so "token" does not match the "nexttoken" pagination cursor, as "key" would match
# "sortkey" — spelling them avoids hollowing out the audit trail with false positives.
_SENSITIVE_KEY_TOKENS: Tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "credential",
    "privatekey",
    "accesskey",
    "secretkey",
    "accesstoken",
    "sessiontoken",
    "securitytoken",
    "authtoken",
    "idtoken",
    "refreshtoken",
    "bearer",
    "apikey",
    "authorization",
)

# Separators stripped from a key before matching, pre-compiled.
_KEY_SEPARATOR_RE = re.compile(r"[-_\s]")

# A "name: value" or "name=value" pair in free text, such as a header or an env assignment echoed
# in an error. The value is redacted when the name ends in a credential token
# (_floor_names_a_credential), so a secret access key, which has no shape of its own, is caught by
# the name it is written under. The name may be a phrase of up to four words ("AWS Secret Access
# Key: ..."), a flag or an env name ("--password=", "_AWS_SECRET_ACCESS_KEY"), and its quotes may be
# backslash-escaped, as in JSON echoed inside a string. An auth scheme word before the value
# ("Authorization: Bearer x") is part of the value, so a short token there is still caught. A
# quoted value runs to its closing quote, past escaped ones. An unquoted value stops at
# whitespace, ", " (a comma followed by a space), "&", a quote that does not follow a comma, an
# angle bracket or a closing bracket. The name and separator are matched apart from the value,
# and the value only after a name that is a credential (see _floor_credential_values). A match
# starts only where a name does, never inside a run of name characters, and each word of the name
# is at most 64 characters.
_PAIR_NAME_RE = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?P<key>[A-Za-z0-9_-][A-Za-z0-9_-]{0,63}(?: [A-Za-z][A-Za-z0-9_-]{0,63}){0,3})"
    r"(?P<sep>\\?[\"']?\s*[:=]\s*)"
)
_PAIR_VALUE_RE = re.compile(
    r"(?P<value>(?:(?:[Bb]earer|[Bb]asic|AWS4-HMAC-SHA256)\s+)?"
    r"(?:\\\"(?:(?!\\\").)*\\\"|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
    r"|\\?[\"'][^\s,&\]})<>\"'\\]*"
    r"|[^\s,&\]})<>\"'](?:(?<=,)\\?[\"']|[^\s,&\]})<>\"']|,(?=\S))*))"
)

# The longest bracketed value read as one ("SecretString: {...}"); a longer one is redacted to the
# end of the text, so a credential in it is never left behind.
_MAX_BRACKETED_VALUE = 65536

# As long as the longest ARN IAM accepts (2048), so the look-back in _floor_in_an_arn reaches its
# start.
_MAX_ARN_LENGTH = 2048

# A whole value that is an ARN (arn:partition:service:region:account:resource) names a resource.
_ARN_VALUE_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?:\d{12})?:[^\s,;]+")

# A CLI flag followed by its value after a space ("--secret-access-key wJalr..."), which the
# pair pattern above does not see because it needs ":" or "=". The value cannot start with "-",
# so a flag followed by the next flag is left alone.
_FLAG_VALUE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<key>--[A-Za-z][A-Za-z0-9-]{0,63})(?P<sep>\s+)"
    r"(?P<value>[^\s\-][^\s,&\]})]*)"
)


def _floor_normalize_key(key: str) -> str:
    """Fold a key name for matching: strip ``-_`` and whitespace, lower-case."""
    return _KEY_SEPARATOR_RE.sub("", key).lower()


# AWS response fields that carry a credential value under a name that does not end in a token.
_CREDENTIAL_VALUE_FIELDS: Tuple[str, ...] = ("secretstring", "secretbinary", "passworddata")


# Values that report a setting or a control's result rather than hold a credential, compared
# without quotes or case: "ExpirePasswords: true", "Root access key: NON_COMPLIANT" and "Console
# password: enabled" are kept. A fixed list, not a shape, so an all-caps or numeric credential
# ("password: HUNTER2HUNTER2", "password = 12345678") is still redacted.
_NOT_A_CREDENTIAL_VALUES: FrozenSet[str] = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "compliant",
        "non_compliant",
        "not_applicable",
        "insufficient_data",
        "passed",
        "failed",
        "warning",
        "enabled",
        "disabled",
        "present",
        "missing",
        "denied",
        "absent",
        "active",
        "inactive",
        "expired",
        "required",
        "configured",
        "rotated",
        "exists",
        "deleted",
        "valid",
        "not",
        "never",
        "unknown",
        "yes",
        "no",
        "n/a",
        "not_supported",
        "no_information",
        "set",
        "unset",
    }
)


# Words that can follow a credential token in an env or config name and still name the
# credential: DB_PASSWORD_PROD, SECRET_KEY_BASE, ADMIN_PASSWORD_B64, "secret value".
_CREDENTIAL_NAME_SUFFIXES: Tuple[str, ...] = (
    "prod",
    "dev",
    "test",
    "stage",
    "old",
    "new",
    "b64",
    "base",
    "value",
)


def _floor_names_a_credential(normalized_name: str) -> bool:
    """Return True if a free-text name ends in a credential token.

    Stricter than _redaction._is_sensitive_key, which matches a token anywhere in a dict key: in
    prose a name such as iam-password-policy or MaxPasswordAge carries a control's result, not a
    credential, so only a name that ends in the token ("password", "aws_secret_access_key") marks
    its value. A plural ("credentials:") is prose about credentials, not one, so it does not count.
    A trailing number or one word from _CREDENTIAL_NAME_SUFFIXES after the token still counts.
    """
    if normalized_name.endswith(_CREDENTIAL_VALUE_FIELDS):
        return True
    for name in (normalized_name, normalized_name.rstrip("0123456789")):
        if name.endswith(_SENSITIVE_KEY_TOKENS):
            return True
        for suffix in _CREDENTIAL_NAME_SUFFIXES:
            if name.endswith(suffix) and name[: -len(suffix)].endswith(_SENSITIVE_KEY_TOKENS):
                return True
    return False


def _floor_could_be_credential(value: str) -> bool:
    """Return False for a value that is a setting, a result or an ARN rather than a credential.

    Trailing ".;:!?" are ignored for the comparison, so a status word ending a sentence is kept.
    """
    word = value.strip("\"'").rstrip(".;:!?").lower()
    return word not in _NOT_A_CREDENTIAL_VALUES and _ARN_VALUE_RE.fullmatch(word) is None


def _pair_is_a_credential(match: "re.Match[str]") -> bool:
    """Return True if a "name: value" match names a credential and holds one."""
    return _floor_names_a_credential(
        _floor_normalize_key(match.group("key"))
    ) and _floor_could_be_credential(match.group("value"))


def _floor_bracketed_end(text: str, start: int) -> int:
    """Return the end of the bracketed value opening at start, past nested brackets and quotes.

    An unclosed value, or one longer than _MAX_BRACKETED_VALUE, runs to the end of the text.
    """
    closing = {"{": "}", "[": "]"}
    stack, quote, escaped = [], "", False
    for i in range(start, min(len(text), start + _MAX_BRACKETED_VALUE)):
        c = text[i]
        if quote:
            escaped, quote = (not escaped and c == "\\"), (
                "" if c == quote and not escaped else quote
            )
        elif c in "\"'":
            quote = c
        elif c in closing:
            stack.append(closing[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
    return len(text)


def _floor_in_an_arn(text: str, start: int) -> bool:
    """Return True if the token holding position start is an ARN (arn:partition:...).

    Looks back at most _MAX_ARN_LENGTH characters, the length of the longest ARN.
    """
    floor = max(0, start - _MAX_ARN_LENGTH)
    separator = max(text.rfind(c, floor, start) for c in " \t\n\r\"'=,([{<;&|)]}>")
    if separator < 0:
        return floor == 0 and text.startswith("arn:")
    return text.startswith("arn:", separator + 1)


# The characters that end the last, unquoted form of _PAIR_VALUE_RE's value, beside whitespace.
_PLAIN_VALUE_STOPS = frozenset(",&]})<>\"'")

# The start of _PAIR_VALUE_RE's value when an auth scheme word comes first, and the characters it
# starts with.
_AUTH_SCHEME_RE = re.compile(r"(?:[Bb]earer|[Bb]asic|AWS4-HMAC-SHA256)\s+")
_AUTH_SCHEME_STARTS = "BbA"

# _ARN_VALUE_RE up to its last part, and that part's first character.
_ARN_PREFIX_RE = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?:\d{12})?:[^\s,;]")

# The longest value _floor_could_be_credential is asked about as written. A longer one is no
# status word, and whether it is an ARN is read from tables built once per text.
_MAX_PLAIN_WORD = 32


class _PlainValues:
    """Read the unquoted form of _PAIR_VALUE_RE's value in time linear in the text.

    That form runs on to the same end from every position inside it, so each end is found once,
    and a long value is checked for an ARN against a lower-cased copy and a table of the next
    whitespace, "," or ";", so a run of names inside one long value costs no more than the run.
    Other values are left to _PAIR_VALUE_RE. The lower-cased copy keeps one character per position
    even where str.lower() would change the length, so its positions match the text.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._ends: Dict[int, int] = {}
        self._word_ends: Dict[int, Tuple[int, int]] = {}
        self._lowered = ""
        self._next_bad: List[int] = []

    def _step(self, i: int) -> int:
        """Return where the value goes on to after position i, or -1 where it ends at i."""
        text = self._text
        if i >= len(text):
            return -1
        c = text[i]
        if i and text[i - 1] == ",":
            if c in "\"'":
                return i + 1
            if c == "\\" and text[i + 1 : i + 2] in ('"', "'"):
                return i + 2
        if not c.isspace() and c not in _PLAIN_VALUE_STOPS:
            return i + 1
        if c == "," and i + 1 < len(text) and not text[i + 1].isspace():
            return i + 1
        return -1

    def plain_value_end(self, pos: int) -> Optional[int]:
        """Return the end of the unquoted value at pos, or None where another form may match."""
        text = self._text
        if pos >= len(text):
            return None
        c = text[pos]
        if c.isspace() or c in _PLAIN_VALUE_STOPS or c == "\\" or c in _AUTH_SCHEME_STARTS:
            if not (c in _AUTH_SCHEME_STARTS and _AUTH_SCHEME_RE.match(text, pos) is None):
                return None
        path, i = [], pos
        while i not in self._ends:
            j = self._step(i)
            if j < 0:
                self._ends[i] = i
                break
            path.append(i)
            i = j
        end = self._ends[i]
        for k in path:
            self._ends[k] = end
        return end

    def plain_value_could_be_credential(self, pos: int, end: int) -> bool:
        """Return _floor_could_be_credential for the unquoted value text[pos:end]."""
        if end - pos <= _MAX_PLAIN_WORD:
            return _floor_could_be_credential(self._text[pos:end])
        quotes, word_end = self._word_end(end)
        if pos >= quotes:
            return True
        word_end = max(word_end, pos)
        if word_end - pos <= _MAX_PLAIN_WORD:
            return _floor_could_be_credential(self._text[pos:end])
        if not self._lowered:
            # Only U+0130 lowers to more than one character, so the plain lower() keeps one
            # character per position for any other text.
            self._lowered = (
                self._text.lower()
                if "\u0130" not in self._text
                else "".join(c.lower() if len(c.lower()) == 1 else "\u0307" for c in self._text)
            )
            self._next_bad = [len(self._text)] * (len(self._text) + 1)
            for k in range(len(self._text) - 1, -1, -1):
                c = self._text[k]
                self._next_bad[k] = k if c.isspace() or c in ",;" else self._next_bad[k + 1]
        if self._next_bad[pos] < word_end:
            return True
        return _ARN_PREFIX_RE.match(self._lowered, pos, word_end) is None

    def _word_end(self, end: int) -> Tuple[int, int]:
        """Return where the run of quotes ending at end starts, and where the run of ".;:!?" before
        it starts: the end of the value _floor_could_be_credential compares, for any start before
        both.
        """
        if end not in self._word_ends:
            text, quotes = self._text, end
            while quotes and text[quotes - 1] in "\"'":
                quotes -= 1
            word_end = quotes
            while word_end and text[word_end - 1] in ".;:!?":
                word_end -= 1
            self._word_ends[end] = (quotes, word_end)
        return self._word_ends[end]


def _floor_credential_values(text: str) -> "Iterator[Tuple[int, int]]":
    """Yield the (start, end) of each value in text written after a name that is a credential.

    The scan steps past a name that is not a credential and goes on from its value, so a pair
    nested at any depth ("Error: password: x", "Error:password:x", "url=https://h/p?password=x",
    "DB: user=a;password=x") is found. A ":" segment of an ARN
    (arn:aws:secretsmanager:...:secret:prod-db) is not read as a pair. A value a shape pattern
    already replaced reads as a bracketed "[REDACTED]" and is replaced with itself.
    """
    reader = _PlainValues(text)
    pos = 0
    while True:
        head = _PAIR_NAME_RE.search(text, pos)
        if head is None:
            return
        pos = head.end()
        if not _floor_names_a_credential(_floor_normalize_key(head.group("key"))):
            continue
        if head.group("sep") == ":" and _floor_in_an_arn(text, head.start()):
            continue
        if text[pos : pos + 1] in ("{", "["):
            end = _floor_bracketed_end(text, pos)
            yield pos, end
            pos = end
            continue
        plain_end = reader.plain_value_end(pos)
        if plain_end is not None:
            if reader.plain_value_could_be_credential(pos, plain_end):
                yield pos, plain_end
                pos = plain_end
            continue
        value = _PAIR_VALUE_RE.match(text, pos)
        if value is not None and _floor_could_be_credential(value.group("value")):
            yield value.start(), value.end()
            pos = value.end()


def _floor_replace_spans(text: str, spans: "List[Tuple[int, int]]") -> str:
    """Replace each (start, end) span of text with _REDACTED. The spans come in order, apart."""
    parts, pos = [], 0
    for start, end in spans:
        parts += [text[pos:start], _REDACTED]
        pos = end
    return "".join(parts) + text[pos:]


def spans_before(
    spans: "List[Tuple[int, int]]", replaced: "List[Tuple[int, int]]"
) -> "List[Tuple[int, int]]":
    """Map spans found in text whose replaced spans each became _REDACTED back to the text.

    A span end that falls inside a placeholder moves out to cover the whole span it replaced, so a
    mapped span never shows less than it hid. Both lists come in order, the replaced spans apart.
    """
    starts, ends, shifts, shift = [], [], [], 0
    for start, end in replaced:
        starts.append(start - shift)
        ends.append(start - shift + len(_REDACTED))
        shifts.append(shift)
        shift += end - start - len(_REDACTED)

    def back(pos: int, is_end: bool) -> int:
        i = bisect_right(starts, pos) - 1
        if i < 0:
            return pos
        start, end = replaced[i]
        if pos == starts[i]:
            return start
        if pos < ends[i]:
            return end if is_end else start
        return pos + shifts[i] + end - start - len(_REDACTED)

    return [(back(start, False), back(end, True)) for start, end in spans]


def merge_spans(spans: "List[Tuple[int, int]]") -> "List[Tuple[int, int]]":
    """Sort spans and join each pair that overlaps, so they come in order and apart.

    Spans that only touch stay apart, so each keeps its own placeholder.
    """
    merged: "List[Tuple[int, int]]" = []
    for start, end in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


# The password in a URL's userinfo, up to 256 characters of it.
_FLOOR_USERINFO_RE = re.compile(r"(?P<user>://[^\s/:@]{0,64}:)[^\s/?#]{1,256}(?=@)")


def pair_and_flag_spans(text: str) -> "List[Tuple[int, int]]":
    """Return the spans of text the floor replaces: each credential pair value, then each
    credential flag value in the text left after the pairs are replaced.
    """
    pairs = list(_floor_credential_values(text))
    flags = [
        match.span("value")
        for match in _FLAG_VALUE_RE.finditer(_floor_replace_spans(text, pairs))
        if _pair_is_a_credential(match)
    ]
    return merge_spans(pairs + spans_before(flags, pairs))


def scrub_pairs_and_flags(text: str) -> str:
    """Replace every credential pair value, then every credential flag value, in a string.

    Used by the tests, which compare the full scrub against it.
    """
    return _floor_replace_spans(text, pair_and_flag_spans(text))


def floor_spans(text: str) -> "List[Tuple[int, int]]":
    """Return the spans of text the floor replaces: each userinfo password, then each pair and
    flag value in the text left after the userinfo passwords are replaced.
    """
    userinfo = [(m.end("user"), m.end()) for m in _FLOOR_USERINFO_RE.finditer(text)]
    shown = _floor_replace_spans(text, userinfo)
    return userinfo + spans_before(pair_and_flag_spans(shown), userinfo)
