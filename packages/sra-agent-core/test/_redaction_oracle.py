# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The free-text scrub as it was before _redaction's pair and flag rules were rewritten, kept as
the oracle the fuzz tests compare against.

A verbatim copy of that module's shape patterns, userinfo rule, pair and flag rules and
``_scrub_text``, with nothing imported from sra_agent_core, so neither a change to _redaction nor
one to _redaction_floor can move the bar the tests hold the scrub to. Do not edit it to match
the code under test.
"""

import re
from typing import FrozenSet, Iterator, Tuple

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

# Secret-by-shape value patterns: AKIA/ASIA access key ids, PEM private-key blocks, and the
# credential query-string parameters of a SigV4 presigned URL. Other AWS unique-id prefixes
# (AROA/AIDA/AGPA/...) name resources and are left intact; a 40-char secret access key has no
# distinctive shape and is caught by key name. The PEM pattern spans the whole block (header
# through the END footer, or to the end of the string when the block is unterminated), not just
# the header line: redact_summary substitutes only the match, so matching the header alone would
# leave the base64 key body on disk. The presigned-URL params matter because an error message can
# carry a tool's exception text, and botocore can echo a presigned URL whose X-Amz-Signature /
# X-Amz-Credential / X-Amz-Security-Token are credential material.
# The access key id is bounded by any character that is not an uppercase letter or digit, so a key
# run into a lowercase word ("keyAKIA...") or followed by "_" is still matched. A bearer token on
# its own is caught by its scheme word and a credential-length token, so prose such as "the bearer
# of this role" is kept. A SigV4 Authorization header's Signature is a per-request credential.
_SECRET_VALUE_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
        r"(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|[\s\S]*)"
    ),
    re.compile(r"X-Amz-(?:Signature|Credential|Security-Token)=[^&\s]+", re.IGNORECASE),
    re.compile(r"\bSignature=[0-9a-f]{16,}", re.IGNORECASE),
)

# The password in a URL's userinfo: the part after the user name's ":" and before the "@" that
# ends the userinfo. Only the password is replaced, so the user and host stay readable.
_USERINFO_PASSWORD_RE = re.compile(r"(?P<user>://[^\s/:@]{0,64}:)[^\s/?#]{1,256}(?=@)")

# Separators stripped from a key before matching, pre-compiled like _SECRET_VALUE_PATTERNS.
_KEY_SEPARATOR_RE = re.compile(r"[-_\s]")

# A "name: value" or "name=value" pair in free text, such as a header or an env assignment echoed
# in an error. The value is redacted when the name ends in a credential token
# (_names_a_credential), so a secret access key, which has no shape of its own, is caught by the
# name it is written under. The name may be a phrase of up to four words ("AWS Secret Access Key:
# ..."), a flag or an env name ("--password=", "_AWS_SECRET_ACCESS_KEY"), and its quotes may be
# backslash-escaped, as in JSON echoed inside a string. An auth scheme word before the value
# ("Authorization: Bearer x") is part of the value, so a short token there is still caught. A
# quoted value runs to its closing quote, past escaped ones. An unquoted value stops at
# whitespace, ", " (a comma followed by a space), "&", a quote that does not follow a comma, an
# angle bracket or a closing bracket. The name and separator are matched apart from the value,
# and the value only after a name that is a credential (see _credential_values). A match starts
# only where a name does, never inside a run of name characters, and each word of the name is at
# most 64 characters.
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

# As long as the longest ARN IAM accepts (2048), so the look-back in _in_an_arn reaches its start.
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


def normalize_key(key: str) -> str:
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


def _names_a_credential(normalized_name: str) -> bool:
    """Return True if a free-text name ends in a credential token.

    Stricter than _is_sensitive_key, which matches a token anywhere in a dict key: in prose a name
    such as iam-password-policy or MaxPasswordAge carries a control's result, not a credential, so
    only a name that ends in the token ("password", "aws_secret_access_key") marks its value. A
    plural ("credentials:") is prose about credentials, not one, so it does not count. A trailing
    number or one word from _CREDENTIAL_NAME_SUFFIXES after the token still counts.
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


def _could_be_credential(value: str) -> bool:
    """Return False for a value that is a setting, a result or an ARN rather than a credential.

    Trailing ".;:!?" are ignored for the comparison, so a status word ending a sentence is kept.
    """
    word = value.strip("\"'").rstrip(".;:!?").lower()
    return word not in _NOT_A_CREDENTIAL_VALUES and _ARN_VALUE_RE.fullmatch(word) is None


def _pair_is_a_credential(match: "re.Match[str]") -> bool:
    """Return True if a "name: value" match names a credential and holds one."""
    return _names_a_credential(normalize_key(match.group("key"))) and _could_be_credential(
        match.group("value")
    )


def _bracketed_end(text: str, start: int) -> int:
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


def _in_an_arn(text: str, start: int) -> bool:
    """Return True if the token holding position start is an ARN (arn:partition:...).

    Looks back at most _MAX_ARN_LENGTH characters, the length of the longest ARN.
    """
    floor = max(0, start - _MAX_ARN_LENGTH)
    separator = max(text.rfind(c, floor, start) for c in " \t\n\r\"'=,([{<;&|)]}>")
    if separator < 0:
        return floor == 0 and text.startswith("arn:")
    return text.startswith("arn:", separator + 1)


def _credential_values(text: str) -> "Iterator[Tuple[int, int]]":
    """Yield the (start, end) of each value in text written after a name that is a credential.

    The scan steps past a name that is not a credential and goes on from its value, so a pair
    nested at any depth ("Error: password: x", "Error:password:x", "url=https://h/p?password=x",
    "DB: user=a;password=x") is found. A ":" segment of an ARN
    (arn:aws:secretsmanager:...:secret:prod-db) is not read as a pair. A value a shape pattern
    already replaced reads as a bracketed "[REDACTED]" and is replaced with itself.
    """
    pos = 0
    while True:
        head = _PAIR_NAME_RE.search(text, pos)
        if head is None:
            return
        pos = head.end()
        if not _names_a_credential(normalize_key(head.group("key"))):
            continue
        if head.group("sep") == ":" and _in_an_arn(text, head.start()):
            continue
        if text[pos : pos + 1] in ("{", "["):
            end = _bracketed_end(text, pos)
            yield pos, end
            pos = end
            continue
        value = _PAIR_VALUE_RE.match(text, pos)
        if value is not None and _could_be_credential(value.group("value")):
            yield value.start(), value.end()
            pos = value.end()


def _redact_flag_value(match: "re.Match[str]") -> str:
    """Redact the value after a CLI flag that names a credential."""
    if not _pair_is_a_credential(match):
        return match.group(0)
    return f"{match.group('key')}{match.group('sep')}{_REDACTED}"


def _scrub_text(text: str) -> str:
    """Replace every secret shape, then every credential pair and flag value, in a string."""
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub(_REDACTED, text)
    text = _USERINFO_PASSWORD_RE.sub(lambda m: f"{m.group('user')}{_REDACTED}", text)
    parts, pos = [], 0
    for start, end in _credential_values(text):
        parts += [text[pos:start], _REDACTED]
        pos = end
    text = "".join(parts) + text[pos:]
    return _FLAG_VALUE_RE.sub(_redact_flag_value, text)


def scrub(text: str) -> str:
    """The oracle's whole free-text scrub."""
    return _scrub_text(text)
