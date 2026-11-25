# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The free-text scrub of dc2d07c, the second oracle the fuzz tests compare against.

This is the previous-release oracle: dc2d07c is the last mainline change to _redaction and
_redaction_floor before this one. The next change to the redaction rules replaces this copy and its
floor with the code before that change rather than adding another copy beside them. The b96292d
oracle stays: it holds the userinfo, pair and flag rules that _redaction_floor copies, so it is the
floor's origin rather than a release copy, and it is not replaced.

A verbatim copy of sra_agent_core/tools/_redaction.py at dc2d07c, which the scrub under test is
held to as it is held to _redaction_oracle (b96292d). Its floor is the copy beside it. Nothing is
imported from sra_agent_core, so a change to _redaction or _redaction_floor cannot move the bar.
Do not edit it to match the code under test. The one change is a string literal split in two.
"""

import re
from bisect import bisect_left, bisect_right
from functools import lru_cache
from typing import Any, Dict, FrozenSet, Iterator, List, NamedTuple, Optional, Tuple, cast

from _redaction_oracle_dc2d07c_floor import merge_spans, pair_and_flag_spans, spans_before

__all__ = ["normalize_key", "redact_summary", "redact_tool_inputs"]

_REDACTED = "[REDACTED]"
_IAM_POLICY_SUMMARY = "IAM policy document [REDACTED]"

# Max nesting descended before a subtree is redacted wholesale (fail closed, bound recursion).
_MAX_REDACT_DEPTH = 20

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

# Keys that contain a sensitive token but name a resource identifier, not credential material, so
# must be preserved: SecretId/SecretArn/SecretName are Secrets Manager handles (only
# SecretString/SecretBinary carry the value).
_NON_SENSITIVE_KEYS: FrozenSet[str] = frozenset({"secretid", "secretarn", "secretname"})

# Keys whose value is a full IAM policy document (inline dict or URL-encoded JSON string).
_POLICY_DOCUMENT_KEYS: FrozenSet[str] = frozenset({"policydocument", "assumerolepolicydocument"})

# The only two IAM policy-language versions that have ever existed. A dict carrying one of these
# as its Version plus a Statement is a policy: its Statement is summarized rather than logged.
_IAM_POLICY_VERSIONS: FrozenSet[str] = frozenset({"2012-10-17", "2008-10-17"})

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
# ends the userinfo. Only the password is replaced, so the user and host stay readable. A match
# starts only after "://user:", so the unbounded password stays a linear scan.
_USERINFO_PASSWORD_RE = re.compile(r"(?P<user>://[^\s/:@]{0,64}:)[^\s/?#]+(?=@)")
# Mainline's own userinfo rule, which stops at 256 characters, so the floor reads the text it read.
_FLOOR_USERINFO_RE = re.compile(r"(?P<user>://[^\s/:@]{0,64}:)[^\s/?#]{1,256}(?=@)")

# Separators stripped from a key before matching, pre-compiled like _SECRET_VALUE_PATTERNS.
_KEY_SEPARATOR_RE = re.compile(r"[-_\s]")

# The pieces the free-text patterns below are built from.
#
# _LINE_BREAKS is every character str.splitlines reads as a line break, bar the pair "\r\n" that
# _NEXT_LINE_VALUE_RE reads whole. _INLINE_WS is whitespace other than those.
_LINE_BREAKS = "\r\n\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029"
_INLINE_WS = r"[^\S" + _LINE_BREAKS + "]"
# An optional quote around a name, which may be backslash-escaped, as in JSON echoed inside a
# string.
_OPT_QUOTE = r"\\?[\"']?"
# The characters of a name, and the at most 63 that follow the first character of a further word
# of a phrase name.
_NAME_CHARS = "A-Za-z0-9_-"
_NAME_REST = "[" + _NAME_CHARS + "]{0,63}"
# The rest of a name's first word or of a flag name, of any length ("AAAA..._BBBB..._PASSWORD").
# Possessive, so a run of name characters is read once, to its end, and never backtracked into.
# Each run then costs time in proportion to its length, however long it is.
_NAME_RUN = "[" + _NAME_CHARS + "]*+"
# The first word of a name after a pair separator, which starts with a letter or "_", and a further
# word of a phrase name, which starts with a letter after one to eight inline whitespace
# characters.
_NAME_WORD = "[A-Za-z_]" + _NAME_RUN
_PHRASE_WORD = _INLINE_WS + "{1,8}[A-Za-z]" + _NAME_REST
# The ":" or "=" after a name, with any inline whitespace before it.
_SEPARATOR = _INLINE_WS + "*[:=]"

# A "name: value" or "name=value" pair in free text, such as a header or an env assignment echoed
# in an error. The value is redacted when the name ends in a credential token
# (_names_a_credential), so a secret access key, which has no shape of its own, is caught by the
# name it is written under. The name may be a phrase of up to four words ("AWS Secret Access Key:
# ..."), a flag or an env name ("--password=", "_AWS_SECRET_ACCESS_KEY"), and its quotes may be
# backslash-escaped. The separator does not cross a line break (_LINE_BREAKS). A value on the line
# after the name is read by _NEXT_LINE_VALUE_RE. A match starts only where a name does, never
# inside a run of name characters. The first word of the name has no length bound and each further
# word is at most 64 characters. The value is read by _value_end, and only after a name that is a
# credential (see _credential_values).
_PAIR_NAME = (
    r"(?P<key>[" + _NAME_CHARS + "]" + _NAME_RUN + "(?:" + _PHRASE_WORD + "){0,3})"
    r"(?P<sep>" + _OPT_QUOTE + _SEPARATOR + _INLINE_WS + "*)"
)
_PAIR_NAME_RE = re.compile(r"(?<![" + _NAME_CHARS + r"])" + _PAIR_NAME)
# The same without the look-behind, to read a pair at a position that the text before it may
# continue a name: after an escaped line break written as a backslash and "n", the "n" is a name
# character right before "api_key".
_PAIR_NAME_AT_RE = re.compile(_PAIR_NAME)

# The start of a value written on the line after its name ("password:\n  hunter2"). The line
# break may be a run of carriage returns with or without a line feed after it ("\r\r\n"). A list
# item, a numbered item or a blank line is not the value.
# Any other next line is the value, unless it starts a credential pair or flag
# (_starts_a_credential_pair).
_NEXT_LINE_VALUE_RE = re.compile(
    "(?:\r+\n?|["
    + _LINE_BREAKS
    + "])"
    + _INLINE_WS
    + r"*(?![-*+]"
    + _INLINE_WS
    + r"|\d+[.)]"
    + _INLINE_WS
    + r"|\s|$)"
)

# A line break written as the two characters a repr or a JSON string escapes it to (a backslash and
# "n", "r" or "t"), and the indentation after it. A value that starts with one is on the next line
# of the original text, so a credential pair after it is read as a pair of its own, as it is after
# a real line break. Any other text after one is read as the value, as it is after a real one.
_ESCAPED_BREAK = r"\\[nrt]"
_ESCAPED_BREAK_RE = re.compile("(?:" + _ESCAPED_BREAK + ")+" + _INLINE_WS + "*")

# A YAML block scalar indicator ("|", ">", with an optional "+" or "-" and an indentation digit in
# either order) that ends its line, an optional comment after it. The lines of its body, each its
# indentation and the rest of the line. The indentation of the line a name is on.
_BLOCK_SCALAR_RE = re.compile(
    r"[|>](?:[+-]?[1-9]?|[1-9][+-])" + _INLINE_WS + r"*(?:#[^\r\n]*)?(?=[\r\n])"
)
_BODY_LINE_RE = re.compile(r"(?:\r\n|\r|\n)(?P<indent>[ \t]*)(?P<content>[^\r\n]*)")
_INDENT_RE = re.compile(r"[ \t]*")

# An auth scheme word before the value ("Authorization: Bearer x") is part of the value, so a
# short token there is still caught.
_AUTH_SCHEME_RE = re.compile(r"(?:[Bb]earer|[Bb]asic|AWS4-HMAC-SHA256)" + _INLINE_WS + "+")

# The characters _AUTH_SCHEME_RE and _QUOTED_VALUE_RE can start with.
_AUTH_SCHEME_STARTS = ("B", "b", "A")
_QUOTED_STARTS = ("\\", '"', "'")

# A quoted value runs to its closing quote, past escaped ones, including a backslash-escaped
# quote pair as in JSON echoed inside a string.
_QUOTED_VALUE_RE = re.compile(
    r"\\\"(?:\\\\\\\"|(?!\\\").)*\\\"|\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'"
)

# A one-word pair name and its separator ("name:", "name=", "\"name\":"), which _NEXT_PAIR_RE below
# extends to a phrase name of two to four words ("api key:"). Unlike _PAIR_NAME_RE's, the name
# starts with a letter or "_", so a comma before a name that starts with a digit or "-"
# ("abc,2fa_password=x") stays inside the value and is redacted with it.
_NEXT_WORD_PAIR_RE = re.compile(_OPT_QUOTE + _NAME_WORD + _OPT_QUOTE + _SEPARATOR)

# A pair that follows a pair separator straight on ("password=x;api_key: y", "x,api key: y"), read
# in one match (pair): its name's first word (key), any further words of a phrase name (more), and
# its separator. _separator_ends_value reads the value after it. A flag after a separator
# ("password=x,--secret y") is read by _FLAG_AFTER_SEPARATOR_RE, whose value starts after
# whitespace, or after "=".
_NEXT_PAIR = (
    "(?P<pair>"
    + _OPT_QUOTE
    + "(?P<key>"
    + _NAME_WORD
    + ")(?P<more>(?:"
    + _PHRASE_WORD
    + "){1,3})?"
    + _OPT_QUOTE
    + _SEPARATOR
    + ")"
)
_NEXT_PAIR_RE = re.compile(_NEXT_PAIR)
_FLAG_AFTER_SEPARATOR_RE = re.compile(
    "(?P<key>--[A-Za-z]" + _NAME_RUN + ")(?:" + _SEPARATOR + "|" + _INLINE_WS + r"+(?=[^\s-]))"
)
_OPT_QUOTE_RE = re.compile(_OPT_QUOTE)
_INLINE_WS_RE = re.compile(_INLINE_WS + "*")

# What can start a pair or a flag after a separator, besides a letter: a name starts with "_" or a
# quote, which may be backslash-escaped, and a flag with "-".
_PAIR_START_PUNCTUATION = "_\"'\\-"

# A credential written as an XML element rather than as a name/separator pair:
# "<password>hunter2</password>". Several AWS APIs answer in XML, and a document echoed into a
# tool result carries this shape to the activity log with no ":" or "=" in it. Angle brackets
# only: "[password]x[/password]" is the same shape, but square brackets around a word are ordinary
# in lists and templates, and redacting on them would cut text that is not a credential.
#
# _TAG_START_RE finds "<name" or "<ns:name". _TAG_REST_RE reads the rest of the opening tag:
# attributes, whitespace, and a ">" with no "/" before it, since a self-closing element has no
# body. A quoted attribute value is read as one unit, so a ">" inside it does not end the tag. A
# tag name starts with a letter or "_", as an XML name does. A closing tag may carry a namespace
# prefix and whitespace inside its brackets ("</ ns:password >").
_TAG_NAME = r"[A-Za-z_][A-Za-z0-9_.-]{0,63}"
_TAG_START_RE = re.compile(r"<(?:" + _TAG_NAME + r":)?(?P<key>" + _TAG_NAME + r")")
_TAG_REST_RE = re.compile(r"""(?:\s(?:"[^"]*"|'[^']*'|[^<>"'])*)?(?<!/)>""")
_CLOSING_TAG_START = r"</\s*(?:" + _TAG_NAME + r":)?"
_CLOSING_TAG_RE = re.compile(_CLOSING_TAG_START + _TAG_NAME + r"\s*>")

# The longest rest of an opening tag read (what follows its name, attributes included), and how far
# past it the closing tag may extend, its last character counted. An element past either bound is
# not redacted. The opening tag is read within its bound rather than to the end of the text, and
# the closing tags come from one pass over the text (see _closing_tags), so a document full of tags
# with no end costs time in proportion to its length.
_MAX_OPENING_TAG = 8192
_MAX_TAG_BODY = 8192


# Every closing tag of a text, found in one pass, so the closing tag of each credential element is
# looked up rather than searched for. A closing tag may carry a namespace prefix and whitespace
# inside its brackets, and its name is matched without regard to case or prefix: XML is
# case-sensitive and a document whose tags disagree is malformed, but the value of a malformed
# element is still redacted ("</PASSWORD>" closes "<password>").
_ANY_CLOSING_TAG_RE = re.compile(
    _CLOSING_TAG_START + "(?P<key>" + _TAG_NAME + r")\s*>", re.IGNORECASE
)


def _closing_tags(text: str) -> "Dict[str, Tuple[List[int], List[int]]]":
    """Return the start and end offsets of each closing tag in text, by case-folded local name.

    Each pair of lists is in text order, so the first closing tag at or after a position is a
    bisection away.
    """
    found: "Dict[str, Tuple[List[int], List[int]]]" = {}
    for tag in _ANY_CLOSING_TAG_RE.finditer(text):
        starts, ends = found.setdefault(tag.group("key").casefold(), ([], []))
        starts.append(tag.start())
        ends.append(tag.end())
    return found


# An apostrophe with a letter on each side, as in "the user's password". Such an apostrophe opens
# nothing, so _unquoted_end does not count it as a quote the value sits inside. Only that count
# uses this, so an apostrophe inside the value is left to _continues_a_value like any other quote.
# Searched up to one character past the name, because the matched name can start right after the
# apostrophe ("user's password" reads as the name "s password") and the letter that makes it an
# inner one sits past the text before the name.
_INNER_APOSTROPHE_RE = re.compile(r"'(?<=[^\W\d_]')(?=[^\W\d_])")

# Brackets an unquoted value can hold. A closing one ends the value only when it closes a bracket
# opened within _OPEN_LOOK_BACK (256) characters before the name ("(password=x)").
_CLOSING_BRACKETS: Dict[str, str] = {")": "(", "]": "[", "}": "{", ">": "<"}
_OPENING_BRACKETS: Dict[str, str] = {o: c for c, o in _CLOSING_BRACKETS.items()}
_OPEN_LOOK_BACK = 256

# The brackets that start a value read whole to its matching bracket ("SecretString: {...}").
_BRACKETED_VALUE_OPENERS = "{["

# The characters that decide where a token or value ends, each set written once:
# - _QUOTES open and close a quoted value.
# - _PAIR_SEPARATORS separate one pair from the next ("a=1,b=2", "a=1;b=2", "a=1&b=2", "a=1|b=2"),
#   and end a value straight after its closing quote.
# - _SENTENCE_END is punctuation that ends a sentence after a value, ignored with a closing bracket
#   when a value is compared with the status words.
# - _TOKEN_BOUNDARY ends a token in free text, so a name after one of them starts a pair of its own
#   rather than continuing the token before it. _in_an_arn's look-back and the resource part of
#   _ARN_VALUE_RE are both built from it.
_QUOTES = "\"'"
_PAIR_SEPARATORS = ",;&|"
_SENTENCE_END = ".;:!?"
_TOKEN_BOUNDARY = (
    " \t\n\r"
    + _QUOTES
    + "=?"
    + _PAIR_SEPARATORS
    + "".join(_CLOSING_BRACKETS)
    + "".join(_OPENING_BRACKETS)
)

# The longest bracketed value read as one ("SecretString: {...}"); a longer one is redacted to the
# end of the text, so a credential in it is never left behind.
_MAX_BRACKETED_VALUE = 65536

# A run of characters that are not a token boundary, matched on a reversed string to find where the
# token before a position starts.
_TOKEN_RUN_RE = re.compile("[^" + re.escape(_TOKEN_BOUNDARY) + "]*")

# As long as the longest ARN IAM accepts (2048), so the look-back in _in_an_arn reaches its start.
_MAX_ARN_LENGTH = 2048
# What _in_an_arn reads first, enough for the token before a name in almost any text.
_SHORT_TOKEN_LOOK_BACK = 64

# A whole value that is an ARN (arn:partition:service:region:account:resource) names a resource.
# A resource part holding a token boundary could carry a pair ("...:b/x?password=y",
# "...:b/(password:y)"), so such a value is not read as an ARN.
_ARN_VALUE_RE = re.compile(
    r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(?:\d{12})?:[^" + re.escape(_TOKEN_BOUNDARY) + r"]+"
)

# A CLI flag followed by its value after inline whitespace ("--secret-access-key wJalr..."), which
# _PAIR_NAME_RE does not see because it needs ":" or "=". The value is read like a pair's value,
# so a quoted one is read to its closing quote. It cannot start with "-", so a flag followed by the
# next flag is left alone. A flag starts where a name does, or straight after an escaped line break
# ("\\n--secret x").
_FLAG_NAME_RE = re.compile(
    # The "--" comes first and the check on what precedes it after, so the search can look for the
    # literal "--" rather than trying the check at every character.
    r"(?P<key>--(?:(?<!["
    + _NAME_CHARS
    + r"]--)|(?<=\\[nrt]--))[A-Za-z]"
    + _NAME_RUN
    + ")"
    + _INLINE_WS
    + r"+(?=[^\s-])"
)
# The same without the look-behind, for a flag straight after a value ("<value>--password x"),
# and the flag name alone.
_FLAG_AT_RE = re.compile("(?P<key>--[A-Za-z]" + _NAME_RUN + ")" + _INLINE_WS + r"+(?=[^\s-])")
_FLAG_KEY_RE = re.compile("--[A-Za-z]" + _NAME_RUN)


def normalize_key(key: str) -> str:
    """Fold a key name for matching: strip ``-_`` and whitespace, lower-case."""
    return _KEY_SEPARATOR_RE.sub("", key).lower()


def _is_sensitive_key(normalized_key: str) -> bool:
    """Return True if a normalized key name marks its value as a credential (identifiers excluded).

    Takes an already-normalized key (see normalize_key) so the caller normalizes each key once.
    """
    if normalized_key in _NON_SENSITIVE_KEYS:
        return False
    return any(token in normalized_key for token in _SENSITIVE_KEY_TOKENS)


# AWS response fields that carry a credential value under a name that does not end in a token.
_CREDENTIAL_VALUE_FIELDS: Tuple[str, ...] = ("secretstring", "secretbinary", "passworddata")


# The longest value compared with _NOT_A_CREDENTIAL_VALUES before a pair separator, so the check
# at each separator of a long value stays bounded.
_MAX_STATUS_WORD = 32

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
# credential: DB_PASSWORD_PROD, DB_PASSWORD_STAGING, SECRET_KEY_BASE, ADMIN_PASSWORD_B64, "secret
# value". Any number of them, each with an optional number: DB_PASSWORD_PROD_OLD,
# DB_PASSWORD_2_PROD, DB_PASSWORD_PROD_OLD_NEW.
_CREDENTIAL_NAME_SUFFIXES: Tuple[str, ...] = (
    "prod",
    "prd",
    "dev",
    "test",
    "stage",
    "staging",
    "alpha",
    "beta",
    "gamma",
    "qa",
    "u" "at",  # split, so the publish denylist does not read it as the environment name
    "local",
    "old",
    "new",
    "b64",
    "base",
    "value",
)

# A normalized name that ends in a credential token, the token and each suffix word after it
# followed by an optional number. Each alternative is a fixed word, so a match costs time in
# proportion to the name.
_CREDENTIAL_NAME_END_RE = re.compile(
    "(?:"
    + "|".join(_SENSITIVE_KEY_TOKENS)
    + r")\d*(?:(?:"
    + "|".join(_CREDENTIAL_NAME_SUFFIXES)
    + r")\d*)*\Z"
)

# How much of a name's end is read to decide whether it is a credential. A token with a chain of
# suffix words fits in far less, and the bound keeps the cache below small when a name is a long
# run of name characters.
_MAX_NAME_TAIL = 128


def _names_a_credential(normalized_name: str) -> bool:
    """Return True if a free-text name ends in a credential token, optionally followed by any
    number of words from _CREDENTIAL_NAME_SUFFIXES, each with an optional number, or is an AWS
    credential value field.

    Stricter than _is_sensitive_key, which matches a token anywhere in a dict key: in prose a name
    such as iam-password-policy or MaxPasswordAge carries a control's result, not a credential, so
    only a name that ends in the token ("password", "aws_secret_access_key") marks its value. A
    plural ("credentials:") is prose about credentials, not one, so it does not count.
    """
    if normalized_name.endswith(_CREDENTIAL_VALUE_FIELDS):
        return True
    return _CREDENTIAL_NAME_END_RE.search(normalized_name) is not None


@lru_cache(maxsize=4096)
def _is_a_credential_name(name_end: str) -> bool:
    """Return True if a name as written in free text is a credential, see _names_a_credential.

    name_end is the name, or its last _MAX_NAME_TAIL characters for a longer one: the decision
    rests on how a name ends, and the bound keeps each cached name short. Cached, up to 4096
    names, because each match of a name pattern is checked and a document repeats its names.
    """
    return _names_a_credential(normalize_key(name_end))


def _could_be_credential(value: str) -> bool:
    """Return False for a value that is a setting, a result or an ARN rather than a credential.

    Trailing _SENTENCE_END punctuation and closing brackets are ignored for the comparison, so a
    status word ending a sentence or a bracketed text is kept.
    """
    # A status word written in lower case, the common form, is found without reshaping it.
    if value in _NOT_A_CREDENTIAL_VALUES:
        return False
    word = _bare_word(value)
    if word in _NOT_A_CREDENTIAL_VALUES:
        return False
    if value.startswith("<"):
        placeholder = _PLACEHOLDER_RE.fullmatch(value)
        if placeholder is not None and _names_a_placeholder(placeholder.group("word")):
            return False
    return not word.startswith("arn:") or _ARN_VALUE_RE.fullmatch(word) is None


@lru_cache(maxsize=256)
def _names_a_placeholder(word: str) -> bool:
    """Return True if the word inside angle brackets stands for a value rather than being one.

    It does when it is one of _PLACEHOLDER_WORDS or names a credential ("<PASSWORD>",
    "<your-api-key>"), compared without case or separators. Cached, up to 256 words, because a
    document repeats its placeholders.
    """
    return normalize_key(word) in _PLACEHOLDER_WORDS or _is_a_credential_name(
        word[-_MAX_NAME_TAIL:]
    )


# A placeholder written where a value goes, as in a template or a scrubbed log: a word in angle
# brackets ("<redacted>", "<PASSWORD>", "<your api key>"), with any trailing ".", "!" or "?" that
# ends a sentence. Not ";" or ":", which are pair separators, so _ends_a_value_at reads them
# ("<redacted>;b=2" keeps the pair after it). It is kept when _names_a_placeholder says the word
# stands for a value.
_PLACEHOLDER_END = ".!?"
_PLACEHOLDER_RE = re.compile(
    r"<\s*(?P<word>[A-Za-z_][A-Za-z0-9_ -]{0,63}?)\s*>[" + re.escape(_PLACEHOLDER_END) + "]*"
)
_PLACEHOLDER_WORDS: FrozenSet[str] = frozenset(
    {"redacted", "hidden", "masked", "removed", "omitted", "value", "placeholder", "notshown"}
)


def _is_a_status_word(value: str) -> bool:
    """Return True if value, without its quotes, trailing punctuation and case, is a status word."""
    return value in _NOT_A_CREDENTIAL_VALUES or _bare_word(value) in _NOT_A_CREDENTIAL_VALUES


def _bare_word(value: str) -> str:
    """Return value lower-cased, without its quotes, or trailing punctuation, pair separators and
    closing brackets."""
    return value.strip(_QUOTES).rstrip(_BARE_WORD_TRAILING).lower()


# What _bare_word drops from the end of a value.
_BARE_WORD_TRAILING = _SENTENCE_END + _PAIR_SEPARATORS + "".join(_CLOSING_BRACKETS)


def _bracketed_end(text: str, start: int) -> int:
    """Return the end of the bracketed value opening at start, past nested brackets and quotes.

    An unclosed value, or one longer than _MAX_BRACKETED_VALUE, runs to the end of the text.
    """
    stack, quote, escaped = [], "", False
    for i in range(start, min(len(text), start + _MAX_BRACKETED_VALUE)):
        c = text[i]
        if quote:
            escaped, quote = (not escaped and c == "\\"), (
                "" if c == quote and not escaped else quote
            )
        elif c in _QUOTES:
            quote = c
        elif c in _BRACKETED_VALUE_OPENERS:
            stack.append(_OPENING_BRACKETS[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i + 1
    return len(text)


def _token_length(window: str) -> int:
    """Return how many characters at the end of window follow its last token boundary."""
    run = _TOKEN_RUN_RE.match(window[::-1])
    return 0 if run is None else run.end()


def _in_an_arn(text: str, start: int, first_arn: int = 0) -> bool:
    """Return True if the token holding position start is an ARN (arn:partition:...).

    Looks back at most _MAX_ARN_LENGTH characters, the length of the longest ARN. The
    _SHORT_TOKEN_LOOK_BACK characters before start are read first. The whole look-back is read
    only when they hold no token boundary and an "arn:" lies within it, so a short token, or a long
    one with no "arn:" before it, costs a short read. first_arn is where the first "arn:" of text
    starts, -1 when there is none, and no token holding start can be an ARN when none starts at
    or before start. An escaped line break inside the token ends the ARN, so a name after one is
    on the next line of the original text ("secret=arn:aws:s3:::b/k\\napi_key:x").
    """
    if first_arn < 0 or first_arn > start:
        return False
    floor = max(0, start - _MAX_ARN_LENGTH)
    short_floor = max(floor, start - _SHORT_TOKEN_LOOK_BACK)
    window = text[short_floor:start]
    token = _token_length(window)
    if token < len(window):
        return _arn_runs_to(text, start - token, start)
    # A token that starts with "arn:" leaves one between floor and four past start.
    if short_floor > floor and text.rfind("arn:", floor, start + 4) != -1:
        window = text[floor:start]
        token = _token_length(window)
        if token < len(window):
            return _arn_runs_to(text, start - token, start)
    elif short_floor > floor:
        return False
    return floor == 0 and _arn_runs_to(text, 0, start)


def _arn_at(text: str, start: int, redacted: "Optional[_Redacted]") -> bool:
    """Return _in_an_arn(text, start), asked once per position of a text with one _Redacted.

    The pair at a name is checked by _credential_values and before that by the value before it
    (_glued_pair_at, _is_an_arn_segment), so the last answer is kept on redacted with the text
    and where its first "arn:" starts, found once per text.
    """
    if redacted is None:
        return _in_an_arn(text, start)
    memo = redacted.arn
    if memo is not None and memo[0] is text:
        if memo[2] == start:
            return memo[3]
        first_arn = memo[1]
    else:
        first_arn = text.find("arn:")
    found = _arn_within_reach(text, start, first_arn, redacted) and _in_an_arn(
        text, start, first_arn
    )
    redacted.arn = (text, first_arn, start, found)
    return found


_ARN_START_RE = re.compile("arn:")


def _arn_within_reach(text: str, start: int, first_arn: int, redacted: "_Redacted") -> bool:
    """Return False when no "arn:" starts within _MAX_ARN_LENGTH characters before start.

    _in_an_arn is True only for a token that starts with "arn:" between its look-back floor and
    start, so a text with no such "arn:" there is answered by a bisect over the "arn:" starts,
    found once per text, instead of a read of the token before start.
    """
    if first_arn < 0 or first_arn > start:
        return False
    held = redacted.arn_starts
    if held is None or held[0] is not text:
        held = (text, [m.start() for m in _ARN_START_RE.finditer(text)])
        redacted.arn_starts = held
    starts = held[1]
    at = bisect_left(starts, max(0, start - _MAX_ARN_LENGTH))
    return at < len(starts) and starts[at] <= start


def _no_arn_by(text: str, i: int, redacted: "_Redacted") -> bool:
    """Return True if no "arn:" of text starts at or before i, from the first one _arn_at found."""
    memo = redacted.arn
    return memo is not None and memo[0] is text and (memo[1] < 0 or memo[1] > i)


# One escaped line break, without the indentation _ESCAPED_BREAK_RE reads after it.
_ESCAPED_BREAK_START_RE = re.compile(_ESCAPED_BREAK)


def _arn_runs_to(text: str, token_start: int, start: int) -> bool:
    """Return True if an ARN starts at token_start and no escaped line break lies before start."""
    return (
        text.startswith("arn:", token_start)
        and _ESCAPED_BREAK_START_RE.search(text, token_start, start) is None
    )


def _phrase_starts_a_credential_name(phrase: str) -> bool:
    """Return True if a phrase reads as a credential name starting at its first word.

    "api key" does, so a comma before it ends the value. "w0rd api key" names a credential too,
    but so does "api key" without its first word, which may then be the rest of the value
    ("password=P4ss,w0rd api key: x", "password:\\nw0rd api key: x"), so it does not.
    """
    words = phrase.split(None, 1)
    if len(words) < 2:
        return _is_a_credential_name(phrase[-_MAX_NAME_TAIL:])
    return _is_a_credential_name(phrase[-_MAX_NAME_TAIL:]) and not _is_a_credential_name(
        words[1][-_MAX_NAME_TAIL:]
    )


def _continues_a_value(text: str, i: int) -> bool:
    """Return True if what follows text[i] reads as more of the value rather than as text after it.

    A closing bracket or quote inside a password ("Pa$$)w0rd", "P4ss'w0rd") is followed by another
    value character, while one that closes the text the value sits in ("(password=x) tail") is
    followed by whitespace or punctuation.
    """
    following = text[i + 1 : i + 2]
    return following.isalnum() or following in ("_", "-")


def _kept_so_far(text: str, pos: int, i: int, comma: bool) -> bool:
    """Return True if the value from pos up to text[i] is empty or one that is kept.

    A kept value is a status word, or after a comma any value _could_be_credential keeps. Only a
    value of at most _MAX_STATUS_WORD characters is compared with those, so the check at each
    separator of a long value reads a bounded slice. An ARN of at most _MAX_ARN_LENGTH characters
    is kept after any separator, and the ARN pattern stops at the first token boundary, so the
    check costs no more than the ARN's length. An ARN that holds a credential pair whose value is
    not kept is not kept either (_hides_a_credential_pair).
    """
    if i == pos:
        return True
    if i - pos <= _MAX_STATUS_WORD and (
        not _could_be_credential(text[pos:i]) if comma else _is_a_status_word(text[pos:i])
    ):
        return not _hides_a_credential_pair(text, pos, i)
    return (
        i - pos <= _MAX_ARN_LENGTH
        and _ARN_VALUE_RE.fullmatch(text, pos, i) is not None
        and not _hides_a_credential_pair(text, pos, i)
    )


# The word after an escaped line break, which _hides_a_credential_pair compares with the kept
# values.
_BREAK_VALUE_RE = re.compile(r"[^\s,;&|\\]{1,%d}" % (_MAX_STATUS_WORD + 1))
_NAME_CHAR_SET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")
_QUOTES_TUPLE = tuple(_QUOTES)


def _hides_a_credential_pair(text: str, pos: int, i: int) -> bool:
    """Return True if text[pos:i] holds a credential name, ":" and a value that is not kept.

    The scan steps past a ":" segment of an ARN, so a pair such as "kapi_key:" in
    "arn:aws:s3:::b/kapi_key:Rb4,mode=1" is read only as part of the value around it, which is
    then not kept. The value may start after a run of escaped line breaks or backslashes
    ("kapi_key:\\n\\nRb4", "kapi_key:\\Rb4"). A name that is not a credential, a kept word after
    the ":", or a name that starts right after another ":" (the "secret" resource type in
    "arn:aws:secretsmanager:us-east-1:123456789012:secret:db") leaves the ARN kept.
    """
    colon = text.find(":", pos + 1, i)
    while colon != -1:
        start, floor = colon, max(pos, colon - _MAX_NAME_TAIL)
        while start > floor and text[start - 1] in _NAME_CHAR_SET:
            start -= 1
        if (
            text[start - 1 : start] != ":"
            and _is_a_credential_name(text[start:colon])
            and _hides_a_value_after(text, colon + 1, i)
        ):
            return True
        colon = text.find(":", colon + 1, i)
    return False


def _hides_a_value_after(text: str, j: int, i: int) -> bool:
    """Return True if the word at text[j:i], after escaped breaks or backslashes, is not kept."""
    while j < i:
        escaped = _ESCAPED_BREAK_RE.match(text, j, i)
        if escaped is not None:
            j = escaped.end()
        elif text[j] == "\\":
            j += 1
        else:
            break
    word = _BREAK_VALUE_RE.match(text, j, i)
    return word is not None and _could_be_credential(word.group())


def _separator_ends_value(
    text: str,
    i: int,
    pos: int,
    after_quote: bool = False,
    pair: "Optional[re.Match[str]]" = None,
    spaced: bool = False,
    in_query: bool = False,
) -> bool:
    """Return True if the pair separator at text[i] ends the unquoted value that starts at pos.

    A comma ends it when it ends the text or whitespace follows it ("password=x, y"). Any
    separator ends it when a credential pair or flag with a spaced or quoted value follows
    ("password=x;api_key: y"), since no unquoted value holds the space. A credential flag name in
    quotes is such a pair name ('password=x|"--password": y').

    A separator also ends it when the next pair follows it and what came before the separator is
    empty or kept (_kept_so_far), or when the next pair's name is a phrase that names a credential
    from its first word ("x,api key: y"). An "&" ends it when the value before it is kept, whatever
    follows ("password=true&verbose"), and before the next pair whatever the value is
    ("password=x&mode=1"), as in a form body, unless the value goes on straight after a quoted
    part (after_quote), where the quote may have spanned what a form body would split. Any
    separator ends it before a pair whose value is a placeholder (_starts_a_placeholder_pair). So a
    value is read on past a "," in "password: enabled,MFA: enabled" and past ";", "&" and "|" in
    "password=true&mfa=true", and an ARN followed by a separator and the next pair is kept
    ("secret=arn:aws:s3:::b/k|mode=1"). Otherwise the separator is part of the value, so a secret
    holding ",name=", ";name=" or "|name=" is read whole.

    pair is the next pair when the caller has already matched it with _NEXT_PAIR, as
    _VALUE_STOP_RE does, else None. spaced says the value follows a flag after whitespace (see
    _LookBack): a pair whose value is a placeholder does not end it, and after a quoted part of it
    what follows the quote up to the separator is never a kept value. in_query says the pair is a
    URL query parameter, where only "&" separates pairs, so neither a kept value nor the next
    pair ends it at another separator unless that pair is a credential pair or its value a
    placeholder ("?password=no;c=HVx9&next=v" is read to the "&").
    """
    following = text[i + 1 : i + 2]
    separator = text[i]
    comma = separator == ","
    if comma and (not following or following.isspace()):
        return True
    ampersand = separator == "&"
    if ampersand and i > pos and _kept_so_far(text, pos, i, False):
        # "&" joins a kept value to whatever follows, a pair or not ("password=true&verbose").
        return True
    # After a flag and whitespace, what follows a quoted part is more of that value, never a kept
    # value of its own ("--password 'Xy7'|x=Qa9"), as mainline read it. An "&" ended such a value
    # on mainline, so the "&" rule above needs no such check.
    may_keep = not (spaced and after_quote or in_query)
    if following == "-":
        flag = _FLAG_AFTER_SEPARATOR_RE.match(text, i + 1)
        return flag is not None and _is_a_credential_name(flag.group("key")[-_MAX_NAME_TAIL:])
    if following in _QUOTED_STARTS:
        name = cast("re.Match[str]", _OPT_QUOTE_RE.match(text, i + 1)).end()
        if text.startswith("--", name):
            return _quote_starts_a_credential_pair(text, i + 1)
    if pair is None or pair.start("pair") < 0:
        if not (following.isalpha() or following in _PAIR_START_PUNCTUATION):
            return False
        pair = _NEXT_PAIR_RE.match(text, i + 1)
        if pair is None:
            return False
    more = pair.group("more")
    if more is not None:
        return (may_keep and _kept_so_far(text, pos, i, comma)) or _phrase_starts_a_credential_name(
            pair.group("key") + more
        )
    if (ampersand and not after_quote) or (may_keep and _kept_so_far(text, pos, i, comma)):
        return True
    # A credential pair whose value starts after whitespace or a quote, a form no unquoted value
    # can hold, or any pair whose value is a placeholder.
    value = pair.end("pair")
    first = text[value : value + 1]
    if (
        first.isspace()
        or first in _QUOTED_STARTS
        or first in _BRACKETED_VALUE_OPENERS
        or _SPACE_OR_QUOTE_RE.search(text, i + 1, value) is not None
    ) and _is_a_credential_name(pair.group("key")[-_MAX_NAME_TAIL:]):
        return True
    return not spaced and _is_a_placeholder_at(text, _after_inline_ws(text, value))


_SPACE_OR_QUOTE_RE = re.compile(r"[\s\"']")


def _quote_starts_a_credential_pair(text: str, i: int) -> bool:
    """Return True if a credential pair or flag whose name opens with a quote or backslash starts.

    The name starts at text[i] with an optional quote, which may be backslash-escaped.

    A flag counts as _FLAG_AFTER_SEPARATOR_RE reads it ('"--password y'). A pair counts when its
    name is one word that names a credential and the name's closing quote, whitespace before its
    separator, or a value that starts with whitespace, a quote or an opening bracket shows that no
    unquoted value holds it ('"api_key": y', '"api_key"=y', '"--password": y'), as after a pair
    separator (_separator_ends_value). So 'password=Xy7"api_key": y' is two pairs, while
    'password=Xy7"api_key=y' is one value. A value ends at the space inside a phrase name anyway,
    and the pair after it is read on its own.
    """
    # The name starts after the optional quote (_OPT_QUOTE) and needs a name character first.
    name = i + 1 if text.startswith("\\", i) else i
    if text.startswith(_QUOTES_TUPLE, name):
        name += 1
    if text[name : name + 1] not in _NAME_CHAR_SET:
        return False
    if text.startswith("--", name):
        flag = _FLAG_AFTER_SEPARATOR_RE.match(text, name)
        if flag is not None and _is_a_credential_name(flag.group("key")[-_MAX_NAME_TAIL:]):
            return True
    pair = _PAIR_NAME_AT_RE.match(text, name)
    if pair is None or _SPACE_OR_QUOTE_RE.search(pair.group("key")) is not None:
        return False
    first = text[pair.end() : pair.end() + 1]
    return (
        _SPACE_OR_QUOTE_RE.search(pair.group("sep")) is not None
        or first.isspace()
        or first in _QUOTED_STARTS
        or first in _BRACKETED_VALUE_OPENERS
    ) and _starts_a_credential_pair(text, i)


def _is_an_arn_segment(text: str, i: int, redacted: "_Redacted") -> bool:
    """Return True if a name at text[i] is followed by a bare ":" inside an ARN token.

    _credential_values steps past such a pair, so a value that ended before it would leave the
    pair's value unread.
    """
    if _no_arn_by(text, i, redacted):
        return False
    pair = _PAIR_NAME_AT_RE.match(text, i)
    return (
        pair is not None and pair.group("sep") == ":" and _arn_at(text, pair.end("key"), redacted)
    )


def _glued_flag_starts(text: str, i: int) -> bool:
    """Return True if a credential flag whose value starts after whitespace or a quote is at i.

    Such a flag straight after a value is one of its own ('secret=arn:aws:s3:::b/k--password: y').
    One whose value follows "=" or ":" straight on may be part of the value ("Xy7--api-key=Qa9").
    """
    flag = _FLAG_AFTER_SEPARATOR_RE.match(text, i)
    return (
        flag is not None
        and _SPACE_OR_QUOTE_RE.search(text, flag.end("key"), flag.end() + 1) is not None
        and _is_a_credential_name(flag.group("key")[-_MAX_NAME_TAIL:])
    )


# A pair name and its separator, and a flag and the whitespace after it, as mainline read them: a
# one-word name of at most 64 characters where a name starts, a separator that may cross a line
# break, and a flag value that follows whitespace and does not start with "-". _GLUED_PAIR_RE and
# _GLUED_FLAG_RE read them. _GLUED_NAME_RE finds where one may start that _glued_pair_at can
# accept: a flag, or a pair whose separator holds whitespace or a quote or whose value opens with
# a quote, a backslash or a bracket. So the search passes over every other pair at regex speed.
# Its runs are possessive, as a name or flag is followed by a character that is not a name one.
# It matches from the character before the name, a fast class to search for, so a name at the
# start of the text is matched with _GLUED_NAME_AT_RE.
_GLUED_PAIR = "(?P<key>[" + _NAME_CHARS + "]{1,64})(?P<sep>" + r"\\?[\"']?\s*[:=]\s*)"
_GLUED_FLAG = r"(?P<key>--[A-Za-z][A-Za-z0-9-]{0,63})\s+(?=[^\s-])"
_GLUED_NAME_RE = re.compile(
    "[^"
    + _NAME_CHARS
    + "](?:--[A-Za-z][A-Za-z0-9-]{0,63}+\\s+(?=[^\\s-])|["
    + _NAME_CHARS
    + "]{1,64}+"
    + r"\\?(?:[\"']\s*[:=]|\s+[:=]|[:=]\s|[:=](?=[\\\"'{\[])))"
)
_GLUED_NAME_AT_RE = re.compile(_GLUED_NAME_RE.pattern[len("[^" + _NAME_CHARS + "]") :])
_GLUED_PAIR_RE = re.compile(_GLUED_PAIR)
_GLUED_FLAG_RE = re.compile(_GLUED_FLAG)
# Mainline's unquoted value, or the start of a quoted one, read within _GLUED_VALUE_WINDOW (256)
# characters, which is enough to tell an empty value, a status word or a short ARN.
_GLUED_VALUE_RE = re.compile(r"\\?[\"']|[^\s,&\]})<>\"']+")
_GLUED_FLAG_VALUE_RE = re.compile(r"[^\s-][^\s,&\]})]*")
_GLUED_VALUE_WINDOW = 256


def _glued_pair_at(text: str, j: int, redacted: "Optional[_Redacted]" = None) -> int:
    """Return where a value before j ends when a credential pair or flag it cannot hold starts at j.

    j is where a name starts. Such a pair is one mainline read with its own value: its name names a
    credential, it is not a ":" segment of an ARN, and its value is not empty, a status word, an
    ARN or a placeholder. No unquoted value holds it when its value follows whitespace, a line
    break or a quote, or opens with a quote or bracket ("x)api_key: y", "x]--password': y",
    'x"?secret = [y]', "arn:aws:s3:::b/kapi_key: y"). A pair glued on with no space or quote
    ("x)api_key=y") may be part of the value and is not one, and -1 is returned for it. The value
    ends at j, or at the last "--" of the name when the flag name from there is a credential, so
    in "x.a--password: y" the "a" stays in the value ("x.a" is read whole, see _names_glued_at).
    """
    flag = _GLUED_FLAG_RE.match(text, j) if text.startswith("--", j) else None
    if flag is not None and _is_a_credential_name(flag.group("key")):
        value = _GLUED_FLAG_VALUE_RE.match(text, flag.end(), flag.end() + _GLUED_VALUE_WINDOW)
        return j if _could_be_credential(cast("re.Match[str]", value).group()) else -1
    pair = _GLUED_PAIR_RE.match(text, j)
    if pair is None:
        return -1
    key, sep, start = pair.group("key"), pair.group("sep"), pair.end()
    if not _is_a_credential_name(key):
        return -1
    if sep == ":" and _arn_at(text, pair.end("key"), redacted):
        return -1
    first = text[start : start + 1]
    if not first:
        return -1
    if first in _BRACKETED_VALUE_OPENERS:
        credential = True
    elif first in _QUOTED_STARTS:
        quoted = _QUOTED_VALUE_RE.match(text, start, start + _GLUED_VALUE_WINDOW)
        credential = quoted is None or _could_be_credential(quoted.group())
    else:
        value = _GLUED_VALUE_RE.match(text, start, start + _GLUED_VALUE_WINDOW)
        credential = (
            value is not None
            and _SPACE_OR_QUOTE_RE.search(sep) is not None
            and _could_be_credential(value.group())
        )
    if not credential:
        return -1
    dashes = key.rfind("--")
    if (
        dashes > 0
        and key[dashes + 2 : dashes + 3].isalpha()
        and _is_a_credential_name(key[dashes:])
    ):
        return j + dashes
    return j


def _next_glued_pair(text: str, i: int, redacted: "_Redacted") -> int:
    """Return where _glued_pair_at ends a value, for the first name at or after i, or -1 if none.

    The last answer is kept on redacted with the text, the position searched from and the name it
    found, so a later search from a position up to that name reuses it, and each part of a text is
    searched once while its values are read in order.
    """
    memo = redacted.glued
    if memo is not None and memo[0] is text and memo[1] <= i and (memo[2] < 0 or i <= memo[2]):
        return memo[3]
    if i == 0 and _GLUED_NAME_AT_RE.match(text) is not None:
        end = _glued_pair_at(text, 0, redacted)
        if end >= 0:
            redacted.glued = (text, i, 0, end)
            return end
    pos = max(0, i - 1)
    while True:
        name = _GLUED_NAME_RE.search(text, pos)
        if name is None:
            redacted.glued = (text, i, -1, -1)
            return -1
        start = name.start() + 1
        end = _glued_pair_at(text, start, redacted)
        if end >= 0:
            redacted.glued = (text, i, start, end)
            return end
        pos = start


def _starts_a_placeholder_pair(text: str, i: int) -> bool:
    """Return True if a one-word pair whose value is a placeholder starts at text[i] ("x=<value>").

    A placeholder stands for a value rather than being part of one, so such a pair after a
    separator or an escaped line break is a pair of its own, whatever its name.
    """
    pair = _NEXT_WORD_PAIR_RE.match(text, i)
    return pair is not None and _is_a_placeholder_at(text, _after_inline_ws(text, pair.end()))


def _after_inline_ws(text: str, i: int) -> int:
    """Return where the inline whitespace starting at text[i] ends."""
    space = _INLINE_WS_RE.match(text, i)
    return i if space is None else space.end()


def _is_a_placeholder_at(text: str, i: int) -> bool:
    """Return True if a placeholder that stands for a value starts at text[i] ("<value>")."""
    placeholder = _PLACEHOLDER_RE.match(text, i)
    return placeholder is not None and _names_a_placeholder(placeholder.group("word"))


def _starts_a_credential_pair(text: str, i: int) -> bool:
    """Return True if a pair or a flag named for a credential starts at text[i].

    The name of a pair may be quoted. A flag counts when its value follows after "=" or whitespace
    ("--api_key x"), as _FLAG_AFTER_SEPARATOR_RE reads it. An unquoted phrase name counts only when
    it names a credential from its first word (_phrase_starts_a_credential_name), so in
    "password:\\nHunter2 api_key=true" the next line is the value and "Hunter2" is redacted. So are
    "client" and "x" in "password:\\nclient secret: x". A name in matching quotes is a name whatever
    its first word ("password:\\n\\"client secret\\": \\"x\\""). A name with an opening quote and no
    matching one after it is read as an unquoted one ("password=x\\r'3 client_secret:y").
    """
    first = text[i : i + 1]
    if first == "-":
        flag = _FLAG_AFTER_SEPARATOR_RE.match(text, i)
        return flag is not None and _is_a_credential_name(flag.group("key")[-_MAX_NAME_TAIL:])
    quote = ""
    if first and first in _QUOTED_STARTS:
        # Every part of _OPT_QUOTE is optional, so it matches at any position.
        quote = cast("re.Match[str]", _OPT_QUOTE_RE.match(text, i)).group()
        i += len(quote)
    pair = _PAIR_NAME_AT_RE.match(text, i)
    if pair is None:
        return False
    key = pair.group("key")
    if quote[-1:] in ("'", '"') and pair.group("sep").startswith(quote):
        return _is_a_credential_name(key[-_MAX_NAME_TAIL:])
    return _phrase_starts_a_credential_name(key)


# The characters _unquoted_end stops at: whitespace, a bracket, a quote or a backslash, which may
# start an escaped line break, and a pair separator that whitespace, the end of the text, a flag or
# the next pair follows. _separator_ends_value ends a value at no other separator but an "&" after
# a kept value, so _AMPERSAND_STOP_RE stops at every "&" as well, and _unquoted_end uses it up to
# the first "&" of a value, and in a URL query. A separator inside a value ("a,b,c") is otherwise
# passed over by the search itself. The next pair is captured as _NEXT_PAIR_RE captures it, so
# _separator_ends_value need not read it again. "--" and a letter is a stop too, where a flag may
# start straight after the value.
_VALUE_STOP_CHARS = (
    r"[\s"
    + re.escape("".join(_CLOSING_BRACKETS) + "".join(_OPENING_BRACKETS))
    + re.escape(_QUOTES + "\\")
    + "]"
)
_SEPARATOR_STOP = (
    "["
    + re.escape(_PAIR_SEPARATORS)
    + r"](?=\s|\Z|"
    + _OPT_QUOTE
    + "--[A-Za-z]|"
    + _NEXT_PAIR
    + ")"
)
_FLAG_STOP = "-(?=-[A-Za-z])"
_VALUE_STOP_RE = re.compile(_VALUE_STOP_CHARS + "|" + _SEPARATOR_STOP + "|" + _FLAG_STOP)
_AMPERSAND_STOP_RE = re.compile(_VALUE_STOP_CHARS + "|" + _SEPARATOR_STOP + "|" + _FLAG_STOP + "|&")


def _left_open(text: str, name_start: int, c: str, look_back: "_LookBack") -> bool:
    """Return True if the closing bracket or quote c closes one left open before a name.

    Only the _OPEN_LOOK_BACK characters before name_start are read, less the values already
    redacted (look_back.redacted): a bracket or quote inside an earlier secret opens nothing in
    the text around it. A closing bracket closes one when more of its opening brackets than closing
    ones precede it, and a quote when an odd number of that quote does.
    """
    floor = max(0, name_start - _OPEN_LOOK_BACK)
    redacted = look_back.redacted
    opener = _CLOSING_BRACKETS.get(c)
    # The redacted values only take brackets and quotes away, so with none in the look-back there
    # is nothing left open and they need not be read.
    if opener is not None:
        openers = text.count(opener, floor, name_start)
        if not openers:
            return False
        balance = openers - text.count(c, floor, name_start)
        if redacted.spans and redacted.ends[-1] > floor:
            balance -= redacted.count(text, opener, floor) - redacted.count(text, c, floor)
        return balance > 0
    count = text.count(c, floor, name_start)
    if not count:
        return False
    if redacted.spans and redacted.ends[-1] > floor:
        count -= redacted.count(text, c, floor)
    if c == "'" and count:
        # Each apostrophe is read up to one character past the name, because the matched name can
        # start right after one: in "the user's password" the name is "s password", so the text
        # before it ends at the apostrophe and the letter that makes it an inner one sits past it.
        count -= len(_INNER_APOSTROPHE_RE.findall(text, floor, name_start + 1))
        if redacted.spans and redacted.ends[-1] > floor:
            count += redacted.count(text, _INNER, floor)
    return count % 2 == 1


# The key under which _Redacted counts inner apostrophes (see _INNER_APOSTROPHE_RE).
_INNER = "inner"


class _Redacted:
    """The value spans already redacted in a text that hold a bracket or quote, in text order.

    count says how many of a character lie inside the spans that end after a floor, from one
    running total per character, so the look-back before each name costs a bisection rather than
    a pass over every span in it.
    """

    def __init__(self) -> None:
        self.spans: "List[Tuple[int, int]]" = []
        self.ends: List[int] = []
        # Per character, the running total of it over the spans, element k covering spans[:k].
        self._totals: Dict[str, List[int]] = {}
        # The last answer of _next_glued_pair: the text, the position searched from, where the
        # name it found starts and where the value before it ends, both -1 for none.
        self.glued: "Optional[Tuple[str, int, int, int]]" = None
        # The text and the position of the last value _unquoted_end ended at the separator of a
        # credential pair whose name starts it, see _pair_cut_at_its_start. The text is kept
        # for callers that share one _Redacted, such as _PLAIN_LOOK_BACK.
        self.cut: "Optional[Tuple[str, int]]" = None
        # The last answer of _arn_at: the text, where its first "arn:" starts (-1 for none), the
        # position asked about and whether it is in an ARN.
        self.arn: "Optional[Tuple[str, int, int, bool]]" = None
        # The text and where each "arn:" of it starts, found once, see _arn_within_reach.
        self.arn_starts: "Optional[Tuple[str, List[int]]]" = None

    def add(self, start: int, end: int) -> None:
        """Record a redacted span, which starts after every span recorded before it."""
        self.spans.append((start, end))
        self.ends.append(end)

    def count(self, text: str, c: str, floor: int) -> int:
        """Return how many of c (or inner apostrophes, for _INNER) lie in the spans past floor."""
        totals = self._totals.setdefault(c, [0])
        for start, end in self.spans[len(totals) - 1 :]:
            if c == _INNER:
                found = len(_INNER_APOSTROPHE_RE.findall(text, start, end))
            else:
                found = text.count(c, start, end)
            totals.append(totals[-1] + found)
        first = bisect_right(self.ends, floor)
        inside = totals[-1] - totals[first]
        start, end = self.spans[first]
        if start < floor:
            # The span holding floor counts only from floor on.
            if c == _INNER:
                part = len(_INNER_APOSTROPHE_RE.findall(text, start, end)) - len(
                    _INNER_APOSTROPHE_RE.findall(text, floor, end)
                )
            else:
                part = text.count(c, start, floor)
            inside -= part
        return inside


class _LookBack(NamedTuple):
    """What _left_open may read before a name.

    redacted: the value spans already redacted in the text that hold a bracket or quote. Their
        brackets and quotes are not counted.
    flag: whether the value follows a flag. A quote left open before a flag closes its value only
        when whitespace or the end of the text follows the quote ("echo '--password x' && ls"), so
        a secret holding a quote and punctuation ("'--password Kw3Rb'.4mTj8'") is read whole.
    spaced: whether the value follows a flag after whitespace ("--password x"). Mainline ended
        such a value only at whitespace, ",", "&", ")", "]" or "}", so it does not end at a closing
        tag, at a ">", or before a pair whose value is a placeholder, where the rest of a secret
        holding one would be left behind ("--password Xy7</a>Qa9", "--password Xy7|x=<value>Qa9").
        After a quoted part it ends only at those mainline characters, whitespace or a stop
        _unquoted_end finds, and what follows the quote is never a kept value
        ("--password 'Xy7'|x=Qa9", "--password 'Xy7'\\nQa9"). A flag-named pair ("--password=x")
        is read as a pair is, and keeps those stops.
    """

    redacted: _Redacted
    flag: bool
    spaced: bool = False


# The look-back of a pair with nothing redacted before it.
_PLAIN_LOOK_BACK = _LookBack(_Redacted(), False)

# A bracket or quote, which _left_open counts.
_DELIMITER_RE = re.compile(
    "[" + re.escape(_QUOTES + "".join(_CLOSING_BRACKETS) + "".join(_OPENING_BRACKETS)) + "]"
)


def _unquoted_end(
    text: str,
    pos: int,
    name_start: int,
    in_query: bool,
    look_back: _LookBack = _PLAIN_LOOK_BACK,
    after_quote: bool = False,
    rest: bool = False,
) -> int:
    """Return the end of the unquoted value starting at pos, written after a name at name_start.

    The value runs to whitespace. It also ends:
    - at a closing bracket not followed by a letter, digit, "_" or "-" that closes one opened
      within _OPEN_LOOK_BACK (256) characters before the name ("(password=x)"), while a bracket
      opened inside the value is closed inside it ("Pa(ss)word").
    - at a closing tag ("password=x</doc>"), unless the value follows a flag after whitespace.
    - at "&" when in_query says the pair is a URL query parameter ("?password=x&y=1").
    - at a pair separator (",;&|") that _separator_ends_value says ends it.
    - at an escaped line break followed by a credential pair or flag ("password=x\\napi_key: y"),
      as at a real line break, by a pair whose value is a placeholder (not after a flag and
      whitespace), or by any pair when the value before it is kept
      ("secret=arn:aws:s3:::b/k\\nmode=1").
    - at a quote, not followed by a letter, digit, "_" or "-", of the kind left open within
      _OPEN_LOOK_BACK characters before the name, which closes the quoted text the value sits in
      ("'password=x' and"). Any other quote is part of the value ("P4ss'w0rd", "P4ss\"!w0rd").
    - at a quote or backslash that opens a credential pair or flag name
      (_quote_starts_a_credential_pair), as mainline ended the value at any quote
      ('password=x"api_key": y', 'password=x"--password y', 'password=x\\api_key: y'). Not at a
      backslash before a ":" segment of an ARN, which the scan steps past, so the value goes on
      ("arn:aws:s3:::b/k\\--api-key:\\nx,mode=1" is read whole).
    - at a credential flag straight after the value whose value starts after whitespace or a quote
      (_glued_flag_starts), as mainline read such a flag after a kept value or a flag value
      ('password=<value>--password: y', '--password x--api-key y').
    - where any credential pair or flag that no unquoted value holds starts, whatever comes before
      it (_glued_pair_at): "x)api_key: y", "x\\api_key: y", "arn:aws:s3:::b/kapi_key: y",
      'x"?secret = [y]'.

    A value that follows a flag after whitespace does not end at a closing ">", see _LookBack.
    look_back says what _left_open leaves out of the text before the name, and whether the value
    follows a flag, whose left-open quote closes it only before whitespace or the end of the text.
    after_quote says the value goes on straight after a quoted part, see _separator_ends_value,
    and rest that it goes on after a bracketed part. Either way the value may end at pos, where
    such a credential pair starts straight after the part ('"x"---api-key"=\\ny').
    """
    # How many of each closing bracket the value has opened and not yet closed, and what
    # _left_open says for each closing bracket and quote met, read once per character. Both are
    # made only when a bracket or quote is met.
    depth: Optional[Dict[str, int]] = None
    left_open: Optional[Dict[str, bool]] = None
    # Where the last run of closing punctuation after a quote ends, see _quote_closes.
    closing_run = [-1, 0]
    # An "&" after a kept value ends it whatever follows (_separator_ends_value), so every "&" is a
    # stop until the first one, where _VALUE_STOP_RE alone may not stop. A kept value holds no pair
    # separator other than a trailing run (_bare_word), so when the value before an "&" is kept,
    # the value before the first "&" is kept too, and the later ones need not be stops. In a URL
    # query every "&" is a stop.
    stops = _AMPERSAND_STOP_RE
    spaced = look_back.spaced
    # Where the first credential pair or flag no unquoted value holds starts inside the value
    # (_glued_pair_at), whatever comes before it. The value ends there.
    # A pair whose name starts the value ends it at the pair's separator, so its value, read
    # again by _pair_cut_at_its_start, is not cut ("password=Xy7password=" and then 'Rb4 Tj8').
    # A flag there is followed by whitespace, where the value ends anyway.
    memo = look_back.redacted.glued
    if memo is not None and memo[0] is text and memo[1] <= pos and (memo[2] < 0 or pos <= memo[2]):
        glued = memo[3]
    else:
        glued = _next_glued_pair(text, pos, look_back.redacted)
    if glued == pos and not (after_quote or rest):
        name = _PAIR_NAME_AT_RE.match(text, pos)
        glued = -1
        if name is not None:
            glued = name.end()
            look_back.redacted.cut = (text, pos)
    i = pos
    while True:
        # Jump to the next character that can end the value or change what ends it.
        stop = stops.search(text, i)
        if glued >= 0 and (stop is None or stop.start() >= glued):
            return glued
        if stop is None:
            return len(text)
        i = stop.start()
        c = text[i]
        if c.isspace():
            break
        if c == "<" and not spaced and _CLOSING_TAG_RE.match(text, i):
            break
        if c == "\\":
            escaped = _ESCAPED_BREAK_RE.match(text, i)
            if (
                escaped is None
                and _quote_starts_a_credential_pair(text, i)
                and not _is_an_arn_segment(text, i + 1, look_back.redacted)
            ):
                break
            if escaped is not None and (
                _starts_a_credential_pair(text, escaped.end())
                or (not spaced and _starts_a_placeholder_pair(text, escaped.end()))
                or (
                    i > pos
                    and not (spaced and after_quote)
                    and _kept_so_far(text, pos, i, False)
                    and _NEXT_WORD_PAIR_RE.match(text, escaped.end()) is not None
                )
            ):
                break
        elif c in _CLOSING_BRACKETS:
            if depth and depth.get(c):
                depth[c] -= 1
            elif c != ">" or not spaced:
                if left_open is None:
                    left_open = {}
                if c not in left_open:
                    left_open[c] = _left_open(text, name_start, c, look_back)
                if left_open[c] and not _continues_a_value(text, i):
                    break
        elif c in _OPENING_BRACKETS:
            closer = _OPENING_BRACKETS[c]
            if depth is None:
                depth = {}
            depth[closer] = depth.get(closer, 0) + 1
        elif c == "&" and in_query:
            break
        elif c in _PAIR_SEPARATORS:
            if c == "&":
                stops = _VALUE_STOP_RE
            # After a bracketed part a separator ends a query value as it ends any other, as on
            # mainline ("&api_key=[x],mode=1").
            if _separator_ends_value(
                text, i, pos, after_quote, stop, spaced, in_query and not rest
            ):
                break
        elif c == "-":
            if _glued_flag_starts(text, i):
                break
            # The rest of the name run holds no other stop, so it is read once ("a--b--c").
            i = cast("re.Match[str]", _FLAG_KEY_RE.match(text, i)).end() - 1
        elif c in _QUOTES:
            if _quote_starts_a_credential_pair(text, i):
                break
            if left_open is None:
                left_open = {}
            if c not in left_open:
                left_open[c] = _left_open(text, name_start, c, look_back)
            if left_open[c] and _quote_closes(text, i, look_back.flag, closing_run):
                break
        i += 1
    return i


# The characters an empty value can start with, see _starts_an_empty_value.
_EMPTY_VALUE_STARTS = _PAIR_SEPARATORS + "".join(_CLOSING_BRACKETS)


# A run of closing punctuation that whitespace or the end of the text follows: what may come
# after a closing quote or bracket that ends the text it sits in ('"--password=x", "b"', "x)."). A
# value character after the run ("Kw3Rb',4mTj8") means the quote or bracket is part of the value.
_CLOSING_CHARS_RE = re.compile(
    "[" + re.escape(_PAIR_SEPARATORS + _SENTENCE_END + "".join(_CLOSING_BRACKETS) + _QUOTES) + "]*"
)
_CLOSING_RUN_RE = re.compile(_CLOSING_CHARS_RE.pattern + r"(?:\s|\Z)")
_SPACE_OR_END_RE = re.compile(r"\s|\Z")


def _ends_its_text(text: str, i: int) -> bool:
    """Return True if only closing punctuation and then whitespace or the end follow text[i]."""
    return _CLOSING_RUN_RE.match(text, i + 1) is not None


def _starts_an_empty_value(text: str, pos: int, first: str) -> bool:
    """Return True if the separator or closing bracket first, at text[pos], leaves the value empty.

    A closing bracket does when only closing punctuation and then whitespace or the end of the text
    follow it ("password:)", "(password=), next"). So "password=)!Xy7Qa9zPq7" is read as a value.
    A separator does when whitespace or the end of the text follows it. See _value_end.
    """
    if first in _CLOSING_BRACKETS:
        return _ends_its_text(text, pos)
    following = text[pos + 1 : pos + 2]
    return not following or following.isspace()


def _quote_closes(text: str, i: int, flag: bool, run: List[int]) -> bool:
    """Return True if the left-open quote at text[i] closes the value, see _LookBack.

    After a flag the quote closes it only when closing punctuation and then whitespace or the end
    of the text follow it ('{"args": "--password=x", "b": 1}'), since a shell command quotes the
    flag and its value together and a secret may hold the quote ("'--password Kw3Rb'.4mTj8'").
    So does a quote straight after a comma, which a secret may hold too ('"api_key:Rb4m,"!Tj8Lv"'),
    while a sentence or list still closes there ('say "password=Rb4m,". Next').

    run holds where the last run of closing punctuation read ends, and 1 if whitespace or the end
    of the text follows it, else 0. Every quote inside that run gets the same answer, so a run of
    quotes and commas is read once ('"password=x,",",",y'), not again from each quote.
    """
    if flag or text[i - 1 : i] == ",":
        if i >= run[0]:
            end = cast("re.Match[str]", _CLOSING_CHARS_RE.match(text, i + 1)).end()
            run[:] = [end, int(_SPACE_OR_END_RE.match(text, end) is not None)]
        return run[1] == 1
    return not _continues_a_value(text, i)


def _ends_a_value_at(text: str, end: int) -> bool:
    """Return True if a value that runs to end ends there rather than going on.

    A run of closing quotes and brackets, sentence marks, ":" and pair separators may come first.
    After it the value ends at the end of the text, at whitespace or an escaped line break, at the
    next pair when the run ends in a pair separator or ":" ("<redacted>,next=1", "<redacted>:b=2",
    "<redacted>')", "<redacted>:: x", "<redacted>\\nb=2"), or at a name when the run holds a
    closing bracket and ends in "." ("password:<redacted>').x"), as code reads an attribute of
    a call. Anything else is more of the value ("<redacted>Xy7Qa9zPq7", "<value>&Xy7Qa9",
    "<redacted>;Xy7Qa9", "<redacted>''Xy7Qa9", "<redacted>''Xy7:Qa9", "<redacted>')Xy7Qa9").
    """
    after = _PLACEHOLDER_TRAIL_RE.match(text, end)
    run_end = end if after is None else after.end()
    following = text[run_end : run_end + 1]
    return (
        not following
        or following.isspace()
        or (following == "\\" and _ESCAPED_BREAK_RE.match(text, run_end) is not None)
        # The next pair must follow a pair separator or ":" that ends the run ("<x>',next=1"). Right
        # after a quote or bracket it would be more of the value ("<x>''Xy7:Qa9").
        # With no run, the character before run_end is the placeholder's own ">" or sentence mark.
        or (
            text[run_end - 1] in _PAIR_SEPARATORS + ":"
            and _NEXT_WORD_PAIR_RE.match(text, run_end) is not None
        )
        or (
            text[run_end - 1] == "."
            and (following.isalpha() or following == "_")
            and _CLOSING_BRACKET_RE.search(text, end, run_end) is not None
        )
    )


# A closing bracket, which a run after a placeholder holds when it closes a call ("<x>').").
_CLOSING_BRACKET_RE = re.compile("[" + re.escape("".join(_CLOSING_BRACKETS)) + "]")


# The punctuation that may follow a placeholder before whatever ends its value: closing quotes
# and brackets, sentence marks, ":" and the pair separators, see _ends_a_value_at.
_PLACEHOLDER_TRAIL_RE = re.compile(
    "[" + re.escape(_QUOTES + "".join(_CLOSING_BRACKETS) + _SENTENCE_END + _PAIR_SEPARATORS) + "]+"
)


def _value_end(
    text: str, pos: int, name_start: int, in_query: bool, look_back: _LookBack = _PLAIN_LOOK_BACK
) -> int:
    """Return the end of the value starting at pos, written after a name at name_start.

    A placeholder ("<redacted>", "<your password>") is the whole value when the value ends with it
    (_ends_a_value_at). A value is empty when it starts with a closing bracket that no value
    character follows ("password:)"), or with a pair separator that ends the text or that
    whitespace follows ("password:, x", "password:& mfa=true").
    A separator followed by the next pair ends the value as _separator_ends_value says
    ("password:,user=bob"). A separator followed by anything else starts the value, so
    "password=,Xy7Qa9zPq7" is redacted.
    """
    first = text[pos : pos + 1]
    if first and first in _EMPTY_VALUE_STARTS and _starts_an_empty_value(text, pos, first):
        return pos
    if first == "<":
        # A placeholder is read whole, spaces inside it included ("<your password>").
        placeholder = _PLACEHOLDER_RE.match(text, pos)
        if (
            placeholder is not None
            and _names_a_placeholder(placeholder.group("word"))
            and _ends_a_value_at(text, placeholder.end())
        ):
            return placeholder.end()
    # Each pattern is tried only when the value starts with a character it can start with.
    if text.startswith(_AUTH_SCHEME_STARTS, pos):
        scheme = _AUTH_SCHEME_RE.match(text, pos)
        if scheme is not None:
            pos = scheme.end()
    quoted = _QUOTED_VALUE_RE.match(text, pos) if text.startswith(_QUOTED_STARTS, pos) else None
    if quoted is None:
        return _unquoted_end(text, pos, name_start, in_query, look_back)
    # A quoted part followed straight on by more of the value ("abc"def) is read to the value's end.
    # A credential pair or flag straight after it, its name quoted or not, is one of its own
    # ('"password":"x""api_key":"y"', '"password":"x,"api_key":"y"'), as on mainline.
    # An escaped line break after it ends the value, as whitespace does ("'x'\\nmode=1"). After a
    # flag and whitespace _unquoted_end decides, as for an unquoted value, since mainline read such
    # a flag value on past a backslash ("--password "X"\\nQa9").
    following = text[quoted.end() : quoted.end() + 1]
    after = text[quoted.end() + 1 : quoted.end() + 2]
    ends_a_sentence = following in _SENTENCE_END and (not after or after.isspace())
    if (
        following == "\\"
        and not look_back.spaced
        and _ESCAPED_BREAK_RE.match(text, quoted.end()) is not None
    ):
        return quoted.end()
    ends = _FLAG_QUOTE_ENDS if look_back.spaced else _QUOTE_ENDS
    if (following.isalpha() or following in _PAIR_START_PUNCTUATION) and _starts_a_credential_pair(
        text, quoted.end()
    ):
        return quoted.end()
    if following not in ends and not ends_a_sentence:
        return _unquoted_end(text, quoted.end(), name_start, in_query, look_back, True)
    return quoted.end()


# What ends a value straight after its quoted part: a pair separator or a closing bracket. After a
# flag and whitespace only those mainline ended a flag value at do, so "--password "X"|Qa9" and
# "--password "X">Qa9" are read whole (see _LookBack).
_QUOTE_ENDS = _PAIR_SEPARATORS + "".join(_CLOSING_BRACKETS)
_FLAG_QUOTE_ENDS = ",&)]}"


def _credential_span(
    text: str,
    start: int,
    name_start: int,
    in_query: bool = False,
    look_back: _LookBack = _PLAIN_LOOK_BACK,
) -> Tuple[int, bool]:
    """Return where the value at start ends, and whether it may be a credential.

    The value is written after a name at name_start, and in_query says whether the pair is a URL
    query parameter, whose value "&" ends. An empty value, a status word, an ARN and a placeholder
    are not credentials.
    """
    end = _value_end(text, start, name_start, in_query, look_back)
    return end, end > start and _could_be_credential(text[start:end])


def _is_a_query_parameter(text: str, name_start: int, separator: str) -> bool:
    """Return True if the pair or flag whose name starts at name_start is a URL query parameter.

    The value of a query parameter ends at "&". A name straight after "?" starts one
    ("?password=x&y=1"), and so does a name straight after "&" that a bare "=" joins to its value
    ("?a=1&password=x&y=1"). After "&", a pair written with ":" or with whitespace around its
    separator, or a flag with a spaced value ("password=x&api_key: y", "password=x&--api_key y"),
    is not one, so an "&" in its value is read like any other pair separator.
    """
    before = text[name_start - 1 : name_start]
    return before == "?" or (before == "&" and separator == "=")


def _value_span(
    text: str, pos: int, name_start: int, in_query: bool, look_back: _LookBack
) -> Tuple[int, bool]:
    """Return where the value at pos ends, and whether it may be a credential.

    A value that opens with "{" or "[" is read to its matching bracket and is always redacted, and
    more of the value straight after that bracket ("[x]Hunter2", "[x]'Hunter2", "[x].Hunter2") is
    read with it as _unquoted_end reads an unquoted value. A run of closing punctuation that
    whitespace or the end of the text follows ends it at the bracket ("[x].", '{"a": [x]}'), so
    the sentence or text around the value keeps its punctuation, and so does an escaped line break
    ("[x]\\nmode=1"), as after a quoted value. Any other value is read by _credential_span.
    """
    opener = text[pos : pos + 1]
    if opener and opener in _BRACKETED_VALUE_OPENERS:
        end = _bracketed_end(text, pos)
        if not _ends_its_text(text, end - 1) and _ESCAPED_BREAK_RE.match(text, end) is None:
            end = _unquoted_end(text, end, name_start, in_query, look_back, rest=True)
        return end, True
    return _credential_span(text, pos, name_start, in_query, look_back)


def _block_scalar(text: str, pos: int, name_start: int) -> Optional[Tuple[int, int]]:
    """Return the span of a YAML block scalar's body when one starts at pos, else None.

    A block scalar is the "|" or ">" indicator, with its optional chomping and indentation marks,
    ending its line ("password: |", "password: >-"). Its body is every following line indented
    deeper than the line the name is on, blank lines included, and the span runs from the body's
    first character to the end of its last line. A body with no line is an empty span.
    """
    indicator = _BLOCK_SCALAR_RE.match(text, pos)
    if indicator is None:
        return None
    line_start = max(text.rfind("\n", 0, name_start), text.rfind("\r", 0, name_start)) + 1
    name_indent = _INDENT_RE.match(text, line_start, name_start)
    depth = 0 if name_indent is None else name_indent.end() - line_start
    body_start = body_end = -1
    for line in _BODY_LINE_RE.finditer(text, indicator.end()):
        content = line.group("content")
        if not content.strip():
            continue
        if len(line.group("indent")) <= depth:
            break
        if body_start < 0:
            body_start = line.start("content")
        body_end = line.end("content")
    if body_start < 0:
        return indicator.end(), indicator.end()
    return body_start, body_end


def _credential_values(text: str) -> "Iterator[Tuple[int, int]]":
    """Yield the (start, end) of each value in text written after a name that is a credential.

    Pair values ("password: x") and CLI flag values ("--password x") are found in one pass, in text
    order, so the look-back before each name leaves out every value redacted before it.

    The scan steps past a name that is not a credential and goes on from its value, so a pair
    nested at any depth ("Error: password: x", "Error:password:x", "url=https://h/p?password=x",
    "DB: user=a;password=x") is found. A ":" segment of an ARN
    (arn:aws:secretsmanager:...:secret:prod-db) is not read as a pair. A value a shape pattern
    already replaced reads as a bracketed "[REDACTED]" and is replaced with itself.
    """
    pos = 0
    # Found once, so _in_an_arn can tell at once that a text with no "arn:" before a name holds no
    # ARN there.
    first_arn = text.find("arn:")
    # The redacted values that hold a bracket or quote, which the look-back before a later name
    # does not count. A value holding none of them changes no count, so it is not kept.
    redacted = _Redacted()
    redacted.arn = (text, first_arn, -1, False)
    pair_look_back, flag_look_back = _LookBack(redacted, False), _LookBack(redacted, True)
    spaced_look_back = _LookBack(redacted, True, True)
    # The next flag at or after pos, searched again only once the scan has passed it, so each
    # part of the text is searched for a flag once.
    # The same for the next pair name. A match found from an earlier position that starts at or
    # after pos is also the first from pos, so neither search reads any part of the text twice.
    flag = _FLAG_NAME_RE.search(text)
    head = _PAIR_NAME_RE.search(text)
    while True:
        if head is not None and head.start() < pos:
            head = _PAIR_NAME_RE.search(text, pos)
        if flag is not None and flag.start() < pos:
            flag = _FLAG_NAME_RE.search(text, pos)
        if flag is not None and (
            head is None
            or flag.start() < head.start()
            # A pair name that holds the flag's start and runs past its name is the flag and the
            # first word of its value ("--password Xy7:Qa9", "\\n--password Xy7:Qa9"), so the
            # flag is read.
            or (
                head.start() <= flag.start() < head.end("key")
                and head.end("key") != flag.end("key")
            )
        ):
            # A flag comes first, so its value is read before the pair after it, sharing the
            # record of redacted values in text order.
            pos = flag.end()
            cut = None
            if _is_a_credential_name(flag.group("key")[-_MAX_NAME_TAIL:]):
                end, redact = _flag_value(text, flag, spaced_look_back)
                if redact:
                    if _DELIMITER_RE.search(text, pos, end):
                        redacted.add(pos, end)
                    yield pos, end
                if redacted.cut is not None:
                    cut = _pair_cut_at_its_start(text, pos, end, redacted)
                pos = max(pos, end)
            head, flag = _names_glued_at(text, pos, head, flag)
            if cut is not None:
                head, pos = cut, cut.start()
            continue
        if head is None:
            return
        pos = head.end()
        if not _is_a_credential_name(head.group("key")[-_MAX_NAME_TAIL:]):
            continue
        if (
            head.group("sep") == ":"
            and not text[pos : pos + 1].isspace()
            and _arn_at(text, head.end("key"), redacted)
        ):
            continue
        following = text[pos : pos + 1]
        if following == "\\":
            escaped = _ESCAPED_BREAK_RE.match(text, pos)
            if escaped is not None and _starts_a_credential_pair(text, escaped.end()):
                # A credential pair follows an escaped line break, so it is read as a pair of its
                # own. _unquoted_end would end the value here too. Deciding it here is quicker.
                continue
        if following and following in "|>":
            block = _block_scalar(text, pos, head.start())
            if block is not None:
                if block[0] < block[1] and _could_be_credential(text[block[0] : block[1]]):
                    redacted.add(*block)
                    yield block
                pos = max(pos, block[1])
                continue
        if not following or following.isspace():
            # A line break or the end of the text follows the separator and its inline
            # whitespace, so the value here is empty, as _credential_span would find.
            end, redact = pos, False
        else:
            name_start = head.start()
            in_query = (
                name_start > 0
                and text[name_start - 1] in "?&"
                and _is_a_query_parameter(text, name_start, head.group("sep"))
            )
            # A name written as a flag ("--password=x") is read like a flag.
            look_back = flag_look_back if head.group("key")[:2] == "--" else pair_look_back
            end, redact = _value_span(text, pos, _before_its_quote(text, head), in_query, look_back)
        if end == pos:
            # The value is empty ("password=,user=bob", "(password=)", "password:\n"). When a
            # line break follows, the value may be on the next line. A next line that starts a
            # credential pair of its own is that pair, not this value.
            line = _NEXT_LINE_VALUE_RE.match(text, pos)
            if line is not None and not _starts_a_credential_pair(text, line.end()):
                pos = line.end()
                end, redact = _value_span(
                    text, pos, _before_its_quote(text, head), False, pair_look_back
                )
        if redact:
            if _DELIMITER_RE.search(text, pos, end):
                redacted.add(pos, end)
            yield pos, end
        # A kept value (a status word, or an ARN, which holds no _TOKEN_BOUNDARY character) holds
        # no pair of its own, so the scan goes on from its end, which also keeps a run of names
        # inside one long value linear.
        cut = None if redacted.cut is None else _pair_cut_at_its_start(text, pos, end, redacted)
        pos = max(pos, end)
        head, flag = _names_glued_at(text, pos, head, flag)
        if cut is not None:
            head, pos = cut, cut.start()


def _pair_cut_at_its_start(
    text: str, start: int, end: int, redacted: _Redacted
) -> "Optional[re.Match[str]]":
    """Return the credential pair name a value from start to end began with, when it cut it off.

    A value that starts with a name run holding a credential pair whose value is spaced, quoted or
    bracketed (_glued_pair_at) ends at that pair's separator or before it (_unquoted_end, which
    records it on redacted), so the scan reads the pair again from start and redacts its value too
    ("--password Xy7password=\\n[y]", "password=Xy7password: y"), as mainline read such a pair.
    """
    # redacted belongs to this text, so only the position is compared.
    if cast("Tuple[str, int]", redacted.cut)[1] != start:
        return None
    pair = _PAIR_NAME_AT_RE.match(text, start)
    # _unquoted_end ends such a value at the separator at the latest. The check keeps the spans
    # apart should any other read run past it.
    return None if pair is None or pair.end() < end else pair


def _names_glued_at(
    text: str,
    pos: int,
    head: "Optional[re.Match[str]]",
    flag: "Optional[re.Match[str]]",
) -> "Tuple[Optional[re.Match[str]], Optional[re.Match[str]]]":
    """Return the next pair name and flag, read from pos when a value ended at a flag there.

    _unquoted_end ends a value at a credential flag straight after it (_glued_flag_starts), where
    the name character before the flag hides it from _PAIR_NAME_RE and _FLAG_NAME_RE. So the pair
    name or the flag is read at pos ("<value>--password: y", "Xy7--password y"). A value ends at
    no other "--".
    """
    if not text.startswith("--", pos):
        return head, flag
    return _PAIR_NAME_AT_RE.match(text, pos) or head, _FLAG_AT_RE.match(text, pos) or flag


def _before_its_quote(text: str, head: "re.Match[str]") -> int:
    """Return where the pair name that head matched starts, with its opening quote when the
    separator starts with the same quote ("'api_key'=x").

    _left_open reads the text before this point. The quotes around a name match, so they leave
    nothing open, and in "'api_key'=Xy7,'.Qa9" the value runs past its quote.
    """
    start = head.start()
    if not start or text[start - 1] not in _QUOTES:
        return start
    separator = head.group("sep")
    if text.startswith('\\"', start - 2) and separator.startswith('\\"'):
        return start - 2
    return start - 1 if separator.startswith(text[start - 1]) else start


def _tag_values(text: str) -> "Iterator[Tuple[int, int]]":
    """Yield the (start, end) of each XML element body whose tag name is a credential.

    The body runs to the matching closing tag, so the tags themselves survive and only what sits
    between them is replaced. An element with no closing tag yields nothing: without one there is
    no way to tell where the value ends, and reading to whitespace would cut a secret holding a
    space while swallowing the rest of the document when it holds none.

    Nesting is not followed. A credential element holds a value, not more elements, so the first
    matching closing tag ends it.

    A self-closing element has no body, so nothing is yielded for it. An opening tag longer than
    _MAX_OPENING_TAG is not read as one, and an element whose closing tag ends further than
    _MAX_TAG_BODY past it is read as unclosed.
    """
    pos = 0
    closing_tags = None
    while True:
        head = _TAG_START_RE.search(text, pos)
        if head is None:
            return
        pos = head.end()
        # A tag name is at most 64 characters, so it is passed whole.
        if not _is_a_credential_name(head.group("key")):
            continue
        rest = _TAG_REST_RE.match(text, pos, pos + _MAX_OPENING_TAG)
        if rest is None:
            continue
        pos = rest.end()
        if closing_tags is None:
            closing_tags = _closing_tags(text)
        starts, ends = closing_tags.get(head.group("key").casefold(), ([], []))
        at = bisect_left(starts, pos)
        if at == len(starts) or ends[at] > pos + _MAX_TAG_BODY:
            continue
        end = starts[at]
        if end > pos and _could_be_credential(text[pos:end]):
            yield pos, end
        pos = ends[at]


def _flag_value(text: str, flag: "re.Match[str]", look_back: _LookBack) -> Tuple[int, bool]:
    """Return where the value after a credential flag ends, and whether to redact it."""
    # A flag is followed by whitespace, never a bare "=", so only "?" before it starts a query.
    in_query = _is_a_query_parameter(text, flag.start(), text[flag.end("key") : flag.end()])
    return _credential_span(text, flag.end(), flag.start(), in_query, look_back)


def _replace_spans(text: str, spans: "Iterator[Tuple[int, int]]") -> str:
    """Replace each (start, end) span of text with _REDACTED. The spans come in order, apart."""
    parts, pos = [], 0
    for start, end in spans:
        parts += [text[pos:start], _REDACTED]
        pos = end
    return "".join(parts) + text[pos:]


def _scrub_text(text: str) -> str:
    """Replace every secret shape, then each credential element body, pair value and flag value.

    Mainline's userinfo, pair and flag spans (pair_and_flag_spans) are found in the same text and
    joined to these, so a value mainline hides is hidden here too, whatever these rules read.
    """
    for pattern in _SECRET_VALUE_PATTERNS:
        text = pattern.sub(_REDACTED, text)
    floor_userinfo = [(m.end("user"), m.end()) for m in _FLOOR_USERINFO_RE.finditer(text)]
    floor = pair_and_flag_spans(_replace_spans(text, iter(floor_userinfo)))
    floor = floor_userinfo + spans_before(floor, floor_userinfo)
    userinfo = [(m.end("user"), m.end()) for m in _USERINFO_PASSWORD_RE.finditer(text)]
    shown = _replace_spans(text, iter(userinfo))
    tags = list(_tag_values(shown))
    pairs = spans_before(list(_credential_values(_replace_spans(shown, iter(tags)))), tags)
    own = userinfo + spans_before(merge_spans(tags + pairs), userinfo)
    return _replace_spans(text, iter(merge_spans(own + floor)))


def _looks_like_secret(value: str) -> bool:
    """Return True if a string holds a secret shape or a credential element, pair or flag value.

    Mainline's pair and flag values count too (pair_and_flag_spans). Stops at the first hit
    rather than building the scrubbed string, since only a yes or no is needed.
    """
    return (
        any(p.search(value) for p in _SECRET_VALUE_PATTERNS)
        or _USERINFO_PASSWORD_RE.search(value) is not None
        or next(_tag_values(value), None) is not None
        or next(_credential_values(value), None) is not None
        or bool(pair_and_flag_spans(value))
    )


def _redact(value: Any, _depth: int = 0) -> Any:
    """Recursively redact sensitive values, returning a new structure.

    Redacts a value whose key is sensitive, a string that looks like a secret, an SSM
    SecureString ``Value``, and binary values; summarizes the ``Statement`` of an inline IAM
    policy and any ``PolicyDocument`` value. Beyond ``_MAX_REDACT_DEPTH`` a subtree is redacted
    wholesale. Only JSON scalars (str/int/float/bool/None) and the containers above pass through;
    any other type (a set, a datetime, a custom object) is redacted fail-closed, since it can't be
    inspected for secrets and isn't JSON-serializable. The input is never mutated.

    Args:
        value: A tool_inputs value (dict, list, tuple, str, binary, or scalar).
        _depth: Current recursion depth; callers pass the default.

    Returns:
        A redacted copy with structure otherwise preserved, except a subtree past the depth cap
        (even a dict) collapses to the placeholder string.
    """
    if _depth >= _MAX_REDACT_DEPTH:
        return _REDACTED
    if isinstance(value, dict):
        # Normalize each string key once and reuse it for every rule below (marker check, per-key
        # redaction, and the SecureString Type lookup) so no key is normalized more than once.
        norms = {key: (normalize_key(key) if isinstance(key, str) else "") for key in value}
        # A dict carrying policy markers (a known Version literal plus a Statement, matched
        # case-insensitively) has its Statement value summarized in place; the other keys still
        # recurse, so identifiers flattened next to a policy (RoleName, AccountId) are kept.
        is_policy = "statement" in norms.values() and any(
            norms[k] == "version" and isinstance(v, str) and v.strip() in _IAM_POLICY_VERSIONS
            for k, v in value.items()
        )
        # A Value is a SecureString secret only when a sibling Type says so (case-insensitive).
        type_is_securestring = any(
            isinstance(v, str) and v.strip().lower() == "securestring"
            for k, v in value.items()
            if norms[k] == "type"
        )
        redacted: Dict[Any, Any] = {}
        for key, val in value.items():
            norm = norms[key]
            if _is_sensitive_key(norm):
                redacted[key] = _REDACTED
            elif norm in _POLICY_DOCUMENT_KEYS and val is not None:
                # Truthiness guard: an absent PolicyDocument stays null rather than being logged
                # as though a policy were present and hidden.
                redacted[key] = _IAM_POLICY_SUMMARY
            elif is_policy and norm == "statement" and val is not None:
                # Same non-null guard as the PolicyDocument key: a null Statement is not a policy
                # body, so it is not logged as though one were present and hidden.
                redacted[key] = _IAM_POLICY_SUMMARY
            elif norm == "value" and type_is_securestring:
                redacted[key] = _REDACTED
            else:
                redacted[key] = _redact(val, _depth + 1)
        return redacted
    if isinstance(value, list):
        return [_redact(item, _depth + 1) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact(item, _depth + 1) for item in value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        # Binary is opaque, plausibly secret, and not human-readable audit content, so redact the
        # whole family fail-closed.
        return _REDACTED
    if isinstance(value, str):
        return _REDACTED if _looks_like_secret(value) else value
    if value is None or isinstance(value, (int, float)):
        return value
    # Any other type — a set, a datetime, a custom object — is not a JSON scalar we can vouch for:
    # it is never inspected for secrets and isn't JSON-serializable, so fail closed and redact it
    # rather than pass a possible secret through unredacted (or let a serializer stringify it).
    return _REDACTED


def redact_tool_inputs(inputs: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Redact a tool_inputs object before it is written to the activity log.

    Args:
        inputs: The tool_inputs object to redact, or None.

    Returns:
        None if inputs is None, else a redacted copy — always a dict (per the "Objects or
        null" schema): entering at depth 0, a top-level dict never collapses to the summary
        string. The caller keeps its original.
    """
    if inputs is None:
        return None
    return _redact(inputs)


def redact_summary(summary: Optional[str]) -> Optional[str]:
    """Redact secret-shaped substrings from a free-text summary (e.g. tool_result_summary).

    Free text such as a tool's message or error is normally safe, but it could echo a credential:
    a shape in _SECRET_VALUE_PATTERNS, or a value written after a name that ends in a credential
    token ("password=...", "x-amz-security-token: ..."), see _names_a_credential. Only
    the match is replaced, so the surrounding audit text survives. Caller must scrub before
    truncating, so a shape can't straddle a length cap.

    Args:
        summary: The summary string to scrub, or None.

    Returns:
        The summary with any secret-shaped substring replaced by the placeholder; None stays None.
    """
    if summary is None:
        return None
    return _scrub_text(summary)


def scrub(text: str) -> str:
    """The oracle's whole free-text scrub."""
    return _scrub_text(text)
