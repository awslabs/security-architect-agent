# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Generated redaction cases: a credential in many shapes, none of it left behind.

The hand-written tables in test_redaction.py pin the cases someone thought of. This module
generates the rest: each template below, crossed with secrets holding one or two special
characters, apart or side by side. A template is a place a credential can sit, so a shape missing
from the list is not covered.

The check is that no four-character window of the secret survives redaction. Four, because a
shorter window appears in ordinary words by chance.

Most generators take one dimension in turn rather than crossing it with the others, which still
generates every combination of the others (see _sample). The unit build checks every case they
generate. The value tests
take the credential name in turn, since where a value ends does not depend on which credential
name comes before it. The tests of where a name starts and ends take the secret in turn.

These classes of input are accepted leaks rather than failures, and each is pinned by its own test
below so the accepted set cannot grow silently:

- a secret holding whitespace, since an unquoted value ends at whitespace and nothing distinguishes
  the rest of the secret from the text after it.
- a secret holding "&" inside a URL query, since "&" ends a query parameter.
- a secret holding "&" and then a pair shape outside a URL query ("password=Xy7&Q=a9"), since "&"
  ends a value as it does in a form body, where the pair after it is kept, as b96292d keeps it.
- a credential in square-bracket tags ("[password]x[/password]"), since square brackets around a
  word are ordinary in lists and templates and acting on them would cut text that is not a
  credential. Angle-bracket elements are redacted.
- a credential element with no closing tag, or one whose closing tag names another element, since
  nothing then says where the value ends.
- a credential element whose opening tag or body is longer than the 8192 characters read.
- a secret holding the bracket or quote that closes the text around the value followed by
  punctuation ("(password=ab),cd)"), or holding a whole closing tag, since either ends the value
  exactly where text after a value would. A bracket or quote inside an earlier redacted value is
  not text around a later one, and a quote around a flag closes its value only before whitespace,
  so neither of those ends a value early.
"""

import itertools
import math
import time

import _redaction_mix
import pytest
from _redaction_oracle import scrub as _b96292d_scrub
from _redaction_oracle_dc2d07c import scrub as _dc2d07c_scrub

from sra_agent_core.tools._redaction import redact_summary, redact_tool_inputs

# Names whose value is a credential, one per token family the module recognizes.
_NAMES = (
    "password",
    "secret",
    "api_key",
    "aws_secret_access_key",
    "DB_PASSWORD",
    "client_secret",
    "auth_token",
)

# Separators and spacing a log can carry between a name and its value.
_SEPARATORS = (":", "=", ": ", "= ", " : ", ":\t")

# A phrase name, which only the pair templates can carry: a flag is one token.
_PHRASE_NAME = "api key"

# Where the pair sits in the text. "{n}" is the name, "{s}" the separator, "{v}" the value.
_TEMPLATES = (
    "{n}{s}{v}",
    "Error: {n}{s}{v}",
    "({n}{s}{v})",
    "[{n}{s}{v}]",
    "{{{n}{s}{v}}}",
    "<{n}{s}{v}>",
    '{{"{n}": "{v}"}}',
    '{{\\"{n}\\": \\"{v}\\"}}',
    "the user's {n}{s}{v} rotated",
    "{n}{s}{v}, next=1",
    "{n}{s}{v},user=bob",
    "{n}{s}{v} tail",
    "a=1; {n}{s}{v}; b=2",
    "{n}{s}{v}\nnext line",
    "line one\n{n}{s}{v}",
    "{n}{s}\n{v}",
    # A value after a run of carriage returns, a bracketed value on the next line, and more of the
    # value straight after a bracketed part.
    "{n}{s}\r\r\n{v}",
    "{n}{s}\r{v}",
    "{n}{s}\r\r{v}",
    '{n}{s}\n{{"k": "{v}"}}',
    "{n}{s}[x]{v} tail",
    "{n}{s}{{a}}{v} tail",
    # A credential pair after a value and an escaped line break.
    "password=hunter2\\n{n}: {v}",
    "password=hunter2\\r\\n  {n}{s}{v}",
    "password=hunter2\\t{n}: {v}",
    '{{"detail": "password: hunter2\\n{n}: {v}"}}',
    # A credential pair on the line after an empty value, in either order.
    "{n}{s}\napi_key: {v}",
    "password{s}\n{n}: {v}",
    # The same with the name of the pair on the next line quoted, or the line break another one.
    '{n}{s}\n"api_key": "{v}"',
    "{n}{s}\n'api_key': '{v}'",
    '{n}{s}\n\\"api_key\\": \\"{v}\\"',
    'password{s}\n"{n}": "{v}"',
    "{n}{s}\u2028api_key: {v}",
    "{n}{s}\x85api_key: {v}",
    "password{s}\u2028{n}: {v}",
    # The same after a line break written as a backslash and a letter, as in a repr.
    "{n}{s}\\napi_key: {v}",
    "{n}{s}\\r\\napi_key: {v}",
    # A credential pair after a value and a pair separator, its value after whitespace or a quote.
    "password=hunter2;{n}: {v}",
    "password=hunter2,{n}: {v}",
    "password=hunter2|{n}: {v}",
    'password=hunter2;"{n}": "{v}"',
    "password=true;{n}: {v}",
    # The same after "&", where a pair written with ":" or a spaced separator is no query parameter.
    "password=hunter2&{n}: {v}",
    "password=hunter2&{n} = {v}",
    'password=hunter2&"{n}": "{v}"',
    # A credential pair after an ARN and a space.
    "arn:aws:iam::123456789012:role/app {n}{s}{v}",
    "| {n}{s}{v} |",
    "'{n}{s}{v}'",
    '"{n}{s}{v}"',
    # A pair inside an XML document, where a closing tag follows the value.
    "<doc>{n}{s}{v}</doc>",
    # A value on the next line followed by a pair whose phrase name does not name a credential from
    # its first word, after a real line break or an escaped one.
    "{n}{s}\n{v} api_key=true",
    "{n}{s}\n{v} and secret:enabled",
    "{n}{s}\n{v} password=x",
    "{n}{s}\\n{v} api_key=true",
    # A credential pair after an ARN and an escaped line break.
    "secret=arn:aws:s3:::b/k\\n{n}{s}{v}",
    "secret=arn:aws:s3:::b/k\\r\\n  {n}{s}{v}",
    "arn:aws:s3:::b/k\\t{n}{s}{v}",
    # A credential pair after a placeholder in a call that a closing bracket, "." and a name follow.
    "f('password=<redacted>').x {n}{s}{v}",
    # A credential pair after a pair whose value is a placeholder.
    "password=hunter2|token=<value>;{n}{s}{v}",
    # A credential pair after a separator inside a value, its name quoted or spaced from its
    # separator, or its value a bracket.
    "password=Xy7'Qa,{n} :{v}",
    'password=hunter2;"{n}" :{v}',
    "password=Xy7)Qa|{n}={{{v}}}",
    # A credential pair straight after a quoted value whose closing quote follows a separator.
    '{{"password":"Xy7Qa,"{n}":"{v}"}}',
    # A left-open quote after a comma inside the value, with more of the value after it.
    'x "{n}{s}Rb4m,".{v}',
    "x '{n}{s}Rb4m,'!{v}' tail",
    # A credential pair after an auth scheme word, which the header's own value is read before.
    "Authorization: Bearer {n}{s}{v}",
    "Authorization: Basic {n}{s}{v}",
    "authorization: token {n}{s}{v}",
    "Authorization: Negotiate {n}{s}{v} tail",
    # A bracketed value on the line after the pair, which is cut after the scheme word.
    "Authorization: Bearer {n}{s}\n[{v}]",
)

# A bearer token that is a dotted or slashed credential name and its separator, and its value,
# bracketed and holding a space in the last. A one-token name only, since a phrase name's space
# ends the token.
_BEARER_NAME_TEMPLATES = (
    "Authorization: Bearer spring.datasource.{n}{s}{v}",
    "Authorization: Bearer app/v2~db+{n}{s}{v} tail",
    "Authorization: Bearer spring.datasource.{n}{s}[Xy7 {v}]",
    # A token that ends in the first word of a phrase name, with the second word after a space.
    "Authorization: Bearer spring.datasource.api key{s}{v}",
    "Bearer spring_datasource_access key{s}{v} tail",
    "Authorization: Bearer app/v2~db+secret key{s}[Xy7 {v}]",
)

# An RFC 7616 Digest header, whose response is the credential, its params in any order. The
# value is the response, so these carry no name or separator.
_DIGEST_TEMPLATES = (
    'Authorization: Digest username="bob", response="{v}"',
    'Authorization: Digest username="bob", realm="r", nonce="n", uri="/x", qop=auth, '
    'nc=00000001, cnonce="c", response="{v}", opaque="o"',
    'Authorization: Digest response="{v}", username="bob"\nHost: h',
    'Authorization: Digest qop=auth,nc=00000001,response="{v}",username="bob" tail',
    '{{"Authorization": "Digest username=\\"bob\\", response=\\"{v}\\""}}',
    'password=hunter2;Authorization: Digest response="{v}"',
    'Authorization: Digest username="bob",, response="{v}"',
    'Authorization: Digest username="bob", x.trace=1, response="{v}"',
    'Authorization: Digest username="bob", realm=, response="{v}"',
)

# A credential pair inside an ARN's last part, after a letter of its own. An ARN is one token, so
# a phrase name, which holds a space, cannot sit there: these take one-word names only.
_ARN_PAIR_TEMPLATES = (
    "secret=arn:aws:s3:::b/k{n}:{v}",
    "secret=arn:aws:s3:::b/k{n}:{v},mode=1",
)

# A value after an auth scheme word. The scheme is part of the header's value, so a short token
# after it is redacted too.
_SCHEME_TEMPLATES = (
    "Authorization: {w} {v}",
    "authorization: {w} {v} tail",
    "Proxy-Authorization: {w} {v}",
)
_SCHEMES = ("Bearer", "BASIC", "Token", "token", "Digest", "Negotiate", "AWS", "AWS4-HMAC-SHA256")

# A credential written as an XML element, with no separator at all. Several AWS APIs answer in XML.
_TAG_TEMPLATES = (
    "<{n}>{v}</{n}>",
    "<doc><{n}>{v}</{n}><user>bob</user></doc>",
    "<ns:{n}>{v}</ns:{n}>",
)

# Names the pair and flag templates also carry: a first word of more than 64 characters, and a
# credential token followed by a chain of three or more suffix words.
_LONG_NAMES = ("A" * 40 + "_" + "B" * 40 + "_PASSWORD", "x" * 200 + "-api-key")
_SUFFIXED_NAMES = (
    "DB_PASSWORD_PROD_OLD_NEW",
    "db_admin_backup_password_prod_old_new",
    "API_KEY_STAGING_2_OLD_B64",
    "secret_key_base_value_prod",
)

# A phrase name with a run of spaces or a tab between its words.
_SPACED_PHRASE_NAMES = ("api  key", "api\tkey", "client \t secret")

# A CLI flag, which carries a single-token name only.
_FLAG_TEMPLATES = (
    "--{n} {v}",
    "cmd --{n}={v} --verbose",
    "password=hunter2,--{n} {v}",
    "password=hunter2;--{n}={v}",
    "password=hunter2&--{n} {v}",
    # A flag after a value and an escaped line break.
    "password=hunter2\\n--{n} {v}",
    "password:\\n--{n} {v}",
    # A flag whose value is on the next line, and a flag after a line with no value.
    "--{n}\n{v}",
    "--{n}\r\n  {v}",
    "cmd --{n}  \n{v}\nnext",
    "--{n}\u2028{v}",
    "password:\n--{n}\n{v}",
)

# A YAML block scalar, whose body sits on the lines after the indicator.
_BLOCK_TEMPLATES = (
    "{n}: |\n  {v}\nnext: 1",
    "{n}: >-\n  {v}\n",
    "{n}: |+2\n  {v}\n\n  more\n",
    "db:\n  {n}: |\n    {v}\n  host: h",
    "{n}: > # comment\r\n  {v}",
)

# A URL query, where "&" ends the value. Kept apart so the accepted "&" class has its own test.
_QUERY_TEMPLATES = (
    "https://h/p?{n}={v}&x=1",
    "https://h/p?x=1&{n}={v}",
    # A form body, where "&" before the next pair ends a value, and a pair after it is read as a
    # query parameter.
    "password=hunter2&mode=1&{n}={v}",
    # A kept word, another separator and a pair, which in a query are more of the value.
    "https://h/p?{n}=no;c={v}&next=v",
    "https://h/p?a=1&{n}=no||c={v}&next=v",
    "https://h/p?{n}=true,c={v}&next=v",
)

# Characters a generated password holds, one or two at a time. Whitespace is left out here and
# covered by test_a_secret_holding_whitespace_keeps_the_rest_of_it.
_SPECIALS = tuple("'\"()[]{}<>|,;:&?=!@#$%^*+/\\~`.-_")

# No special character of its own and no word a kept-value list holds, so any surviving window is
# the secret rather than the text around it.
_BASE = "Xy7Qa"

# What follows the special character. At least _WINDOW characters, so that a leak which keeps only
# the part of the secret *after* the special character is still caught: with a shorter tail no
# window of _WINDOW characters lies wholly inside it.
_TAIL = "9zPq7"

# The characters paired in two-special secrets: the ones that can end a value, the "<" and "/"
# that start a closing tag, and the ":" and "=" of a pair inside the secret.
_PAIRED_SPECIALS = "')]}>,;</:="

# The brackets and quotes that close the text around a value.
_CLOSING_DELIMITERS = "')]}>"

_WINDOW = 4


def _timed(call):
    """Seconds taken by one call, for the scaling check."""
    start = time.monotonic()
    call()
    return time.monotonic() - start


def _sample(stride, *dimensions, offset=0):
    """One combination in *stride* of the product of *dimensions*.

    A combination is kept when its indexes and *offset* sum to a multiple of stride. A dimension
    with at least stride values is then taken in turn: every combination of the other dimensions
    is still kept, with at least one of its values.
    """
    for combination in itertools.product(*(enumerate(values) for values in dimensions)):
        if (offset + sum(index for index, _ in combination)) % stride == 0:
            yield tuple(value for _, value in combination)


def _secrets():
    """Secrets holding no special character, one, or two, the two apart or side by side.

    Every one ends in _TAIL, so the characters after the last special are enough to form a window
    on their own and a leak of the tail alone cannot pass.
    """
    yield _BASE + _TAIL
    for char in _SPECIALS:
        yield _BASE[:3] + char + _BASE[3:] + _TAIL
        yield _BASE + char + _TAIL
    for first, second in itertools.product(_PAIRED_SPECIALS, repeat=2):
        yield _BASE[:3] + first + _BASE[3:] + second + _TAIL
        yield _BASE + first + second + _TAIL


def _closes_the_text_around(template, secret):
    """True when the secret holds, straight before another special, a bracket or quote that the
    template closes the value's surrounding text with.

    Such a pair ends the value where text after a value would, which is the accepted leak pinned by
    test_a_secret_holding_the_delimiter_around_it_keeps_the_rest_of_it.
    """
    after = template.split("{v}", 1)[1]
    return any(
        first in _CLOSING_DELIMITERS and first in after and second in _PAIRED_SPECIALS
        for first, second in zip(secret, secret[1:])
    )


def _cases(templates, separators=_SEPARATORS, names=_NAMES, stride=None, start=0):
    """Each template with a separator, a name and a secret, one case in *stride* (see _sample).

    The default stride, the number of names, takes the name in turn, so every template, separator
    and secret is generated. _name_cases' stride takes the secret in turn instead. A template with
    no separator has the names alone. Each template's index, counted from *start*, is its offset
    in _sample, so a caller that passes templates one at a time passes each one's index as *start*,
    or every template gets the same names and secrets.
    A secret holding the delimiter that closes the text around the value is the accepted class, and
    is left out.
    """
    secrets = list(_secrets())
    for index, template in enumerate(templates, start):
        pairs = list(itertools.product(separators if "{s}" in template else ("",), names))
        step = min(stride or len(names), len(pairs))
        for (separator, name), secret in _sample(step, pairs, secrets, offset=index):
            if not _closes_the_text_around(template, secret):
                yield template.format(n=name, s=separator, v=secret), secret


def _name_cases(templates, names):
    """_cases taking the secret in turn, so every template, separator and name is generated."""
    return _cases(templates, names=names, stride=len(names) * len(_SEPARATORS))


def _surviving_window(scrubbed, secret):
    """The first _WINDOW-character run of secret still present in scrubbed, or None."""
    for start in range(len(secret) - _WINDOW + 1):
        window = secret[start : start + _WINDOW]
        if window in scrubbed:
            return window
    return None


def _hidden_by_an_oracle(text, secret):
    """Whether the b96292d scrub or the scrub of dc2d07c hides the secret in text."""
    return any(
        _surviving_window(scrub(text), secret) is None for scrub in (_b96292d_scrub, _dc2d07c_scrub)
    )


def _leaks(cases):
    """Every (text, secret, surviving window) among cases, so one failure reports all of them.

    A text checked for two secrets in a row is scrubbed once.
    """
    found = []
    text_before = None
    scrubbed = None
    for text, secret in cases:
        if text != text_before:
            text_before, scrubbed = text, redact_summary(text)
        window = _surviving_window(scrubbed, secret)
        if window is not None:
            found.append((text, secret, window))
    return found


@pytest.mark.parametrize(
    "stride, sizes, offset", [(3, (3, 5), 0), (4, (2, 4, 6), 1), (7, (6, 7, 9), 5)]
)
def test_a_sample_takes_a_long_enough_dimension_in_turn(stride, sizes, offset):
    dimensions = [range(size) for size in sizes]
    kept = set(_sample(stride, *dimensions, offset=offset))
    assert len(kept) == math.prod(sizes) // stride
    for axis, size in enumerate(sizes):
        if size >= stride:
            others = dimensions[:axis] + dimensions[axis + 1 :]
            assert {c[:axis] + c[axis + 1 :] for c in kept} == set(itertools.product(*others))
    # Offsets 0 to stride - 1 split the product between them, and offset 0 keeps (0, 0, ...).
    by_offset = [set(_sample(stride, *dimensions, offset=o)) for o in range(stride)]
    assert sum(map(len, by_offset)) == math.prod(sizes)
    assert set().union(*by_offset) == set(itertools.product(*dimensions))
    assert ((0,) * len(sizes) in kept) == (offset % stride == 0)


def test_a_generated_credential_is_never_left_behind():
    leaks = _leaks(
        _cases(_TEMPLATES + _BEARER_NAME_TEMPLATES + _ARN_PAIR_TEMPLATES + _DIGEST_TEMPLATES)
    )
    # A leak that either oracle's scrub redacted is a regression rather than one it had too.
    regressions = [text for text, secret, _ in leaks if _hidden_by_an_oracle(text, secret)]
    assert not leaks, (
        f"{len(leaks)} leaked, {len(regressions)} of them redacted by an oracle, "
        f"first 10: {leaks[:10]}"
    )


# The random mix (_redaction_mix): 30000 texts of each of four seeds. A secret either oracle hides
# is hidden by the scrub under test, whichever rules write the text around it.
def test_a_random_mix_of_rules_shows_no_secret_an_oracle_hides(seeds=4, count=30000):
    oracles = {"b96292d": _b96292d_scrub, "dc2d07c": _dc2d07c_scrub}
    regressions = []
    for seed in range(101, 101 + seeds):
        for text, secrets in _redaction_mix.texts(count, seed):
            scrubbed = redact_summary(text)
            for name, oracle in oracles.items():
                reference = oracle(text)
                regressions += [
                    (name, text, secret)
                    for secret in secrets
                    if _surviving_window(reference, secret) is None
                    and _surviving_window(scrubbed, secret) is not None
                ]
    assert not regressions, f"{len(regressions)} shown, first 10: {regressions[:10]}"


def test_a_string_the_scrub_changes_is_a_secret_to_a_tool_input_too():
    # _looks_like_secret stops at the first rule that finds a value, and reads a text once where
    # redact_summary reads it again as dc2d07c did (_pair_values), so the two must agree.
    for text, _ in _redaction_mix.texts(4000, 101):
        if redact_summary(text) != text:
            assert redact_tool_inputs({"note": text}) == {"note": "[REDACTED]"}, text


def test_a_generated_credential_after_a_long_userinfo_password_is_never_left_behind():
    leaks = []
    for separator, run, secret, name in _sample(
        len(_NAMES), _SEPARATORS, (256, 257), list(_secrets()), _NAMES
    ):
        text = "://u:" f"aaa@{name}{separator}{'S' * run}@{secret}"
        if _surviving_window(redact_summary(text), secret) is not None and _hidden_by_an_oracle(
            text, secret
        ):
            leaks.append(text)
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_under_a_phrase_name_is_never_left_behind():
    leaks = _leaks(_name_cases(_TEMPLATES, (_PHRASE_NAME,)))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_under_a_spaced_phrase_name_is_never_left_behind():
    leaks = _leaks(_name_cases(_TEMPLATES, _SPACED_PHRASE_NAMES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_under_a_long_name_is_never_left_behind():
    leaks = _leaks(
        _name_cases(
            _TEMPLATES + _BEARER_NAME_TEMPLATES + _ARN_PAIR_TEMPLATES + _FLAG_TEMPLATES, _LONG_NAMES
        ),
    )
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_under_a_chain_of_suffix_words_is_never_left_behind():
    leaks = _leaks(
        _name_cases(
            _TEMPLATES + _BEARER_NAME_TEMPLATES + _ARN_PAIR_TEMPLATES + _FLAG_TEMPLATES,
            _SUFFIXED_NAMES,
        ),
    )
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_token_after_an_auth_scheme_is_never_left_behind():
    secrets = list(_secrets())
    cases = (
        (template.format(w=scheme, v=secret), secret)
        for template, scheme, secret in _sample(len(_SCHEMES), _SCHEME_TEMPLATES, _SCHEMES, secrets)
    )
    leaks = _leaks(cases)
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_in_a_yaml_block_scalar_is_never_left_behind():
    leaks = _leaks(_cases(_BLOCK_TEMPLATES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_in_an_xml_element_is_never_left_behind():
    leaks = _leaks(_cases(_TAG_TEMPLATES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# A flag and its value inside quoted text, as a shell command line or a JSON list writes them.
_QUOTED_FLAG_TEMPLATES = (
    "echo '--{n} {v}'",
    'run "--{n} {v}" now',
    "sh -c '--{n}={v}' && ls",
)

# The same inside brackets, as a JSON list or a call writes them. A secret holding the bracket that
# closes the text around it is the accepted class, so these run through _cases, which leaves it out.
_BRACKETED_FLAG_TEMPLATES = (
    '{{"args": "--{n}={v}", "b": 1}}',
    "cmd ('--{n}={v}');",
)

# Two credential pairs in a row, the first secret holding a bracket or quote. A bracket or quote
# inside the first secret is not text around the second, so the second is redacted whole.
_TWO_PAIR_TEMPLATES = (
    "{n}{s}{a} api_key{s}{b}",
    "{n}{s}{a}, api_key{s}{b}",
    # A flag first, then a pair or another flag.
    "--{n} {a} api_key{s}{b}",
    "--{n} {a} --api-key {b}",
    "--DB_{n} {a}&--{n} {b}",
)
_OPENERS = "'\"(<{["


def _two_pair_cases():
    """Each two-pair template with each first secret holding an opener and each second secret,
    under the two names and two separators in turn."""
    firsts = [value for value in _secrets() if any(c in value for c in _OPENERS)]
    name_separators = list(itertools.product(("password", "secret"), (": ", "=")))
    for template, (name, separator), first, second in _sample(
        len(name_separators), _TWO_PAIR_TEMPLATES, name_separators, firsts, list(_secrets())
    ):
        text = template.format(n=name, s=separator, a=first, b=second)
        yield text, first
        yield text, second


# A secret that starts with a closing bracket or with a placeholder and goes on.
_LEADING_TEMPLATES = (
    "{n}{s}){v}",
    "{n}{s})!{v}",
    "{n}{s}]#{v}",
    "{n}{s}<redacted>{v}",
    "{n}{s}<secret>.{v}",
    "{n}{s}<value>{v}",
    "{n}{s}<redacted>''{v}",
    '{n}{s}<redacted>!"!{v}',
    "--{n} <redacted>'){v}",
)


def test_a_generated_credential_after_a_bracket_or_a_placeholder_is_never_left_behind():
    leaks = _leaks(_cases(_LEADING_TEMPLATES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_after_a_quoted_flag_in_brackets_is_never_left_behind():
    leaks = _leaks(_cases(_BRACKETED_FLAG_TEMPLATES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_after_another_one_is_never_left_behind():
    leaks = _leaks(_two_pair_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# A credential pair after a quoted value, in JSON, YAML-ish and plain text. "{q}" is the quote,
# "{f}" the first value, "{c}" a separator inside its closing quote, "{j}" what joins the two pairs,
# "{o}" the second name's own quotes, if any, and "{v}" the second value.
_AFTER_QUOTE_TEMPLATES = (
    "{{{q}password{q}:{q}{f}{c}{q}{j}{o}{n}{q}:{q}{v}{q}}}",
    "{{{q}password{q}: {q}{f}{c}{q}{j}{o}{n}{q}: {v}}}",
    "password: {q}{f}{c}{q}{j}{o}{n}{o}: {q}{v}{q}",
    "- password: {q}{f}{c}{q}{j}{o}{n}{o}: {v}\n- mode: on",
    "password={q}{f}{c}{q}{j}{o}{n}{o}={v} tail",
)
_FIRST_AFTER_QUOTE = "Kw3Rb4mT"
_AFTER_QUOTE_QUOTES = ('"', "'", '\\"')
_AFTER_QUOTE_INNER = ("", ",", ";")
_AFTER_QUOTE_JOINS = ("", ",", ";", "|", "&", " ")


def _after_quote_cases():
    """Each template with every quote, inner separator and join, the second name quoted or not.

    The second value is _BASE + _TAIL or a secret holding one special character, under the names
    in turn, and each text is checked for both values.
    """
    secrets = [_BASE + _TAIL] + [_BASE[:3] + char + _BASE[3:] + _TAIL for char in _SPECIALS]
    for template, quote, inner, join, quoted, secret, name in _sample(
        len(_NAMES),
        _AFTER_QUOTE_TEMPLATES,
        _AFTER_QUOTE_QUOTES,
        _AFTER_QUOTE_INNER,
        _AFTER_QUOTE_JOINS,
        (True, False),
        secrets,
        _NAMES,
    ):
        if join == "&" and "&" in secret and "=" in template:
            # After "&" the second pair is a query parameter, which "&" ends. That is the
            # accepted "&" class, pinned by the URL query tests below.
            continue
        opening = quote if quoted else ""
        text = template.format(
            q=quote, f=_FIRST_AFTER_QUOTE, c=inner, j=join, o=opening, n=name, v=secret
        )
        yield text, secret
        yield text, _FIRST_AFTER_QUOTE


def test_a_generated_credential_after_a_closing_quote_is_never_left_behind():
    """Both values are redacted, whatever joins the closing quote to the next name, if anything."""
    leaks = _leaks(_after_quote_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# A pair with a quoted name, in text with no quote of its own. "{q}" is the name's quote.
_QUOTED_NAME_TEMPLATES = (
    "{q}{n}{q}{s}{v}",
    "{q}{n}{q}{s}{v} tail",
    "x {q}{n}{q}{s}{v},mode=1",
    "{{{q}{n}{q}{s}{v}}}",
    "{q}{n}{q}{s}\n{v}",
)


def _quoted_name_cases():
    """Each template under each quote and separator, the names in turn, the secret holding that
    quote.

    The quote follows a separator or a letter and comes before punctuation, the shape in which a
    quote closes the text around a value.
    """
    for template, quote, separator, before, after, name in _sample(
        len(_NAMES),
        _QUOTED_NAME_TEMPLATES,
        _AFTER_QUOTE_QUOTES,
        _SEPARATORS,
        ("", ",", ";", "|", "&"),
        ".!?)]-_",
        _NAMES,
    ):
        secret = _BASE + before + quote + after + _TAIL
        yield template.format(q=quote, n=name, s=separator, v=secret), secret


def test_a_generated_credential_under_a_quoted_name_is_never_left_behind():
    leaks = _leaks(_quoted_name_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def _quoted_flag_cases():
    """Each quoted-flag template under each name and secret, those holding the closing quote too.

    _cases leaves out a secret holding the delimiter that closes the text around the value. Around
    a flag that delimiter is only a quote followed by whitespace, so every secret is generated.
    """
    for template, name in itertools.product(_QUOTED_FLAG_TEMPLATES, _NAMES):
        for value in _secrets():
            yield template.format(n=name, v=value), value


def test_a_generated_credential_after_a_quoted_flag_is_never_left_behind():
    leaks = _leaks(_quoted_flag_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_after_a_flag_is_never_left_behind():
    leaks = _leaks(_cases(_FLAG_TEMPLATES))
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# What a flag's secret holds that ends a pair value but did not end a flag value on b96292d: a
# closing tag, a ">", a "<", a pair separator, an escaped line break, each alone or before a pair
# whose value is a placeholder. ")", "]" and "&" are here too, which b96292d did end a flag value
# at, so a value read on past them redacts more than b96292d did.
_FLAG_SECRET_STOPS = (
    "</a>",
    ">",
    ">.",
    "<",
    "<a>",
    ")",
    "]",
    "&",
    "|",
    ";",
    ",",
    "\\n",
    "|x=<value>",
    ";x=<redacted>",
    "\\nx=<value>",
)

# b96292d ended a flag value at these, so a quoted part straight before one still ends there.
_B96292D_FLAG_ENDS = ",&)]}"

# A flag and its value after whitespace, in text that holds no delimiter the secret closes.
_FLAG_STOP_TEMPLATES = (
    "--{n} {v}",
    "--{n} {v} ok",
    "cmd --{n}\t{v}\n",
    "<a>--{n} {v}</a>",
    "<--{n} {v}>",
    "(--{n} {v}) ok",
)


def _flag_stop_cases():
    """Each template under each name with a secret holding one stop, quoted before it or not."""
    for template, name, stop in itertools.product(_FLAG_STOP_TEMPLATES, _NAMES, _FLAG_SECRET_STOPS):
        for quote in ("", "'", '"'):
            if quote and stop[0] in _B96292D_FLAG_ENDS:
                continue
            secret = quote + _BASE + quote + stop + _TAIL
            yield template.format(n=name, v=secret), secret


def test_a_generated_credential_after_a_flag_holding_a_pair_stop_is_never_left_behind():
    """A flag value is not ended by a stop of a pair value that b96292d read a flag value past."""
    leaks = _leaks(_flag_stop_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# A value that opens with a bracketed part, read to its matching bracket, then more of the value.
# "{b}" is the bracketed part and "{v}" the rest. The rest starts with a quote, a letter, a digit
# or any special character, since only closing punctuation that ends the text, whitespace or an
# escaped line break ends the value at its bracket.
_BRACKETED_VALUE_PARTS = ("[x]", "{x}", "[]", '["a","b"]', '{"k": 1}')
_BRACKETED_VALUE_TEMPLATES = (
    "{n}{s}{b}{v}",
    "{n}{s}{b}{v} tail",
    "Error: {n}{s}{b}{v}\nnext line",
    "--{n}={b}{v} --verbose",
    "{n}{s}\n{b}{v}",
    "https://h/p?{n}={b}{v}",
)


def _bracketed_value_cases():
    """Each template under each separator, the names in turn, the rest of the value led by each
    follower."""
    for template, separator, part, follower, name in _sample(
        len(_NAMES),
        _BRACKETED_VALUE_TEMPLATES,
        _SEPARATORS,
        _BRACKETED_VALUE_PARTS,
        _SPECIALS + ("Q", "9"),
        _NAMES,
    ):
        if follower == "&" and "?" in template:
            continue
        secret = follower + _BASE + _TAIL
        yield template.format(n=name, s=separator, b=part, v=secret), secret


def test_a_generated_credential_after_a_bracketed_part_of_its_value_is_never_left_behind():
    leaks = _leaks(_bracketed_value_cases())
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


# A pair after a credential value that is kept, with "{w}" its value. Each is a shape where a
# value ends before the next pair: after a quoted value or a placeholder and an escaped line break,
# after "&", after an ARN and a separator or an escaped line break, after a placeholder that a
# closing bracket, "." and a name follow, and before a pair whose value is a placeholder.
_KEPT_PAIR_TEMPLATES = (
    "{n}{s}'{v}'\\nmode={w}",
    '{n}{s}"{v}"\\nmode={w}',
    "{n}{s}<redacted>\\nmode={w}",
    "{n}{s}<redacted>')\\nmode={w}",
    "{n}{s}{v}&mode={w}",
    "{n}{s}arn:aws:s3:::b/k&mode={w}",
    "{n}{s}arn:aws:s3:::b/k|mode={w}",
    "{n}{s}arn:aws:s3:::b/k;mode={w}",
    "{n}{s}arn:aws:s3:::b/k\\nmode={w}",
    "{n}{s}<redacted>').x mode={w}",
    "{n}{s}{v}|token=<value>;mode={w}",
    "{n}{s}{v}\\ntoken:<PASSWORD>|mode={w}",
)

# The kept value, with no special character and no window of a generated secret in it.
_KEPT = "Zq5Kw"
_QUOTES = "'\""


def test_a_pair_after_a_generated_credential_is_kept_where_the_value_ends():
    templates = tuple(template.replace("{w}", _KEPT) for template in _KEPT_PAIR_TEMPLATES)
    # A secret holding the quote around it cannot be told apart from a quoted part and more of the
    # value, so it is read on, and those secrets are left out of the check for the pair after it.
    texts = [
        (text, secret)
        for index, template in enumerate(templates)
        if "{v}" in template
        for text, secret in _cases((template,), start=index)
        if not any(quote + "{v}" in template and quote in secret for quote in _QUOTES)
    ]
    # A template with no secret in it is the same text for every secret, so it is generated once.
    texts += [
        (template.format(n=name, s=separator), "")
        for template in templates
        if "{v}" not in template
        for name, separator in itertools.product(_NAMES, _SEPARATORS)
    ]
    # A pair b96292d hides as part of the value is hidden here too, so only a pair it keeps counts.
    lost = [
        text
        for text, _ in texts
        if "mode=" + _KEPT in _b96292d_scrub(text) and "mode=" + _KEPT not in redact_summary(text)
    ]
    leaks = _leaks((text for text in texts if text[1]))
    assert not lost, f"{len(lost)} lost the pair after the value, first 10: {lost[:10]}"
    assert not leaks, f"{len(leaks)} leaked, first 10: {leaks[:10]}"


def test_a_generated_credential_in_a_url_query_is_left_behind_only_past_an_ampersand():
    # The secret itself must carry the "&", since that is the one thing that ends a query value.
    # Reading it from the text would always find the template's own "&x=1" and assert nothing.
    leaked_without_ampersand = [
        (text, secret) for text, secret, _ in _leaks(_cases(_QUERY_TEMPLATES)) if "&" not in secret
    ]
    assert not leaked_without_ampersand, (
        f"{len(leaked_without_ampersand)} query secret(s) leaked without an '&' in them: "
        f"{leaked_without_ampersand[:10]}"
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        ("password: hunter2</password>", "password: [REDACTED]</password>"),
        ("password=abc</secret>", "password=[REDACTED]</secret>"),
        ("<doc>password: hunter2</doc>", "<doc>password: [REDACTED]</doc>"),
        ("<password>hunter2</password>", "<password>[REDACTED]</password>"),
        ("<ns:api_key>abc12345</ns:api_key>", "<ns:api_key>[REDACTED]</ns:api_key>"),
        # A self-closing element has no body, so the elements after it are kept.
        (
            "<password /><user>bob</user><password>hunter2</password>",
            "<password /><user>bob</user><password>[REDACTED]</password>",
        ),
    ],
)
def test_a_closing_tag_after_a_value_is_kept(text, expected):
    """The tags survive and only what sits between them is replaced.

    The generated cases catch only a secret that survives, so these pin the opposite: the text
    around the value, here its tags, is kept.
    """
    assert redact_summary(text) == expected


@pytest.mark.parametrize(
    "text, expected",
    [
        # Attributes, and space or a newline before the ">": an element in a real document carries
        # any of them, and the value is still the body.
        ('<password id="1">hunter2</password>', '<password id="1">[REDACTED]</password>'),
        ("<password >hunter2</password>", "<password >[REDACTED]</password>"),
        ("<password\n>hunter2</password>", "<password\n>[REDACTED]</password>"),
        ('<password id="x">hunter2</password >', '<password id="x">[REDACTED]</password >'),
        # A ">" inside a quoted attribute value does not end the tag, so the body starts after the
        # tag rather than mid-attribute.
        (
            '<password title="a>b">hunter2</password>',
            '<password title="a>b">[REDACTED]</password>',
        ),
        # The opening tag is bounded as a whole, so one long attribute is read.
        (
            '<password note="' + "n" * 600 + '">hunter2</password>',
            '<password note="' + "n" * 600 + '">[REDACTED]</password>',
        ),
        # Tags that disagree in case or namespace prefix, or carry whitespace inside the closing
        # tag, are malformed, and the value is still redacted.
        ("<password>hunter2</PASSWORD>", "<password>[REDACTED]</PASSWORD>"),
        ("<ns:password>hunter2</password>", "<ns:password>[REDACTED]</password>"),
        ("<password>hunter2</ns:password>", "<password>[REDACTED]</ns:password>"),
        ("<password>hunter2</ password>", "<password>[REDACTED]</ password>"),
    ],
)
def test_a_credential_element_is_redacted_whatever_the_tag_carries(text, expected):
    assert redact_summary(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        # No body, so there is nothing to redact.
        "<password/>",
        "<password />",
        # A status word, as GetAccountPasswordPolicy and similar results carry.
        "<AllowUsersToChangePassword>true</AllowUsersToChangePassword>",
        "<password>enabled</password>",
        # The fields of an S3 or IAM error body name no credential.
        "<Error><Code>AccessDenied</Code><Message>Access Denied</Message>"
        "<RequestId>4442587FB7D0A2F9</RequestId></Error>",
    ],
)
def test_a_credential_element_with_no_credential_in_it_changes_nothing(text):
    assert redact_summary(text) == text


@pytest.mark.parametrize(
    "text",
    [
        # No closing tag, or a closing tag for another element, so where the value ends is
        # unknown. Reading to whitespace would cut a secret holding a space, and reading further
        # would swallow the rest of the document.
        "<password>hunter2",
        "<password>hunter2</secret>",
        # An opening tag longer than the 8192 characters read.
        '<password note="' + "n" * 8300 + '">hunter2</password>',
    ],
)
def test_an_unclosed_or_overlong_credential_element_is_an_accepted_leak(text):
    assert redact_summary(text) == text


def test_a_credential_element_body_past_the_bound_is_an_accepted_leak():
    """An accepted gap, pinned so it cannot widen unnoticed.

    The closing tag is looked for within 8192 characters of the opening one. Past that the element
    reads as unclosed and nothing in it is redacted.
    """
    # Not named "secret": detect-secrets reports a quoted string assigned to that name, and the
    # publish gate fails on it.
    value = "Xy7Qa9zPq7"
    # About the size of a 4096-bit PEM private key, which the bound must clear.
    inside = "a" * 3300
    assert redact_summary(f"<password>{inside}{value}</password>") == (
        "<password>[REDACTED]</password>"
    )

    beyond = "a" * 8300
    text = f"<password>{beyond}{value}</password>"
    assert redact_summary(text) == text


@pytest.mark.parametrize(
    "length, redacted",
    [
        # The closing tag counts when it ends within 8192 characters of the opening tag.
        (8192 - len("</password>"), True),
        (8192 - len("</password>") + 1, False),
    ],
)
def test_the_closing_tag_must_end_within_the_bound(length, redacted):
    text = "<password>" + "a" * length + "</password>"
    assert (redact_summary(text) != text) is redacted


@pytest.mark.parametrize(
    "length, redacted",
    [
        # What follows the tag's name, from the attribute to the ">", is read to 8192 characters.
        (8192 - len(' note="') - len('">'), True),
        (8192 - len(' note="') - len('">') + 1, False),
    ],
)
def test_the_opening_tag_must_end_within_the_bound(length, redacted):
    text = '<password note="' + "n" * length + '">hunter2</password>'
    assert (redact_summary(text) != text) is redacted


@pytest.mark.parametrize(
    "unit",
    [
        # An opening tag with no closing tag.
        "<password>x</nope>",
        # An opening tag whose quoted attribute is never closed.
        '<password a="',
        # A long attribute in an opening tag with no closing tag.
        '<password note="' + "n" * 600 + '">x</nope>',
    ],
)
def test_a_run_of_unfinished_credential_tags_scales_about_linearly(unit):
    """Each search stops at its bound, so four times the input takes about four times as long.

    A quadratic scan would take sixteen times as long. The two sizes are timed in turn, so a pause
    of the host slows both, and a run is measured up to three times before it counts as a failure.
    """
    small_run, large_run = unit * 1_000, unit * 4_000
    for _ in range(3):
        small = large = float("inf")
        for _ in range(3):
            small = min(small, _timed(lambda: redact_summary(small_run)))
            large = min(large, _timed(lambda: redact_summary(large_run)))
        if large < max(small, 0.005) * 8:
            return
    pytest.fail(f"{small:.4f}s then {large:.4f}s for four times the input")


@pytest.mark.parametrize(
    "text, kept",
    [
        ("password: Exa mple1", "mple1"),
        ("--password Exa mple1", "mple1"),
        ("password:\nExa mple1", "mple1"),
    ],
)
def test_a_secret_holding_whitespace_keeps_the_rest_of_it(text, kept):
    """An unquoted value ends at whitespace, so the rest of such a secret is written as is."""
    scrubbed = redact_summary(text)
    assert "[REDACTED]" in scrubbed
    assert scrubbed.endswith(kept)


def test_a_credential_in_square_bracket_tags_keeps_its_value():
    """An accepted leak, pinned so the accepted set cannot grow without a test changing.

    "[password]x[/password]" is the same shape as the XML element, and is not redacted. Square
    brackets around a word are ordinary in lists, tables and templates, so treating one as a tag
    would cut text that is not a credential. Angle brackets are unambiguous enough to act on, and
    these are not.
    """
    assert redact_summary("[password]hunter2[/password]") == "[password]hunter2[/password]"


def test_a_secret_holding_an_ampersand_in_a_query_keeps_the_rest_of_it():
    """ "&" ends a query parameter, so the rest of such a secret is written as is."""
    assert (
        redact_summary("https://h/p?password=Exa&mple1&x=1")
        == "https://h/p?password=[REDACTED]&mple1&x=1"
    )


@pytest.mark.parametrize(
    "text, expected",
    [
        ("(password=Xy7Qa),9zPq7) tail", "(password=[REDACTED]),9zPq7) tail"),
        ("'password=Xy7Qa';9zPq7' tail", "'password=[REDACTED]';9zPq7' tail"),
        ("<password=Xy7Qa</ab9zPq7>", "<password=[REDACTED]</ab9zPq7>"),
    ],
)
def test_a_secret_holding_the_delimiter_around_it_keeps_the_rest_of_it(text, expected):
    """A bracket or quote that closes the text around the value, followed by punctuation, ends the
    value, and so does a whole closing tag, so the rest of a secret holding one is written as is."""
    assert redact_summary(text) == expected
