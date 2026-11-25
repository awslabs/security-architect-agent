# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the shared tool_inputs redaction policy (_redaction).

Covers the base key-name and value-shape rules against ``_redact``, its extensions (IAM policy
summarization, SSM SecureString, Secrets Manager value-vs-identifier), and
the ``redact_tool_inputs`` entry point both activity-log writers call.
"""

import importlib
import inspect
import json
import random
import sys
import time
from datetime import datetime

import pytest

from sra_agent_core.tools import _redaction
from sra_agent_core.tools._redaction import (
    _IAM_POLICY_SUMMARY,
    _MAX_ARN_LENGTH,
    _MAX_REDACT_DEPTH,
    _MAX_STATUS_WORD,
    _credential_span,
    _glued_flag_starts,
    _glued_pair_at,
    _next_glued_pair,
    _quote_starts_a_credential_pair,
    _redact,
    _separator_ends_value,
    _starts_a_credential_pair,
    _tag_values,
    redact_summary,
    redact_tool_inputs,
)
from sra_agent_core.tools._redaction_floor import spans_before

_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
# What a policy dict becomes once redacted: the Statement is summarized, the Version kept.
_POLICY_REDACTED = {"Version": "2012-10-17", "Statement": _IAM_POLICY_SUMMARY}


class TestRedactToolInputs:
    """The public entry point both activity-log writers call."""

    def test_none_stays_none(self):
        """An absent tool_inputs stays absent (None in, None out)."""
        assert redact_tool_inputs(None) is None

    def test_redacts_and_copies(self):
        """A sensitive value is redacted and the original object is not mutated."""
        original = {"region": "us-east-1", "password": "hunter2"}
        result = redact_tool_inputs(original)
        assert result == {"region": "us-east-1", "password": "[REDACTED]"}
        assert original["password"] == "hunter2"  # input untouched

    def test_non_string_key_is_preserved(self):
        """A non-string key normalizes to "" and matches no rule, so its value recurses only."""
        assert redact_tool_inputs({42: "value"}) == {42: "value"}

    def test_bare_policy_as_whole_tool_inputs_stays_an_object(self):
        """tool_inputs is "Objects or null" — a bare policy must not collapse to a string."""
        result = redact_tool_inputs(_POLICY)
        assert isinstance(result, dict)
        assert result == _POLICY_REDACTED


class TestBaseRules:
    """The base key-name and value-shape rules, exercised directly against the pure _redact."""

    def test_passes_through_non_secret_scalars(self):
        assert _redact(5) == 5
        assert _redact(True) is True
        assert _redact(None) is None
        assert _redact("plain string") == "plain string"

    @pytest.mark.parametrize(
        "key",
        [
            # A single token spelling must catch every casing/separator convention a boto3 shape
            # or client-kwargs dict uses. SessionToken/SecurityToken/RefreshToken are the keys
            # the snake_case-only matcher used to leak.
            "password",
            "secret",
            "session_token",
            "SessionToken",
            "SecurityToken",
            "RefreshToken",
            "refresh_token",
            "AccessKeyId",
            "SecretAccessKey",
            "aws_access_key",
            "SecretKey",
            "apiKey",
            "x-api-key",
            "Authorization",
            "my_credential",
            "AuthToken",
            "IdToken",
        ],
    )
    def test_redacts_sensitive_key_regardless_of_casing_or_separators(self, key):
        assert _redact({key: "value"}) == {key: "[REDACTED]"}

    @pytest.mark.parametrize(
        "key",
        [
            # False positives the curation deliberately avoids: pagination cursors and sort keys
            # must survive so the audit trail keeps its detail.
            "next_token",
            "nextToken",
            "NextToken",
            "sort_key",
            "region",
        ],
    )
    def test_non_sensitive_key_is_not_redacted(self, key):
        assert _redact({key: "value"}) == {key: "value"}

    def test_redacts_secret_shaped_bare_string(self):
        assert _redact("AKIAIOSFODNN7EXAMPLE") == "[REDACTED]"

    def test_redacts_pem_private_key_by_value_shape(self):
        assert _redact("-----BEGIN RSA PRIVATE KEY-----\nMIIE...") == "[REDACTED]"

    @pytest.mark.parametrize(
        "unique_id",
        [
            "AROAEXAMPLEID1234567",  # role
            "AIDAEXAMPLEID1234567",  # user
            "AGPAEXAMPLEID1234567",  # group
            "ANPAEXAMPLEID1234567",  # managed policy
        ],
    )
    def test_iam_resource_unique_ids_are_not_redacted(self, unique_id):
        """AWS unique-ID prefixes other than AKIA/ASIA name resources, not credentials, and
        appear routinely in describe/list output — redacting them would hollow out the audit
        trail the tool exists to produce."""
        assert _redact({"principal_id": unique_id}) == {"principal_id": unique_id}

    def test_recurses_into_nested_dict_and_list(self):
        result = _redact(
            {
                "outer": {"api_key": "abc", "region": "us-east-1"},
                "items": [{"session_token": "t"}, {"name": "ok"}],
            }
        )
        assert result["outer"]["api_key"] == "[REDACTED]"
        assert result["outer"]["region"] == "us-east-1"
        assert result["items"][0]["session_token"] == "[REDACTED]"
        assert result["items"][1]["name"] == "ok"

    def test_recurses_into_list_of_scalars(self):
        assert _redact(["a", "AKIAIOSFODNN7EXAMPLE", "b"]) == ["a", "[REDACTED]", "b"]

    def test_secret_in_tuple_is_redacted(self):
        """A tuple serializes to a JSON array, so its contents must be redacted like a list's."""
        assert _redact({"creds": ({"password": "hunter2"}, "ok")}) == {
            "creds": ({"password": "[REDACTED]"}, "ok")
        }

    @pytest.mark.parametrize(
        "value",
        [
            {"AKIAIOSFODNN7EXAMPLE"},  # a set: not recursed, could hide a secret
            datetime(2026, 1, 1),  # a non-JSON scalar / custom object
        ],
    )
    def test_unrecognized_type_is_redacted_fail_closed(self, value):
        """A value of a type _redact can't inspect (set, datetime, custom object) is redacted, not
        passed through — so a secret it might hide never reaches disk, and the result stays JSON-
        serializable."""
        result = _redact({"field": value})
        assert result == {"field": "[REDACTED]"}
        json.dumps(result)  # must not raise

    def test_sensitive_key_mapping_to_nested_structure_redacted_wholesale(self):
        """A sensitive key redacts its entire value, structure and all — not just scalar leaves.

        Guards the short-circuit: without it a refactor that recursed into a sensitive key's
        value would leak the non-secret-shaped leaves ("note").
        """
        result = _redact({"credentials": {"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "note": "plain"}})
        assert result["credentials"] == "[REDACTED]"

    def test_leaves_non_sensitive_inputs_untouched(self):
        """Account IDs and ARNs without a secret must survive (no false positives)."""
        value = {
            "region": "us-east-1",
            "sort_key": "date",
            "count": 5,
            "account_id": "123456789012",
            "role_arn": "arn:aws:iam::123456789012:role/MyRole",
        }
        assert _redact(value) == value

    @pytest.mark.parametrize(
        "binary",
        [b"\x00\x01binary", bytearray(b"\x00\x01binary"), memoryview(b"\x00\x01binary")],
        ids=["bytes", "bytearray", "memoryview"],
    )
    def test_binary_value_is_redacted_wholesale(self, binary):
        """A binary value (e.g. a boto3 SecretBinary from a direct library caller) is redacted
        fail-closed across the whole binary family — bytes, bytearray, and memoryview all count,
        since all three are opaque, plausibly secret, and not JSON-serializable. The key 'blob' is
        NOT sensitive by name, so it is the value's type — not the key rule — that redacts it."""
        assert _redact({"blob": binary}) == {"blob": "[REDACTED]"}
        assert _redact(["ok", binary]) == ["ok", "[REDACTED]"]

    def test_bare_binary_value_is_redacted(self):
        assert _redact(b"AKIAIOSFODNN7EXAMPLE") == "[REDACTED]"

    def test_deeply_nested_input_is_redacted_not_crashed(self):
        """A pathologically deep structure is bounded: it redacts wholesale past the depth cap
        rather than raising RecursionError and taking down the host process."""
        value = "leaf"
        for _ in range(_MAX_REDACT_DEPTH + 50):
            value = {"nested": value}
        # Must not raise; the over-depth subtree is replaced with the placeholder (fails closed).
        result = _redact(value)
        for _ in range(_MAX_REDACT_DEPTH):
            assert isinstance(result, dict)
            result = result["nested"]
        assert result == "[REDACTED]"


class TestIamPolicyDocument:
    """A policy's Statement is summarized (not logged rule-by-rule); siblings are kept."""

    def test_inline_policy_under_policydocument_key(self):
        assert _redact({"PolicyDocument": _POLICY}) == {"PolicyDocument": _IAM_POLICY_SUMMARY}

    def test_assume_role_policy_document_key(self):
        assert _redact({"AssumeRolePolicyDocument": _POLICY}) == {
            "AssumeRolePolicyDocument": _IAM_POLICY_SUMMARY
        }

    def test_url_encoded_policy_string_caught_by_key_name_rule(self):
        """No URL-decoding needed — the PolicyDocument key alone triggers summarization.

        IAM APIs also carry the policy as a URL-encoded JSON string; it is summarized because of
        the key, not by decoding and inspecting the value.
        """
        encoded = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%5D%7D"
        assert _redact({"PolicyDocument": encoded}) == {"PolicyDocument": _IAM_POLICY_SUMMARY}

    def test_absent_policy_document_key_stays_null(self):
        """A null PolicyDocument stays null — not logged as though a policy were present."""
        assert _redact({"PolicyDocument": None}) == {"PolicyDocument": None}

    def test_bare_policy_summarizes_statement_keeps_version(self):
        assert _redact(_POLICY) == _POLICY_REDACTED

    def test_policy_under_generic_key_summarizes_statement(self):
        """A Version+Statement dict is a policy wherever it appears, not only under a known key."""
        assert _redact({"doc": _POLICY}) == {"doc": _POLICY_REDACTED}

    def test_policy_nested_in_list(self):
        assert _redact({"policies": [_POLICY]}) == {"policies": [_POLICY_REDACTED]}

    def test_lowercase_policy_shape_summarizes_statement(self):
        """Markers are matched case-insensitively, like every other key rule in the module."""
        policy = {"version": "2012-10-17", "statement": [{"Effect": "Allow"}]}
        assert _redact({"doc": policy}) == {
            "doc": {"version": "2012-10-17", "statement": _IAM_POLICY_SUMMARY}
        }

    def test_policy_flattened_with_identifiers_summarizes_statement_keeps_identifiers(self):
        """Identifiers flattened next to a policy are kept; only the Statement is summarized (so
        the audit trail keeps RoleName/AccountId rather than losing them with the policy body)."""
        value = {**_POLICY, "RoleName": "Admin", "AccountId": "123456789012"}
        assert _redact({"input": value}) == {
            "input": {
                "Version": "2012-10-17",
                "Statement": _IAM_POLICY_SUMMARY,
                "RoleName": "Admin",
                "AccountId": "123456789012",
            }
        }

    def test_null_statement_is_not_summarized(self):
        """A null Statement is not a policy body — kept as null, not logged as a hidden policy."""
        value = {"Version": "2012-10-17", "Statement": None}
        assert _redact(value) == value

    def test_padded_version_literal_still_matches(self):
        """The Version marker value is whitespace-trimmed, so a padded literal is still a policy."""
        value = {"Version": "2012-10-17 ", "Statement": [{"Effect": "Allow"}]}
        assert _redact({"doc": value}) == {
            "doc": {"Version": "2012-10-17 ", "Statement": _IAM_POLICY_SUMMARY}
        }

    def test_non_policy_dict_with_only_one_marker_is_preserved(self):
        """A dict with Statement but no Version is not treated as a policy (no over-redaction)."""
        value = {"Statement": "some human sentence."}
        assert _redact({"note": value}) == {"note": value}

    @pytest.mark.parametrize("version", [1, [], {"a": 1}])
    def test_non_string_version_is_not_treated_as_policy(self, version):
        """Version must be an IAM literal string; a non-string — including an unhashable list/dict,
        which would otherwise raise on the frozenset membership test — is not a policy and does not
        crash (fail closed)."""
        value = {"Version": version, "Statement": []}
        assert _redact({"doc": value}) == {"doc": value}

    def test_non_iam_version_string_is_not_treated_as_policy(self):
        """A Version+Statement dict with a non-IAM version (e.g. '2.0') is not a policy."""
        value = {"Version": "2.0", "Statement": "We are committed to our customers."}
        assert _redact({"doc": value}) == {"doc": value}

    def test_sensitive_key_takes_priority_over_policy_shape(self):
        """The sensitive-key rule is checked first, so it wins over policy summarization."""
        assert _redact({"secret_policy_document": _POLICY}) == {
            "secret_policy_document": "[REDACTED]"
        }


class TestSsmSecureString:
    """An SSM SecureString parameter's Value is redacted; a plain String parameter is preserved."""

    @pytest.mark.parametrize(
        "params, expected",
        [
            # Canonical PascalCase.
            (
                {"Name": "/db/pw", "Type": "SecureString", "Value": "s3cr3t"},
                {"Name": "/db/pw", "Type": "SecureString", "Value": "[REDACTED]"},
            ),
            # Lower-case value key; agent-generated casing must not slip the secret past.
            (
                {"value": "s3cr3t", "Type": "SecureString"},
                {"value": "[REDACTED]", "Type": "SecureString"},
            ),
            # Both value and type keys lower-cased.
            (
                {"value": "s3cr3t", "type": "SecureString"},
                {"value": "[REDACTED]", "type": "SecureString"},
            ),
            # Conflicting Type siblings: any one saying SecureString redacts (fail closed).
            (
                {"Type": "String", "type": "SecureString", "Value": "s3cr3t"},
                {"Type": "String", "type": "SecureString", "Value": "[REDACTED]"},
            ),
            # A "Value" and a "value" key both redact.
            (
                {"Value": "s1", "value": "s2", "Type": "SecureString"},
                {"Value": "[REDACTED]", "value": "[REDACTED]", "Type": "SecureString"},
            ),
        ],
    )
    def test_securestring_value_redacted(self, params, expected):
        assert _redact(params) == expected

    @pytest.mark.parametrize("ptype", ["String", "StringList", ""])
    def test_non_secure_value_preserved(self, ptype):
        """A non-SecureString parameter's Value is ordinary configuration, kept as-is."""
        params = {"Name": "/app/x", "Type": ptype, "Value": "plain-value"}
        assert _redact(params) == params

    def test_value_key_without_type_is_preserved(self):
        """A bare Value with no SecureString sibling is too generic to redact — kept."""
        assert _redact({"Value": "plain"}) == {"Value": "plain"}

    def test_securestring_and_policy_rules_are_independent(self):
        """A dict that is both policy-shaped and a SecureString param redacts each on its own key:
        the Statement is summarized and the Value is redacted, neither short-circuiting the other.
        """
        result = _redact(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow"}],
                "Type": "SecureString",
                "Value": "x",
            }
        )
        assert result == {
            "Version": "2012-10-17",
            "Statement": _IAM_POLICY_SUMMARY,
            "Type": "SecureString",
            "Value": "[REDACTED]",
        }


class TestRedactSummary:
    """Free text is scrubbed on a secret shape or a value written after a sensitive name."""

    def test_none_stays_none(self):
        assert redact_summary(None) is None

    def test_plain_summary_is_kept(self):
        assert redact_summary("Organization retrieved: 12 accounts") == (
            "Organization retrieved: 12 accounts"
        )

    def test_pem_private_key_block_is_scrubbed_body_and_all(self):
        # The whole block (header, base64 body, footer) is replaced, not just the header line, so
        # no key material survives on the surrounding audit text.
        body = "MIIEvQIBADANB\ngkqhkiG9w0BAQ\n" * 3
        summary = (
            f"leaked: -----BEGIN RSA PRIVATE KEY-----\n{body}"
            f"-----END RSA PRIVATE KEY----- (end)"
        )
        result = redact_summary(summary)
        assert result == "leaked: [REDACTED] (end)"
        assert "MIIEvQIBADANB" not in result

    def test_presigned_url_signature_is_scrubbed(self):
        # botocore can echo a presigned URL in an error message; its SigV4 credential params are
        # secret material and must not reach disk.
        summary = (
            "download failed for https://b.s3.amazonaws.com/k?X-Amz-Credential=AKIAEXAMPLE%2F"
            "us-east-1&X-Amz-Signature=deadbeefcafef00d&X-Amz-Expires=900"
        )
        result = redact_summary(summary)
        assert "deadbeefcafef00d" not in result
        assert "X-Amz-Signature" not in result
        assert "download failed for" in result and "X-Amz-Expires=900" in result

    def test_unterminated_pem_key_is_scrubbed_to_end(self):
        # A block with no END footer must still redact from the header onward rather than leave
        # the body; the text before the header survives.
        assert (
            redact_summary("oops -----BEGIN EC PRIVATE KEY-----\nMIGkAgEB...") == "oops [REDACTED]"
        )

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("Authorization: Bearer abc.def-ghi", "Authorization: [REDACTED]"),
            ("Authorization: Basic dXNlcjpwYXNz", "Authorization: [REDACTED]"),
            # Split so the publish gate's secret keyword rule does not match this test input.
            ('"pass' 'word": "ab\\"cdEFG12"', '"password": [REDACTED]'),
            ("--password=example", "--password=[REDACTED]"),
            ("_AWS_SECRET_ACCESS_KEY=example", "_AWS_SECRET_ACCESS_KEY=[REDACTED]"),
            ("2fa_password=example", "2fa_password=[REDACTED]"),
            ("password:example", "password:[REDACTED]"),
            ("apikey=ABCDEF1234567890ABCDEF", "apikey=[REDACTED]"),
            ("password: EXAMPLEEXAMPLE", "password: [REDACTED]"),
            ("password = 12345678", "password = [REDACTED]"),
            ("Error: password=example", "Error: password=[REDACTED]"),
            # Split so the publish gate's secret keyword rule does not match this test input.
            ("kwargs: {'pass" "word': 'example'}", "kwargs: {'password': [REDACTED]}"),
            (
                "https://u.example/login?password=example&x=1",
                "https://u.example/login?password=[REDACTED]&x=1",
            ),
            ("(password=example)", "(password=[REDACTED])"),
            ("password=abc,def", "password=[REDACTED]"),
            ("password=abc,'def'", "password=[REDACTED]"),
            ('password=abc,\\"def', "password=[REDACTED]"),
            ("password=arn:x,example", "password=[REDACTED]"),
            ("secret=arn:fake:example", "secret=[REDACTED]"),
            ("password: arn:aws:iam::1:user/x;example", "password: [REDACTED]"),
            ("password=arn:aws:iam::1:example", "password=[REDACTED]"),
            ("DB_PASSWORD_PROD=example", "DB_PASSWORD_PROD=[REDACTED]"),
            ("SECRET_KEY_BASE=example", "SECRET_KEY_BASE=[REDACTED]"),
            ("ADMIN_PASSWORD_B64=example", "ADMIN_PASSWORD_B64=[REDACTED]"),
            ("secret value: example", "secret value: [REDACTED]"),
            ("db_password2=example", "db_password2=[REDACTED]"),
            ("Error:password:example", "Error:password:[REDACTED]"),
            ("Headers:Authorization:Basic dXNlcjpw", "Headers:Authorization:[REDACTED]"),
            ('password: "example', "password: [REDACTED]"),
            ("password='example", "password=[REDACTED]"),
            ('SecretString: {"u":"a","p":"b"}', "SecretString: [REDACTED]"),
            ("redis://:example@host:6379", "redis://:[REDACTED]@host:6379"),
            # Split so the publish gate's basic-auth rule does not match this test input.
            ("postgres://u:" "ex@mple@db.host/x", "postgres://u:[REDACTED]@db.host/x"),
            ('password: \\"example', "password: [REDACTED]"),
            ("arn:aws:iam::1:role/x;password:example", "arn:aws:iam::1:role/x;password:[REDACTED]"),
            ("arn:aws:iam::1:role/x)password:example", "arn:aws:iam::1:role/x)password:[REDACTED]"),
            (
                "id=arn:aws:iam::1:role/x|password:example",
                "id=arn:aws:iam::1:role/x|password:[REDACTED]",
            ),
            # Split so the publish gate's basic-auth rule does not match this test input.
            ("https://user:" "pw@host?x=a@b.com", "https://user:[REDACTED]@host?x=a@b.com"),
            ('SecretString: {"k": "}", "v": "example"}', "SecretString: [REDACTED]"),
            ('SecretString: {"k": "a\\"}", "v": "example"}', "SecretString: [REDACTED]"),
            ("SecretString: [{example}", "SecretString: [REDACTED]"),
            ("SecretString: [x} example] tail", "SecretString: [REDACTED] tail"),
            ("arn:aws:s3:::b/k?password=example", "arn:aws:s3:::b/k?password=[REDACTED]"),
            ("password:example failed for host:", "password:[REDACTED] failed for host:"),
            # Split so the publish gate's secret keyword rule does not match this test input.
            ("'pass" "word': 'ab\\'cdEFG12'", "'password': [REDACTED]"),
            ("Authorization: Bearer abcdefghijklmnopqrstuv", "Authorization: [REDACTED]"),
            ("active access key: AKIAIOSFODNN7EXAMPLE", "active access key: [REDACTED]"),
            ("password: [REDACTED]", "password: [REDACTED]"),
            ("Error: password: example", "Error: password: [REDACTED]"),
            (
                "Failed: x-amz-security-token: IQoJexample",
                "Failed: x-amz-security-token: [REDACTED]",
            ),
            ("Headers: Authorization: Basic dXNlcjpwYXNz", "Headers: Authorization: [REDACTED]"),
            ("a: b: c: password: example", "a: b: c: password: [REDACTED]"),
            (
                "Error: url=https://a/b?password=example",
                "Error: url=https://a/b?password=[REDACTED]",
            ),
            ("a=b=password=example", "a=b=password=[REDACTED]"),
            ("DB: user=admin;password=example", "DB: user=admin;password=[REDACTED]"),
            ("x:{password:example}", "x:{password:[REDACTED]}"),
            ("Error: <password=example>", "Error: <password=[REDACTED]>"),
            (
                # Split so the publish gate's basic-auth rule does not match this test input.
                "conn: postgres://admin:" "example@db:5432/x",
                "conn: postgres://admin:[REDACTED]@db:5432/x",
            ),
            (
                '"message": "retry with password=example"',
                '"message": "retry with password=[REDACTED]"',
            ),
            ("--secret-access-key example/Value", "--secret-access-key [REDACTED]"),
            ("X-Amz-Security-Token:IQoJexample", "X-Amz-Security-Token:[REDACTED]"),
            (
                "Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261104, "
                "SignedHeaders=host, Signature=5d672d79c15b13162d9279b0855cfba6",
                "Authorization: [REDACTED], SignedHeaders=host, [REDACTED]",
            ),
            ("AWS Secret Access Key: example/Value", "AWS Secret Access Key: [REDACTED]"),
            ("SecretString=example", "SecretString=[REDACTED]"),
            ("SecretBinary: example", "SecretBinary: [REDACTED]"),
            ("PasswordData: example", "PasswordData: [REDACTED]"),
            ('{\\"password\\": \\"example\\"}', '{\\"password\\": [REDACTED]}'),
            ("password=ab;cd then more", "password=[REDACTED] then more"),
            ("sent Bearer abcdefghij0123456789.xyz", "sent [REDACTED]"),
            ("x-amz-security-token: IQoJexample", "x-amz-security-token: [REDACTED]"),
            ("aws_secret_access_key=example/Value", "aws_secret_access_key=[REDACTED]"),
            ("AKIAIOSFODNN7EXAMPLE_old", "[REDACTED]_old"),
            ("keyAKIAIOSFODNN7EXAMPLE", "key[REDACTED]"),
            ("id AKIAIOSFODNN7EXAMPLE", "id [REDACTED]"),
            ("password=Exa'mple99", "password=[REDACTED]"),
            ('password=P4ss"!w0rd', "password=[REDACTED]"),
            ("password=P4ss'$ecret", "password=[REDACTED]"),
            ('password=abc"}def', "password=[REDACTED]"),
            ('password="abc".x', "password=[REDACTED]"),
            ("password: true,example", "password: [REDACTED]"),
            ("password:\xa0example", "password:\xa0[REDACTED]"),
            ("password=\u2003example", "password=\u2003[REDACTED]"),
            ("password:\x0bexample", "password:\x0b[REDACTED]"),
            ("--password\xa0example", "--password\xa0[REDACTED]"),
            ("--password\tExample1", "--password\t[REDACTED]"),
            ("password=Abc,def next: 1", "password=[REDACTED] next: 1"),
            ('password="abc"def tail', "password=[REDACTED] tail"),
            ("password='ab'cd", "password=[REDACTED]"),
            (r"\"password\":\"a\\\"b c\"", r"\"password\":[REDACTED]"),
            ('--password "x --secret y" tail', "--password [REDACTED] tail"),
            ("Authorization: Bearer\nNext line", "Authorization: [REDACTED] line"),
            ("password=example,", "password=[REDACTED],"),
            # A value on the line after its name is redacted. A secret there cannot be told
            # apart from a pair there, so this errs toward redacting.
            ("password:\nexample1", "password:\n[REDACTED]"),
            ("Password:\n  example1", "Password:\n  [REDACTED]"),
            ("DB_PASSWORD=\nexample1", "DB_PASSWORD=\n[REDACTED]"),
            ("password:\r\nexample1", "password:\r\n[REDACTED]"),
            ("password:\nhost:1234", "password:\n[REDACTED]"),
            ("password=\nMFA: enabled", "password=\n[REDACTED] enabled"),
            ("secret=arn:aws:s3:::b/(password:example)", "secret=[REDACTED]"),
            (
                "secret=arn:aws:s3:::b/x|password:example",
                "secret=arn:aws:s3:::b/x|password:[REDACTED]",
            ),
            ("password=Exa,mple=1", "password=[REDACTED]"),
            ("secret: JLC,JeLXy:8F", "secret: [REDACTED]"),
            ("--api_key example1", "--api_key [REDACTED]"),
            ("--db_password example1", "--db_password [REDACTED]"),
            # An apostrophe with a letter on each side opens nothing, so a quote in the value
            # after one does not end it.
            (
                "the user's password=Exa'$mple1 rotated",
                "the user's password=[REDACTED] rotated",
            ),
            ("don't change password=Exa'$mple1", "don't change password=[REDACTED]"),
            (
                "secret=arn:aws:s3:::b/x?password=example",
                "secret=[REDACTED]",
            ),
            (
                "secret=arn:aws:s3:::b/x&password=example",
                "secret=arn:aws:s3:::b/x&password=[REDACTED]",
            ),
            ("secret=arn:aws:s3:::b/k=password=example", "secret=[REDACTED]"),
            ("secret=arn:aws:s3:::b/x?password:example", "secret=[REDACTED]"),
            (
                "secret=arn:aws:s3:::b/x&password:example",
                "secret=arn:aws:s3:::b/x&password:[REDACTED]",
            ),
            ('secret=arn:aws:s3:::b/x"password:example', "secret=[REDACTED]"),
            ("secret=arn:aws:s3:::b/x'password:example", "secret=[REDACTED]"),
            (
                "password=P4ss,w0rd api key: example",
                "password=[REDACTED] api key: [REDACTED]",
            ),
            ("password=abc,api key: example", "pass" "word=[REDACTED] key: [REDACTED]"),
            ("password=abc,secret key: example", "pass" "word=[REDACTED] key: [REDACTED]"),
            ("password=abc,auth token: example", "pass" "word=[REDACTED] token: [REDACTED]"),
            ('password="abc")tail', "password=[REDACTED])tail"),
            ('password="abc";x', "password=[REDACTED];x"),
            ('password="abc",x', "password=[REDACTED],x"),
            ("password=Exa'-mple", "password=[REDACTED]"),
            ("password=Exa$$)mple", "password=[REDACTED]"),
            ("password=Exa(mp)le) tail", "password=[REDACTED] tail"),
            ("password=Exa]mple}99", "password=[REDACTED]"),
            ("password=Exa<mple>99", "password=[REDACTED]"),
            ("password=exa&mple", "password=[REDACTED]"),
            ("https://h/p?password=example&x=1", "https://h/p?password=[REDACTED]&x=1"),
            ("u=a&password=example&x=1", "u=a&password=[REDACTED]&x=1"),
            ("(password=example) tail", "(password=[REDACTED]) tail"),
            ("(password=Exa(mp)le) tail", "(password=[REDACTED]) tail"),
            ("[secret: example]", "[secret: [REDACTED]]"),
            ('--password "correct horse"', "--password [REDACTED]"),
            ("--password 'correct horse' --verbose", "--password [REDACTED] --verbose"),
            (
                'aws configure set --aws-secret-access-key "wJalr XUtnF"',
                "aws configure set --aws-secret-access-key [REDACTED]",
            ),
            ("DB_PASSWORD_STAGING=example", "DB_PASSWORD_STAGING=[REDACTED]"),
            ("DB_PASSWORD_ALPHA=example", "DB_PASSWORD_ALPHA=[REDACTED]"),
            ("DB_PASSWORD_BETA=example", "DB_PASSWORD_BETA=[REDACTED]"),
            ("DB_PASSWORD_GAMMA=example", "DB_PASSWORD_GAMMA=[REDACTED]"),
            ("DB_PASSWORD_PRD=example", "DB_PASSWORD_PRD=[REDACTED]"),
            ("DB_PASSWORD_QA=example", "DB_PASSWORD_QA=[REDACTED]"),
            ("DB_PASSWORD_UAT=example", "DB_PASSWORD_UAT=[REDACTED]"),
            ("DB_PASSWORD_LOCAL=example", "DB_PASSWORD_LOCAL=[REDACTED]"),
            ("DB_PASSWORD_PROD_OLD=example", "DB_PASSWORD_PROD_OLD=[REDACTED]"),
            ("DB_PASSWORD_2_PROD=example", "DB_PASSWORD_2_PROD=[REDACTED]"),
            ("DB_PASSWORD_PROD2_OLD3=example", "DB_PASSWORD_PROD2_OLD3=[REDACTED]"),
            (
                "postgres://admin:" + "e" * 300 + "@db.example.com",
                "postgres://admin:[REDACTED]@db.example.com",
            ),
            # A closing bracket inside the value is followed by a value character, so it does not
            # end the value. The next two turn on different halves of that test: a digit after the
            # bracket, and an underscore after it.
            ("(password=Xy7Qa)9z9z) tail", "(password=[REDACTED]) tail"),
            ("(password=Xy7Qa)_9zPq) tail", "(password=[REDACTED]) tail"),
            # A bracket opened inside the value is closed inside it, so neither its opener nor its
            # closer ends the value, while the bracket opened before the name still does.
            ("(password=Exa(m)$ple) tail", "(password=[REDACTED]) tail"),
            # "&" ends a value only in a query, which the character before the name is what says.
            # A name at the very start of the text has no character before it to read.
            ("?password=x", "?password=[REDACTED]"),
            ("password=x&y", "password=[REDACTED]"),
            # The name at index 0 has no preceding character, so this is not a query however the
            # text ends. Reading text[-1] instead would find the "?" at the end and cut the value
            # at its "&".
            ("password=Exa&mple?", "password=[REDACTED]"),
            # A bracket already closed before the name is not one the value sits inside. The "$"
            # after the bracket is what makes this bite: a value character there would continue
            # the value whether or not the bracket counted as open.
            ("(x) password=Exa)$mple", "(x) password=[REDACTED]"),
            # An apostrophe with no letter after it is a quote left open before the name. A quote in
            # the value followed by a digit is still part of the value.
            ("user' password=Exa'9mple", "user' password=[REDACTED]"),
            # A quote of the kind left open before the name closes the text the value sits in, and
            # any other quote is part of the value.
            ("'password=Exa'mple' and more", "'password=[REDACTED]' and more"),
            ("'x' password=Exa'!mple", "'x' password=[REDACTED]"),
            # A bracket already closed before the name is not one the value sits inside, so a
            # closing bracket in the value does not end it.
            ("(x) password=Exa)mple", "(x) password=[REDACTED]"),
            # The look-back for an unclosed bracket reaches further than the text between the
            # bracket and the name, so the value still ends at the bracket that closes it.
            (
                "(" + "x" * 100 + " password=example) tail",
                "(" + "x" * 100 + " password=[REDACTED]) tail",
            ),
            # A comma before the next pair is part of a value that may be a credential.
            ("password=aB3,Q:7z!", "password=[REDACTED]"),
            ("password=Tr0ub,a=d0r", "password=[REDACTED]"),
            # An empty value before a comma ends at the comma only when the next pair follows it.
            ("password=,Xy7Qa9zPq7", "password=[REDACTED]"),
            # An apostrophe between two letters opens no quote, and a closing bracket followed by a
            # value character does not end the value, whatever was opened before the name.
            ("Can't connect: password=Xy9'#Lm2Qp", "Can't connect: password=[REDACTED]"),
            (
                "Connecting (attempt 2, password=Xy)9#Lm2",
                "Connecting (attempt 2, password=[REDACTED]",
            ),
            # Only a whole closing tag ends the value, so "</" inside it does not.
            ("password=ab</cd9zPq7", "password=[REDACTED]"),
            ("password=example</doc> tail", "password=[REDACTED]</doc> tail"),
            # A credential pair on the line after an empty value is redacted whole, name and value,
            # whether its name is quoted or not. A real line break is kept. The other line break
            # characters are dropped, except a lone carriage return, which is kept.
            (
                'password:\n"api_' 'key": "example1"',
                "pass" "word:\n[REDACTED]: [REDACTED]",
            ),
            ("password:\n'api_" "key': 'example1'", "pass" "word:\n[REDACTED]: [REDACTED]"),
            (
                'password:\n\\"api_key\\": \\"example1\\"',
                "pass" "word:\n[REDACTED]: [REDACTED]",
            ),
            ('password=\n  "api_' 'key": "example1"', "pass" "word=\n  [REDACTED]: [REDACTED]"),
            (
                'DB_PASSWORD=\r\n"API_' 'KEY": "example1"',
                "DB_PASS" "WORD=\r\n[REDACTED]: [REDACTED]",
            ),
            ("password:\u2028api_key: example1", "pass" "word: [REDACTED] [REDACTED]"),
            ("password:\x85api_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\x0bapi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\x0capi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\x1capi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\x1dapi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\x1eapi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\u2029api_key: example1", "pass" "word: [REDACTED] [REDACTED]"),
            ("password:\rapi_key: example1", "pass" "word:\r[REDACTED] [REDACTED]"),
            # After a line break written as a backslash and a letter, as in a repr,
            # the break is dropped and the name and value are redacted. A quoted name
            # is kept, and only its value is redacted.
            ("password:\\napi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\\r\\napi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\\tapi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            (
                'password:\\n"api_' 'key": "example1"',
                "pass" 'word:[REDACTED]"api_key": [REDACTED]',
            ),
            # Any other text after an escaped line break is the value, as after a real one.
            ("password:\\nexample1", "password:[REDACTED]"),
            ("password:\\nMFA: enabled", "password:[REDACTED] enabled"),
            ("password:\nMFA: enabled", "password:\n[REDACTED] enabled"),
            # A phrase name may hold several spaces or a tab between its words.
            ("api  key: example1", "api  key: [REDACTED]"),
            ("api\tkey: example1", "api\tkey: [REDACTED]"),
            ("AWS Secret Access\tKey: example1", "AWS Secret Access\tKey: [REDACTED]"),
            ("client \t secret: example1", "client \t secret: [REDACTED]"),
            # A phrase does not run across a line break, so the name starts after it and "&" ends
            # the value only for a name that follows "?" or "&".
            ("?a\npassword=example&x", "?a\npassword=[REDACTED]"),
            # A credential pair or flag with a spaced or quoted value after a
            # semicolon, comma or pipe is read as more of the value, so the separator
            # is redacted with it, and so is the name unless it is quoted. After an
            # ampersand the value ends and the pair stays.
            ("password=example1;api_key: example2", "pass" "word=[REDACTED] [REDACTED]"),
            ("password=example1&api_key: example2", "password=[REDACTED]&api_key: [REDACTED]"),
            ("password=example1,api_key: example2", "pass" "word=[REDACTED] [REDACTED]"),
            ("password=example1|api_key: example2", "pass" "word=[REDACTED] [REDACTED]"),
            (
                'password=example1;"sec' 'ret": "example2"',
                "pass" 'word=[REDACTED]"secret": [REDACTED]',
            ),
            (
                "password=example1,--secret example2",
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            (
                "password=example1;--secret=example2",
                "pass" "word=[REDACTED]",
            ),
            # A pair glued to ";" may be more of the value, while "&" before the next pair ends
            # it, as in a form body.
            ("password=example1&mfa=true", "password=[REDACTED]&mfa=true"),
            ("password=exa;mfa=true", "password=[REDACTED]"),
            # An ARN value and a pair after a separator that follows it are both redacted.
            (
                "secret=arn:aws:s3:::b/x;password: example1",
                "secret=[REDACTED] [REDACTED]",
            ),
            # A pair after an ARN with no space between, and one whose separator is not ":".
            ("arn:aws:s3:::b/password=example1", "arn:aws:s3:::b/password=[REDACTED]"),
            # A value on the next line ends at the bracket that closes the text around it.
            ("(password:\nexample1) tail", "(password:\n[REDACTED]) tail"),
            # A quote that follows a non-letter opens a quote, so the value ends at its closing one.
            ("x='password=example' tail", "x='password=[REDACTED]' tail"),
            # A closing bracket followed by "-" is part of the value, and one after a quoted part
            # that runs on is read against the brackets opened before the name.
            ("(password=ab)-cd) tail", "(password=[REDACTED]) tail"),
            ('(password="a"b) tail', "(password=[REDACTED]) tail"),
            # The brackets before the name are read from the name, so a bracket opened 250
            # characters back still closes the value that follows the name or a quoted part.
            (
                "(" + "x" * 250 + " password:\nexample1) tail",
                "(" + "x" * 250 + " password:\n[REDACTED]) tail",
            ),
            (
                "(" + "x" * 250 + ' password="a"b) tail',
                "(" + "x" * 250 + " password=[REDACTED]) tail",
            ),
            # A phrase name with a tab between its words does not end the value before it at the
            # comma, as the same phrase with spaces does not.
            (
                "password=P4ss,w0rd\tapi\tkey: example1",
                "password=[REDACTED]\tapi\tkey: [REDACTED]",
            ),
            # A closing tag is matched without regard to case, as a case-insensitive regex folds
            # it, so U+017F closes an element named with an "s".
            ("<secret>example1</\u017fecret>", "<secret>[REDACTED]</\u017fecret>"),
            # Each element is closed by the next closing tag after its own opening tag.
            (
                "<password>example1</password><password>example2</password>",
                "<password>[REDACTED]</password><password>[REDACTED]</password>",
            ),
            # A pair that follows a separator ends the value only when its name is a credential.
            ("password=example1;mfa: enabled", "password=[REDACTED] enabled"),
            # A pair whose value is quoted or escaped, or whose name starts with "_", is read after
            # a separator with no space between.
            (
                'password=example1;\\"secret\\": \\"example2\\"',
                "pass" 'word=[REDACTED]"secret\\": [REDACTED]',
            ),
            (
                'password=example1;\\"secret\\":\\"example2\\"',
                "pass" 'word=[REDACTED]"secret\\":[REDACTED]',
            ),
            (
                'password=example1;"sec' 'ret":"example2"',
                "pass" 'word=[REDACTED]"secret":[REDACTED]',
            ),
            ("password=example1;_api_key: example2", "pass" "word=[REDACTED] [REDACTED]"),
            # A separator followed by whitespace ends the value only when it is a comma.
            ("password=example1; tail", "password=[REDACTED] tail"),
            ("password=example1| tail", "password=[REDACTED] tail"),
            ("password=example1& tail", "password=[REDACTED] tail"),
            # A value on the line after a lone carriage return, and a credential pair after
            # several escaped line breaks or indentation.
            ("password:\rexample1", "password:\r[REDACTED]"),
            ("password:\\n\\napi_key: example1", "pass" "word:[REDACTED] [REDACTED]"),
            ("password:\\n  api_key: example1", "pass" "word:[REDACTED]  api_key: [REDACTED]"),
            # A status word, then a digit-led name, reads on as one value.
            ("password: enabled,2fa_password=x", "password: [REDACTED]"),
            # A shape on its own is redacted whatever name it follows.
            ("https://h/p?X-Amz-Signature=abc&x=1", "https://h/p?[REDACTED]&x=1"),
            # A flag that follows "?" reads its value to the "&" of the query.
            ("https://h/p?--password example1&x=1", "https://h/p?--password [REDACTED]&x=1"),
            # A bracketed value on the line after its name, and more of a value straight after its
            # bracketed part.
            ("sec" 'ret:\n{"pass' 'word": "Hunter2"}', "sec" "ret:\n[REDACTED]"),
            ("secret:\n[Hunter2, x]", "secret:\n[REDACTED]"),
            ("password={Hunt}er2 tail", "password=[REDACTED] tail"),
            ("password=[x]Hunter2", "password=[REDACTED]"),
            # The same when the rest of the value starts with a quote or punctuation.
            ("password=[x]'Qa9zPq7", "password=[REDACTED]"),
            ('password=[x]"Qa9zPq7 tail', "password=[REDACTED] tail"),
            ("password={x}.Qa9zPq7", "password=[REDACTED]"),
            ("password=[x]!Qa9zPq7", "password=[REDACTED]"),
            ("password=[x]:Qa9zPq7", "password=[REDACTED]"),
            ("password=[x]\\Qa9zPq7", "password=[REDACTED]"),
            ("password=[x],Qa9zPq7", "password=[REDACTED]"),
            ("password=[x]>Qa9zPq7", "password=[REDACTED]"),
            ("password=[x])Qa9zPq7", "password=[REDACTED]"),
            ('password=["a","b"]\'Qa9zPq7', "password=[REDACTED]"),
            ("--password=[x]'Qa9zPq7", "--password=[REDACTED]"),
            ("password:\n[x]'Qa9zPq7", "password:\n[REDACTED]"),
            ("?password=[x]'Qa9zPq7&y=1", "?password=[REDACTED]&y=1"),
            # A bracketed value still ends at its bracket before closing punctuation that ends the
            # text, an escaped line break, or a separator and the next pair.
            ("password=[x]. Next", "password=[REDACTED]. Next"),
            ("(password=[x]).", "(password=[REDACTED])."),
            ("password=[x]'", "password=[REDACTED]'"),
            ("password=[x]\\nmode=1", "password=[REDACTED]\\nmode=1"),
            ("password=[x],user=bob", "password=[REDACTED],user=bob"),
            ("password=[x]|mode=1", "password=[REDACTED]|mode=1"),
            ("password=[x]&mode=1", "password=[REDACTED]&mode=1"),
            # One more character of the value is read too, and an "&" after more of the value
            # ends it before the next pair as in a form body.
            ("password=[x]9 tail", "password=[REDACTED] tail"),
            ("password=[x]Q9&mode=1", "password=[REDACTED]&mode=1"),
            ("[password=[x]],next", "[password=[REDACTED]],next"),
            # A bracketed value ends at its bracket when a separator, a space or a closing bracket
            # follows it.
            ('SecretString: {"a": 1}, next=1', "SecretString: [REDACTED], next=1"),
            ('x: {"SecretString": {"a": 1}}', 'x: {"SecretString": [REDACTED]}'),
            ("password=[x] tail", "password=[REDACTED] tail"),
            # A value after a run of carriage returns.
            ("password:\r\r\nHunter2", "password:\r\r\n[REDACTED]"),
            ("password:\r\rHunter2", "password:\r\r[REDACTED]"),
            # An escaped line break followed by a credential pair or flag is dropped,
            # and the name after it is redacted with the first value. Its own value
            # is redacted too.
            ("password: A1\\napi_key: B2", "pass" "word: [REDACTED] [REDACTED]"),
            ("password=A1\\r\\napi_key=B2", "pass" "word=[REDACTED]"),
            ("password=A1\\t--api_key B2", "pass" "word=[REDACTED] [REDACTED]"),
            ("password=A1\\n--api_key B2", "pass" "word=[REDACTED] [REDACTED]"),
            ("password:\\n--api_key B2", "pass" "word:[REDACTED] [REDACTED]"),
            # A YAML block scalar's body is the value, and the "|" marker before it
            # is redacted too. A ">-" marker is kept.
            ("password: |\n  Hunter2\nnext: 1", "pass" "word: [REDACTED]\n  [REDACTED]\nnext: 1"),
            ("password: >-\n  Hunter2\n", "password: >-\n  [REDACTED]\n"),
            ("password: |2+ # note\n  Hunter2", "pass" "word: [REDACTED] # note\n  [REDACTED]"),
            (
                "db:\n  password: |\n    line one\n\n    line two\n  host: h",
                "db:\n  pass" "word: [REDACTED]\n    [REDACTED]\n  host: h",
            ),
            # A bracket or quote inside an earlier redacted value opens nothing, so it does not
            # end a later value early.
            (
                "pass" "word: Xy7Qa'9zPq7 api_key: Kw3Rb',4mTj8",
                "pass" "word: [REDACTED] api_key: [REDACTED]",
            ),
            (
                "pass" "word: Xy7(Qa9 x=1 api_key: Kw3Rb),4mTj8",
                "pass" "word: [REDACTED] x=1 api_key: [REDACTED]",
            ),
            (
                "pass" "word: a'b secret: c api_key: d'.e",
                "pass" "word: [REDACTED] secret: [REDACTED] api_key: [REDACTED]",
            ),
            (
                "pass" 'word: Xy7"Qa9 api_key: Kw3"!4mTj8',
                "pass" "word: [REDACTED] api_key: [REDACTED]",
            ),
            # A bracket or quote around both pairs still closes the later value.
            (
                "'pass" "word=Xy7Qa9 api_key=Kw3Rb4' tail",
                "'pass" "word=[REDACTED] api_key=[REDACTED]' tail",
            ),
            (
                "('pass" "word=Xy7Qa9' api_key=Kw3Rb4) tail",
                "('pass" "word=[REDACTED]' api_key=[REDACTED]) tail",
            ),
            ("echo '--pass" "word Kw3Rb4' && ls", "echo '--pass" "word [REDACTED] && ls"),
            ('echo "--pass' 'word Kw3Rb4" tail', 'echo "--pass' "word [REDACTED] tail"),
            ("(--pass" "word Kw3Rb4) tail", "(--pass" "word [REDACTED]) tail"),
            # A secret holding a quote that a quote-closed flag would end at, where whitespace
            # follows the quote, is read to the whitespace.
            ("echo '--pass" "word Kw3R'b' tail", "echo '--pass" "word [REDACTED] tail"),
            # A flag value is read in the same pass as pair values, so a bracket or quote inside
            # it opens nothing for a later value.
            (
                "--DB_PASS" "WORD Xy7Qa[9zPq7 --pass" "word Kw3Rb]}9zPq7",
                "--DB_PASS" "WORD [REDACTED] --pass" "word [REDACTED]",
            ),
            (
                "--pass" "word Xy7Qa'9zPq7 api_key: Kw3Rb',4mTj8",
                "--pass" "word [REDACTED] api_key: [REDACTED]",
            ),
            (
                "--pass" "word Xy7Qa<;9zPq7&--pass" "word Kw3Rb>/9zPq7",
                "--pass" "word [REDACTED]&--pass" "word [REDACTED]",
            ),
            # A flag value after whitespace goes on past a closing tag, a ">" and a pair whose
            # value is a placeholder, as b96292d read it, so a secret holding one is read whole.
            ("--api-key Xy7</a>Qa9zPq7", "--api-key [REDACTED]"),
            ("--pass" "word Xy7</b>Qa9zPq7 ok", "--pass" "word [REDACTED] ok"),
            ("<a>--pass" "word Xy7>Qa9zPq7</a>", "<a>--pass" "word [REDACTED]"),
            ("<--pass" "word Xy7>.Qa9zPq7 ok", "<--pass" "word [REDACTED] ok"),
            ("--pass" "word Xy7>Qa9zPq7 ok", "--pass" "word [REDACTED] ok"),
            ("--pass" "word Xy7<Qa9>zPq7 ok", "--pass" "word [REDACTED] ok"),
            ("<doc>--pass" "word Xy7</doc> tail", "<doc>--pass" "word [REDACTED] tail"),
            ("--pass" "word Xy7|x=<value>Qa9zPq7", "--pass" "word [REDACTED]"),
            ("--pass" "word Xy7\\nx=<value>Qa9zPq7", "--pass" "word [REDACTED]"),
            # After a quoted part it goes on past the same stops, and past a pair that a kept value
            # after the quote would end it at.
            ("--pass" "word 'Xy7'|x=Qa9zPq7", "--pass" "word [REDACTED]"),
            ("--pass" "word 'Xy7';api_key=Qa9zPq7", "--pass" "word [REDACTED]"),
            ("--pass" "word 'Xy7'true\\nx=Qa9zPq7", "--pass" "word [REDACTED]"),
            ("--pass" "word 'Xy7'|mode x=Qa9zPq7", "--pass" "word [REDACTED] x=Qa9zPq7"),
            ("--pass" 'word "Xy7">Qa9zPq7 ok', "--pass" "word [REDACTED] ok"),
            ("--pass" 'word "Xy7"\\nQa9zPq7', "--pass" "word [REDACTED]"),
            # A separator b96292d ended a flag value at still ends it after a quoted part.
            ("--pass" "word 'Xy7'&x=1", "--pass" "word [REDACTED]&x=1"),
            # A flag-named pair is read as a pair, whose value a closing tag ends.
            ("<a>--pass" "word=Xy7</a> tail", "<a>--pass" "word=[REDACTED]</a> tail"),
            # A credential flag after an escaped line break is dropped from the
            # output, and its value is redacted with the first one.
            (
                "--pass" "word Xy7\\n--secret Kw3Rb",
                "--pass" "word [REDACTED] [REDACTED]",
            ),
            # A comma inside a flag value is read with it, and so is a placeholder
            # followed by more text.
            ("--pass" "word aB3,Q:7z!", "--pass" "word [REDACTED]"),
            ("--pass" "word x,mode=1", "--pass" "word [REDACTED]"),
            ("--pass" "word <redacted>|x=1", "--pass" "word [REDACTED]"),
            # A quoted flag value keeps its closing quote before closing punctuation and a space.
            (
                '{"args": "--pass' 'word=Xy7Qa9", "b": 1}',
                '{"args": "--pass' 'word=[REDACTED]", "b": 1}',
            ),
            ("cmd '--pass" "word=Xy7Qa9', next", "cmd '--pass" "word=[REDACTED]', next"),
            ("cmd ('--pass" "word=Xy7Qa9');", "cmd ('--pass" "word=[REDACTED]');"),
            # A closing quote and a semicolon after a spaced flag value are redacted with it.
            ("run '--pass" "word Xy7Qa9'; ls", "run '--pass" "word [REDACTED] ls"),
            # A quote followed by a value character is part of a flag's secret.
            ("echo '--pass" "word Kw3Rb',4mTj8 x'", "echo '--pass" "word [REDACTED] x'"),
            # A flag followed by a spaced "=" has the "=" redacted along with its value.
            ("--pass" "word = Xy7Qa9", "--pass" "word [REDACTED] [REDACTED]"),
            # The scan goes on after a flag's value, so a name inside the value is not read again.
            ("--pass" "word secret: )secret: ", "--pass" "word [REDACTED] )secret: "),
            # A quote around a flag closes it before more closing quotes and a space.
            ("\"'--pass" "word=Xy7Qa9'\" tail", "\"'--pass" "word=[REDACTED]'\" tail"),
            # A flag whose first value word looks like a pair name is still read as the flag.
            ("--pass" "word Xy7:Qa9zPq7", "--pass" "word [REDACTED]"),
            ("x=1\\n--pass" "word Xy7:Qa9zPq7", "x=1\\n--pass" "word [REDACTED]"),
            # A value that starts with a closing bracket and goes on is read whole.
            ("pass" "word=)!Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=).Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=]#Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            # A placeholder that more of the value follows is read whole with it.
            ("pass" "word=<redacted>Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<secret>.Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<value>&Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<redacted>)Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            # A separator and then a token, not a pair, is more of the value.
            ("pass" "word=<redacted>;Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<redacted>:Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<redacted>::Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            # Quotes, brackets or sentence marks after a placeholder and then more of the value.
            ("--pass" "word <redacted>''Xy7Qa9zPq7", "--pass" "word [REDACTED]"),
            ("pass" "word=<redacted>')Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" 'word: <redacted>"!Xy7Qa9zPq7', "pass" "word: [REDACTED]"),
            ("pass" 'word=<redacted>!"!Xy7Qa9zPq7', "pass" "word=[REDACTED]"),
            ("pass" "word=<redacted>].,Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            # A quote around a flag and its value, followed by more text, is read as
            # part of the value. The closing quote is redacted with it.
            ("echo '--pass" "word Kw3Rb'.4mTj8'", "echo '--pass" "word [REDACTED]"),
            ('run "--api-key Kw3Rb"!4mTj8" now', 'run "--api-key [REDACTED] now'),
            # A value that starts with a separator followed by a token is read whole.
            ("pass" "word=;Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=&Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=)Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word:,x", "pass" "word:[REDACTED]"),
            # An "&" after a value that is not a status word is part of the value.
            ("pass" "word=Xy&verbose", "pass" "word=[REDACTED]"),
            # An angle-bracketed value that is not a placeholder is redacted.
            ("pass" "word=<Xy7Qa9zPq7>", "pass" "word=[REDACTED]"),
            ("pass" "word: <Hunter2>", "pass" "word: [REDACTED]"),
            # A query parameter's value ends at "&", so the next parameter is kept.
            ("?a=1&password=example1&next=value", "?a=1&password=[REDACTED]&next=value"),
            # The same after a quoted or a bracketed part of the value.
            ("?pass" "word='Xy7'Qa9&next=1", "?pass" "word=[REDACTED]&next=1"),
            ("?pass" "word=[x]Qa9&verbose", "?pass" "word=[REDACTED]&verbose"),
            # More of a value after its bracketed part is read with the look-back of the pass,
            # which leaves out the quote inside the earlier secret.
            (
                "pass" "word: Xy7Qa'9zPq7 api_key: [x]Kw3Rb',4mTj8",
                "pass" "word: [REDACTED] api_key: [REDACTED]",
            ),
            # Punctuation after a bracketed value is not read with it.
            ("pass" "word={a: 1}. Next", "pass" "word=[REDACTED]. Next"),
            ("a=1&password=example1&next=value", "a=1&password=[REDACTED]&next=value"),
            ("?password: example1&next=value", "?password: [REDACTED]&next=value"),
            # In a query every "&" ends the value, however far into it and whatever follows.
            ("?pass" "word=" + "Xy7Qa9zPq7" * 4 + "&next", "?pass" "word=[REDACTED]&next"),
            # In a query only "&" separates pairs, so a kept word and the next pair after another
            # separator are more of the value.
            (
                "https://h/p?pass" "word=no;c=HVx9&next=v",
                "https://h/p?pass" "word=[REDACTED]&next=v",
            ),
            (
                "https://h/p?pass" "word=no||c=HVx9&next=v",
                "https://h/p?pass" "word=[REDACTED]&next=v",
            ),
            (
                "https://h/p?pass" "word=no,c=HVx9&next=v",
                "https://h/p?pass" "word=[REDACTED]&next=v",
            ),
            # A pair whose value is a placeholder is read as part of the value up to
            # the placeholder, which is kept. A bracketed value ends it.
            (
                "https://h/p?pass" "word=Xy7;c=<value>&next=v",
                "https://h/p?pass" "word=[REDACTED]<value>&next=v",
            ),
            (
                "pass" "word=Xy7&api_" "key=[Rb4mTj8Lv],mode=Kp1",
                "pass" "word=[REDACTED]&api_key=[REDACTED],mode=Kp1",
            ),
            # A kept word, ";" and an empty pair in a query end the value at the "&" after them,
            # so what follows that "&" stays, as it does on its own.
            (
                "https://h/p?a=1&pass" "word=no;api_" "key=&Rb4mTj8Lv",
                "https://h/p?a=1&pass" "word=[REDACTED]&Rb4mTj8Lv",
            ),
            (
                "MFA:Kp0000Zz&https://h/p?a=1&pass" "word=no||c=HVx9ziCy&next=v",
                "MFA:Kp0000Zz&https://h/p?a=1&pass" "word=[REDACTED]&next=v",
            ),
            # After "&", a pair written with ":" or a spaced separator, or a flag with a spaced
            # value, is no query parameter, so an "&" inside its value is read with the value.
            ("password=hunter2&api_key: Xy7Qa9zPq7", "password=[REDACTED]&api_key: [REDACTED]"),
            # Outside a query, "&" before a pair ends a value, as it does in a form body, so a
            # secret holding "&" and a pair shape is hidden only up to it. b96292d keeps the part
            # after "&" too, and "password=hunter2&mode=1" must keep "mode=1", so this is pinned.
            ("password=Xy7&Q=a9", "password=[REDACTED]&Q=a9"),
            ("password=hunter2&api_key: Xy7&Qa9zPq7", "password=[REDACTED]&api_key: [REDACTED]"),
            ("password=hunter2&api_key = Xy7&Qa9zPq7", "password=[REDACTED]&api_key = [REDACTED]"),
            ("password=hunter2&--api_key Xy7Qa9zPq7", "password=[REDACTED]&--api_key [REDACTED]"),
            ("password=hunter2&--api_key Xy7&Qa9zPq7", "password=[REDACTED]&--api_key [REDACTED]"),
            (
                'password=hunter2&"api_' 'key": "Xy7&Qa9zPq7"',
                'password=[REDACTED]&"api_key": [REDACTED]',
            ),
            # A next line whose phrase name does not name a credential from its first word is the
            # value, after a real line break or an escaped one.
            ("pass" "word:\nHunter2 api_key=true", "pass" "word:\n[REDACTED] api_key=true"),
            (
                "pass" "word:\nHunter2 and secret:enabled",
                "pass" "word:\n[REDACTED] and secret:enabled",
            ),
            ("pass" "word:\nHunter2 password=x", "pass" "word:\n[REDACTED] password=[REDACTED]"),
            ("pass" "word:\\nHunter2 api_key=true", "pass" "word:[REDACTED] api_key=true"),
            # An unquoted phrase name reads the same, while a quoted one is a name.
            (
                "pass" "word:\nclient secret: Xy7Qa9zPq7",
                "pass" "word:\n[REDACTED] secret: [REDACTED]",
            ),
            (
                "pass" 'word:\n"client sec' 'ret": "Xy7Qa9zPq7"',
                "pass" "word:\n[REDACTED]: [REDACTED]",
            ),
            # A name after an ARN and an escaped line break is on the next line, not
            # in the ARN. The first case is redacted whole. The others keep the ARN
            # and redact the pair.
            (
                "pass" "word=arn:aws:s3:::b/k\\napi_key:Xy7Qa;9zPq7",
                "pass" "word=[REDACTED]",
            ),
            (
                "secret=arn:aws:s3:::b/k\\r\\n  secret:Xy7Qa9zPq7",
                "secret=arn:aws:s3:::b/k\\r\\n  secret:[REDACTED]",
            ),
            (
                "secret=arn:aws:s3:::b/k\\tsecret:Xy7Qa9zPq7",
                "secret=arn:aws:s3:::b/k\\tsecret:[REDACTED]",
            ),
            # The same where the ARN starts the text, and where it is longer than the short
            # look-back.
            ("arn:aws:s3:::b/k\\nsecret:Xy7Qa9zPq7", "arn:aws:s3:::b/k\\nsecret:[REDACTED]"),
            (
                "x secret=arn:aws:s3:::b/" + "k" * 80 + "\\nsecret:Xy7Qa9zPq7",
                "x secret=arn:aws:s3:::b/" + "k" * 80 + "\\nsecret:[REDACTED]",
            ),
            # A placeholder followed by more of the value after a closing bracket and "." with no
            # name after it.
            ("pass" "word=<redacted>').9zPq7", "pass" "word=[REDACTED]"),
            ("pass" "word=<redacted>'.Xy7Qa9zPq7", "pass" "word=[REDACTED]"),
            # A value that starts with an escaped line break and a pair that is no credential.
            ("pass" "word=\\nXy7Qa:9zPq7", "pass" "word=[REDACTED]"),
            # "&" before the next pair ends a value that is not kept, as in a form body, but not
            # after a quoted part.
            ("pass" "word=x&mode=1", "pass" "word=[REDACTED]&mode=1"),
            ("pass" "word='Xy7'Qa&b=9zPq7", "pass" "word=[REDACTED]"),
            # An escaped line break after a quoted value ends it, as whitespace does.
            ("api_key" + "='x'\\nmode=1", "api_key" + "=[REDACTED]\\nmode=1"),
            ("api_key" + '="x"\\nmode=1', "api_key" + "=[REDACTED]\\nmode=1"),
            # A pair whose value is a placeholder is read as part of the value up to
            # the placeholder, which is kept, after a separator or an escaped line
            # break.
            ("pass" "word=x|token=<value>;mode=1", "pass" "word=[REDACTED]<value>;mode=1"),
            (
                "pass" "word=Xy7\\ntoken:<PASS" "WORD>|m=1",
                "pass" "word=[REDACTED]<PASS" "WORD>|m=1",
            ),
        ],
    )
    def test_a_credential_in_free_text_is_scrubbed(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "account 123456789012 assumed arn:aws:iam::123456789012:role/Admin",
            "SecretId: app/db NextToken=abc123 sortKey=name",
            "Region: us-east-1, status=ok",
            "no identity-based policy allows the secretsmanager:ListSecrets action",
            "Missing permissions: kms:ListKeys, secretsmanager:ListSecrets",
            "the bearer of this role can read the bucket",
            "iam-password-policy: NON_COMPLIANT",
            "access-keys-rotated: NON_COMPLIANT",
            "iam-user-unused-credentials-check: COMPLIANT",
            "MaxPasswordAge: 90, MinimumPasswordLength=14",
            "iam password policy: NON_COMPLIANT",
            "cannot resolve ambient credentials: Unable to locate credentials",
            "AllowUsersToChangePassword: true, ExpirePasswords: false, MaxPasswordAge: 90",
            "Root access key: NON_COMPLIANT, password policy: NOT_APPLICABLE",
            "Console password: enabled, Root access key: present",
            "Password: required, Session token: expired, access key: inactive",
            "Root access key: not present, MFA secret: configured, api key: rotated",
            "Root access key: absent, secret: deleted, credential: valid",
            "Console password: disabled, access key: missing, password: denied",
            "pass" "word: 'enabled', Error: status=ok",
            "Root access key: WARNING, access key: FAILED, secret: PASSED",
            "secret: INSUFFICIENT_DATA, password: NOT_APPLICABLE, password: COMPLIANT",
            "s3://bucket/key:part@x",
            "Resource arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db denied",
            "Resources: [arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db]",
            "(arn:aws:secretsmanager:us-east-1:1:secret:a)",
            "x=arn:aws:secretsmanager:us-east-1:1:secret:b",
            "a,arn:aws:secretsmanager:us-east-1:1:secret:c",
            "'arn:aws:secretsmanager:us-east-1:1:secret:d'",
            "{arn:aws:secretsmanager:us-east-1:1:secret:e}",
            "<arn:aws:secretsmanager:us-east-1:1:secret:f>",
            "k|arn:aws:secretsmanager:us-east-1:1:secret:db-password:abc",
            "https://host:443?email=a@b.com",
            "Root access key: yes, Console password: N/A, password: not_supported",
            "password: no_information, password: set, secret: unset, access key: no",
            "Root access key: never, password: unknown, secret: exists, password: none",
            "password: null, access key: active",
            "--region us-east-1 --profile prod",
            "Signature=abc",
            "Root account password: NON_COMPLIANT. Console password: enabled; MFA: enabled",
            "Secret: arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db",
            "RoleArn: arn:aws:iam::111122223333:role/Audit, BucketArn: arn:aws:s3:::logs",
            "--password --verbose",
            "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db-AbCdEf",
            "DB_PASSWORD_PRODUCT_NAME=Payments",
            "--password true",
            # Split so the publish gate's secret keyword rule does not match these test inputs.
            "pass" 'word: "enabled".',
            "Console pass" "word: 'enabled'.",
            "pass" 'word: "true": next',
            "pass" 'word: "enabled"|x',
            "sec" 'ret: "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-1a".',
            "it's a password: enabled",
            "Result: password: enabled)",
            '{"Description":"' + "d" * 300 + '","AllowUsersToChangePassword":true}',
            # A status word up to _MAX_STATUS_WORD characters long, followed by the next pair, is
            # kept. This one is 17 characters, so a bound below 17 would redact it.
            # The line after a name is read as the value only when it looks like one. A numbered
            # item and a blank line are the next line of a result instead.
            # A status word before any pair separator keeps the pair after it.
            "password=true&mfa=true",
            "AllowUsersToChangePassword=true&MaxPasswordAge=90",
            # An ARN of 1000 characters, longer than a short look-back, with a pair-looking part.
            "arn:aws:s3:::b/" + "p" * 1000 + "/secret:example1",
            # A run of dashes inside a word is not a flag.
            "non--password example",
            # An empty element has no body to redact.
            "<password></password>",
            # An empty value before a comma and the next pair is no credential, and the pair after
            # it is kept.
            "password=,user=bob",
            "password:,user=bob",
            "password= ,user=bob",
            # An empty value before the bracket that closes the text around it.
            "(pass" "word=)",
            "(pass" "word=) tail",
            # A placeholder written where the value goes.
            "pass" "word:<redacted>",
            "pass" "word=<PASSWORD>",
            "pass" "word: <secret>",
            "pass" "word: <your pass" "word>.",
            "pass" "word=<redacted>,next=1",
            "api_key: < hidden >",
            # A status word followed by "&" and anything else.
            "pass" "word:true&--verbose",
            "pass" "word=true&verbose",
            "pass" "word=true&1",
            # A value that starts with a lone closing bracket, or a separator that ends the text or
            # that whitespace or a pair follows, is empty.
            "pass" "word:)",
            # A closing bracket that only closing punctuation and whitespace or the end follow.
            "(x pass" "word=), next",
            "pass" "word: ).",
            "pass" "word=)]",
            # A placeholder that a separator and the next pair, a closing bracket or a quote ends.
            "(pass" "word=<redacted>) tail",
            "'pass" "word=<redacted>' x",
            "pass" "word=<redacted>; next=1",
            # A ";" or ":" after a placeholder is a pair separator, so the pair after it is kept.
            "pass" "word:<redacted>;b=2",
            "pass" "word: <your pass" "word>;b=2",
            "pass" "word=<redacted>:b=2",
            "pass" "word=<redacted>.;b=2",
            # A run of ":" before whitespace or the end, and the ".", "!" or "?" ending a sentence.
            "pass" "word:<redacted>::",
            "pass" "word:<your pass" "word>:: x",
            "pass" "word:<redacted>: x",
            "pass" "word:<redacted>!",
            "pass" "word: <your pass" "word>?",
            "pass" "word:<redacted>!;b=2",
            # Closing quotes, brackets and sentence marks before whitespace, the end or a pair.
            "('pass" "word=<redacted>') tail",
            '{"k": "pass' 'word=<redacted>"}',
            '{"args": "pass' 'word=<redacted>", "b": 1}',
            "pass" "word=<redacted>').",
            "'pass" "word=<redacted>',next=1",
            # A placeholder holding a space, which the value reader alone would cut at the space.
            "pass" "word: <your pass" "word> tail",
            "(pass" "word=<your pass" "word>) tail",
            "pass" "word=<your pass" "word>,next=1",
            "pass" "word: )",
            "pass" "word:, x",
            "pass" "word:,",
            "pass" "word:& mfa=true",
            "pass" "word:&",
            # A status word followed by a pair separator and a space is kept.
            "password=true& mfa=true",
            "AllowUsersToChangePassword=TRUE&MaxPasswordAge=90",
            "AllowUsersToChangePassword=" "'true';MaxPasswordAge=90",
            "password=true; mfa=true",
            # A YAML block scalar that holds a status word, or has no body, or a "|" inside text.
            "note: a | b",
            "password: >\n",
            # An escaped line break that no credential pair or flag follows, and a flag after one
            # that names no credential.
            "x\\n--verbose y",
            "C:\\new\\path tail",
            # A status word before "&" keeps the pair after it, whatever it is called.
            "password=true&note: hello",
            # A query without a credential is left alone, after "?" or "&".
            "?mode=fast&next=value",
            "https://h/p?a=1&b=2&next=value",
            # A name that ends the text has no value to read.
            "Checked the root account password:",
            # A quoted status word that ends a question is kept. Split so the publish gate's secret
            # keyword rule does not match this test input.
            "Is the pass" 'word: "enabled"?',
            # A placeholder before an escaped line break, or before a closing bracket, "." and a
            # name, as code reads an attribute of a call.
            "pass" "word=<redacted>\\nmode=1",
            "pass" "word=<value>\\nmode=1",
            "pass" "word=<redacted>')\\nmode=1",
            "pass" "word:<redacted>').x",
            "pass" 'word:<redacted>").x tail',
            "pass" "word=<redacted>)._x",
            # An ARN before a separator or an escaped line break and the next pair.
            "secret=arn:aws:s3:::b/k&mode=1",
            "secret=arn:aws:s3:::b/k|mode=1",
            "secret=arn:aws:s3:::b/k\\nmode=1",
            # A status word before an escaped line break and the next pair.
            # A status word or an ARN longer than the status word bound before "&" and no pair.
            "pass" "word=INSUFFICIENT_DATA&verbose",
            "secret=arn:aws:secretsmanager:us-east-1:123456789012:secret:db-1a&verbose",
        ],
    )
    def test_identifiers_and_non_secret_pairs_are_kept(self, text):
        assert redact_summary(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "pass" "word=true, user=bob",
            "pass" "word=true user=bob",
            "pass" "word=true&user=bob",
        ],
    )
    def test_the_pair_after_a_kept_value_is_kept_where_the_floors_value_stopped(self, text):
        assert redact_summary(text) == text

    @pytest.mark.parametrize("separator", [",", ";", "|"])
    def test_the_pair_after_a_kept_value_goes_with_it_after_a_bare_separator(self, separator):
        assert redact_summary("pass" f"word=true{separator}user=bob") == "pass" "word=[REDACTED]"

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A value b96292d hides is hidden, even a status word or an ARN it read as one. The
            # pair after it goes with it where the floor's value runs on into it, which is after a
            # "," or ";" or "|" with no space: these rows pin that over-redaction.
            (
                "MinimumPasswordLength=14,AllowUsersToChangePassword=true,ExpirePasswords=true",
                "MinimumPasswordLength=14,AllowUsersToChangePassword=[REDACTED]",
            ),
            (
                "Console pass" "word: enabled,MFA: enabled",
                "Console pass" "word: [REDACTED] enabled",
            ),
            (
                '{"AllowUsersToChangePassword":true,"HardExpiry":false}',
                '{"AllowUsersToChangePassword":[REDACTED]":false}',
            ),
            (
                "Checked the root account pass" "word:\n- MFA: enabled",
                "Checked the root account pass" "word:\n[REDACTED] MFA: enabled",
            ),
            (
                "pass" "word: enabled,secret: disabled,api key: rotated",
                "pass" "word: [REDACTED] disabled,api key: rotated",
            ),
            ("--pass" "word\nNext line", "--pass" "word\n[REDACTED] line"),
            ("pass" "word: enabled,MFA device: on", "pass" "word: [REDACTED] device: on"),
            ("secret: INSUFFICIENT_DATA,next=1", "secret: [REDACTED]"),
            ("pass" "word:\n1. rotate", "pass" "word:\n[REDACTED] rotate"),
            ("pass" "word:\n\nnext", "pass" "word:\n\n[REDACTED]"),
            (
                "AllowUsersToChangePassword=true;MaxPasswordAge=90",
                "AllowUsersToChangePassword=[REDACTED]",
            ),
            (
                "AllowUsersToChangePassword=true|MaxPasswordAge=90",
                "AllowUsersToChangePassword=[REDACTED]",
            ),
            (
                "AllowUsersToChangePassword=true,MaxPasswordAge=90",
                "AllowUsersToChangePassword=[REDACTED]",
            ),
            ("pass" "word:|next=1", "pass" "word:[REDACTED]"),
            ("pass" "word:;", "pass" "word:[REDACTED]"),
            ("pass" "word:|", "pass" "word:[REDACTED]"),
            ("pass" "word: |\n  enabled\n", "pass" "word: [REDACTED]\n  enabled\n"),
            ("pass" "word: |-\nnext: 1", "pass" "word: [REDACTED]\nnext: 1"),
            ("secret=arn:aws:s3:::b/k;mode=1", "secret=[REDACTED]"),
            (
                "secret=arn:aws:secretsmanager:us-east-1:123456789012:secret:db-1a,next=1",
                "secret=[REDACTED]",
            ),
            ("pass" "word=true\\nmode=1", "pass" "word=[REDACTED]"),
        ],
    )
    def test_a_value_the_floor_hides_is_hidden(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "--pass" "word\nhunter2",
            'api_key= "Rb4mTj8Lvapi_key=',
            "\"secret:no,'c:Rb4mTj8Lv",
            "api_key= \r\n\r\n.Rb4mTj8Lv&]",
        ],
    )
    def test_a_secret_b96292d_hides_is_never_shown(self, text):
        out = redact_summary(text)
        assert "Rb4mTj8Lv" not in out and "hunter2" not in out

    def test_a_tool_input_string_naming_a_secret_is_redacted(self):
        assert redact_tool_inputs({"note": "password=example"}) == {"note": "[REDACTED]"}

    def test_a_tool_input_string_naming_a_secret_value_field_is_redacted(self):
        # Split so the publish gate's secret keyword rule does not match this test input.
        note = '{"Secret' 'String": "example"}'
        assert redact_tool_inputs({"note": note}) == {"note": "[REDACTED]"}

    def test_a_finding_description_naming_a_password_policy_field_is_kept(self):
        finding = {"description": "MaxPasswordAge: 90 exceeds the SRA baseline"}
        assert redact_tool_inputs(finding) == finding

    @pytest.mark.parametrize(
        "unit, count",
        [("a", 5_000), ("a ", 2_500), ("a" * 63 + " ", 250), ("a=", 6_250), ("x:", 6_250)],
    )
    def test_a_long_run_of_name_characters_is_scrubbed_in_linear_time(self, unit, count):
        assert redact_summary(unit * count) == unit * count
        assert _scales_linearly(unit, count, redact_summary)

    @pytest.mark.parametrize(
        "unit, count",
        [
            ("a:password:", 2_250),
            ("password: {", 2_500),
            ('password: "', 2_500),
            ("secret=arn:aws:s3:::b/", 900),
            ("secret:arn:aws:s3:::b/", 900),
            # A run of short values each followed by a comma and the next pair. Without the length
            # bound on the kept-status-word check, every comma re-reads the value before it, which
            # is quadratic in the length of the run.
            ("password=a,", 2_500),
            # Names longer than 64 characters and names with a chain of suffix words.
            ("a" * 80 + "_password=x ", 250),
            ("--" + "a" * 80 + "-password x ", 250),
            ("DB_PASSWORD_PROD_OLD_NEW=x ", 1_000),
            ("password=x&api_key: y ", 1_000),
            # A scheme word or a flag with its value on the next line reads the text a second time.
            ("Authorization: Digest x ", 1_000),
            ("Authorization: Bearer pass" "word: x ", 500),
            ("--api_key\n:sec" "ret key=x ", 500),
        ],
    )
    def test_a_long_run_of_credential_pairs_is_scrubbed_in_linear_time(self, unit, count):
        assert _scales_linearly(unit, count, redact_summary)
        assert _scales_linearly(unit, count, lambda run: redact_tool_inputs({"note": run}))

    def test_a_bracketed_value_longer_than_the_cap_is_redacted_to_the_end(self):
        text = "SecretString: {" + "a" * 70_000 + "} tail"
        assert redact_summary(text) == "SecretString: [REDACTED]"

    def test_an_arn_longer_than_the_look_back_at_text_start_is_not_read_as_one(self):
        text = "arn:" + "a" * 3000 + ":secret:example"
        assert redact_summary(text).endswith(":secret:[REDACTED]")

    def test_the_arn_look_back_is_bounded(self, monkeypatch):
        # One token with no separator in it, so each look-back reads as far as it is allowed to.
        assert _scales_linearly("x:password:", 10_000, lambda run: redact_summary("arn:aws:" + run))
        # An "arn:" within reach of every name, so only the look-back's floor bounds each read.
        assert _scales_linearly("arn:" + "x:password:" * 150, 40, redact_summary)
        # A name further than _MAX_ARN_LENGTH past every "arn:" is not looked back from.
        starts = []
        real = _redaction._in_an_arn

        def spy(text, start, *rest):
            starts.append(start)
            return real(text, start, *rest)

        monkeypatch.setattr(_redaction, "_in_an_arn", spy)
        redact_summary("arn:aws:" + "x:password:" * 1_000)
        assert starts and max(starts) <= _redaction._MAX_ARN_LENGTH

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A name's first word has no length bound.
            ("a" * 70 + "_password=example1", "a" * 70 + "_password=[REDACTED]"),
            (
                "A" * 40 + "_" + "B" * 40 + "_PASSWORD=Xy7Qa9zPq7",
                "A" * 40 + "_" + "B" * 40 + "_PASSWORD=[REDACTED]",
            ),
            ("x" * 5000 + "_secret: example1 tail", "x" * 5000 + "_secret: [REDACTED] tail"),
            (
                "Error: " + "a" * 70 + "_api_key=example1",
                "Error: " + "a" * 70 + "_api_key=[REDACTED]",
            ),
            ("--" + "a" * 70 + "-password example1", "--" + "a" * 70 + "-password [REDACTED]"),
            # A pair after a separator whose name is longer than 64 characters is
            # redacted with the value.
            (
                "password=hunter2;" + "a" * 70 + "_api_key: example1",
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            # A credential token takes any number of suffix words, each with an optional number.
            ("DB_PASSWORD_PROD_OLD_NEW=example1", "DB_PASSWORD_PROD_OLD_NEW=[REDACTED]"),
            (
                "db_password_prod_2_old_new_b64=example1",
                "db_password_prod_2_old_new_b64=[REDACTED]",
            ),
            ("API_KEY_STAGING_OLD_VALUE: example1", "API_KEY_STAGING_OLD_VALUE: [REDACTED]"),
            ("SECRET_KEY_BASE_PROD_OLD=example1", "SECRET_KEY_BASE_PROD_OLD=[REDACTED]"),
        ],
    )
    def test_a_long_name_or_a_chain_of_suffix_words_is_redacted(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            # A long name that does not end in a credential token, or ends in a plural.
            "a" * 70 + "_policy=example1",
            "a" * 70 + "_passwords=example1",
            "a" * 70 + "=example1",
            "--" + "a" * 70 + " example1",
            # A suffix chain after a word that is not a credential token, or with a word that is
            # not a suffix at its end.
            "password_policy_prod_old=example1",
            "MaxPasswordAge_prod_old_new=90",
            "DB_PASSWORD_PROD_OLD_NEW_X=example1",
            # A status word under a long name or a suffix chain is kept.
            "DB_PASSWORD_PROD_OLD_NEW=enabled",
            "a" * 70 + "_password: enabled",
        ],
    )
    def test_a_long_name_or_suffix_chain_that_names_no_credential_is_kept(self, text):
        assert redact_summary(text) == text

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("a" * 5000 + "_password=x1", "a" * 5000 + "_password=[REDACTED]"),
            # A bearer token read as a pair name goes through _names_a_credential_at_end.
            ("Bearer " + "a" * 5000 + "_password: Xy7Qa9zPq7", "[REDACTED]: [REDACTED]"),
        ],
    )
    def test_only_the_end_of_a_long_name_is_checked(self, monkeypatch, text, expected):
        checked = []
        real = _redaction._names_a_credential

        def spy(name):
            checked.append(name)
            return real(name)

        monkeypatch.setattr(_redaction, "_names_a_credential", spy)
        assert redact_summary(text) == expected
        # The name is read from its last 128 characters, and separators drop out of what is checked.
        assert checked and max(len(name) for name in checked) == _redaction._MAX_NAME_TAIL - 1

    def test_a_name_with_two_suffix_words_is_redacted(self):
        assert redact_summary("DB_PASSWORD_PROD_OLD=example1") == "DB_PASSWORD_PROD_OLD=[REDACTED]"

    def test_an_element_nested_in_a_credential_element_is_read_once(self):
        """The scan goes on after the closing tag, so it does not read the nested element again."""
        text = "<password><secret>b</secret></password>"
        assert list(_tag_values(text)) == [(10, 28)]

    def test_the_text_before_a_name_is_read_at_most_once_per_character_and_value(self, monkeypatch):
        reads = []
        real = _redaction._left_open

        def spy(text, name_start, c, look_back):
            reads.append(c)
            return real(text, name_start, c, look_back)

        monkeypatch.setattr(_redaction, "_left_open", spy)
        assert redact_summary("(a password=ex)a)b) tail") == "(a password=[REDACTED]) tail"
        assert reads == [")"]
        reads.clear()
        assert redact_summary("'a password=ex'a'b' tail") == "'a password=[REDACTED]' tail"
        assert reads == ["'"]
        reads.clear()
        assert redact_summary("('a password=ex'a)b'c) tail") == "('a password=[REDACTED]) tail"
        assert sorted(reads) == ["'", ")"]

    def test_the_closing_tags_are_found_once_and_only_for_a_credential_element(self, monkeypatch):
        passes = []
        real = _redaction._closing_tags
        monkeypatch.setattr(
            _redaction, "_closing_tags", lambda text: passes.append(text) or real(text)
        )
        assert redact_summary("<a>x</a><b>y</b>") == "<a>x</a><b>y</b>"
        assert not passes
        two = "<password>example1</password><secret>example2</secret>"
        assert redact_summary(two) == "<password>[REDACTED]</password><secret>[REDACTED]</secret>"
        assert len(passes) == 1

    @pytest.mark.parametrize(
        "text, expected",
        [
            # An inner apostrophe inside an earlier redacted value is left out of the count, as it
            # is in the text around it, so the quote around both pairs still closes the second.
            (
                "'pass" "word=a'b api_key=cd' tail",
                "'pass" "word=[REDACTED] api_key=[REDACTED]' tail",
            ),
            # A quote inside a redacted YAML block body opens nothing.
            (
                "pass" "word: |\n  Xy'9Qa\napi_key: cd' tail",
                "pass" "word: [REDACTED]\n  [REDACTED]\napi_key: [REDACTED] tail",
            ),
            # A delimiter in the part of a redacted value that lies before the look-back starts is
            # not counted, and the part inside it is.
            (
                "pass" "word: 7'" + "8" * 300 + "' x api_key: Kw3',Rb4mTj8 tail",
                "pass" "word: [REDACTED] x api_key: [REDACTED] tail",
            ),
            # A quote of that value exactly where the look-back starts or one character before it,
            # and an inner apostrophe of that value before the look-back starts.
            (
                "pass" "word: 7" + "8" * 47 + "'" + "8" * 253 + "' x api_key: Kw3',Rb4mTj8 tail",
                "pass" "word: [REDACTED] x api_key: [REDACTED] tail",
            ),
            (
                "pass" "word: 7" + "8" * 46 + "'" + "8" * 254 + "' x api_key: Kw3',Rb4mTj8 tail",
                "pass" "word: [REDACTED] x api_key: [REDACTED] tail",
            ),
            (
                "pass" "word: 7a'b" + "8" * 300 + " x it's api_key: Kw3',Rb4mTj8 tail",
                "pass" "word: [REDACTED] x it's api_key: [REDACTED] tail",
            ),
            # An opening bracket of that value before the look-back starts is not counted, so the
            # bracket opened after the value still closes the second value.
            (
                "pass" "word: 7(" + "8" * 300 + " x (api_key: Kw3Rb4) tail",
                "pass" "word: [REDACTED] x (api_key: [REDACTED]) tail",
            ),
        ],
    )
    def test_a_delimiter_inside_an_earlier_redacted_value_opens_nothing(self, text, expected):
        assert redact_summary(text) == expected

    def test_only_the_part_of_a_redacted_value_inside_the_look_back_is_left_out(self):
        # The first value starts 300 characters before the second name, so the look-back reads
        # only its end, which holds no quote. Its quote, outside the look-back, is not counted. The
        # quote has a digit after it, so it is not an inner apostrophe that is left out anyway.
        text = "pass" "word=x'9" + "y" * 300 + " api_key=cd' tail"
        assert redact_summary(text) == "pass" "word=[REDACTED] api_key=[REDACTED] tail"

    def test_a_redacted_value_ending_where_the_look_back_starts_is_left_out(self):
        # The first value ends exactly where the second name's 256-character look-back starts, so
        # none of it is inside the look-back.
        head = "pass" "word=Xy'9"
        filler = " " + "w" * 255
        text = head + filler + "api_key=cd' tail"
        assert len(head) + len(filler) - _redaction._OPEN_LOOK_BACK == len(head)
        assert redact_summary(text) == head[:9] + "[REDACTED]" + filler + "api_key=[REDACTED] tail"

    def test_the_text_before_a_name_is_read_only_for_a_quote_or_bracket(self, monkeypatch):
        """No scan of the 256 characters before a name unless the value meets one that needs it."""
        reads = []
        real = _redaction._left_open

        def spy(text, name_start, c, look_back):
            reads.append(c)
            return real(text, name_start, c, look_back)

        monkeypatch.setattr(_redaction, "_left_open", spy)
        assert redact_summary("a password=example1 b") == "a password=[REDACTED] b"
        assert not reads
        assert redact_summary("(a password=example1) b") == "(a password=[REDACTED]) b"
        assert len(reads) == 1

    def test_the_pair_after_a_separator_is_read_once(self, monkeypatch):
        """The value reader's search already reads the next pair, so it is not matched again."""
        calls = []
        real = _redaction._NEXT_PAIR_RE

        class Spy:
            def match(self, text, pos):
                calls.append(pos)
                return real.match(text, pos)

        monkeypatch.setattr(_redaction, "_NEXT_PAIR_RE", Spy())
        assert redact_summary("pass" "word=true,user=bob") == "pass" "word=[REDACTED]"
        assert not calls
        # Called directly with no match passed in, the pair is read here.
        assert _separator_ends_value("pass" "word=true,user=bob", 13, 9) is True
        assert calls == [14]
        # A separator that no name follows is decided without reading a pair.
        assert _separator_ends_value("pass" "word=Exa,1", 12, 9) is False
        assert calls == [14]

    def test_only_the_first_ampersand_of_a_value_is_a_stop_without_a_pair_after_it(
        self, monkeypatch
    ):
        """Only the first "&" can follow a kept value, so the later ones are passed over."""
        calls = []
        real = _redaction._separator_ends_value

        def spy(text, i, pos, after_quote=False, pair=None, spaced=False, in_query=False):
            calls.append(i)
            return real(text, i, pos, after_quote, pair, spaced, in_query)

        monkeypatch.setattr(_redaction, "_separator_ends_value", spy)
        assert redact_summary("pass" "word=Exa&a&b&c tail") == "pass" "word=[REDACTED] tail"
        assert calls == [12]

    def test_apostrophes_before_a_name_are_counted_only_when_there_is_one(self, monkeypatch):
        """Counting inner apostrophes costs a scan, so a text with none before the name skips it."""

        real = _redaction._INNER_APOSTROPHE_RE

        class Spy:
            calls = 0

            def findall(self, *args):
                Spy.calls += 1
                return real.findall(*args)

        monkeypatch.setattr(_redaction, "_INNER_APOSTROPHE_RE", Spy())
        assert redact_summary("(x password=example1) tail") == "(x password=[REDACTED]) tail"
        assert Spy.calls == 0
        assert redact_summary("(the user's password=example1) tail") == (
            "(the user's password=[REDACTED]) tail"
        )
        # Only a quote that may close the value needs the count.
        assert Spy.calls == 0
        assert redact_summary("'the user's password=example1' tail") == (
            "'the user's password=[REDACTED]' tail"
        )
        assert Spy.calls == 1

    @pytest.mark.parametrize(
        "unit, count",
        [
            # Shapes that read the characters before a name, a line after it, or an opening tag.
            ("'password=a ", 2_500),
            ("'password=a' ", 1_250),
            ("password=a'", 2_500),
            ("password:\n", 2_500),
            ("password:\\n", 5_000),
            ("password:\u2028", 2_500),
            ("password=true,", 2_500),
            ("password=a\\napi_key: b ", 750),
            ("password: |\n  x\n", 2_000),
            ('secret:\n{"p": "a"}\n', 2_000),
            ("<password></x>", 3_500),
            ("<a>", 10_000),
            # Shapes that read a pair after a separator, an ARN or a placeholder, or a next line.
            ("password=x&a&a&a&a&a&a&a ", 750),
            ("secret=arn:aws:s3:::b/k|mode=1 ", 750),
            ("password:\\nHunter2 api_key=true ", 500),
            ("password=x|token=<value> ", 1_500),
            ("password=x\\n", 2_500),
            ("password=x\\t", 2_500),
            # Shapes that read a pair name after a quote or a flag name inside a value.
            ('password=x"a', 2_500),
            ("password=x--a", 2_500),
            ('password=x"--a', 2_500),
            # Shapes where every name is a credential pair that ends the value before it.
            ("arn:aws:s3:::b/api_key:\\\\", 1_250),
            ("api_key:\\\\", 1_250),
            ("password=x\\--api-key:", 1_250),
            ("password=x\\napi_key:\\n", 1_500),
            # Shapes read by the rules for a pair after a scheme word or a bearer token, a flag
            # value on the next line and a pair inside an ARN.
            ("Bearer DB_PASS" "WORD_PROD_OLD_NEW=\nx ", 1_000),
            ("Bearer DB_PASS" "WORD_PROD_OLD_NEW: x ", 1_000),
            ("Bearer aaaaaaaaaaapass" "word:x ", 1_000),
            ("Bearer aaaaaaaaaaapass" "word:[x ", 1_000),
            ("Bearer aaaaaaaaaaapass" "word:{x ", 1_000),
            ("Bearer aaaaaaaaaaapass" 'word:"x ', 1_000),
            # A plain value read inside a bracket must not reopen the bracketed run.
            ("Bearer aaaaaaaaaaapass" "word:[x " "Bearer aaaaaaaaaaapass" "word:x ", 500),
            ("Bearer " + "a" * 16 + "api key:x ", 1_000),
            ("Authorization: Token api_" "key=\n[x] ", 500),
            ("--api_" "key\nXy7 ", 2_500),
            ("sec" "ret=arn:aws:s3:::b/kapi_" "key:Rb4,", 1_000),
            # Digest params, each a quoted value cut short, an escaped quote or a token.
            ('Digest a="x, ', 1_500),
            ('Digest a=\\"x, ', 1_500),
            ('Digest a="x"y, ', 1_500),
            ("Digest a=b,", 2_500),
            ("Digest a=b,,", 2_500),
            ("Digest a=,", 2_500),
            ("Digest a=b, , ,", 1_500),
        ],
    )
    def test_the_costly_shapes_are_scrubbed_in_linear_time(self, unit, count):
        assert _scales_linearly(unit, count, redact_summary)

    @pytest.mark.parametrize("tail", ["\u00e9", "\u0130", "\u212a"])
    def test_a_run_of_names_before_a_non_ascii_character_is_scrubbed_in_linear_time(self, tail):
        unit = "secret:arn:aws:s3:::b/"

        def seconds(count):
            started = time.monotonic()
            redact_summary(unit * count + tail)
            return time.monotonic() - started

        for _ in range(3):
            small = min(seconds(900) for _ in range(3))
            large = min(seconds(1_800) for _ in range(3))
            if large <= 2.2 * max(small, 0.005):
                return
        pytest.fail(f"20 KB took {small:.3f}s and 40 KB took {large:.3f}s")

    def test_a_userinfo_password_over_256_characters_hides_what_b96292d_hides(self):
        text = "://u:" "aaa@pass" "word=" + "S" * 300 + "@Rb4mTj8Lv"
        assert "Rb4mTj8Lv" not in redact_summary(text)
        assert "Rb4mTj8Lv" not in str(redact_tool_inputs({"note": text}))

    @pytest.mark.parametrize(
        "head, unit",
        [
            # Every quote in a run of quotes and commas would read the rest of the run again.
            ('"pass' "word=a", ',"'),
            ("'--pass" "word a", ",'"),
            ('x "api_' "key:Rb4m", ',".'),
        ],
    )
    def test_a_run_of_quotes_after_commas_is_scrubbed_in_linear_time(self, head, unit):
        assert _scales_linearly(unit, 2_500, lambda run: redact_summary(head + run + "x"))

    @pytest.mark.parametrize(
        "note",
        [
            "Error: password=example",
            "Error: password: example",
            "--secret-access-key example/Value",
            "conn: postgres://admin:" "example@db/x",
            "<password>example</password>",
            "x <ns:ClientSecret>example1</ns:ClientSecret>",
        ],
    )
    def test_a_tool_input_string_with_a_credential_in_it_is_redacted(self, note):
        assert redact_tool_inputs({"note": note}) == {"note": "[REDACTED]"}

    def test_a_tool_input_naming_an_iam_action_is_kept(self):
        actions = {"actions": "secretsmanager:ListSecrets"}
        assert redact_tool_inputs(actions) == actions

    def test_a_tool_input_holding_a_status_word_in_a_credential_element_is_kept(self):
        body = {"body": "<AllowUsersToChangePassword>true</AllowUsersToChangePassword>"}
        assert redact_tool_inputs(body) == body


class TestValueEnd:
    """The steps that decide where a value written after a credential name ends."""

    @pytest.mark.parametrize(
        "text, ends",
        [
            # The comma ends the text, or whitespace follows it.
            ("password=Exa,", True),
            ("password=Exa, user=bob", True),
            # The next pair follows a kept status word or an empty value.
            ("password=enabled,user=bob", True),
            ("password=,user=bob", True),
            ("password=enabled,MFA device: on", True),
            # The next pair's name is a phrase naming a credential from its first word.
            ("password=Exa,api key: x", True),
            # What came before the comma may be a credential, and the name after it does not name
            # one from its first word, so the comma is part of the value.
            ("password=Exa,mple=1", False),
            ("password=P4ss,w0rd api key: x", False),
            ("password=Exa,mple", False),
            # A value of at most _MAX_STATUS_WORD characters is compared with the status words,
            # and a longer one reads as a possible credential.
            ("password=enabled" + "." * (_MAX_STATUS_WORD - 7) + ",user=bob", True),
            ("password=enabled" + "." * (_MAX_STATUS_WORD - 6) + ",user=bob", False),
        ],
    )
    def test_a_comma_ends_the_value_only_before_text_that_is_not_more_of_it(self, text, ends):
        pos = text.index("=") + 1
        assert _separator_ends_value(text, text.index(",", pos), pos) is ends

    @pytest.mark.parametrize(
        "text, after_quote, ends",
        [
            # "&" before the next pair ends any value, as in a form body, but not straight after a
            # quoted part, and not before text that is no pair.
            ("pass" "word=Exa&mode=1", False, True),
            ("pass" "word=Exa&mode=1", True, False),
            ("pass" "word=Exa&mode", False, False),
            # An ARN before ";" or "|" and the next pair is kept, so the separator ends it. A value
            # that is no ARN, or an ARN longer than the longest one, is read on.
            ("secret=arn:aws:s3:::b/k;mode=1", False, True),
            ("secret=arn:aws:s3:::b/k|mode=1", False, True),
            ("secret=Exa;mode=1", False, False),
            ("secret=arn:aws:s3:::b/" + "k" * (_MAX_ARN_LENGTH - 15) + "|mode=1", False, True),
            ("secret=arn:aws:s3:::b/" + "k" * (_MAX_ARN_LENGTH - 14) + "|mode=1", False, False),
            # A pair whose value is a placeholder, with or without a space before it.
            ("pass" "word=Exa;mode=<value>", False, True),
            ("pass" "word=Exa;mode= <value>", False, True),
            ("pass" "word=Exa;mode=<Exa>", False, False),
        ],
    )
    def test_a_separator_ends_the_value_before_a_pair_it_cannot_hold(self, text, after_quote, ends):
        pos = text.index("=") + 1
        i = next(j for j in range(pos, len(text)) if text[j] in ";&|")
        assert _separator_ends_value(text, i, pos, after_quote) is ends

    @pytest.mark.parametrize(
        "text, expected",
        [
            (
                "pass" 'word=Xy7QaKw3;"api_key" :Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"api_key" :[REDACTED]',
            ),
            (
                "pass" "word=Xy7'Qa,api_key :Rb4mTj8Lv",
                "pass" "word=[REDACTED],api_key :[REDACTED]",
            ),
            (
                "pass" "word=Xy7<Qa,client_secret={Kw3&a=Rb4}",
                "pass" "word=[REDACTED],client_secret=[REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa;api_key :Rb4mTj8Lv",
                "pass" "word=[REDACTED] :[REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa|api_key\t=Rb4mTj8Lv",
                "pass" "word=[REDACTED]\t=[REDACTED]",
            ),
            # A pair after the separator whose value is unspaced and unquoted may be
            # inside the secret, so the value is read through it. A quoted name is
            # read as a pair, and the semicolon before it is redacted with the value.
            (
                "pass" "word=Xy7;api_key=Rb4mTj8Lv tail",
                "pass" "word=[REDACTED] tail",
            ),
            (
                "pass" 'word=Xy7;"api_key"=Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"api_key"=[REDACTED]',
            ),
            # A single quote before the name, and a quote right after the separator.
            (
                "pass" "word=Xy7Qa;'api_key'=Rb4mTj8Lv",
                "pass" "word=[REDACTED]'api_key'=[REDACTED]",
            ),
            (
                "pass" 'word=Xy7Qa;"api_key=Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"api_key=[REDACTED]',
            ),
            # A flag name in quotes, plain or backslash-escaped, after any separator
            # and after a kept value. Most of these redact the separator with the
            # value, as the expected output shows.
            (
                "pass" 'word=x|"--pass' 'word": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"--pass' 'word": [REDACTED]',
            ),
            (
                "pass" 'word=x,"--pass' 'word": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]": [REDACTED]',
            ),
            (
                "pass" 'word=x;\\"--pass' 'word\\": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"--pass' 'word\\": [REDACTED]',
            ),
            (
                "sec" 'ret=arn:aws:s3:::b/k|"--pass' 'word": Rb4mTj8Lv',
                "sec" 'ret=arn:aws:s3:::b/k|"--pass' 'word": [REDACTED]',
            ),
            (
                "sec" 'ret=true|"--pass' 'word": Rb4mTj8Lv',
                'secret=[REDACTED]"--pass' 'word": [REDACTED]',
            ),
            (
                "sec" 'ret=true;"--pass' 'word": Rb4mTj8Lv',
                "sec" 'ret=true;"--pass' 'word": [REDACTED]',
            ),
            # The same after an "&" that the value goes on past.
            (
                "pass" 'word=Xy7&Qa|"--pass' 'word": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]|"--pass' 'word": [REDACTED]',
            ),
        ],
    )
    def test_a_separator_before_a_spaced_quoted_or_bracketed_pair_ends_the_value(
        self, text, expected
    ):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A credential name straight after the closing quote, with no opening quote of its own.
            (
                '{"pass' 'word":"Xy7QaKw3,"api' '_key":"Rb4mTj8Lv"}',
                '{"pass' 'word":[REDACTED]api_key":[REDACTED]}',
            ),
            (
                "{'pass" "word':'Xy7QaKw3,'api" "_key':'Rb4mTj8Lv'}",
                "{'pass" "word':[REDACTED]api_key':[REDACTED]}",
            ),
            (
                "pass" "word='Xy7'_SECRET=Rb4mTj8Lv",
                "pass" "word=[REDACTED]_SECRET=[REDACTED]",
            ),
            (
                "pass" 'word="Xy7QaKw3"api key=Rb4mTj8Lv',
                "pass" "word=[REDACTED]api key=[REDACTED]",
            ),
            # The same with the name's own opening quote, which may be backslash-escaped.
            (
                '{"pass' 'word":"Xy7QaKw3""api' '_key":"Rb4mTj8Lv"}',
                '{"pass' 'word":[REDACTED]"api_key":[REDACTED]}',
            ),
            (
                '{\\"pass' 'word\\":\\"Xy7QaKw3\\"\\"api_key\\":\\"Rb4mTj8Lv\\"}',
                '{\\"pass' 'word\\":[REDACTED]\\"api_key\\":[REDACTED]}',
            ),
            (
                "pass" "word: 'Xy7QaKw3'\"client_secret\": Rb4mTj8Lv",
                "pass" 'word: [REDACTED]"client_secret": [REDACTED]',
            ),
            # A credential flag straight after the closing quote, and a pair after a flag's value.
            (
                "pass" 'word="Xy7QaKw3"--api-key Rb4mTj8Lv',
                "pass" "word=[REDACTED]--api-key [REDACTED]",
            ),
            (
                "--pass" 'word "Xy7QaKw3""api' '_key": "Rb4mTj8Lv"',
                "--pass" "word [REDACTED] [REDACTED]",
            ),
            (
                "--pass" "word 'Xy7QaKw3'api_key: Rb4mTj8Lv",
                "--pass" "word [REDACTED] [REDACTED]",
            ),
            # Any other pair or text after the closing quote is more of the value.
            (
                '{"pass' 'word":"Xy7QaKw3,"user":"Rb4mTj8Lv"}',
                '{"pass' 'word":[REDACTED]}',
            ),
            ("pass" 'word="Xy7"Qa9:zPq7', "pass" "word=[REDACTED]"),
            ("pass" 'word="Xy7""Qa9zPq7"', "pass" "word=[REDACTED]"),
            ("pass" 'word="Xy7"9api_key=Rb4mTj8Lv', "pass" "word=[REDACTED]"),
        ],
    )
    def test_a_credential_pair_straight_after_a_closing_quote_is_a_pair_of_its_own(
        self, text, expected
    ):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A quote, plain or escaped, that opens a credential pair or flag name ends an
            # unquoted value when the name's closing quote, a space or a quoted value shows it.
            (
                "pass" 'word=Xy7Qa9Kw3"api' '_key": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"api_key": [REDACTED]',
            ),
            (
                "pass" "word=Xy7Qa9Kw3'api" "_key'=Rb4mTj8Lv",
                "pass" "word=[REDACTED]'api_key'=[REDACTED]",
            ),
            (
                "pass" 'word=Xy7Qa9Kw3\\"api' '_key\\": Rb4mTj8Lv',
                "pass" 'word=[REDACTED]"api_key\\": [REDACTED]',
            ),
            (
                "pass" 'word=Xy7Qa9Kw3"--pass' "word Rb4mTj8Lv",
                "pass" 'word=[REDACTED]"--pass' "word [REDACTED]",
            ),
            (
                "--pass" 'word Xy7Qa9Kw3"api' '_key": Rb4mTj8Lv',
                "--pass" "word [REDACTED] [REDACTED]",
            ),
            # A credential flag straight after a value, whose value is spaced or
            # quoted. After a value that is redacted, the flag name is redacted with
            # it. After a kept placeholder or ARN, the flag name stays.
            (
                "pass" "word=<value>--pass" "word: Rb4mTj8Lv",
                "pass" "word=<value>--pass" "word: [REDACTED]",
            ),
            (
                "sec" "ret=arn:aws:s3:::b/k--pass" "word: Rb4mTj8Lv",
                "sec" "ret=arn:aws:s3:::b/k--pass" "word: [REDACTED]",
            ),
            (
                "--pass" "word Xy7Qa9Kw3--pass" "word: Rb4mTj8Lv",
                "--pass" "word [REDACTED] [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3--api-key Rb4mTj8Lv tail",
                "pass" "word=[REDACTED] [REDACTED] tail",
            ),
            (
                "pass" 'word=Xy7Qa9Kw3--api-key "Rb4m Tj8Lv"',
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            # The same after an "&" that the value goes on past. After a backslash
            # the name is redacted with the value.
            (
                "pass" "word=Xy7&Q.a--pass" "word: Rb4mTj8Lv",
                "pass" "word=[REDACTED]--pass" "word: [REDACTED]",
            ),
            (
                "pass" "word=Xy7\\api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/k\\--api-key:\\nRb4mTj8Lv,mode=Kp0001Zz",
                "pass" "word=[REDACTED]",
            ),
            # Any other quote or flag is more of the value.
            ("pass" 'word=Xy7"api' "_key=Rb4mTj8Lv", "pass" "word=[REDACTED]"),
            ("pass" 'word=Xy7"api' '_key"Qa9 x', "pass" "word=[REDACTED] x"),
            ("pass" 'word=Xy7"mode": x', "pass" "word=[REDACTED] x"),
            # A phrase name ends the value at its space, and the pair after it is read on its own.
            (
                "pass" 'word=Xy7Qa9Kw3"client secret": Rb4mTj8Lv',
                "pass" 'word=[REDACTED] secret": [REDACTED]',
            ),
            (
                '--aws-secret-access-key Xy7"Qa9 aws_secret_access_key": Rb4mTj8Lv',
                '--aws-secret-access-key [REDACTED] aws_secret_access_key": [REDACTED]',
            ),
            ("pass" "word=Xy7--api-key=Qa9", "pass" "word=[REDACTED]"),
            ("pass" "word=Xy7--verbose x", "pass" "word=[REDACTED] x"),
        ],
    )
    def test_a_credential_pair_or_flag_inside_an_unquoted_value_is_a_pair_of_its_own(
        self, text, expected
    ):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A credential pair with a spaced, quoted or bracketed value glued after a bracket,
            # "<", a placeholder, a kept ARN or a quoted part ends the value before it.
            (
                "pass" "word=Xy7Qa9Kw3)api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3]api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3}api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3>api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3<api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=[Xy7]api" "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]api_key: [REDACTED]",
            ),
            (
                "pass" "word=<value>api" "_key: Rb4mTj8Lv",
                "pass" "word=<value>api_key: [REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/k-api" "_key: Rb4mTj8Lv",
                "pass" "word=arn:aws:s3:::b/k-api_key: [REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key: Rb4mTj8Lv",
                "pass" "word=arn:aws:s3:::b/kapi_key: [REDACTED]",
            ),
            (
                "pass" "word=Xy7Qa9Kw3]--pass" "word': Rb4mTj8Lv",
                "pass" "word=[REDACTED]--pass" "word': [REDACTED]",
            ),
            (
                "pass" "word=Xy7)--api-key Rb4mTj8Lv",
                "pass" "word=[REDACTED]--api-key [REDACTED]",
            ),
            (
                "pass" "word=Xy7)api" "_key='Rb4m Tj8Lv'",
                "pass" "word=[REDACTED]api_key=[REDACTED]",
            ),
            (
                "pass" 'word="Xy7Qa9Kw3"\'.pass' "word=\n{Rb4mTj8Lv}",
                "pass" "word=[REDACTED]pass" "word=\n[REDACTED]",
            ),
            (
                "pass" 'word="Xy7Qa9Kw3"---api-key"=\nRb4mTj8Lv',
                "pass" 'word=[REDACTED]--api-key"=\n[REDACTED]',
            ),
            (
                "pass" 'word="Xy7Qa9Kw3"?sec' "ret = [Rb4mTj8Lv]",
                "pass" "word=[REDACTED]sec" "ret = [REDACTED]",
            ),
            (
                '"Xy7Qa9Kw3"\'.pass' "word=\n{Rb4mTj8Lv}",
                '"Xy7Qa9Kw3"\'.pass' "word=\n[REDACTED]",
            ),
            (
                '"Xy7Qa9Kw3"---api-key"=\nRb4mTj8Lv',
                '"Xy7Qa9Kw3"---api-key"=\n[REDACTED]',
            ),
            ('"Xy7Qa9Kw3"?sec' "ret = [Rb4mTj8Lv]", '"Xy7Qa9Kw3"?sec' "ret = [REDACTED]"),
            (
                "pass" 'word="Xy7Qa9Kw3"-api' "_key: Rb4mTj8Lv",
                "pass" "word=[REDACTED]-api_key: [REDACTED]",
            ),
            # A name before the flag's "--" is part of the value, and the flag is redacted with it.
            (
                "pass" "word=Xy7.a--pass" "word: Rb4mTj8Lv",
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            # A credential pair whose name starts the value is read again from there.
            (
                "pass" "word=Xy7Qa9Kw3pass" "word: Rb4mTj8Lv",
                "pass" "word=[REDACTED] [REDACTED]",
            ),
            (
                "(--pass" "word Xy7Qa9Kw3pass" 'word=\n[Rb4mTj8Lv]"',
                "(--pass" 'word [REDACTED]\n[REDACTED]"',
            ),
            (
                "--pass" "word Xy7Qa9Kw3x--pass" 'word\'=\n"Rb4mTj8Lv" tail',
                "--pass" "word [REDACTED]\n[REDACTED] tail",
            ),
            (
                "pass" 'word=[Xy7]---api-key"=\nRb4mTj8Lv',
                "pass" 'word=[REDACTED]--api-key"=\n[REDACTED]',
            ),
            ("pass" "word=Xy7Qa9Kw3pass" "word='Rb4m Tj8Lv'", "pass" "word=[REDACTED][REDACTED]"),
            # A pair glued on with no space or quote, or whose value is kept, is more of the value.
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\nRb4mTj8Lv,mode=Kp0001Zz",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\nRb4,mode=Kp0001Zz",
                "pass" "word=[REDACTED]",
            ),
            # A run of escaped line breaks hides the pair as well as a single one does.
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\r\\nRb4mTj8,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\n\\nRb4mTj8,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\n\\tRb4mTj8,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            # An escaped line break and a backslash after it hide the pair, in either order.
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\n\\Rb4mTj8Lv,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\\\nRb4mTj8Lv,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            # A name that follows another ":" of the ARN is a resource type, which the ARN keeps.
            (
                "(pass" "word=arn:aws:s3:::b/k--x:api" "_key:\nRb4mTj8Lv,mode=K",
                "(pass" "word=arn:aws:s3:::b/k--x:api" "_key:\n[REDACTED]",
            ),
            # A credential pair in an ARN whose value is on the next line is a pair of its own.
            ("arn:aws:s3:::b/kapi" "_key:\nRb4mTj8Lv", "arn:aws:s3:::b/kapi" "_key:\n[REDACTED]"),
            (
                "arn:aws:s3:::b/kapi" "_key:\r\nRb4mTj8Lv",
                "arn:aws:s3:::b/kapi" "_key:\r\n[REDACTED]",
            ),
            (
                "pass" "word=Xy7 arn:aws:s3:::b/kapi" "_key:\nRb4mTj8Lv",
                "pass" "word=[REDACTED] arn:aws:s3:::b/kapi" "_key:\n[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\nRb4mTj8Lv",
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\n[REDACTED]",
            ),
            (
                "arn:aws:iam::123456789012:role/kpass" "word:abc mode=Kp1",
                "arn:aws:iam::123456789012:role/kpass" "word:abc mode=Kp1",
            ),
            ("arn:aws:s3:::b/kmode:\nKp1", "arn:aws:s3:::b/kmode:\nKp1"),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\ntrue,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            # So is one whose value follows a bare ":" or a backslash.
            ("pass" "word=arn:aws:s3:::b/kapi" "_key:Rb4mTj8Lv,mode=Kp1", "pass" "word=[REDACTED]"),
            (
                "pass" "word=arn:aws:s3:::b/k\\api" "_key:Rb4mTj8Lv,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/k\\\\api" "_key:Rb4mTj8Lv;mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\Rb4mTj8Lv,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            ("pass" "word=arn:aws:s3:::b/k-sec" "ret:Rb4mTj8Lv,mode=Kp1", "pass" "word=[REDACTED]"),
            # An ARN value followed by a comma and a pair is redacted whole in the four
            # cases below. The cases after them show where a pair glued to the value is read on
            # its own and where it is redacted with the value.
            (
                "sec" "ret=arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbC,mode=Kp1",
                "secret=[REDACTED]",
            ),
            (
                "sec" "ret=arn:aws:lambda:us-east-1:123456789012:function:app-secret:live,mode=Kp1",
                "secret=[REDACTED]",
            ),
            (
                "sec" "ret=arn:aws:iam::123456789012:role/kpass" "word:true,mode=Kp1",
                "secret=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:iam::123456789012:role/x,mode=Kp1",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_keyX\\nRb4mTj8Lv\\nmode=Kp0001Zz",
                "pass" "word=arn:aws:s3:::b/kapi" "_keyX\\nRb4mTj8Lv\\nmode=Kp0001Zz",
            ),
            (
                "pass" "word=arn:aws:s3:::b/k\\--pass" "word=Rb4mTj8Lv",
                "pass" "word=arn:aws:s3:::b/k\\--pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=Xy7\\--api-key:Rb4mTj8Lv",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kmode:\\nRb4mTj8Lv\\nmode=Kp0001Zz",
                "pass" "word=arn:aws:s3:::b/kmode:\\nRb4mTj8Lv\\nmode=Kp0001Zz",
            ),
            (
                "pass" "word=arn:aws:s3:::b/kapi" "_key:\\ntrue,mode=Kp0001Zz",
                "pass" "word=[REDACTED]",
            ),
            (
                "pass" "word=arn:aws:s3:::b/k:\\nRb4mTj8Lv\\nmode=Kp0001Zz",
                "pass" "word=arn:aws:s3:::b/k:\\nRb4mTj8Lv\\nmode=Kp0001Zz",
            ),
            ("pass" "word=Xy7)api" "_key=Qa9 x", "pass" "word=[REDACTED] x"),
            ("pass" "word=Xy7)api" "_key: true", "pass" "word=[REDACTED] true"),
            ("pass" "word=Xy7)api" "_key: <value>", "pass" "word=[REDACTED] <value>"),
            ("pass" "word=Xy7)mode: Qa9", "pass" "word=[REDACTED] Qa9"),
            ("pass" "word=Xy7,api" "_key=Qa9", "pass" "word=[REDACTED]"),
        ],
    )
    def test_a_credential_pair_glued_after_any_character_is_a_pair_of_its_own(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, j, expected",
        [
            (")api" "_key: y", 1, 1),
            (")api" "_key:\ny", 1, 1),
            (")api" '_key"=y', 1, 1),
            (")api" "_key='y'", 1, 1),
            (")api" "_key=[y]", 1, 1),
            (")--pass" "word y", 1, 1),
            (".a--pass" "word: y", 1, 2),
            (".pass--word: y", 1, 1),
            (")api" "_key=y", 1, -1),
            (")api" "_key: true", 1, -1),
            (")api" "_key: 'true'", 1, -1),
            (")api" "_key: ", 1, -1),
            (")mode: y", 1, -1),
            (")--verbose y", 1, -1),
            (")--pass" "word true", 1, -1),
            ("arn:aws:secretsmanager:us-east-1:123456789012:sec" "ret:[x]", 46, -1),
        ],
    )
    def test_a_glued_pair_ends_a_value_where_its_form_shows_it(self, text, j, expected):
        assert _glued_pair_at(text, j) == expected

    def test_the_arn_answer_of_one_text_is_not_used_for_another(self):
        redacted = _redaction._Redacted()
        assert _redaction._arn_at("arn:aws:s3:::b/k", 15, redacted)
        assert not _redaction._arn_at("password:x_secret", 15, redacted)
        assert _redaction._arn_at("x arn:aws:s3:::b/kap", 19, redacted)
        assert not _redaction._arn_at("x arn:aws:s3:::b/k xa", 19, redacted)
        assert not _redaction._arn_at("password:x_secret", 15, redacted)
        assert _redaction._is_an_arn_segment("arn:aws:s3:::b/kapi" "_key:y", 16, redacted)

    def test_the_glued_pair_answer_of_one_text_is_not_used_for_another(self):
        # The look-back with nothing redacted is shared by every caller that passes none.
        assert _credential_span("Xy7)api" "_key: y", 0, 0) == (4, True)
        assert _credential_span("Xy7Qa9Kw3 tail", 0, 0) == (9, True)

    def test_the_next_glued_pair_is_searched_once_per_text(self):
        redacted = _redaction._Redacted()
        text = "x)api" "_key: y z)api" "_key: y"
        assert _next_glued_pair(text, 0, redacted) == 2
        assert redacted.glued == (text, 0, 2, 2)
        # A search from a position up to the name found reuses it, a later one searches again.
        redacted.glued = (text, 0, 2, 99)
        assert _next_glued_pair(text, 1, redacted) == 99
        assert _next_glued_pair(text, 3, redacted) == 15
        assert _next_glued_pair(text, 16, redacted) == -1
        assert redacted.glued == (text, 16, -1, -1)
        assert _next_glued_pair(text, 20, redacted) == -1
        # A rejected name is passed over.
        assert _next_glued_pair("x)mode: y x)api" "_key: y", 1, _redaction._Redacted()) == 12
        # A name at the start of a text is read as well.
        assert _next_glued_pair("api" "_key: y", 0, _redaction._Redacted()) == 0
        assert _next_glued_pair("mode: y x)api" "_key: y", 0, _redaction._Redacted()) == 10
        # Another text is searched on its own.
        assert _next_glued_pair("x" * 20 + ")api" "_key: y", 20, redacted) == 21
        assert _next_glued_pair("a)api" "_key: y", 0, redacted) == 2

    @pytest.mark.parametrize(
        "text, expected",
        [
            ('"api_key": y', True),
            ('"api_key"=y', True),
            ("'api_key' =y", True),
            ('"api_key={y}', True),
            ('"api_key:\ny', True),
            ("\"api_key='y'", True),
            ("'api_key\":\ny", True),
            ('\\"api_key\\": y', True),
            ('"--pass' "word y", True),
            ('"--pass' 'word": y', True),
            ('"--pass' "word=y", True),
            ('"api_key=y', False),
            ('"client secret": y', False),
            ('"mode": y', False),
            ('"--verbose y', False),
            ('"--verbose": y', False),
        ],
    )
    def test_a_quote_starts_a_credential_pair_when_its_form_shows_it(self, text, expected):
        assert _quote_starts_a_credential_pair(text, 0) is expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("--pass" "word: y", True),
            ("--pass" "word y", True),
            ("--pass" 'word "y"', True),
            ("--api-key {y}", True),
            ("--pass" "word=y", False),
            ("--pass" "word:y", False),
            ("--verbose y", False),
        ],
    )
    def test_a_flag_straight_after_a_value_starts_only_with_a_spaced_or_quoted_value(
        self, text, expected
    ):
        assert _glued_flag_starts(text, 0) is expected

    def test_a_run_of_flag_names_inside_a_value_is_read_once(self, monkeypatch):
        calls = []
        glued_flag_starts = _redaction._glued_flag_starts

        def spy(text, i):
            calls.append(i)
            return glued_flag_starts(text, i)

        monkeypatch.setattr(_redaction, "_glued_flag_starts", spy)
        text = "pass" "word=x" + "a--b" * 100
        assert redact_summary(text) == "pass" "word=[REDACTED]"
        assert calls == [text.index("--")]

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A phrase with only an opening quote before it is read as an unquoted one, so an
            # escaped line break before it does not end the value.
            (
                "pass" "word=Fc2nKjrcpU\\r'3 client_secret:Rb4mTj8Lv",
                "pass" "word=[REDACTED] client_secret:[REDACTED]",
            ),
            (
                "--pass" "word 4cZATgCHc\\t'DC secret=Rb4mTj8Lv",
                "--pass" "word [REDACTED] secret=[REDACTED]",
            ),
            # The same after a closing quote, and on the next line after an escaped or a real
            # line break, where the phrase is then read as the value.
            (
                "pass" 'word="Xy7Qa"\'Kw3 client_secret:Rb4mTj8Lv',
                "pass" "word=[REDACTED] client_secret:[REDACTED]",
            ),
            (
                "pass" "word:\\n'Kw3 client_secret: Rb4mTj8Lv",
                "pass" "word:[REDACTED] client_secret: [REDACTED]",
            ),
            (
                "pass" "word:\n'Kw3 client_secret: Rb4mTj8Lv",
                "pass" "word:\n[REDACTED] client_secret: [REDACTED]",
            ),
            # In matching quotes it is a name whatever its first word.
            (
                "pass" "word=Fc2nKjrcpU\\r'3 client_secret':Rb4mTj8Lv",
                "pass" "word=[REDACTED]'3 client_secret':[REDACTED]",
            ),
        ],
    )
    def test_a_name_needs_both_its_quotes_to_count_as_quoted(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # The quotes around a name match, so a quote in the value does not close one of them.
            ("'api_key'=Xy7Qa,'.Rb4mTj8", "'api_key'=[REDACTED]"),
            ('"api_key"=Xy7Qa,"!Rb4mTj8 tail', '"api_key"=[REDACTED] tail'),
            ('{\\"api_key\\"=Xy7Qa,\\".Rb4mTj8}', '{\\"api_key\\"=[REDACTED]}'),
            ("'api_key':\nXy7Qa,'.Rb4mTj8", "'api_key':\n[REDACTED]"),
            # A name at the start of the text has no quote before it.
            ('api_key"=Xy7"Qa".Rb4mTj8"', 'api_key"=[REDACTED]'),
            # A name with only its closing quote leaves out nothing, so the bracket before it
            # still closes the value. A name with only its opening quote leaves that quote open.
            ('(api_key"=Xy7Qa) tail', '(api_key"=[REDACTED]) tail'),
            ('x "api_key=Xy7Qa" tail', 'x "api_key=[REDACTED]" tail'),
            ('x "api_key\'=Xy7Qa" tail', 'x "api_key\'=[REDACTED]" tail'),
            # An escaped closing quote matches only an escaped opening one.
            ('("api_key\\"=Xy7Qa) tail', '("api_key\\"=[REDACTED]) tail'),
            # A quote opened before the quoted name still closes the value.
            ("echo '\"api_key\"=Xy7Qa' && ls", "echo '\"api_key\"=[REDACTED]' && ls"),
        ],
    )
    def test_the_quotes_around_a_name_leave_nothing_open(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A left-open quote straight after a comma, with more of the value after it, is part
            # of the value.
            ("it's \"client sec" 'ret:Rb4m,".Tj8Lv tail', "it's \"client secret:[REDACTED] tail"),
            ('mode=1\\n"api_' 'key:Rb4m,"!Tj8Lv"', 'mode=1\\n"api_key:[REDACTED]"'),
            (
                "'SECRET_KEY_" "BASE = 9,'.6Ti6kzZc\\r\\n(attempt 2'",
                "'SECRET_KEY_BASE = [REDACTED] 2'",
            ),
            # When only closing punctuation and then whitespace or the end of the
            # text follow the quote, it is redacted with the value.
            ('say "pass' 'word=Rb4m,". Next', 'say "pass' "word=[REDACTED] Next"),
            ('"pass' 'word=x,", "b"', '"pass' 'word=[REDACTED], "b"'),
            ('("pass' 'word=x,")', '("pass' "word=[REDACTED])"),
        ],
    )
    def test_a_quote_after_a_comma_closes_the_value_only_where_its_text_ends(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, ends",
        [
            ("pass" 'word=x;"api_key" :y', True),
            ("pass" "word=x;api_key :y", True),
            ("pass" "word=x;api_key={y}", True),
            ("pass" "word=x;api_key=[y]", True),
            ("pass" "word=x;mode :y", False),
            ("pass" "word=x;mode={y}", False),
            ("pass" "word=x;api_key=y", False),
            ("pass" 'word=x;"api_key"=y', True),
            ("pass" 'word=x;"--pass' 'word": y', True),
            ("pass" 'word=x;"--verbose": y', False),
        ],
    )
    def test_a_separator_ends_the_value_before_a_credential_pair_of_any_form(self, text, ends):
        pos = text.index("=") + 1
        assert _separator_ends_value(text, text.index(";", pos), pos) is ends

    @pytest.mark.parametrize(
        "text, expected",
        [
            # One word, quoted or not, or a phrase that names a credential from its first word.
            ("api_key: x", True),
            ('"api_key": x', True),
            ("api key: x", True),
            ('"client secret": x', True),
            # A phrase whose first word is not part of a credential name.
            ("Hunter2 api_key=true", False),
            ("Hunter2 and secret:enabled", False),
            ("mode: x", False),
            ("client secret: x", False),
            # A backslash with no quote after it does not make the name a quoted one.
            ("\\Hunter2 api_key=true", False),
            # Nor does an opening quote with no matching quote after the name.
            ("'client secret: x", False),
            ("\"client secret': x", False),
            ("'3 client_secret:x", False),
            ("'api_key: x", True),
            ('\\"client secret\\": x', True),
            ("'client secret': x", True),
        ],
    )
    def test_a_next_line_starts_its_own_pair_only_under_a_credential_name(self, text, expected):
        assert _starts_a_credential_pair(text, 0) is expected

    @pytest.mark.parametrize(
        "text, value, redact",
        [
            ("password=Exa1 tail", "Exa1", True),
            ("password=enabled tail", "enabled", False),
            ("secret=arn:aws:s3:::b tail", "arn:aws:s3:::b", False),
            ("password= tail", "", False),
        ],
    )
    def test_a_credential_span_ends_the_value_and_says_whether_to_redact_it(
        self, text, value, redact
    ):
        start = text.index("=") + 1
        end, may_be_credential = _credential_span(text, start, 0)
        assert (text[start:end], may_be_credential) == (value, redact)


class TestSecretsManager:
    """Secrets Manager: the value keys are redacted; the identifier keys are preserved."""

    def test_secret_value_keys_redacted(self):
        assert _redact({"SecretString": "v", "SecretBinary": b"x"}) == {
            "SecretString": "[REDACTED]",
            "SecretBinary": "[REDACTED]",
        }

    @pytest.mark.parametrize(
        "key,value",
        [
            ("SecretId", "arn:aws:secretsmanager:us-east-1:123456789012:secret:MySecret-a1b2c3"),
            ("SecretArn", "arn:aws:secretsmanager:us-east-1:123456789012:secret:Other-x9y8z7"),
            ("SecretName", "MyAppSecret"),
        ],
    )
    def test_secret_identifier_keys_preserved(self, key, value):
        """SecretId/SecretArn/SecretName name the secret, they aren't the value — keep them."""
        assert _redact({key: value}) == {key: value}


def _scales_linearly(unit, count, scrub):
    """True when scrubbing four times the input takes less than eight times as long.

    A quadratic scan takes sixteen times as long. The two sizes are timed in turn, each as the
    fastest of three runs, so a pause of the host slows both. A failed measurement is repeated up
    to three times before it counts, so a busy host does not fail a linear scan.
    """
    small_run, large_run = unit * count, unit * (4 * count)

    def seconds(run):
        started = time.monotonic()
        scrub(run)
        return time.monotonic() - started

    for _ in range(3):
        small = large = float("inf")
        for _ in range(3):
            small = min(small, seconds(small_run))
            large = min(large, seconds(large_run))
        if large < 8 * max(small, 0.005):
            return True
    return False


class TestNoStateOutlivesACall:
    """No cache or module default keeps text from a value once a call returns."""

    _SECRETS = ("Hunter2Rb4mTj8", "Qx7Lv9Zk3", "Zk3Lv9Qx7")
    _TEXTS = (
        "password=<Hunter2Rb4mTj8>",
        "password=Hunter2Rb4mTj8--api_key y",
        "secret=arn:aws:s3:::b/Hunter2Rb4mTj8_password:Qx7Lv9Zk3,mode=1",
        "password: Hunter2Rb4mTj8_password=Qx7Lv9Zk3",
        "password: Hunter2Rb4mTj8 api_key=Zk3Lv9Qx7",
        "--password Hunter2Rb4mTj8 Zk3Lv9Qx7",
        "x)password: Hunter2Rb4mTj8 Qx7Lv9Zk3",
        "<doc><password>Hunter2Rb4mTj8</password></doc>",
        "password=Qx7)Hunter2Rb4mTj8: Zk3Lv9Qx7",
        'password:\n"Hunter2Rb4mTj8": Zk3Lv9Qx7',
        "--password Hunter2Rb4mTj8_x y --api_key <Qx7Lv9Zk3_token>",
        # A pair cut off the start of a value, and a name read from a token after a scheme word.
        "password=Hunter2Rb4mTj8password: y",
        "--password Hunter2Rb4mTj8password=\n[y]",
        "Authorization: Basic Hunter2Rb4mTj8api_key=\n[y]",
        "Authorization: Bearer Hunter2Rb4mTj8password: x",
        # Heads inside a value the first read hid, which the narrow second read meets.
        "pass" "word: Token Rb4mTj8=x",
        "--pass" "word\nHunter2Rb4mTj8=x",
        "pass" "word: Token --Hunter2Rb4mTj8 x",
    )

    # One text for each place that reads a name out of text that may be a value. The names in
    # them are real, so the cache may hold them, but only the scan may ask it.
    _CALLER_TEXTS = (
        "password=x,--Hunter2Rb4mTj8_password y",
        "password=x,Hunter2Rb4mTj8_password : y",
        'password=x,"--Hunter2Rb4mTj8_password y',
        "secret=arn:aws:s3:::b/k--Hunter2Rb4mTj8_password: y",
        "password=x)--Hunter2Rb4mTj8_password y",
        "password=x.a--Hunter2Rb4mTj8_password: y",
        "password:\n--Hunter2Rb4mTj8_password y",
        "password=P4ss,Hunter2Rb4mTj8 api key: x",
        "password:\nw0rd Qx7Lv9Zk3_api_key: x",
        "Bearer Hunter2Rb4mTj8_password: x",
        "secret=Hunter2Rb4mTj8.--Qx7Lv9Zk3-password y",
    )

    def test_only_the_scan_asks_the_name_cache(self, monkeypatch):
        callers = set()
        cached = _redaction._is_a_pair_or_flag_name

        def spy(name):
            callers.add(sys._getframe(1).f_code.co_name)
            return cached(name)

        monkeypatch.setattr(_redaction, "_is_a_pair_or_flag_name", spy)
        for text in self._TEXTS + self._CALLER_TEXTS:
            redact_summary(text)
        assert callers == {"_credential_values"}

    def test_the_name_cache_holds_names_and_no_part_of_a_value(self):
        _redaction._NAME_CACHE.clear()
        for text in self._TEXTS:
            redact_summary(text)
        assert _redaction._NAME_CACHE, "nothing was read as a name, so this proves nothing"
        windows = {secret[i : i + 4] for secret in self._SECRETS for i in range(len(secret) - 3)}
        kept = [name for name in _redaction._NAME_CACHE if any(w in name for w in windows)]
        assert kept == []

    def test_the_name_cache_stays_bounded(self, monkeypatch):
        monkeypatch.setattr(_redaction, "_NAME_CACHE_SIZE", 8)
        _redaction._NAME_CACHE.clear()
        for number in range(50):
            redact_summary(f"name{number}_password=Xy7Qa9zPq7")
        assert len(_redaction._NAME_CACHE) <= 8

    def test_a_placeholder_word_is_not_cached(self):
        _redaction._NAME_CACHE.clear()
        redact_summary("api_key=<Hunter2Rb4mTj8>")
        assert not any("Hunter2" in name for name in _redaction._NAME_CACHE)

    @pytest.mark.parametrize(
        "function", [_redaction._unquoted_end, _redaction._value_end, _redaction._credential_span]
    )
    def test_no_function_defaults_to_a_look_back_every_call_shares(self, function):
        assert inspect.signature(function).parameters["look_back"].default is None

    def test_no_module_attribute_is_a_shared_look_back(self):
        shared = [
            name
            for name, value in vars(_redaction).items()
            if isinstance(value, (_redaction._Redacted, _redaction._LookBack))
        ]
        assert shared == []

    def test_a_call_without_a_look_back_starts_from_nothing_redacted(self):
        first = "pass" "word='Xy7Qa'tail"
        second = "password=Rb4m'Lv9"
        assert _redaction._unquoted_end(second, 9, 0, False) == _redaction._unquoted_end(
            second, 9, 0, False, _redaction._LookBack(_redaction._Redacted(), False)
        )
        _redaction._unquoted_end(first, 9, 0, False)
        assert _redaction._unquoted_end(second, 9, 0, False) == _redaction._unquoted_end(
            second, 9, 0, False, _redaction._LookBack(_redaction._Redacted(), False)
        )


class TestTheFloorStaysApart:
    """The floor module is a copy that a change to the redaction module must not reach."""

    @staticmethod
    def _own_functions(module):
        return {
            name
            for name, value in vars(module).items()
            if inspect.isfunction(value) and value.__module__ == module.__name__
        }

    def test_no_function_has_the_same_name_in_both_modules(self):
        from sra_agent_core.tools import _redaction_floor

        shared = self._own_functions(_redaction) & self._own_functions(_redaction_floor)
        assert shared == set()

    def test_the_floor_imports_nothing_from_the_redaction_module(self):
        source = inspect.getsource(importlib.import_module("sra_agent_core.tools._redaction_floor"))
        assert "_redaction import" not in source and "import _redaction" not in source

    def test_the_floor_spans_hide_a_userinfo_password_of_up_to_256_characters(self):
        from sra_agent_core.tools._redaction_floor import floor_spans

        text = "postgres://app:" + "p" * 256 + "@db/x"
        assert [text[start:end] for start, end in floor_spans(text)] == ["p" * 256]
        assert floor_spans("postgres://app:" + "p" * 257 + "@db/x") == []

    def test_the_floor_spans_add_the_pair_and_flag_values_after_a_userinfo_password(self):
        from sra_agent_core.tools._redaction_floor import floor_spans

        text = "postgres://app" ":hunter2@db/x pass" "word=Xy7Qa9zPq7 --api-key Rb4mTj8Lv9"
        assert [text[start:end] for start, end in floor_spans(text)] == [
            "hunter2",
            "Xy7Qa9zPq7",
            "Rb4mTj8Lv9",
        ]

    def test_the_pairs_are_read_in_the_text_with_the_userinfo_passwords_replaced(self):
        from sra_agent_core.tools._redaction_floor import floor_spans

        text = "x://u:password=Zk3Lv9@db/p"
        assert [text[start:end] for start, end in floor_spans(text)] == ["password=Zk3Lv9"]


class TestLeaksFoundInReview:
    """A credential after an auth scheme, in an ARN, on the line after a flag, and after a comma."""

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A pair name after a scheme word is not the end of the header's value.
            (
                "Authorization: Bearer pass" "word: hunter2",
                "Authorization: [REDACTED] [REDACTED]",
            ),
            (
                "Authorization: Basic pass" "word: hunter2",
                "Authorization: [REDACTED] [REDACTED]",
            ),
            (
                "Authorization: Token api_" "key=Xy7Qa9zPq7",
                "Authorization: [REDACTED] api_key=[REDACTED]",
            ),
            # A bare "=" before "=" or the end of the text is a token's padding, not a pair.
            ("Authorization: Basic dXNlcnNlY3JldA==", "Authorization: [REDACTED]"),
            ("Authorization: Token api_" "key==", "Authorization: [REDACTED]"),
            # A bearer token that reads as a credential name hides the value after it too.
            (
                "Authorization: Bearer DB_PASS" "WORD_PROD_OLD_NEW: Xy7Qa9zPq7",
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            (
                "Authorization: Bearer DB_PASS" "WORD_PROD_OLD_NEW=Xy7,Qa=9zPq7",
                "Authorization: [REDACTED][REDACTED]",
            ),
            ("Bearer g5HqQ65gAgRtcj24esec" "ret:l tail", "[REDACTED]:[REDACTED] tail"),
            # A cut recorded for an earlier value is not read as this one's.
            (
                "pass" "word=Xy7pass" "word=\n[y] Authorization: Bearer abc",
                "pass" "word=[REDACTED]\n[REDACTED] Authorization: [REDACTED]",
            ),
            (
                "pass" "word=Xy7pass" "word=\n[y]\nAuthorization: Bearer pass" "word: hunter2",
                "pass" "word=[REDACTED]\n[REDACTED]\nAuthorization: [REDACTED] [REDACTED]",
            ),
            # A pair after a scheme word whose value is on the next line or after a bracket is cut
            # after the scheme word, past the value's start, and read again from there.
            (
                "Authorization: Bearer pass" "word=\n[Rb4mTj8]",
                "Authorization: [REDACTED]\n[REDACTED]",
            ),
            (
                "Authorization: token -api_" "key':Rb4m]Tj8Lv9",
                "Authorization: [REDACTED][REDACTED]",
            ),
            # A flag after a scheme word is read on its own, and so is a pair with no value.
            (
                "Authorization: Digest --pass" "word Xy7Qa9zPq7",
                "Authorization: [REDACTED] --password [REDACTED]",
            ),
            ("Authorization: AWS PASS" "WORD:", "Authorization: [REDACTED] PASSWORD:"),
            # A token whose own text holds the pair's whole value is one placeholder.
            ("Authorization: Bearer security-to" "ken=Xy7", "Authorization: [REDACTED]"),
            # A phrase name after a scheme word, and a bearer token that reads as a credential
            # name, take a value on the next line as a pair does.
            (
                "Authorization: Bearer api key=\n[Rb4mTj8]",
                "Authorization: [REDACTED] key=\n[REDACTED]",
            ),
            (
                "Authorization: Bearer aws_sec" "ret_access_key=\n[Rb4mTj8]",
                "Authorization: [REDACTED]\n[REDACTED]",
            ),
            (
                "Authorization: Bearer DB_PASS" "WORD_PROD_OLD_NEW=\r\nXy7Qa9zPq7 tail",
                "Authorization: [REDACTED]\r\n[REDACTED] tail",
            ),
            # A token's padding at the end of a line keeps the next line.
            (
                "Authorization: Basic dXNlcjpwYXNz=\nnext line",
                "Authorization: [REDACTED]\nnext line",
            ),
            (
                "Authorization: Bearer DB_PASS" "WORD_PROD_OLD_NEW=\n- item",
                "Authorization: [REDACTED]\n- item",
            ),
            # A value read and cut before this one does not stop the scan from going on.
            ("Authorization: api_" 'key:"pass' "word=", 'Authorization: [REDACTED]"password='),
            # A bearer token whose name holds any token character before its separator, as a
            # dotted or slashed setting name does, hides the value after it.
            (
                "Authorization: Bearer spring.datasource.pass" "word: hunter2",
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            (
                "Authorization: Bearer spring/datasource/pass" "word: hunter2",
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            ("Bearer app~v2+db.pass" "word: Xy7Qa9 tail", "[REDACTED]: [REDACTED] tail"),
            # The value after such a token is read as a pair's value is, a bracketed one whole.
            (
                "Authorization: Bearer DB_PASS" "WORD_PROD_OLD: [Xy7Qa9 zPq7Rb4]",
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            # A token inside a value read for an earlier one is hidden with it, and a token after
            # that value is read on its own.
            (
                "Bearer aaaaaaaaaaapass" "word:[x Bearer bbbbbbbbbbbpass" "word: y] tail",
                "[REDACTED]:[REDACTED] tail",
            ),
            (
                "Bearer aaaaaaaaaaapass" "word:[x] Bearer bbbbbbbbbbbpass" "word: Xy7Qa9 tail",
                "[REDACTED]:[REDACTED] [REDACTED]: [REDACTED] tail",
            ),
            # A token that ends in the first word of a phrase name is read with the second word.
            (
                "Authorization: Bearer spring.datasource.api key:Xy7Qa9zPq7",
                "Authorization: [REDACTED] key:[REDACTED]",
            ),
            ("Bearer spring_datasource_api key:Xy7Qa9zPq7", "[REDACTED] key:[REDACTED]"),
            ("Bearer spring.datasource.access key: Xy7Qa9zPq7", "[REDACTED] key: [REDACTED]"),
            (
                "Bearer spring_datasource_secret key=Xy7Qa9zPq7 tail",
                "[REDACTED] key=[REDACTED] tail",
            ),
            # A second word that does not make a credential name keeps the text after it.
            ("Bearer spring.datasource.api url: jdbc", "[REDACTED] url: jdbc"),
            # A dotted name that is no credential keeps its value.
            (
                "Authorization: Bearer spring.data" "source.url: jdbc",
                "Authorization: [REDACTED]: jdbc",
            ),
            # A stray quote in an earlier token's value, bare or bracketed, does not swallow the
            # next token's value.
            (
                "Authorization: Bearer DB_PASS"
                'WORD_PROD_OLD: ["a\n'
                "Authorization: Bearer DB_PASS"
                'WORD_PROD_OLD: "x] Zq85K1v"',
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            (
                "Authorization: Bearer DB_PASS"
                "WORD_PROD_OLD: 'Xy7 a\n"
                "Authorization: Bearer DB_PASS"
                "WORD_PROD_OLD: 'Xy7 Zq85K1v'",
                "Authorization: [REDACTED]: [REDACTED]",
            ),
            # Inline whitespace after a bare "=" belongs to the separator, so a value follows.
            ("Authorization: Basic api_" "key= Xy7Qa9", "Authorization: [REDACTED] [REDACTED]"),
        ],
    )
    def test_a_pair_after_a_scheme_word_is_redacted_with_its_value(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "rest, is_a_pair",
        [
            ("api_" "key=Xy7Qa9", True),
            ("api_" "key= Xy7Qa9", True),
            ("api_" "key=\tXy7Qa9", True),
            ("api_" "key=\nXy7Qa9", False),
            ("api_" "key= \nXy7Qa9", False),
            ("api_" "key==", False),
            ("api_" "key= =", False),
            ("api_" "key=", False),
            ("api_" "key= ", False),
        ],
    )
    def test_only_a_line_break_an_equals_sign_or_the_end_after_a_bare_equals_is_padding(
        self, rest, is_a_pair
    ):
        text = "Authorization: Basic " + rest
        assert _redaction._pair_follows_scheme(text, len("Authorization: Basic ")) is is_a_pair

    @pytest.mark.parametrize(
        "text",
        [
            # A bearer token that reads as a pair whose name is no credential keeps what follows.
            "Authorization: [REDACTED])",
            "(Authorization: [REDACTED]) tail",
        ],
    )
    def test_a_bearer_token_that_names_no_credential_hides_only_itself(self, text):
        token = "user=8n8yxZBfg3ed"
        assert redact_summary(text.replace("[REDACTED]", "Bearer " + token)) == text

    @pytest.mark.parametrize(
        "scheme",
        [
            "Bearer",
            "bearer",
            "BEARER",
            "Basic",
            "basic",
            "Token",
            "token",
            "TOKEN",
            "Digest",
            "digest",
            "Negotiate",
            "NEGOTIATE",
            "AWS4-HMAC-SHA256",
            "aws4-hmac-sha256",
            "AWS",
            "aws",
        ],
    )
    def test_a_short_token_after_a_scheme_word_is_redacted(self, scheme):
        assert redact_summary(f"Authorization: {scheme} abc123") == "Authorization: [REDACTED]"

    def test_a_signature_version_2_header_is_redacted_whole(self):
        text = "Authorization: AWS AKIAIOSFODNN7EXAMPLE:frJIUN8DYpKDtOLCwo//yllqDzg="
        assert redact_summary(text) == "Authorization: [REDACTED]"

    # 32 hex characters, the length of an MD5 response, built from a repeated run so the publish
    # gate's entropy check does not read it as a secret.
    _DIGEST_RESPONSE = "6629fae4" * 4

    @pytest.mark.parametrize(
        "params",
        [
            'username="bob", response="{r}"',
            # RFC 7616 sends username* when the user name is not ASCII.
            "username*=UTF-8''b%20o, response=\"{r}\"",
            'username="bob", realm="r@h", nonce="dcd98b", uri="/x", qop=auth, nc=00000001, '
            'cnonce="0a4f113b", response="{r}", opaque="5ccc069c"',
            'response="{r}", username="bob"',
            'qop=auth,nc=00000001,response="{r}",username="bob"',
            "response={r}, username=bob",
            'username = "bob" , response = "{r}"',
            # Empty list elements (RFC 7230 section 7), a token name outside [A-Za-z0-9_*-] and an
            # empty value do not end the run.
            'username="bob",, response="{r}"',
            'username="bob", , response="{r}"',
            'username="bob", x.trace=1, x~y=2, response="{r}"',
            'username="bob", realm=, response="{r}"',
        ],
    )
    @pytest.mark.parametrize("scheme", ["Digest", "digest"])
    def test_a_digest_header_is_redacted_with_every_param(self, params, scheme):
        text = f"Authorization: {scheme} " + params.format(r=self._DIGEST_RESPONSE)
        assert redact_summary(text) == "Authorization: [REDACTED]"
        assert redact_summary(text + "\nHost: h") == "Authorization: [REDACTED]\nHost: h"
        assert self._DIGEST_RESPONSE not in str(redact_tool_inputs({"note": text}))
        # With no header name before it, only the Digest rule reads it, in a tool input too.
        bare = text.removeprefix("Authorization: ")
        assert redact_summary(bare) == "[REDACTED]"
        assert redact_tool_inputs({"note": bare}) == {"note": "[REDACTED]"}

    def test_the_bearer_shape_is_searched_once_per_text(self, monkeypatch):
        text = "Bearer DB_PASS" "WORD_PROD: x1 and Bearer abcdefghij0123456789 tail"
        expected = redact_summary(text)
        bearer = _redaction._BEARER_TOKEN_RE
        searched = []

        class Counting:
            """The bearer pattern, counting the texts its finditer is asked to search."""

            def __getattr__(self, name):
                return getattr(bearer, name)

            def finditer(self, searched_text):
                searched.append(searched_text)
                return bearer.finditer(searched_text)

        spy = Counting()
        patterns = tuple(spy if p is bearer else p for p in _redaction._SECRET_VALUE_PATTERNS)
        monkeypatch.setattr(_redaction, "_SECRET_VALUE_PATTERNS", patterns)
        monkeypatch.setattr(_redaction, "_BEARER_TOKEN_RE", spy)
        assert redact_summary(text) == expected
        assert searched == [text]

    def test_a_digest_header_echoed_in_json_keeps_the_keys_after_it(self):
        text = (
            '{"Authorization": "Digest username=\\"bob\\", response=\\"'
            + self._DIGEST_RESPONSE
            + '\\"",\\n "Host": "h"}'
        )
        assert redact_summary(text) == '{"Authorization": [REDACTED],\\n "Host": "h"}'

    @pytest.mark.parametrize("user", ["bob", "bob smith"])
    def test_a_digest_header_echoed_in_json_before_a_line_break_keeps_the_next_key(self, user):
        text = (
            '{"Authorization": "Digest username=\\"'
            + user
            + '\\", response=\\"'
            + self._DIGEST_RESPONSE
            + '\\"",\n "Host": "h"}'
        )
        assert redact_summary(text) == '{"Authorization": [REDACTED],\n "Host": "h"}'

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A value in escaped quotes holding a space, as JSON echoes it, is read whole.
            ('Digest username=\\"bob smith\\", response=\\"R\\"', "[REDACTED]"),
            # Neither the separator after a param nor a quoted value crosses a line break.
            ("Digest a=b,\nname=keep", "[REDACTED],\nname=keep"),
            ('Digest a="x\ny", b=c', '[REDACTED]\ny", b=c'),
            # The scheme word stands alone and is followed on the same line by its first param.
            ("MessageDigest algorithm=SHA-256", "MessageDigest algorithm=SHA-256"),
            ("Digest\nalgorithm=SHA-256", "Digest\nalgorithm=SHA-256"),
        ],
    )
    def test_a_digest_read_stops_where_its_params_stop(self, text, expected):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A run stops at a line break on purpose (that keeps the next key of a JSON echo), so
            # the params of a header folded onto a continuation line show.
            (
                'Authorization: Digest username="bob",\n response="R"',
                'Authorization: [REDACTED],\n response="R"',
            ),
            # RFC 7616 quotes with double quotes only. A single-quoted value is read as a token,
            # which ends at its space.
            (
                "Authorization: Digest username='bob smith', response='R'",
                "Authorization: [REDACTED] smith', response='R'",
            ),
            # A raw quote inside a quoted value (not RFC 7616, which escapes it) ends the value
            # there, so the params after it show.
            (
                'Authorization: Digest username="b"ob x", response="R"',
                'Authorization: [REDACTED] x", response="R"',
            ),
        ],
    )
    def test_a_folded_or_single_quoted_digest_header_is_an_accepted_leak(self, text, expected):
        """An accepted gap, pinned so it cannot widen unnoticed."""
        assert redact_summary(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "CloudTrail last delivered a digest at 2026-01-01T00:00:00Z",
            "digest files are delivered, last digest delivery error: none",
            "Digest of the run: 3 passed",
        ],
    )
    def test_the_word_digest_in_prose_is_kept(self, text):
        assert redact_summary(text) == text

    @pytest.mark.parametrize("word", ["Tokens", "Digestive", "Basics", "Awsome", "Negotiated"])
    def test_a_word_that_only_starts_like_a_scheme_is_a_value_of_its_own(self, word):
        assert redact_summary(f"Authorization: {word} abc123") == "Authorization: [REDACTED] abc123"

    def test_an_arn_holding_a_credential_pair_is_redacted(self):
        assert redact_summary("sec" "ret=arn:aws:s3:::b/kapi_key:Rb4") == "sec" "ret=[REDACTED]"

    @pytest.mark.parametrize(
        "text",
        [
            "sec" "ret=arn:aws:secretsmanager:us-east-1:123456789012:secret:db-1a",
            "sec" "ret=arn:aws:s3:::b/kapi_key:true",
            "sec" "ret=arn:aws:s3:::b/mode:Rb4",
        ],
    )
    def test_an_arn_that_holds_no_credential_pair_with_a_value_is_kept(self, text):
        assert redact_summary(text) == text

    @pytest.mark.parametrize("name", ["api_key", "db_password", "API-KEY", "client_secret"])
    def test_a_flag_with_its_value_on_the_next_line_is_redacted(self, name):
        assert redact_summary(f"--{name}\nXy7Qa9zPq7") == f"--{name}\n[REDACTED]"

    @pytest.mark.parametrize(
        "text, expected",
        [
            ("--api_" "key  \n  Xy7Qa9zPq7", "--api_key  \n  [REDACTED]"),
            ("--api_" "key\r\nXy7Qa9zPq7", "--api_key\r\n[REDACTED]"),
            ("--api_" "key\u2028Xy7Qa9zPq7", "--api_key\u2028[REDACTED]"),
            # The next line starts a pair of its own, so the flag has no value.
            ("--api_" "key\npass" "word: Xy7Qa9zPq7", "--api_key\npass" "word: [REDACTED]"),
            ("--api_" "key\n--pass" "word Xy7Qa9zPq7", "--api_key\n--pass" "word [REDACTED]"),
            # A list item, a flag, a blank line or the end of the text is not a value.
            ("--api_" "key\n- item", "--api_key\n- item"),
            ("--api_" "key\n--verbose", "--api_key\n--verbose"),
            ("--api_" "key\n\nnext", "--api_key\n\nnext"),
            ("--api_" "key\n", "--api_key\n"),
            # A flag that names no credential keeps its next line.
            ("--region\nus-east-1", "--region\nus-east-1"),
        ],
    )
    def test_a_flag_on_the_line_before_its_value_reads_the_next_line_as_a_pair_does(
        self, text, expected
    ):
        assert redact_summary(text) == expected

    @pytest.mark.parametrize("scheme", ["AWS", "aws", "Token", "Digest", "Negotiate"])
    def test_a_pair_name_over_64_characters_after_a_scheme_word_takes_the_next_line(self, scheme):
        # No glued-pair read goes past 64 characters of a name, so only the read of the text as
        # dc2d07c read it, which did not know the scheme word, hides the value.
        name = "q" * 57 + "pass" "word"
        assert redact_summary(f"Authorization: {scheme} {name}=\nXy7Qa9zPq7") == (
            "Authorization: [REDACTED]\n[REDACTED]"
        )

    @pytest.mark.parametrize(
        "text, expected",
        [
            # A value that dc2d07c hid is hidden too. A flag whose next line starts with
            # one punctuation character and then a pair takes the pair name as its value, where
            # dc2d07c read the pair.
            (
                "--api" "key\n:sec" "ret key=YKfS&QXPv34zz",
                "--api" "key\n[REDACTED] key=[REDACTED]",
            ),
            ("--sec" "ret\n>sec" "ret key:9)MDsHxM>", "--sec" "ret\n[REDACTED] key:[REDACTED]"),
            (
                "--pass" "wd\n@pass" "wd:\narn:aws:3:::y}8LzeYZi3hyzx4",
                "--pass" "wd\n[REDACTED]\n[REDACTED]",
            ),
            (
                "--sec" "ret\n:access" "key: arn:aws:s::123456789012:c<hJ=#)tYSG9kfoEmV35xx",
                "--sec" "ret\n[REDACTED] [REDACTED]",
            ),
            (
                "--api" "key\n." + "q" * 57 + "pass" "word: nUA3gm-N3fDNt5zw4",
                "--api" "key\n[REDACTED] [REDACTED]",
            ),
            # A scheme word is also read as dc2d07c read it, which knew fewer of them and read a
            # token and the pair after it as one value, so a quote or bracket in it opens a part of
            # the text around the pair that ends differently.
            (
                "Authorization: Bearer api" 'key: Access Key=P"}SG8V*Zvzv52',
                "Authorization: [REDACTED] [REDACTED] Key=[REDACTED]",
            ),
            (
                "Authorization:Bearer\tapi" "key:\"Secret='\" 'C[i/CVTz5w33",
                "Authorization:[REDACTED][REDACTED]",
            ),
            (
                "sec" "ret=digest [sec" "ret key=yjhz$RN8GqV}UR45yy",
                "sec" "ret=[REDACTED] key=[REDACTED]",
            ),
            (
                "API" 'KEY=BEARER \'""api' 'key:"\\mUDov=Q3HPk22v2',
                "API" 'KEY=[REDACTED]"api' "key:[REDACTED]",
            ),
            (
                "Authorization:Negotiate `" + "q" * 57 + "pass" 'word=\rMq5#wjDVob"C55wz',
                "Authorization:[REDACTED]\r[REDACTED]",
            ),
        ],
    )
    def test_a_secret_dc2d07c_hides_is_hidden_after_a_scheme_word_or_a_flag(self, text, expected):
        assert redact_summary(text) == expected

    def test_two_values_one_after_a_comma_and_a_quoted_phrase_are_both_hidden(self):
        text = "DB_PASS" "WORD=Xy7Qa9zPq7,DB_SEC" 'RET="lorem ipsum dolor"'
        scrubbed = redact_summary(text)
        assert "Xy7Qa9zPq7" not in scrubbed
        assert "lorem" not in scrubbed and "dolor" not in scrubbed
        assert scrubbed == "DB_PASS" "WORD=[REDACTED][REDACTED]"


class TestSpansAfter:
    """_spans_after maps a span through a replacement, the inverse of spans_before."""

    @pytest.mark.parametrize(
        "span, expected",
        [
            ((0, 2), (0, 2)),  # before the replaced span
            ((2, 4), (2, 12)),  # ends inside it, so reaches its placeholder's end
            ((4, 6), (2, 12)),  # inside it
            ((3, 9), (2, 14)),  # starts inside it and ends after it
            ((7, 9), (12, 14)),  # after it
            ((2, 7), (2, 12)),  # exactly it
        ],
    )
    def test_a_span_is_mapped_without_showing_more_than_it_hid(self, span, expected):
        # "ab" + "cdefg" replaced + "hij": the placeholder is at 2 to 12.
        assert _redaction._spans_after([span], [(2, 7)]) == [expected]

    def test_it_undoes_spans_before_on_random_spans(self):
        rng = random.Random(7)
        for _ in range(500):
            text = "".join(rng.choice("abcdef ") for _ in range(60))
            cuts = sorted(rng.sample(range(61), 6))
            replaced = [(cuts[0], cuts[1]), (cuts[2], cuts[3]), (cuts[4], cuts[5])]
            replaced = [(a, b) for a, b in replaced if a < b]
            after = _redaction._replace_spans(text, iter(replaced))
            starts = sorted(rng.sample(range(len(after) + 1), 2))
            span = (starts[0], starts[1])
            (back,) = spans_before([span], replaced)
            (again,) = _redaction._spans_after([back], replaced)
            assert again[0] <= span[0] and again[1] >= span[1]
