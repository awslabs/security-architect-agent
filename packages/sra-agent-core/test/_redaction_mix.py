# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""A random mix of every redaction rule's input shapes, for the differential fuzz.

Each text joins pieces of every rule in random order: pairs, flags, auth schemes, Digest headers,
ARNs, userinfo, tags, JSON, YAML block scalars, values on the next line and escaped line breaks.
The secrets written into a text are returned beside it, so a test can tell which of them survive
a scrub. The generator is seeded, so every run checks the same texts.
"""

import random
import string
from typing import Iterator, List, Tuple

NAMES = [
    "password",
    "Password",
    "PASSWORD",
    "secret",
    "client_secret",
    "api_key",
    "apiKey",
    "API_KEY",
    "x-api-key",
    "auth_token",
    "access_token",
    "token",
    "aws_secret_access_key",
    "AWS Secret Access Key",
    "secret key",
    "db password",
    "DB_PASSWORD_PROD",
    "passwd",
    "pwd",
    "SecretString",
    "SessionToken",
    "private_key",
    "Authorization",
    "credentials",
    "mode",
    "user",
    "username",
    "region",
    "name",
    "status",
    "key_id",
    "role",
    "tokens",
    "secretName",
    "q" * 66 + "password",
    "kapi_key",
    "a.password",
    "my-token",
]
FLAGS = [
    "--password",
    "--api-key",
    "--api_key",
    "--db_password",
    "--secret-access-key",
    "--token",
    "--region",
    "--profile",
    "--client-secret",
    "--verbose",
    "--mfa-token",
]
SEPS = [
    ":",
    "=",
    ": ",
    " = ",
    " : ",
    ":\t",
    "=\n",
    ":\n",
    ":\n  ",
    "=\r\n",
    ":\\n",
    "=\\n  ",
    '":"',
    '": "',
    "':'",
    "' = '",
    '\\":\\"',
    '"=',
    ":  \n\n",
    "=\u2028",
    ":\r\r\n",
]
SCHEMES = [
    "Bearer ",
    "bearer ",
    "BEARER ",
    "Basic ",
    "Token ",
    "token ",
    "Digest ",
    "digest ",
    "Negotiate ",
    "AWS ",
    "aws ",
    "AWS4-HMAC-SHA256 ",
    "Tokens ",
    "Bearer\t",
    "Basic  ",
]
KEPT = [
    "true",
    "false",
    "enabled",
    "None",
    "null",
    "NON_COMPLIANT",
    "<value>",
    "<PASSWORD>",
    "<your-api-key>",
    "[REDACTED]",
    "***",
    "",
    "arn:aws:s3:::bucket/key",
    "arn:aws:iam::123456789012:role/app",
    "arn:aws:kms:us-east-1:123456789012:key/abc",
    "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-1a",
    "yes",
    "1",
    "-",
]
GLUE = [
    " ",
    "  ",
    ", ",
    ",",
    ";",
    "; ",
    "&",
    "|",
    "\n",
    "\n\n",
    "\\n",
    "\\r\\n",
    "\r\n",
    "\t",
    "\u2028",
    " and ",
    ") ",
    "]",
    "}",
    ")",
    "' ",
    '" ',
    "'",
    '"',
    "(",
    "[",
    "{",
    "<",
    ">",
    "</x>",
    "?",
    "://u:",
    "@",
    "#",
    "--",
    " -- ",
    ".",
    ". ",
    "\\",
    '\\"',
    "`",
    "=",
    ":",
    "\n- ",
    "\n1. ",
    "\n  ",
    "|\n  ",
    ">\n  ",
    "\u00a0",
    "\uff1a",
    "/",
]
SPECIAL = list("'\"()[]{}<>|,;:&?=!@#$%^*+/\\~`.-_ \t")
ALNUM = (
    "".join(c for c in string.ascii_uppercase if c not in "IO")
    + "".join(c for c in string.ascii_lowercase if c != "l")
    + "23456789"
)


def secret(rng):
    s = "".join(rng.choice(ALNUM) for _ in range(rng.randint(5, 14)))
    for _ in range(rng.choice([0, 0, 1, 2, 3])):
        i = rng.randint(1, len(s) - 1)
        s = s[:i] + rng.choice(SPECIAL) + s[i:]
    return s + "".join(rng.choice("vwxyz2345") for _ in range(4))


def quote(rng, v):
    q = rng.choice(["", "", "", "'", '"', '\\"', "`"])
    return f"{q}{v}{q}"


def piece(rng, secrets):
    k = rng.random()
    if k < 0.30:
        v = secret(rng)
        secrets.append(v)
        pre = rng.choice(["", "", "", rng.choice(SCHEMES)])
        return f"{rng.choice(NAMES)}{rng.choice(SEPS)}{pre}{quote(rng, v)}"
    if k < 0.42:
        v = secret(rng)
        secrets.append(v)
        gap = rng.choice([" ", "  ", "\n", " \n", "\n  ", "\r\n", "\\n", "\t", "=", " '"])
        return f"{rng.choice(FLAGS)}{gap}{quote(rng, v)}"
    if k < 0.50:
        v = secret(rng)
        secrets.append(v)
        inner = rng.choice(NAMES + FLAGS)
        return f"Authorization: {rng.choice(SCHEMES)}{inner}{rng.choice(SEPS + [' ', '  '])}{v}"
    if k < 0.57:
        v = secret(rng)
        secrets.append(v)
        arn = rng.choice(
            [
                "arn:aws:s3:::b/k",
                "arn:aws:s3:::b/",
                "arn:aws:iam::123456789012:role/",
                "arn:aws:ssm:us-east-1:123456789012:parameter/",
            ]
        )
        return f"{rng.choice(NAMES)}={arn}{rng.choice(NAMES)}{rng.choice([':', '=', ': '])}{v}"
    if k < 0.62:
        v = secret(rng)
        secrets.append(v)
        return rng.choice([f"https://app:{v}@db.example.com/x", f"postgres://u:{v}@h:5432/d"])
    if k < 0.66:
        v = secret(rng)
        secrets.append(v)
        t = rng.choice(["password", "Secret", "ns:api_key", "SessionToken"])
        return f"<{t}>{v}</{t}>"
    if k < 0.70:
        v = secret(rng)
        secrets.append(v)
        return f'{{"{rng.choice(NAMES)}": "{v}", "{rng.choice(NAMES)}": "{rng.choice(KEPT)}"}}'
    if k < 0.73:
        v = secret(rng)
        secrets.append(v)
        return f"{rng.choice(NAMES)}: |\n  {v}\n  more"
    if k < 0.86:
        return f"{rng.choice(NAMES + FLAGS)}{rng.choice(SEPS + [' '])}{rng.choice(KEPT)}"
    if k < 0.90:
        v = secret(rng)
        key_id = "AKI" "A" + "".join(
            rng.choice(string.ascii_uppercase + "234567") for _ in range(16)
        )
        signature = "ab12" * 6
        # Each branch records the value it embeds, so the check is never vacuous.
        text, v = rng.choice(
            [
                (key_id, key_id),
                (f"Bearer {v}{v}", v),
                (f"Bearer spring.datasource.api key:{v}", v),
                (f"Signature={signature}", signature),
                (f'Authorization: Digest username="bob", response="{v}", qop=auth', v),
            ]
        )
        secrets.append(v)
        return text
    return rng.choice(GLUE)


def texts(count: int, seed: int) -> "Iterator[Tuple[str, List[str]]]":
    """Yield count (text, secrets) pairs from the seed, each secret at least four characters."""
    rng = random.Random(seed)
    for _ in range(count):
        secrets: List[str] = []
        text = "".join(piece(rng, secrets) + rng.choice(GLUE) for _ in range(rng.randint(1, 7)))
        yield text, [s for s in secrets if len(s) >= 4]
