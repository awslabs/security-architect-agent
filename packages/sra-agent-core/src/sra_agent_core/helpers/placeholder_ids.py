# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which account and organization ids a published file may carry.

NOT exposed as @tool functions. The one definition the published-file checks share, in this
package's tests and in the server package's, so a value cannot pass one and fail the other.

An id passes when it is one of AWS's documented examples, or has a placeholder's shape: one repeated
digit (000000000000), a run that counts up or down by one (234567890123, 987654321098), or a
zero-padded counter of at most five digits (000000000051), as tests that generate many accounts
write them. Anything else may be a real account or organization and is not published.
"""

import re
from typing import List

# Twelve digits not inside a longer alphanumeric run, so twelve digits inside a hex id don't count.
ACCOUNT_ID_IN_TEXT = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
ORGANIZATION_ID_IN_TEXT = re.compile(r"\bo-[a-z0-9]{10,32}\b")

EXAMPLE_ACCOUNT_IDS = frozenset(
    {"111122223333", "444455556666", "123456789012", "210987654321", "777788889999"}
)
EXAMPLE_ORGANIZATION_IDS = frozenset({"o-abc1234567", "o-exampleorgid", "o-a1b2c3d4e5"})


def is_example_account(value: str) -> bool:
    """Whether a 12-digit ``value`` is a documented example or has a placeholder's shape.

    Args:
        value: Twelve digits.

    Returns:
        True for a documented example, one repeated digit, a run counting up or down by one, or
        seven or more leading zeros.
    """
    steps = {(int(b) - int(a)) % 10 for a, b in zip(value, value[1:])}
    return (
        value in EXAMPLE_ACCOUNT_IDS
        or (len(steps) == 1 and steps <= {0, 1, 9})
        or value.startswith("0000000")
    )


def real_looking_ids(text: str) -> List[str]:
    """The account and organization ids in ``text`` that are not placeholders, in order found.

    Args:
        text: The contents of one file.

    Returns:
        Each such id once.
    """
    found = [v for v in ACCOUNT_ID_IN_TEXT.findall(text) if not is_example_account(v)]
    found += [v for v in ORGANIZATION_ID_IN_TEXT.findall(text) if v not in EXAMPLE_ORGANIZATION_IDS]
    return list(dict.fromkeys(found))
