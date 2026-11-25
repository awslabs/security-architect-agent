# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shape checks for the AWS identifiers callers hand this package.

NOT exposed as @tool functions. One definition of "is this a region code" and "is this an
account id", because the answer must not depend on which entry point the string arrived
through.

Deliberately shape checks rather than lists of known values. An allowlist of regions goes
stale the week AWS adds one and then rejects a real assessment; the failure worth catching
is "useast1", an empty string, or a sentence written where an identifier belongs.
"""

import re

# Two or more hyphen-separated lowercase segments ending in a digit. Wide enough for every
# partition (us-east-1, us-gov-west-1, cn-north-1, us-isob-east-1, ap-southeast-4) and
# narrow enough to catch a malformed one. The leading segment is {2,} rather than {2}
# because a partition prefix is not guaranteed to be two letters.
REGION_PATTERN = re.compile(r"^[a-z]{2,}(-[a-z]+)+-\d+$")

# AWS account ids are exactly 12 digits. Checked because an id short a digit, or carrying
# the dashes a model may copy from a console, silently produces a record that joins to
# nothing.
ACCOUNT_ID_PATTERN = re.compile(r"^\d{12}$")


def is_region_code(value: str) -> bool:
    """Whether a string has the shape of an AWS region code.

    Args:
        value: The candidate region, already lowercased and stripped by the caller. Case
            folding is left to the caller because some of them must also record the
            normalized value rather than only test it.

    Returns:
        True when the string looks like a region code in any partition.
    """
    return bool(REGION_PATTERN.match(value))


def is_account_id(value: str) -> bool:
    """Whether a string has the shape of an AWS account id.

    Args:
        value: The candidate account id.

    Returns:
        True when the string is exactly 12 digits.
    """
    return bool(ACCOUNT_ID_PATTERN.match(value))
