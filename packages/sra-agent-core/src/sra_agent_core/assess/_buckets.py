# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Whether a log-destination bucket belongs to the log archive account.

Two checks ask this: SRA-CONFIG-06 of a Config delivery channel's bucket and SRA-CLOUDTRAIL-11 of
a trail's. Both answer it the same way, from the log archive account's own bucket list.

``s3:ListBuckets`` returns exactly the general purpose buckets the calling account owns, so a bucket
in the log archive account's list is owned by it and a bucket absent from a complete list is not.
The runner reads that list once per run, with the log archive account's own credentials, and puts
it on the scope (``AssessmentScope.log_archive_buckets``), so every pass and region judges against
the same answer and neither check has to reach another account itself.

This used to be judged on the bucket *name*, by whether the log archive account id appeared in one
of a few naming conventions ported from upstream. That reported a correctly centralized bucket named
without the account id as a gap, and would have passed any bucket in any account whose name happened
to carry the id. The name is now only a fallback, for a run that could not read the list:
a name in a recognized convention passes and says it was judged on the name, and any other name
skips with the reason the list could not be read, rather than failing on an inference.

The two pattern lists stay separate because they are not the same fact. Each was ported from its own
upstream check and names the conventions that service's tooling actually creates, Config's
``config-bucket-<account>``, CloudTrail's ``aws-cloudtrail-logs-<account>``.
"""

from dataclasses import dataclass
from typing import Any, FrozenSet, Optional, Tuple

from sra_agent_core.assess._verdict import SKIP_NOT_LOOKED_UP
from sra_agent_core.helpers import ErrorType, paginate_all, sanitized_call_message, target_account
from sra_agent_core.helpers.constants import SERVICE_S3

# Patterns a Config delivery bucket in the log archive account is named by, ported verbatim from
# upstream SRA_CONFIG_06.
CONFIG_BUCKET_PATTERNS: Tuple[str, ...] = (
    "aws-controltower-logs-{account}",
    "config-bucket-{account}",
    "aws-config-{account}",
    "config-{account}",
    "-{account}-",
)

# Patterns a CloudTrail delivery bucket in the log archive account is named by: the Control Tower
# name, the two names upstream's own remediation suggests, and the general case of the account id
# appearing as a segment.
CLOUDTRAIL_BUCKET_PATTERNS: Tuple[str, ...] = (
    "aws-controltower-logs-{account}",
    "cloudtrail-logs-{account}",
    "aws-cloudtrail-logs-{account}",
    "-{account}-",
)


def bucket_matches_account(bucket: str, account_id: str, patterns: Tuple[str, ...]) -> bool:
    """Whether a bucket name carries an account id in one of the given naming conventions.

    Args:
        bucket: The bucket name as the service reported it.
        account_id: The log archive account id to look for.
        patterns: The service's conventions, each a ``{account}`` template -- one of the two
            module constants. Passed rather than chosen here because which conventions are
            plausible is a fact about the service, not about bucket names in general.

    Returns:
        True when the name contains the account id in a recognized pattern. Substring rather than
        equality because the real names carry a region suffix and often a random suffix, neither of
        which the predicate can predict.
    """
    return any(pattern.format(account=account_id) in bucket for pattern in patterns)


@dataclass(frozen=True)
class LogArchiveBuckets:
    """The log archive account's own bucket list, or why it could not be read.

    Attributes:
        account_id: The log archive account the list was read in.
        names: Every general purpose bucket that account owns. Empty when ``error`` is set.
        error: Why the list could not be read, or "" when it was.
        error_type: The classified error type when it could not.
    """

    account_id: str
    names: FrozenSet[str] = frozenset()
    error: str = ""
    error_type: str = ""

    @property
    def readable(self) -> bool:
        """Whether the list was read, so absence from it is evidence.

        Returns:
            True when no error was recorded.
        """
        return not self.error


def list_log_archive_buckets(
    log_archive_account_id: str, caller_id: str, region: str
) -> Optional[LogArchiveBuckets]:
    """Read which buckets the log archive account owns, with that account's own credentials.

    Called once per run by the runner, outside the fan-out. Routed into the log archive account
    unless the run's own credentials are already there, because ListBuckets only ever answers for
    the account that calls it.

    Args:
        log_archive_account_id: The designated log archive account, or "" when none is recorded.
        caller_id: The account the run's own credentials belong to.
        region: The region to make the call in. ListBuckets is global, so this picks an endpoint.

    Returns:
        The listing, or None when no log archive account is recorded, in which case both checks
        skip on that before they would read it. A failed read is returned rather than raised, with
        the error, so the checks fall back to the bucket name and say why.
    """
    if not log_archive_account_id:
        return None
    route = "" if log_archive_account_id == caller_id else log_archive_account_id
    with target_account(route):
        # No item cap: a prefix of the list would make every bucket past it read as not owned.
        result = paginate_all(SERVICE_S3, region, "list_buckets", "Buckets", max_items=None)
    if result["status"] != "success":
        return LogArchiveBuckets(
            account_id=log_archive_account_id,
            error=sanitized_call_message(result) or "the bucket list could not be read",
            error_type=str(result.get("error_type", "")) or ErrorType.UNEXPECTED.value,
        )
    buckets: Any = result["data"]
    names = frozenset(
        bucket["Name"] for bucket in buckets if isinstance(bucket, dict) and bucket.get("Name")
    )
    return LogArchiveBuckets(account_id=log_archive_account_id, names=names)


@dataclass(frozen=True)
class Ownership:
    """Whether a bucket belongs to the log archive account, and on what evidence.

    Attributes:
        owned: True or False when decided, None when it could not be.
        evidence: The sentence a verdict states the decision with, following the bucket name.
        skip_type: When ``owned`` is None, the skip type the verdict should carry.
    """

    owned: Optional[bool]
    evidence: str
    skip_type: str = ""


def bucket_ownership(
    bucket: str,
    log_archive_account_id: str,
    listing: Optional[LogArchiveBuckets],
    patterns: Tuple[str, ...],
) -> Ownership:
    """Decide whether a bucket is the log archive account's, from its bucket list if there is one.

    Args:
        bucket: The bucket the service delivers to.
        log_archive_account_id: The designated log archive account.
        listing: The run's reading of that account's buckets, or None when none was made.
        patterns: The service's naming conventions, for the fallback.

    Returns:
        The decision. From a readable list it is always decided. Without one, a name in a
        recognized convention is decided as owned and says it was judged on the name; any other
        name is left undecided, because an unrecognized name is not evidence of anything.
    """
    if listing is not None and listing.readable:
        if bucket in listing.names:
            return Ownership(
                True,
                f"which the log archive account {log_archive_account_id} owns: it is in that "
                f"account's own bucket list",
            )
        return Ownership(
            False,
            f"which the log archive account {log_archive_account_id} does not own: it is not "
            f"among the {len(listing.names)} bucket(s) that account's own bucket list reports",
        )
    why = (
        f"the log archive account's bucket list could not be read ({listing.error})"
        if listing is not None
        else "the log archive account's bucket list was not read in this run"
    )
    if bucket_matches_account(bucket, log_archive_account_id, patterns):
        return Ownership(
            True,
            f"which is named for the log archive account {log_archive_account_id}; judged on the "
            f"bucket name, because {why}",
        )
    return Ownership(
        None,
        f"ownership of bucket '{bucket}' could not be established, because {why}, and its name "
        f"does not carry the log archive account id {log_archive_account_id} in a recognized "
        f"convention",
        (listing.error_type if listing is not None else "") or SKIP_NOT_LOOKED_UP,
    )
