# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""List ingested custom context documents in the SRA Knowledge Base.

Queries the S3 content bucket to return document names under the custom context
prefix, allowing customers to see what is indexed without triggering ingestion.
"""

import logging
from typing import Any, Dict, List

from strands import tool

from sra_agent_core.helpers import (
    KB_REGION_REQUIRED_MSG,
    ToolResponse,
    configured_resource,
    resolve_kb_region,
    safe_call,
    sanitized_error,
    validation_error,
)
from sra_agent_core.tools._context_io import CUSTOM_CONTENT_PREFIX
from sra_agent_core.tools.findings._identity import caller_account_id

logger = logging.getLogger(__name__)

# CUSTOM_CONTENT_PREFIX (the S3 prefix the Bedrock data source indexes) is imported from
# _context_io and referenced directly, shared with the uploader so the reader and writer cannot
# drift apart on where custom context lives. See its definition for why the 'content/' segment is
# load-bearing and must stay in sync with templates/customer-knowledge-base.yaml.
_DEFAULT_MAX_ITEMS = 100


@tool
def list_ingested_context(
    bucket_name: str = "",
    region: str = "",
    max_items: int = _DEFAULT_MAX_ITEMS,
) -> ToolResponse:
    """List custom context documents uploaded to the Knowledge Base content bucket.

    Returns documents under the content/custom/ prefix in the KB content bucket.
    These are available for indexing on the next ingestion job.

    Args:
        bucket_name: S3 bucket name. Defaults to SRA_CONTENT_BUCKET env var; when that is set,
            a different bucket is refused. The listing is refused by S3 if the bucket is owned by
            an account other than the caller's.
        region: AWS region. Defaults to SRA_KB_REGION or AWS_REGION env var.
        max_items: Maximum number of documents to return. Defaults to 100.

    Returns:
        On success: {"status": "success", "data": {"documents": [...], "count": int,
            "truncated": bool}}
        On failure: {"status": "error", "error_type": "...", "message": "..."}
    """
    # Resolve the S3 bucket name: the configured SRA_CONTENT_BUCKET when it is set, where an
    # argument naming another bucket is refused; the argument only when the env var is unset.
    bucket, mismatch = configured_resource(bucket_name, "SRA_CONTENT_BUCKET", "bucket_name")
    if mismatch is not None:
        return validation_error(mismatch)
    # If neither source provides a bucket name, return a validation error early.
    if not bucket:
        return validation_error("No bucket_name provided and SRA_CONTENT_BUCKET env var not set.")

    # Resolve the AWS region the same way the KB uploader does — explicit arg, then SRA_KB_REGION,
    # then AWS_REGION — so the lister and uploader never disagree on which region they target.
    effective_region = resolve_kb_region(region)
    if not effective_region:
        return validation_error(KB_REGION_REQUIRED_MSG)

    # The bucket is in the caller's own account, so the listing names that account as its owner
    # and S3 refuses a same-named bucket owned by another account.
    bucket_owner, owner_error = caller_account_id(effective_region)
    if owner_error is not None:
        return sanitized_error(owner_error)

    clamped_max = max(1, min(1000, max_items))

    def _do_list(client: Any) -> Dict[str, Any]:
        """List objects under the custom prefix using the provided S3 client.

        Args:
            client: A boto3 S3 client used to paginate over objects in the bucket.

        Returns:
            A dict with 'documents' (list of relative key names), 'count', and 'truncated' flag.
        """
        # List for document names found under the custom prefix.
        documents: List[str] = []
        # Flag to indicate whether we hit the max_items limit before exhausting all pages.
        truncated = False
        paginator = client.get_paginator("list_objects_v2")
        for page in paginator.paginate(
            Bucket=bucket, Prefix=CUSTOM_CONTENT_PREFIX, ExpectedBucketOwner=bucket_owner
        ):
            for obj in page.get("Contents", []):
                key = obj["Key"]
                relative = key[len(CUSTOM_CONTENT_PREFIX) :]
                # Defensive: list_objects_v2 returns a bare-prefix, zero-length key only if a
                # folder-marker object was explicitly PUT under the prefix — the uploader never
                # creates one, it only writes content/custom/<relative> keys. If such a marker ever
                # exists, relative is empty; skip it rather than emit an empty document name.
                if relative:
                    documents.append(relative)
                    # Stop collecting once we reach the clamped maximum.
                    if len(documents) >= clamped_max:
                        truncated = True
                        break
            # Break out of the outer pagination loop if we already have enough results.
            if truncated:
                break

        logger.info(
            "Listed %d documents under %s in %s (truncated=%s)",
            len(documents),
            CUSTOM_CONTENT_PREFIX,
            bucket,
            truncated,
        )
        # Return the list of documents along with metadata about the listing.
        return {"documents": documents, "count": len(documents), "truncated": truncated}

    # Replace the raw AWS message, keep the classification (see sanitized_error).
    return sanitized_error(safe_call("s3", effective_region, "list_objects_v2", _do_list))
