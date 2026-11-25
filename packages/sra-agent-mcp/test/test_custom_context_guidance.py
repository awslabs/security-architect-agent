# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pins what the README says about an uploaded document where it describes .sra/custom-context/."""

import pytest
from conftest import flat, published_readme


@pytest.fixture(scope="module")
def bullet() -> str:
    """The .sra/custom-context/ entry of "What lands on your machine", up to the next entry."""
    text = published_readme()
    start = text.index("- **`.sra/custom-context/`:**")
    return flat(text[start : text.index("\n- **", start + 1)])


@pytest.mark.parametrize(
    "fact",
    [
        "A document you approve for upload stays in the knowledge base.",
        "retrievable in every later session that uses this knowledge base, including other "
        "people's, from any working directory",
        "see the iam:PassRole requirement in [step 4](#4-the-knowledge-base-tier-2)",
        "The passages retrieved from it are returned to the model of whichever client retrieves "
        "them",
        "Deleting the file from .sra/custom-context/ does not remove it, and no tool does.",
        "with your own credentials rather than the operator role's, delete its object, "
        "content/custom/ followed by the file's path under .sra/custom-context/, which the "
        "upload's response reports as uploaded[].key. Then start an ingestion job "
        "(aws bedrock-agent start-ingestion-job) so the index drops it",
        "It may still be retrieved until that job is COMPLETE.",
        "Delete the file from .sra/custom-context/ too, or a later upload that includes it puts it "
        "back.",
        "it starts one only when it uploads at least one document, and even then, an upload "
        "identical to an earlier one may replay that earlier job instead of starting a new one",
        "The bucket is versioned",
        "until you remove them as step 4 of [Removing it](#removing-it) describes",
        "The bucket's access logs record the object's key with each request for it and keep each "
        "log for ten years, so the key stays in them after the document is removed.",
    ],
)
def test_the_entry_states(bullet, fact):
    assert fact in bullet
