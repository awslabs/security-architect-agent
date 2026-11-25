# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The advisory disclaimer every durable artifact carries, and its per-format renderings.

The product's requirements call for an advisory notice on customer-facing output. The notice is
scoped here to *durable* artifacts -- the exports, the saved plan, the diagram document -- and
deliberately not to conversational turns. Those files outlive the session and travel: a findings
CSV attached to a ticket or a user-story export imported into a PM tool reaches people who never
installed the agent, carrying security findings and remediation someone may act on in production.
A notice in the customer's README does not travel with the file. A notice repeated on every chat
turn is noise, and in a tool whose value is time saved it is a cost rather than diligence.

"Durable artifact" is this module's reading of "customer-facing output", not a quotation of it.
If the notice is owed on every output, nothing here becomes wrong -- these four paths need it
either way -- but the conversational exclusion does: the steering paragraph in
prompts/data_boundaries.txt and TestTheDisclaimerIsNotConversational in
test/test_export_disclaimer.py would have to go, and the chat path would need a mechanism of its
own rather than a change to this one.

Written by the export writers, not by the model. A model told to prepend text paraphrases it,
expands it, or drops it under instruction pressure, while a renderer that writes a constant does
none of those. The parallel is ``helpers/gating.py`` -- the
rule lives in the channel that cannot be dropped.

One string, rendered three ways, all derived from it here rather than re-worded per format. Four
renderers and a plan writer each holding their own copy is how the wording drifts, and the
weakest copy becomes the real notice.
"""

# The notice itself. Deliberately format-neutral: "this file" rather than "this document", and
# "when it was written" rather than "at the time of export", because the same sentence has to read
# correctly at the head of a markdown document, in a JSON field, in a CSV comment, and in the
# saved plan -- which is written rather than exported.
#
# It also contains no comma, which is not an accident: rendered as a CSV comment it becomes a
# single-field row for any reader that does not honour '#', rather than several columns of
# fragments.
EXPORT_DISCLAIMER = (
    "This file is generated guidance based on AWS Security Reference Architecture (SRA) "
    "recommendations and the information available to the agent when it was written. It is not a "
    "substitute for review by your security and compliance teams. Validate all recommendations "
    "against your organization's requirements before implementing them."
)

# The field name the structured exports and the saved plan carry it under. First key in each
# document, so a reader opening the file meets it before the data.
DISCLAIMER_KEY = "disclaimer"

# Markdown: a blockquote under a bold label, in the document header.
MARKDOWN_DISCLAIMER_BLOCK = f"> **Disclaimer**\n> {EXPORT_DISCLAIMER}\n"

# CSV: a comment line ahead of the header row. There is no comment convention in RFC 4180, so this
# is a trade rather than a free win -- pandas needs ``comment="#"`` and a spreadsheet opening the
# file raw shows one row before the header. It is still the right trade: the alternative that keeps
# the file pristine is a notice that does not travel with it, and the export exists to be sent
# somewhere. Repeating it in a column on every row was the other option and is worse on every axis.
CSV_DISCLAIMER_COMMENT = f"# {EXPORT_DISCLAIMER}\n"
