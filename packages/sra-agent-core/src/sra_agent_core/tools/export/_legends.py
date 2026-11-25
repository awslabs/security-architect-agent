# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Diagram legends for the architecture diagram export.

NOT exposed as @tool functions. Each diagram type carries a legend explaining the
symbols the agent uses when it generates the Mermaid markup, so an exported file is
readable without the conversation that produced it.

These are module constants rather than agent-generated prose for two reasons: the
legend must not drift between exports, and the export schema validation tests
assert against them.
"""

# Symbol conventions the "Architecture Diagrams" block of system_prompt.txt tells the
# agent to use when drawing each diagram. Keep these in sync with that prompt block: the
# legend is a promise to the customer about what the markup means, so a change here needs
# a matching change to the generation instructions. TestArchitectureDiagramSteering in
# test_prompts.py fails if a symbol added here is not specified there.

OU_STRUCTURE_LEGEND = """**Legend**

| Symbol | Meaning |
| --- | --- |
| `[Name]` | Organizational Unit (OU) |
| `(Name)` | AWS account |
| `((Name))` | Organization management account |
| `-->` | Parent-to-child containment |
| `Security OU` / `Infrastructure OU` | AWS SRA foundational OUs |
"""

CURRENT_STATE_LEGEND = """**Legend**

| Symbol | Meaning |
| --- | --- |
| Solid border | Service or control that is currently enabled |
| Dashed border | Service or control that is absent or misconfigured (a gap) |
| `-->` | Data or trust flow that exists today |
| `-.->` | Expected flow that is missing or incomplete |
| `HIGH` / `MEDIUM` / `LOW` | Severity of the gap noted on the node |

Node labels reflect the environment as assessed. Absent controls are drawn so the
gap is visible rather than omitted.
"""

TARGET_STATE_LEGEND = """**Legend**

| Symbol | Meaning |
| --- | --- |
| Solid border | Service or control present in the recommended architecture |
| Bold border | Control added or changed relative to the current state |
| `-->` | Data or trust flow in the recommended architecture |
| `(Delegated Admin)` | Account holding a service's delegated administrator role |

This diagram shows the AWS SRA-aligned target, not the customer's current
configuration. Compare it against the Current State section to read the delta.
"""
