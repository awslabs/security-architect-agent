# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Agent orchestration modules.

Higher-level entry points built over the @tool functions. ``run_gap_analysis`` is the only one:
it assesses an environment against the check registry and records the gaps it finds. It used to
prompt a nested Strands Agent and parse JSON out of its reply; it now calls
``sra_agent_core.assess``, where every verdict is code over an AWS response. No model
participates in anything in this package.
"""

from sra_agent_core.agents.gap_analysis import run_gap_analysis

__all__ = ["run_gap_analysis"]
