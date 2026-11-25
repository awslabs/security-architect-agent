# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Assessing AWS Config: SRA-CONFIGs.

A package rather than one module, matching ``tools/<service>/``: ``_evidence`` owns what one AWS
response looks like and the calls that produce it, ``_checks`` owns what a verdict concludes from
it. The two change for different reasons, a tool's payload shape moves with the tool
and four more service modules are about to be written to whichever shape this one sets.

The runner reads four names from here, which is the whole contract a service module has:
``SERVICE`` is the registry's service string, ``PREDICATES`` is the table,
``gather_config_evidence`` maps each assessed region to an evidence bundle, and ``UNASSESSABLE``
names the checks that have no predicate on purpose and says why.

The evidence dataclasses are re-exported for the tests, which build bundles directly rather than
mocking AWS.
"""

from sra_agent_core.assess._config._checks import PREDICATES, SERVICE, UNASSESSABLE
from sra_agent_core.assess._config._evidence import (
    AggregatorSearch,
    AggregatorSources,
    ConfigEvidence,
    DelegatedAdmins,
    gather_config_evidence,
)

__all__ = [
    "PREDICATES",
    "SERVICE",
    "UNASSESSABLE",
    "AggregatorSearch",
    "AggregatorSources",
    "ConfigEvidence",
    "DelegatedAdmins",
    "gather_config_evidence",
]
