# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The one entry point the interview uses to ask for a derived value for a field.

NOT exposed as @tool functions. Routes a field's persisted path to the module that derives it, so a
caller walking its outstanding fields needs no table of which are derivable: it asks for each and
gets None for the ones nothing derives.
"""

import logging
from typing import Optional, Union

from sra_agent_core.tools import _approved_regions, _designated_accounts
from sra_agent_core.tools._approved_regions import RegionsProposal
from sra_agent_core.tools._context_io import APPROVED_REGIONS_PATH
from sra_agent_core.tools._designated_accounts import AccountProposal

logger = logging.getLogger(__name__)

Proposal = Union[AccountProposal, RegionsProposal]


def proposal_for(path: str, region: str, working_directory: str = "") -> Optional[Proposal]:
    """Propose a value for one interview field, when something knows how to derive one.

    Args:
        path: The field's persisted path, e.g. ``interview_answers.approved_regions``.
        region: The region to make any lookups in.
        working_directory: The project the proposal is for, resolved.

    Returns:
        The proposal, or None when nothing derives that field. A field that is derivable but found
        nothing gives an empty proposal rather than None.
    """
    if path == APPROVED_REGIONS_PATH:
        try:
            # Through the module, so a test patching the derivation is the one that answers.
            proposal = _approved_regions.propose_approved_regions(region)
        except Exception as exc:  # a convenience must not raise into the interview
            logger.debug("Proposing approved regions failed: %s", exc)
            return RegionsProposal()
        return proposal
    return _designated_accounts.proposal_for(path, region, working_directory)
