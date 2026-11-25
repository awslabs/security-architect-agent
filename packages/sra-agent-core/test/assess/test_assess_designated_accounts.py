# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Every check that needs a designated account the customer has none of, or won't name.

Registry-wide rather than per service: each service module is run through the real engine with a
scope that has no id for one designated account, and every check that needs that account must SKIP
with the one reason its siblings share (or, for the account's own placement check, FAIL on
absent). The checks that *run from* the account are read off the registry, so a check added later
is covered without editing this file. The ones that *compare against* it are declared here, and the
source scan below makes sure no predicate reads an account id directly and so slips past both.
"""

import ast
import pathlib
from typing import Any, Dict, List, Tuple

import pytest

import sra_agent_core.assess as assess_package
from sra_agent_core.assess._engine import run_service
from sra_agent_core.assess._runner import SERVICE_MODULES
from sra_agent_core.assess._scope import (
    AssessmentScope,
    unnamed_account_reason,
)
from sra_agent_core.assess._verdict import VERDICT_FAIL, VERDICT_SKIP, Verdict
from sra_agent_core.checks import VARIANT_ACCOUNT_ABSENT, added_variant, all_checks, get_check
from sra_agent_core.tools._context_io import (
    AUDIT_ACCOUNT,
    DESIGNATED_ACCOUNTS,
    DESIGNATION_ABSENT,
    DESIGNATION_DECLINED,
    LOG_ARCHIVE_ACCOUNT,
    DesignatedAccount,
)

MANAGEMENT = "111111111111"
OTHER = "999999999999"
REGION = "us-east-1"

# The checks that compare something against a designated account rather than running from it.
# Each asks the scope for the account (require_audit_account / require_log_archive_account) before
# reading any evidence. The placement checks (-08/-09) are listed too: they SKIP on declined and
# FAIL on absent.
COMPARES_AGAINST: Dict[DesignatedAccount, Tuple[str, ...]] = {
    AUDIT_ACCOUNT: (
        "SRA-ORGANIZATIONS-08",
        "SRA-GUARDDUTY-14",
        "SRA-SECURITYHUB-07",
        "SRA-CONFIG-08",
        "SRA-CLOUDTRAIL-13",
    ),
    LOG_ARCHIVE_ACCOUNT: (
        "SRA-ORGANIZATIONS-09",
        "SRA-CLOUDTRAIL-11",
        "SRA-CONFIG-06",
    ),
}

# The account_type a check that runs from each designated account carries.
_RUNS_FROM_TYPE = {AUDIT_ACCOUNT: "audit", LOG_ARCHIVE_ACCOUNT: "log-archive"}

# Every direct read of a designated account id outside _scope.py, with why it cannot bypass the
# shared reason. A new read fails test_no_predicate_reads_an_account_id_directly until it is
# listed here, which is the point: the safe way to need the account is to ask the scope for it.
ALLOWED_DIRECT_READS = {
    # SRA-SECURITYHUB-08 runs from the audit account, so the engine's gate stops it with the shared
    # reason before the predicate runs whenever there is no audit account id.
    ("_securityhub/_checks.py", "_all_accounts_are_members", "audit_account_id"),
    # Lists the log archive buckets once per run; with no id it returns an empty listing without a
    # call, and the two checks that use the listing ask the scope for the account first.
    ("_runner.py", "_assess", "log_archive_account_id"),
}


# The scope attributes that hold the two designated account ids.
_SCOPE_ID_ATTRIBUTES = frozenset({"audit_account_id", "log_archive_account_id"})


class _UntouchedEvidence:
    """An evidence bundle that holds a scope and refuses every other read.

    A check that needs a designated account asks the scope for it before reading evidence, so with
    no id it raises the shared reason and never reaches this refusal. Any other check reads its
    evidence and is SKIPped with an error, which these tests ignore.
    """

    def __init__(self, scope: AssessmentScope) -> None:
        self.scope = scope
        self.region = REGION
        # SRA-ORGANIZATIONS-08 reads these on its absent branch; none is registered here.
        self.security_tooling_admins = ()

    def context(self, extra: Any = None) -> Dict[str, str]:
        """The run-wide placeholders, which a FAIL's remediation is filled from."""
        return dict(self.scope.remediation_context())

    def __getattr__(self, name: str) -> Any:
        raise AttributeError(f"this test's evidence holds no {name}")


def _scope(account: DesignatedAccount, outcome: str) -> AssessmentScope:
    """A run from the management account with no id for ``account`` and the given outcome."""
    kwargs: Dict[str, Any] = {
        "caller_id": MANAGEMENT,
        "caller_name": "Mgmt",
        "regions": [REGION],
        "management_account_id": MANAGEMENT,
        "audit_account_id": OTHER,
        "log_archive_account_id": OTHER,
    }
    if account is AUDIT_ACCOUNT:
        kwargs.update(audit_account_id="", audit_account_outcome=outcome)
    else:
        kwargs.update(log_archive_account_id="", log_archive_account_outcome=outcome)
    return AssessmentScope(**kwargs)


def _all_verdicts(scope: AssessmentScope) -> Dict[str, List[Verdict]]:
    """Run every service module through the engine and group the verdicts by check."""
    by_check: Dict[str, List[Verdict]] = {}
    for module in SERVICE_MODULES:
        verdicts = run_service(
            module.service,
            module.predicates,
            lambda s: {region: _UntouchedEvidence(s) for region in s.regions},
            scope,
            module.unassessable,
        )
        for verdict in verdicts:
            by_check.setdefault(verdict.check_id, []).append(verdict)
    return by_check


def _dependent_checks(account: DesignatedAccount) -> List[str]:
    """Every check that needs ``account``: run from it (registry) or compared against it."""
    runs_from = [c.check_id for c in all_checks() if c.account_type == _RUNS_FROM_TYPE[account]]
    return sorted(set(runs_from) | set(COMPARES_AGAINST[account]))


CASES = [
    pytest.param(account, outcome, id=f"{account.id_key}-{outcome}")
    for account in DESIGNATED_ACCOUNTS
    for outcome in (DESIGNATION_ABSENT, DESIGNATION_DECLINED)
]


@pytest.mark.parametrize("account,outcome", CASES)
def test_every_dependent_check_gives_the_shared_reason(account, outcome):
    verdicts = _all_verdicts(_scope(account, outcome))
    reason = unnamed_account_reason(account, outcome)
    for check_id in _dependent_checks(account):
        if check_id == account.placement_check_id and outcome == DESIGNATION_ABSENT:
            continue  # FAILs instead; see the next test.
        got = verdicts.get(check_id)
        assert got, f"{check_id} produced no verdict"
        assert {(v.verdict, v.reason) for v in got} == {(VERDICT_SKIP, reason)}, check_id


@pytest.mark.parametrize("account,outcome", CASES)
def test_no_other_check_gives_that_reason(account, outcome):
    # The reverse direction: the shared sentence is reserved for the checks that need the account,
    # so the gap analysis's grouped line lists exactly those.
    verdicts = _all_verdicts(_scope(account, outcome))
    reason = unnamed_account_reason(account, outcome)
    carrying = {
        check_id for check_id, vs in verdicts.items() if any(v.reason == reason for v in vs)
    }
    assert carrying <= set(_dependent_checks(account))


@pytest.mark.parametrize("account", DESIGNATED_ACCOUNTS, ids=lambda a: a.id_key)
def test_the_placement_check_fails_on_absent_with_the_added_remediation(account):
    verdicts = _all_verdicts(_scope(account, DESIGNATION_ABSENT))[account.placement_check_id]
    assert [v.verdict for v in verdicts] == [VERDICT_FAIL]
    assert verdicts[0].variant == added_variant(account.placement_check_id, VARIANT_ACCOUNT_ABSENT)


def test_the_audit_run_from_list_is_not_empty():
    # Guards the registry-derived half of the audit set against an account_type rename that would
    # silently empty it and make the main test vacuous. No registry row runs from the log archive
    # account today, so that half is legitimately empty.
    assert [c for c in all_checks() if c.account_type == _RUNS_FROM_TYPE[AUDIT_ACCOUNT]]


def test_every_compared_against_check_is_in_the_registry():
    for check_ids in COMPARES_AGAINST.values():
        for check_id in check_ids:
            assert get_check(check_id) is not None, check_id


def test_no_predicate_reads_an_account_id_directly():
    root = pathlib.Path(assess_package.__file__).parent
    found = set()
    for path in sorted(root.rglob("*.py")):
        if path.name == "_scope.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(function):
                if isinstance(node, ast.Attribute) and node.attr in _SCOPE_ID_ATTRIBUTES:
                    found.add((path.relative_to(root).as_posix(), function.name, node.attr))
    assert found == ALLOWED_DIRECT_READS
