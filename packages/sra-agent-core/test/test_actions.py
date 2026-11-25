# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for helpers.actions: the IAM actions the tools call, checked against the code.

The point of this module is the direction it runs in. ``helpers.actions`` is a hand-maintained
table, and a hand-maintained table of permissions goes stale in the one way that never raises: the
call is added, the grant is not, and the AccessDenied that follows is classified into a SKIP that
reads exactly like a service the customer never enabled. So nothing here trusts the table. Every
action is rediscovered from the source, and the table is asserted to match.

Discovery is credential-free by construction: botocore ships its service models as data, so
``operation_names`` is available offline, and matching a string literal against it is what turns
"some string in this module" into "an operation of this service". A literal that names a real API
operation of a service the module calls is a call the code makes -- the alternative, following
``operation`` through the module-local _fetch helpers that thread it down to ``safe_call``, is
dataflow analysis, and would go wrong quietly the first time someone added a third layer.

A literal the service model has no entry for resolves to nothing. ``client.upload_fileobj`` is the
one such call in the package: an s3transfer customization, not an API operation, authorizing under
two actions named by neither. ``_COMPOSITE_METHODS`` declares those, and the matcher below reads
that table alongside the service model.

Two limits of reading literals, both deliberate:

* Attribution is per module, not per call. A literal naming an operation of any service the module
  calls is attributed to every service it calls, so a module calling both guardduty and securityhub
  declares a shared name like DescribeOrganizationConfiguration for both. That over-declares, and
  an over-declared action reaches a customer as a grant nothing needs -- costing least privilege
  rather than a verdict, which is the cheaper of the two directions to be wrong in. Only splitting
  a module per service fixes it.
* A service argument that is neither a literal nor a SERVICE_* constant cannot be read at all, and
  a module whose calls cannot be read contributes nothing while the comparison still reports itself
  complete. That one is not tolerated: ``test_every_call_site_resolves_its_service`` fails on any
  such call, because a module going quietly undeclared is this whole gate's own failure mode --
  the forgotten grant, the AccessDenied, the SKIP that reads like an unenabled service, one layer
  up from where the gate can see it.
"""

import ast
import functools
import pathlib
from typing import Dict, FrozenSet, Iterator, Optional, Set, Tuple

import botocore.session
import pytest
from botocore import xform_name

import sra_agent_core
from sra_agent_core.helpers import constants
from sra_agent_core.helpers.actions import (
    _COMPOSITE_METHODS,
    _SERVICE_ACTIONS,
    CUSTOM_CONTEXT_GRANTS,
    NO_CUSTOMER_GRANT,
    action_names_method,
    actions_for,
    actions_for_method,
    declared_actions,
    iam_action,
    looks_like_write,
    required_action_for_method,
    required_actions,
    undeclared_actions,
)

# The two helpers every AWS call in the package funnels through. paginate_all is included even
# though it calls safe_call itself, because its own signature is where the operation name is a
# literal at the call site.
_CALL_HELPERS = frozenset({"safe_call", "paginate_all"})

_PACKAGE_ROOT = pathlib.Path(sra_agent_core.__path__[0])

# SERVICE_* constant name -> boto3 service name, read from the module rather than restated, so a
# service added there is discovered here instead of silently skipped.
_SERVICE_CONSTANTS: Dict[str, str] = {
    name: getattr(constants, name) for name in dir(constants) if name.startswith("SERVICE_")
}

# The one module allowed to make a call whose service argument cannot be read: paginate_all
# forwards its own parameters to safe_call, so that service is a parameter by definition, and the
# literals it stands in for are at paginate_all's own call sites, where they are already found.
# Named as a path rather than detected, because "this call is a pass-through" is not a property
# discovery can decide, and any other module doing it is the failure being tested for.
_FORWARDS_ITS_SERVICE = frozenset({"helpers/safe_call.py"})


@functools.lru_cache(maxsize=None)
def _parsed_modules() -> Tuple[Tuple[str, ast.AST], ...]:
    """Parse every module in the package.

    Returns:
        (path relative to the package root, parsed AST) pairs, sorted by path. Cached because
        several assertions below each need the whole package, and re-parsing ~150 files per
        assertion is most of this module's runtime.
    """
    return tuple(
        (path.relative_to(_PACKAGE_ROOT).as_posix(), ast.parse(path.read_text(encoding="utf-8")))
        for path in sorted(_PACKAGE_ROOT.rglob("*.py"))
    )


@functools.lru_cache(maxsize=None)
def _operations_of(service: str) -> Dict[str, str]:
    """Map a service's snake_case boto3 method names to the PascalCase names IAM uses.

    Args:
        service: A boto3 service name, e.g. "guardduty".

    Returns:
        snake_case -> PascalCase for every operation the service model declares. Empty if
        botocore has no model for the name, which makes an unrecognized service a discovery of
        nothing rather than a collection error. Cached, and read-only by contract: building a
        botocore session and loading a service model per module per service is the rest of this
        module's runtime.
    """
    session = botocore.session.get_session()
    try:
        model = session.get_service_model(service)
    except Exception:  # pragma: no cover -- every service in use today has a model
        return {}
    return {xform_name(op): op for op in model.operation_names}


def _service_argument(node: ast.Call) -> Optional[ast.expr]:
    """Find what a call passes as its service, positionally or by keyword.

    Args:
        node: A call to one of ``_CALL_HELPERS``.

    Returns:
        The argument node, or None if the call names no service at all -- a shape neither helper
        accepts, so something else sharing the name.
    """
    if node.args:
        return node.args[0]
    for keyword in node.keywords:
        if keyword.arg == "service":
            return keyword.value
    return None


def _operation_argument(node: ast.Call) -> Optional[ast.expr]:
    """Find what a call passes as its operation, positionally or by keyword.

    Args:
        node: A call to one of ``_CALL_HELPERS``.

    Returns:
        The argument node: ``safe_call``'s ``operation`` or ``paginate_all``'s ``method``. None if
        the call passes neither.
    """
    if len(node.args) > 2:
        return node.args[2]
    for keyword in node.keywords:
        if keyword.arg in ("operation", "method"):
            return keyword.value
    return None


def _call_helper_calls(tree: ast.AST) -> Iterator[Tuple[ast.Call, Optional[str]]]:
    """Find every ``safe_call``/``paginate_all`` in a module, with the service it names.

    Read from the call sites rather than from the module's imports, so a service is discovered the
    moment it is called, including one ``helpers.actions`` has never heard of.

    Args:
        tree: The module's parsed AST.

    Yields:
        (call node, boto3 service name), the service being None when the argument is neither a
        string literal nor a ``helpers.constants`` SERVICE_* name. Yielded rather than dropped
        precisely because an unreadable one is worth failing over: the node carries the line
        number the failure has to name.
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
        if name not in _CALL_HELPERS:
            continue
        argument = _service_argument(node)
        if argument is None:
            continue
        if isinstance(argument, ast.Constant) and isinstance(argument.value, str):
            yield node, argument.value
        elif isinstance(argument, ast.Name) and argument.id in _SERVICE_CONSTANTS:
            yield node, _SERVICE_CONSTANTS[argument.id]
        else:
            yield node, None


def _services_called_in(tree: ast.AST) -> Set[str]:
    """Find the boto3 services one module makes calls against.

    Args:
        tree: The module's parsed AST.

    Returns:
        The boto3 service names, empty for a module that makes no AWS calls. A service that could
        not be resolved is absent, which is what ``_unresolved_call_sites`` exists to catch.
    """
    return {service for _, service in _call_helper_calls(tree) if service is not None}


@functools.lru_cache(maxsize=None)
def _unresolved_call_sites() -> Tuple[str, ...]:
    """Find the AWS calls whose service discovery cannot read, and whose actions it thus misses.

    Returns:
        "<module>:<line>" for each, sorted, less the ``_FORWARDS_ITS_SERVICE`` pass-through. A
        tuple rather than a list because it is cached.
    """
    return tuple(
        sorted(
            f"{module}:{node.lineno}"
            for module, tree in _parsed_modules()
            if module not in _FORWARDS_ITS_SERVICE
            for node, service in _call_helper_calls(tree)
            if service is None
        )
    )


def _unmatched_operation_literals(tree: ast.AST) -> Iterator[Tuple[int, str, str]]:
    """Find the literal operation arguments that name neither a model operation nor a composite.

    Args:
        tree: The module's parsed AST.

    Yields:
        (line, service, operation) for each ``safe_call``/``paginate_all`` call with a resolved
        service and a string-literal operation that is neither an operation in that service's
        botocore model nor a ``_COMPOSITE_METHODS`` key.
    """
    for node, service in _call_helper_calls(tree):
        argument = _operation_argument(node)
        if service is None or not isinstance(argument, ast.Constant):
            continue
        operation = argument.value
        if not isinstance(operation, str):
            continue
        modelled = operation in _operations_of(service)
        if not modelled and (service, operation) not in _COMPOSITE_METHODS:
            yield node.lineno, service, operation


def _string_literals(tree: ast.AST) -> Set[str]:
    """Collect every string literal in a module.

    Args:
        tree: The module's parsed AST.

    Returns:
        The literal values. Deliberately unfiltered -- narrowing to the arguments of the call
        helpers would miss the operation names threaded through a module-local _fetch, which is
        how three of the five service modules pass them.
    """
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


@functools.lru_cache(maxsize=None)
def discovered_operations() -> FrozenSet[Tuple[str, str]]:
    """Find every (boto3 service, operation) pair the package calls, by reading the source.

    Returns:
        The pairs, e.g. ("guardduty", "GetDetector"). Deliberately stops short of IAM actions:
        translating a pair into an action is ``helpers.actions``'s job and its exceptions are
        hand-maintained, so discovery reports what the code does and lets the comparison happen
        on the far side of that translation.

        A pair's second element is botocore's PascalCase operation name, or the snake_case boto3
        method name for a ``_COMPOSITE_METHODS`` entry, which models no operation. ``actions_for``
        accepts either.
    """
    found: Set[Tuple[str, str]] = set()
    for _, tree in _parsed_modules():
        services = _services_called_in(tree)
        if not services:
            continue
        literals = _string_literals(tree)
        for service in services:
            operations = _operations_of(service)
            found |= {(service, operations[lit]) for lit in literals if lit in operations}
            # The same match against the methods botocore models no operation for, read off
            # _COMPOSITE_METHODS so an entry added there is matched here too.
            methods = {method for (svc, method) in _COMPOSITE_METHODS if svc == service}
            found |= {(service, lit) for lit in literals if lit in methods}
    return frozenset(found)


@functools.lru_cache(maxsize=None)
def discovered_actions() -> FrozenSet[str]:
    """The IAM actions the package's AWS calls require, translated through helpers.actions.

    Returns:
        The actions as IAM strings. The translation is shared with the manifest on purpose: a
        wrong entry in ``_IAM_ACTION`` or ``_COMPOSITE_METHODS`` is invisible to this comparison,
        and is caught instead by the deployed-role integration tests (not in this repository),
        where an action that authorizes nothing leaves the call returning AccessDenied.
    """
    return frozenset(
        action
        for service, operation in discovered_operations()
        for action in actions_for(service, operation)
    )


class TestDiscovery:
    """Tests the discovery itself, which every assertion below is driven by.

    A discovery that silently returned nothing -- a moved package root, a botocore change to
    ``operation_names``, a rename of ``safe_call`` -- would make the completeness test pass while
    accounting for no actions whatsoever. So the mechanism is tested before it is trusted.
    """

    def test_discovery_finds_actions_at_all(self):
        """A floor, not a count, and the only number asserted anywhere in this gate.

        Discovery walking the package and finding two actions is as broken as finding none, and
        both make the comparisons below pass. The floor is loose on purpose -- what it rules out is
        a mechanism that stopped working, not a manifest that changed size.
        """
        assert len(discovered_actions()) > 30

    def test_discovery_finds_the_services_in_use(self):
        """Every service the tools call is reached, including those passed as bare literals.

        Pinned as an explicit set rather than a count, because the services are discovered from
        the call sites: if that ever narrowed to the SERVICE_* constants, s3, bedrock-agent and
        bedrock-agent-runtime are the three that would quietly disappear, and they are precisely
        the ones whose actions must stay out of the customer role.
        """
        assert {service for service, _ in discovered_operations()} == {
            "bedrock-agent",
            "bedrock-agent-runtime",
            "bedrock-runtime",
            "ce",
            "cloudformation",
            "cloudtrail",
            "config",
            "controltower",
            "guardduty",
            "organizations",
            "s3",
            "securityhub",
            "ssm",
            "sts",
        }

    def test_both_cloudformation_reads_are_discovered(self):
        """The role-deployment read declares two actions, and each answers a different question.

        ``ListStackInstances`` says which accounts the StackSet reached. ``DescribeStackSet`` says
        whether it was aimed at the whole organization, which is what decides whether an account's
        *absence* from that list means anything -- the case the feature exists to report. The second
        was dropped once on the argument that a successful list already proves the StackSet exists;
        true, and it answers a question nobody asked.
        """
        discovered = discovered_actions()
        assert "cloudformation:ListStackInstances" in discovered
        assert "cloudformation:DescribeStackSet" in discovered

    def test_a_known_call_site_is_discovered(self):
        """An operation threaded through a module-local _fetch helper, not a safe_call literal.

        config_service passes the method name down two layers before it reaches paginate_all. If
        discovery ever narrows to the call helper's own arguments, this is what catches it.
        """
        assert "config:DescribeDeliveryChannelStatus" in discovered_actions()

    def test_the_upload_call_site_is_discovered(self):
        """A call whose operation argument names no API operation.

        ingest_custom_context passes safe_call the literal "upload_fileobj". botocore's s3 model has
        no such operation, so matching literals against the model alone finds nothing here.
        """
        assert ("s3", "upload_fileobj") in discovered_operations()
        assert {"s3:PutObject", "s3:AbortMultipartUpload"} <= discovered_actions()

    def test_every_call_site_resolves_its_service(self):
        """No AWS call is invisible to discovery, which is the one way this gate fails silently.

        Everything else here asserts that the manifest matches what discovery found. This asserts
        that discovery could read the code at all -- and it is the assertion with teeth, because a
        call whose service is computed rather than written contributes no actions and no error: its
        whole module goes undeclared, the manifest still reports itself complete, and the grant
        nobody asked for turns into the AccessDenied-as-SKIP this package exists to stop reporting.

        A helper of the shape ``def _fetch(service, ...): safe_call(service, ...)`` is all it takes,
        and three service modules already thread arguments that way. So the fix is not to teach
        discovery dataflow analysis -- it is to fail here, and either name the operations at the
        call site or add the module to _FORWARDS_ITS_SERVICE knowing what that costs.
        """
        unresolved = _unresolved_call_sites()
        assert unresolved == (), (
            f"AWS calls whose service argument discovery cannot resolve: {list(unresolved)}. "
            f"Every action reached through one of these is missing from the manifest, and nothing "
            f"else in this module can tell. Pass the service as a literal or a SERVICE_* constant, "
            f"or -- only if the call forwards a service it was handed -- add the module to "
            f"_FORWARDS_ITS_SERVICE."
        )

    def test_an_unreadable_service_argument_is_reported(self):
        """Proves the assertion above is not vacuous.

        _unresolved_call_sites returning nothing is both the passing case and what a broken matcher
        looks like, so the unresolvable shape is exercised directly.
        """
        tree = ast.parse("safe_call(service_of(account), region, 'get_detector', fn)")
        assert [service for _, service in _call_helper_calls(tree)] == [None]

    def test_every_literal_operation_is_modelled_or_composite(self):
        """Discovery matches composite methods by the names in ``_COMPOSITE_METHODS``, so a call
        naming one absent from that table is found only here.

        A call whose operation is not a string literal, such as the wrappers in
        ``tools/cloudtrail/_checks.py`` and ``tools/config_service/_checks.py``, is not checked.
        """
        unmatched = [
            f"{module}:{line} {service}.{operation}"
            for module, tree in _parsed_modules()
            for line, service, operation in _unmatched_operation_literals(tree)
        ]
        assert unmatched == [], (
            f"Call sites whose operation is neither in the service's botocore model nor in "
            f"actions._COMPOSITE_METHODS: {unmatched}. Declare each in _COMPOSITE_METHODS with "
            f"the actions it authorizes."
        )

    def test_an_unmatched_operation_literal_is_reported(self):
        """Proves the assertion above is not vacuous."""
        tree = ast.parse(
            "safe_call('s3', region, 'download_file', fn)\n"
            "safe_call('s3', region, 'upload_fileobj', fn)\n"
            "paginate_all('s3', region, method='list_objects_v2', result_key='Contents')"
        )
        assert list(_unmatched_operation_literals(tree)) == [(1, "s3", "download_file")]

    def test_operations_of_an_unknown_service_is_empty(self):
        """An unrecognized service discovers nothing rather than failing collection."""
        assert _operations_of("not-a-real-aws-service") == {}


class TestManifestMatchesTheCode:
    """The gate: what the code calls and what the table declares are the same set."""

    def test_every_action_the_code_calls_is_declared(self):
        undeclared = undeclared_actions(discovered_actions())
        assert undeclared == [], (
            f"IAM actions called but not declared: {undeclared}. Add each to "
            f"actions._SERVICE_ACTIONS, and to the role templates' policies "
            f"unless it belongs in actions.NO_CUSTOMER_GRANT with a comment saying why."
        )

    def test_no_declared_action_is_uncalled(self):
        """The other direction, which keeps the customer role from accruing dead grants.

        A declared action nothing calls is a permission asked of every customer for no reason,
        and least privilege is the whole argument for enumerating actions instead of using
        ``service:*``. Removing a call means removing its grant.
        """
        uncalled = sorted(declared_actions() - discovered_actions())
        assert uncalled == [], (
            f"IAM actions declared but no longer called: {uncalled}. Remove each from "
            f"actions._SERVICE_ACTIONS and from the customer role's policy definitions."
        )

    def test_the_gate_can_fail(self):
        """Proves the assertions above are not vacuous.

        A test asserting an empty list is worth only as much as the evidence that a non-empty one
        is reachable.
        """
        assert undeclared_actions(["inspector2:ListFindings"]) == ["inspector2:ListFindings"]


class TestRequiredActions:
    """Tests the split between what the code calls and what the customer role must grant."""

    def test_required_is_declared_less_the_exclusions(self):
        assert required_actions() == declared_actions() - NO_CUSTOMER_GRANT - CUSTOM_CONTEXT_GRANTS

    def test_the_two_exclusion_sets_are_disjoint(self):
        """NO_CUSTOMER_GRANT is what SraAgentCustomerRole doesn't grant; CUSTOM_CONTEXT_GRANTS is
        what test_custom_context_trace compares against the operator's upload policy.

        ``required_actions`` subtracts both, so an action in both is excluded either way.
        """
        assert NO_CUSTOMER_GRANT & CUSTOM_CONTEXT_GRANTS == frozenset()

    def test_custom_context_grants_are_actually_called(self):
        """``required_actions`` subtracts this set from ``declared_actions``, so an entry absent
        from the latter subtracts nothing."""
        assert CUSTOM_CONTEXT_GRANTS <= declared_actions()

    def test_custom_context_grants_are_discovered_not_merely_declared(self):
        """``declared_actions`` reads the hand-maintained table; this reads the source.

        Membership in the table alone would not show the code makes the call.
        """
        assert CUSTOM_CONTEXT_GRANTS <= discovered_actions()

    @pytest.mark.parametrize("action", sorted(CUSTOM_CONTEXT_GRANTS))
    def test_a_custom_context_grant_is_not_in_the_read_only_set(self, action):
        """Each, so a failure names the action rather than a set.

        test_every_required_action_is_a_read covers the same ground for the writes
        ``looks_like_write`` matches, which s3:AbortMultipartUpload is not, and says nothing about
        s3:ListBucket, which is a read.
        """
        assert action not in required_actions()

    def test_no_grant_entries_are_actually_called(self):
        """An exclusion for an action nothing calls is a comment about nothing.

        Worse than dead code: it reads as a considered decision, so the next person leaves it
        alone. If a call goes away, its exclusion goes with it.
        """
        assert NO_CUSTOMER_GRANT <= declared_actions()

    @pytest.mark.parametrize("action", sorted(NO_CUSTOMER_GRANT))
    def test_an_excluded_action_is_not_required(self, action):
        """Each exclusion, one at a time, so a failure names the action rather than a set.

        Why each is excluded is in ``NO_CUSTOMER_GRANT``'s comments, next to the entry, rather than
        restated as a test per reason: the reasoning is what a reader needs when editing the table,
        and it is not a thing a test can check.
        """
        assert action not in required_actions()

    def test_required_actions_name_only_the_assessed_services(self):
        """The customer role's surface, asserted as a whole rather than one exclusion at a time.

        The exclusions above each say why one action is absent. This says what is left: the
        services the assessment reads, and nothing belonging to the agent's own deployment. S3 is
        among them only for s3:ListAllMyBuckets, the log archive account's bucket names.
        """
        assert {a.split(":", 1)[0] for a in required_actions()} == {
            "cloudtrail",
            "config",
            "guardduty",
            "organizations",
            "s3",
            "securityhub",
        }
        assert {a for a in required_actions() if a.startswith("s3:")} == {"s3:ListAllMyBuckets"}

    def test_every_required_action_is_a_read(self):
        """Least privilege, asserted on the set the customer actually deploys.

        Literally the same heuristic the deployed-role integration tests apply to the policy that
        role carries -- one ``looks_like_write``, called there and here -- applied to the manifest
        so a write action is rejected at the point it is declared rather than after it reaches a
        customer's account. The heuristic under-reports, and what it misses is documented on the
        function.
        """
        writes = sorted(a for a in required_actions() if looks_like_write(a))
        assert writes == []


class TestIamAction:
    """Tests the boto3-pair to IAM-action translation, which is where the silent mistakes live.

    IAM accepts a policy naming an action that does not exist for a service it recognizes. The
    grant is then inert: it authorizes nothing, denies nothing, and the call it was written for
    keeps returning AccessDenied. Nothing in this package can detect that, so the translation is
    tested by pinning the cases rather than by deriving them.
    """

    def test_the_common_case_is_service_colon_operation(self):
        assert iam_action("guardduty", "GetDetector") == "guardduty:GetDetector"

    def test_a_service_whose_iam_prefix_differs_is_translated(self):
        """bedrock-agent-runtime is a boto3 client name, not an IAM prefix."""
        assert iam_action("bedrock-agent-runtime", "Retrieve") == "bedrock:Retrieve"

    def test_an_operation_with_a_different_iam_name_is_translated(self):
        """S3 authorizes ListObjectsV2 under s3:ListBucket, an action named after neither API.

        The case that justifies overriding per operation and not only per service prefix. A
        manifest that emitted "s3:ListObjectsV2" would read as a considered grant and do nothing.
        """
        assert iam_action("s3", "ListObjectsV2") == "s3:ListBucket"

    def test_an_unmapped_pair_falls_through_unchanged(self):
        assert iam_action("inspector2", "ListFindings") == "inspector2:ListFindings"


class TestActionsFor:
    """Pins the pair-to-actions translation, which both the manifest and the rediscovery use.

    Sharing it means a wrong entry in either table is wrong on both sides and the comparison
    between them still passes.
    """

    def test_an_ordinary_operation_is_a_single_action(self):
        assert actions_for("guardduty", "GetDetector") == frozenset({"guardduty:GetDetector"})

    def test_an_iam_action_override_is_applied(self):
        assert actions_for("s3", "ListObjectsV2") == frozenset({"s3:ListBucket"})

    def test_a_composite_method_is_every_action_it_authorizes(self):
        """One upload_fileobj call needs the abort as well as the put.

        s3transfer registers abort_multipart_upload as the cleanup for a multipart upload it
        started, so a manifest naming only s3:PutObject leaves that call refused.
        """
        assert actions_for("s3", "upload_fileobj") == frozenset(
            {"s3:PutObject", "s3:AbortMultipartUpload"}
        )

    def test_every_composite_entry_grants_more_than_one_action(self):
        """``required_action_for_method`` does not read this table.

        A single-action entry here would be unreachable from that lookup, and belongs in
        ``_IAM_ACTION``.
        """
        for (service, method), granted in _COMPOSITE_METHODS.items():
            assert len(granted) > 1, f"{service}.{method} grants one action"

    def test_no_composite_method_shadows_a_real_operation(self):
        """Both tables are matched against the same literals.

        A method name that is also a snake_case operation name of the same service would match
        twice and resolve through whichever table ``actions_for`` consults first.
        """
        for service, method in _COMPOSITE_METHODS:
            assert method not in _operations_of(service)


class TestLooksLikeWrite:
    """Pins the read-only heuristic, including where it is wrong.

    Two suites share it -- this package's over the manifest, the deployed-role integration tests'
    over the deployed policy -- so its answers are worth stating outright rather than reading off
    whichever set happens to be passed to it.
    """

    def test_a_read_is_not_a_write(self):
        assert not looks_like_write("config:DescribeConfigRules")

    def test_a_write_is_a_write(self):
        assert looks_like_write("bedrock:StartIngestionJob")

    def test_the_service_prefix_is_not_read_as_the_operation(self):
        """The verb has to be matched against the operation, not the whole string.

        s3:ListBucket is a read whose service prefix begins with "s" and whose operation does not
        begin with any prefix in the list. Splitting wrong is the mistake this catches.
        """
        assert not looks_like_write("s3:ListBucket")

    def test_a_bare_operation_name_is_accepted(self):
        """Callers pass IAM actions, but a policy can name a malformed one, and it should not raise.

        The version of this check that lived in the deployed-role integration tests tolerated a
        colon-less action and the version here did not, which is the drift that made one shared
        function worth having.
        """
        assert looks_like_write("PutObject")
        assert not looks_like_write("DescribeTrails")

    def test_a_write_the_heuristic_misses_is_documented_here(self):
        """s3:AbortMultipartUpload is a write. Pinned so the limit is visible, not assumed.

        Nothing in botocore's models marks an operation read-only, so no prefix list can be
        complete. The gate this feeds is the manifest and the customer role, where a missed write
        would reach a customer's account -- worth knowing it is a floor rather than a proof.
        """
        assert not looks_like_write("s3:AbortMultipartUpload")


class TestRequiredActionForMethod:
    """The manifest read from a call site, which is what makes a refusal name its own grant.

    The lookup direction the rest of this module does not exercise: everything above compares whole
    sets, and this answers "the call that just failed was ``describe_hub`` on securityhub -- what
    should the role allow?". Getting it wrong is quiet in the same way a missing grant is, because
    the answer only ever appears inside an error message.
    """

    def test_every_declared_operation_is_reachable_by_its_boto3_method_name(self):
        # The table read backwards through xform_name, for the same reason the manifest itself is
        # read backwards: a lookup that silently found nothing would turn every refusal into a
        # message with no suggestion, and nothing else would notice. Walks the private table on
        # purpose, declared_actions has already collapsed the pairs into IAM strings that cannot
        # be turned back into method names.
        for service, operations in _SERVICE_ACTIONS.items():
            for operation in operations:
                action = iam_action(service, operation)
                # An action in either exclusion set is absent from required_actions, so the lookup
                # returns "" for it.
                if action in NO_CUSTOMER_GRANT or action in CUSTOM_CONTEXT_GRANTS:
                    continue
                found = required_action_for_method(service, xform_name(operation))
                assert found == action, f"{service}.{xform_name(operation)} -> {found!r}"

    def test_a_composite_method_yields_nothing(self):
        # upload_fileobj authorizes under two actions and this returns one string. safe_call's
        # suggestion and its manifest-mismatch log are both gated on a non-empty result, so neither
        # fires for the upload.
        assert required_action_for_method("s3", "upload_fileobj") == ""

    def test_an_action_the_customer_role_does_not_grant_yields_nothing(self):
        # Declared, called, and deliberately ungranted. Naming it would point a reader at the
        # customer's policy for a call made with the agent's own credentials.
        assert iam_action("sts", "GetCallerIdentity") in NO_CUSTOMER_GRANT
        assert required_action_for_method("sts", "get_caller_identity") == ""

    def test_an_operation_the_package_does_not_call_yields_nothing(self):
        assert required_action_for_method("guardduty", "delete_detector") == ""

    def test_a_service_the_package_does_not_call_yields_nothing(self):
        assert required_action_for_method("inspector2", "list_findings") == ""

    def test_a_pascal_case_operation_name_is_not_mistaken_for_a_method_name(self):
        # The argument is a boto3 method name by contract. Accepting the PascalCase form too would
        # hide a caller passing the wrong one, and the only caller reads it off safe_call's own
        # operation argument, which is always the method name.
        assert required_action_for_method("securityhub", "DescribeHub") == ""


class TestActionNamesMethod:
    """``action_names_method``: whether a refused action only repeats the call's own name."""

    @pytest.mark.parametrize(
        "action, service, method, names",
        [
            ("cloudformation:ListStackInstances", "cloudformation", "list_stack_instances", True),
            ("guardduty:ListDetectors", "guardduty", "list_detectors", True),
            ("s3:ListBucket", "s3", "list_objects_v2", False),
            ("bedrock:Retrieve", "bedrock-agent-runtime", "retrieve", False),
            ("kms:Decrypt", "guardduty", "list_detectors", False),
            ("", "guardduty", "list_detectors", False),
        ],
    )
    def test_only_an_action_named_after_the_call(self, action, service, method, names):
        assert action_names_method(action, service, method) is names


class TestActionsForMethod:
    """``actions_for_method``: the actions a call authorizes under, granted or not."""

    def test_an_ungranted_call_still_names_its_own_action(self):
        assert iam_action("sts", "GetCallerIdentity") in NO_CUSTOMER_GRANT
        assert actions_for_method("sts", "get_caller_identity") == {"sts:GetCallerIdentity"}

    def test_a_granted_call_names_the_same_action_as_its_grant(self):
        assert actions_for_method("guardduty", "list_detectors") == {
            required_action_for_method("guardduty", "list_detectors")
        }

    def test_a_composite_method_names_every_action(self):
        assert (
            actions_for_method("s3", "upload_fileobj")
            == _COMPOSITE_METHODS[("s3", "upload_fileobj")]
        )

    def test_an_operation_the_package_does_not_call_names_nothing(self):
        assert actions_for_method("guardduty", "delete_detector") == frozenset()
