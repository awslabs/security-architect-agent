# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test configuration and shared test helpers for the core package.

The mock builders and assertion helpers below are shared across the per-service tool
test modules (config_service, organizations, and the remaining services) so error-path
and response-shape checks stay consistent and aren't re-implemented per file.
"""

import contextlib
import contextvars
import importlib
import os
import pkgutil
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Optional, Tuple, Union
from unittest.mock import MagicMock

import botocore.session
import pytest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError
from strands.tools.decorator import DecoratedFunctionTool

import sra_agent_core.tools as _tools_package
from sra_agent_core.assess._role_rollout import RoleDeploymentRead
from sra_agent_core.helpers import clear_client_cache
from sra_agent_core.helpers.contracts import ErrorType
from sra_agent_core.helpers.gating import Approval, forget_dry_runs, human_approver
from sra_agent_core.helpers.local_io import clear_session_directory
from sra_agent_core.helpers.parameters import READ_OK, ParameterRead
from sra_agent_core.helpers.response import delegated_admin_response, error_summary
from sra_agent_core.helpers.role_deployment import clear_role_deployments
from sra_agent_core.helpers.untrusted import quote_untrusted
from sra_agent_core.tools._approved_regions import forget_all_reports, forget_billing_cache
from sra_agent_core.tools._designated_accounts import AccountProposal, forget_proposals
from sra_agent_core.tools.findings import clear_identity_cache

# sra_agent_core.tools.load_sra_context names the @tool function as well as the module, and the
# function shadows the submodule for attribute access, so patching anything inside it needs the
# module imported explicitly.
_load_context_module = importlib.import_module("sra_agent_core.tools.load_sra_context")
_designated_accounts_module = importlib.import_module("sra_agent_core.tools._designated_accounts")

# Patched by name in the runner rather than in _role_rollout, because the runner imported the
# function and rebinding the definition would leave the runner holding the original.
_runner_module = importlib.import_module("sra_agent_core.assess._runner")


def make_error_method_client(
    method: str, error_code: str, operation: str, message: Optional[str] = None
) -> MagicMock:
    """Build a mock boto3 client whose direct (non-paginated) method raises a ClientError.

    Use for tools that call the client method directly via safe_call (e.g.
    describe_organization, describe_delivery_channels).

    Args:
        method: The client method name that should raise (e.g. 'describe_organization').
        error_code: The AWS error code to raise (e.g. 'AccessDeniedException').
        operation: The API operation name for the ClientError.
        message: Optional error message; defaults to error_code. Set it when a tool
            classifies on the message (e.g. Security Hub's 'not subscribed').

    Returns:
        A MagicMock suitable for assigning to the patched boto3.client return value.
    """
    client = MagicMock()
    getattr(client, method).side_effect = ClientError(
        {"Error": {"Code": error_code, "Message": message or error_code}}, operation
    )
    return client


def make_error_paginator_client(
    error_code: str, operation: str, message: Optional[str] = None
) -> MagicMock:
    """Build a mock boto3 client whose paginator raises a ClientError.

    Use for tools that read via paginate_all (e.g. list_accounts, describe_config_rules).

    Args:
        error_code: The AWS error code to raise (e.g. 'ThrottlingException').
        operation: The API operation name for the ClientError.
        message: Optional error message; defaults to error_code.

    Returns:
        A MagicMock suitable for assigning to the patched boto3.client return value.
    """
    client = MagicMock()
    paginator = MagicMock()
    paginator.paginate.side_effect = ClientError(
        {"Error": {"Code": error_code, "Message": message or error_code}}, operation
    )
    client.get_paginator.return_value = paginator
    return client


# An ARN placed in a fake AWS error message, so a test can assert it is absent from what the
# caller receives.
LEAKED_ARN = "arn:aws:sts::111122223333:assumed-role/SraAgentCustomerRole/sra-session"


def safe_call_error(
    operation: str, code: str = "AccessDeniedException", error_type: str = "access_denied"
) -> Dict[str, Any]:
    """Build the error safe_call returns for a ClientError whose message carries LEAKED_ARN.

    Args:
        operation: ``"service.operation"``.
        code: The AWS error code.
        error_type: The ErrorType value.

    Returns:
        An error ToolResponse carrying ``operation`` and ``code``.
    """
    return {
        "status": "error",
        "error_type": error_type,
        "message": f"{operation} [us-east-1]: [{code}] User: {LEAKED_ARN} is not authorized",
        "operation": operation,
        "code": code,
    }


def sanitized(
    operation: str, code: str = "AccessDeniedException", error_type: str = "access_denied"
) -> str:
    """Return the message sanitized_message builds for a safe_call ClientError.

    Args:
        operation: ``"service.operation"``.
        code: The AWS error code.
        error_type: The ErrorType value.

    Returns:
        ``"operation: code: <summary>"``, with the code quoted as text from AWS.
    """
    return f"{operation}: {quote_untrusted(code)}: {error_summary(error_type)}"


def sanitized_grant(operation: str, action: str, code: str = "AccessDeniedException") -> str:
    """Return the caller-safe message of a refusal safe_call names the missing grant for.

    Args:
        operation: ``"service.operation"``, called with the agent's own credentials.
        action: The IAM action the permissions manifest lists for it.
        code: The AWS error code.

    Returns:
        ``"operation: code; <identity> must allow <action>"``, with the code quoted as text from
        AWS.
    """
    return (
        f"{operation}: {quote_untrusted(code)}; the identity this server runs as "
        "(SraAgentOperatorRole, in the documented setup) must allow "
        f"{action}"
    )


def csv_body(text: str) -> str:
    """Strip the leading advisory-disclaimer comment from an exported CSV.

    Every exported CSV opens with a ``#`` comment carrying the required advisory notice (see
    helpers/disclaimer.py), ahead of the header row. Python's ``csv`` module has no comment
    support, so a reader has to drop that line before parsing -- which is the cost of putting the
    notice inside the file, and doing it here is what a customer's importer does too.

    The disclaimer itself is asserted in test_export_disclaimer.py, once per artifact. Tests about
    columns and row counts go through this, so they assert the data rather than re-asserting the
    notice's position in seven places.

    Args:
        text: The exported CSV's text, BOM already decoded away (``encoding="utf-8-sig"``).

    Returns:
        The same text from the header row on.

    Raises:
        AssertionError: If the text does not open with a comment line. A CSV that lost its
            disclaimer must fail here rather than be silently parsed as though it never had one.
    """
    first, separator, rest = text.partition("\n")
    assert first.startswith("#"), f"exported CSV does not open with a comment line: {first!r}"
    assert separator, "exported CSV is a single line with no header row"
    return rest


def assert_error(result: Dict[str, Any], error_type: str) -> None:
    """Assert a tool result is a structured error of the given type.

    Args:
        result: The ToolResponse dict returned by a tool.
        error_type: The expected error_type value (e.g. 'access_denied').
    """
    assert result["status"] == "error"
    assert result["error_type"] == error_type


def assert_success(result: Dict[str, Any]) -> Dict[str, Any]:
    """Assert a tool result is a success and return its data payload.

    Args:
        result: The ToolResponse dict returned by a tool.

    Returns:
        The result's data dict, for further assertions.
    """
    assert result["status"] == "success"
    return result["data"]


def assert_configured(result: Dict[str, Any]) -> Dict[str, Any]:
    """Assert a success result reports a configured resource, and return its data.

    Checks the common success envelope (status, configured=True, and that a message
    is present) so individual tests only assert their resource-specific fields.

    Args:
        result: The ToolResponse dict returned by a tool.

    Returns:
        The result's data dict, for further assertions.
    """
    data = assert_success(result)
    assert data["configured"] is True
    assert "message" in data
    return data


def assert_not_configured(result: Dict[str, Any], message_contains: str = "") -> Dict[str, Any]:
    """Assert a success result reports a not-configured resource, and return its data.

    Checks the common gap envelope (status, configured=False, message present) and
    optionally that the message contains an expected substring.

    Args:
        result: The ToolResponse dict returned by a tool.
        message_contains: Optional substring expected in the message.

    Returns:
        The result's data dict, for further assertions.
    """
    data = assert_success(result)
    assert data["configured"] is False
    assert "message" in data
    if message_contains:
        assert message_contains in data["message"]
    return data


def assert_truncated(result: Dict[str, Any]) -> Dict[str, Any]:
    """Assert a success result is flagged truncated, and return its data.

    Args:
        result: The ToolResponse dict returned by a tool.

    Returns:
        The result's data dict, for further assertions.
    """
    data = assert_success(result)
    assert data["truncated"] is True
    return data


def admin_tool_response(*admins: Union[str, Tuple[str, str]]) -> Dict[str, Any]:
    """What GuardDuty's and Security Hub's delegated-administrator tools return.

    Built by ``delegated_admin_response``, the builder both tools call, so a stub has the shape the
    code reading it gets in production, ``admin_accounts`` included.

    Args:
        *admins: Each administrator, as an account id, which is ENABLED, or an
            ``(account_id, status)`` pair. Pass none for an organization that delegated nothing.

    Returns:
        A successful ToolResponse.
    """
    entries = [
        (
            {"AccountId": admin, "Status": "ENABLED"}
            if isinstance(admin, str)
            else {"AccountId": admin[0], "Status": admin[1]}
        )
        for admin in admins
    ]
    return dict(delegated_admin_response("us-east-1", "GuardDuty", entries, "AccountId", "Status"))


def paginated(data: list, truncated: bool = False) -> Dict[str, Any]:
    """Build a paginate_all-shaped success result for patching paginate_all in tests.

    Args:
        data: The list of raw items to return as the page data.
        truncated: Whether to flag the result as truncated.

    Returns:
        A paginate_all-shaped dict.
    """
    return {"status": "success", "data": data, "truncated": truncated}


def confirmed(tool: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a gated tool as one the customer has already approved.

    The gated tools refuse to write without ``customer_confirmed=True``, but almost every
    test of them is about what gets written -- the merge, the rows, the metadata -- and starts
    after the approval. This states the approval once per module instead of on every call site,
    and does it in a wrapper rather than by shadowing the tool's own name, so a test that means
    to exercise the gate still calls the real tool and is not silently confirmed.

    Each call makes the dry run first and then the confirmed call with the same arguments, the
    sequence the gate accepts. A dry run that succeeds fails the test, since a dry run writes
    nothing; a call that never reaches the gate calls the tool directly. Any other error is
    returned as it is, which is what the confirmed call would also have returned. A test that
    passes its own customer_confirmed gets exactly that one call.

    Args:
        tool: The gated tool function.

    Returns:
        A callable taking the tool's arguments.
    """

    def _approved(*args: Any, **kwargs: Any) -> Any:
        if "customer_confirmed" in kwargs:
            return tool(*args, **kwargs)
        dry_run = tool(*args, **kwargs)
        # A dry run writes nothing, so a success here is a write the gate let through.
        assert (
            dry_run.get("status") != "success"
        ), f"{getattr(tool, '__name__', tool)} succeeded without customer_confirmed: {dry_run}"
        if dry_run.get("error_type") != ErrorType.CONFIRMATION_REQUIRED.value:
            return dry_run
        return tool(*args, customer_confirmed=True, **kwargs)

    return _approved


def resolving_approved(tool: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap record_findings so a call that resolves findings is approved as the customer would.

    record_findings asks for confirmation only when the call would resolve an open finding, so an
    add-only call writes on the first call. This makes that call, and when it comes back
    confirmation_required, makes the confirmed call with the same arguments.

    Args:
        tool: record_findings.

    Returns:
        A callable taking the tool's arguments.
    """

    def _approved(*args: Any, **kwargs: Any) -> Any:
        first = tool(*args, **kwargs)
        if first.get("error_type") != ErrorType.CONFIRMATION_REQUIRED.value:
            return first
        return tool(*args, customer_confirmed=True, **kwargs)

    return _approved


def posix_only(reason: str) -> pytest.MarkDecorator:
    """Skip a test whose SUBJECT does not exist on Windows.

    Only for behaviour Windows cannot have: umask, the POSIX-only directory fsync, the POSIX
    denylist entries. A test whose subject is portable but whose setup is POSIX-specific should
    get a portable setup instead -- see unreadable()/unwritable() and system_directory().
    """
    return pytest.mark.skipif(os.name != "posix", reason=f"POSIX-only: {reason}")


# The Everyone SID. An icacls deny for it covers every account, SYSTEM and Administrators
# included, which is what makes the Windows side of unreadable()/unwritable() bite in CI.
_EVERYONE = "*S-1-1-0"


def _icacls(*args: str) -> None:
    result = subprocess.run(["icacls", *args], capture_output=True, text=True, errors="replace")
    if result.returncode != 0:
        # Both streams: the message is what pytest's one-line summary shows.
        raise RuntimeError(
            f"icacls {' '.join(args)} exited {result.returncode}: "
            f"{result.stderr.strip()} {result.stdout.strip()}".strip()
        )


@contextlib.contextmanager
def _access_denied(
    path: Path, posix_mode: int, windows_rights: str, probe: Callable[[], None], what: str
) -> Iterator[None]:
    """Deny access to ``path`` with the platform's own mechanism, and prove it bites.

    chmod on POSIX; an icacls deny rule on Windows, where chmod only toggles the read-only
    attribute (which a directory ignores). ``probe`` must raise PermissionError once access is
    denied. If it does not -- root ignores mode bits, which is how most CI containers run --
    the test skips, so it can never pass without having exercised the failure it is about.
    """
    if os.name == "nt":
        _icacls(str(path), "/deny", f"{_EVERYONE}:({windows_rights})")

        def restore() -> None:
            _icacls(str(path), "/remove:d", _EVERYONE)

    else:
        original = stat.S_IMODE(path.stat().st_mode)
        path.chmod(posix_mode)

        def restore() -> None:
            path.chmod(original)

    try:
        try:
            probe()
        except PermissionError:
            pass
        else:
            pytest.skip(f"{what} is not enforced here (running as root?)")
        yield
    except BaseException as exc:
        # The test's own failure (or skip) wins; a failed restore rides along as a note.
        try:
            restore()
        except Exception as cleanup:
            exc.add_note(f"restoring access to {path} also failed: {cleanup}")
        raise
    else:
        restore()


@contextlib.contextmanager
def unreadable(path: Path) -> Iterator[None]:
    """Make an existing file unreadable for the duration of the block, on any OS."""

    def probe() -> None:
        with open(path, "rb"):
            pass

    with _access_denied(path, 0o000, "RD", probe, "read permission"):
        yield


@contextlib.contextmanager
def unwritable(directory: Path) -> Iterator[None]:
    """Make a directory refuse new files for the duration of the block, on any OS."""

    def probe() -> None:
        marker = directory / ".access-probe"
        with open(marker, "x"):
            pass
        marker.unlink()

    with _access_denied(directory, 0o555, "WD,AD", probe, "write permission"):
        yield


def system_directory() -> str:
    """A real operating-system directory the working-directory guard must refuse."""
    if os.name == "nt":
        return os.environ["SYSTEMROOT"]
    return "/etc"


# What a test that empties os.environ must keep for the interpreter to work on Windows: OpenSSL
# needs SYSTEMROOT to build an SSL context (every boto3 client does), Path.home() needs
# USERPROFILE, and tempfile needs TEMP/TMP. Empty on POSIX, where clearing the environment is
# harmless, so the tests there run exactly as before. Spread it into the dict passed to
# patch.dict(os.environ, ..., clear=True).
# Kept to what the suite needs so clear=True still isolates the test: add a variable here when
# a test needs one (HOMEDRIVE/HOMEPATH are unneeded while USERPROFILE is kept).
PLATFORM_ENV = (
    {k: os.environ[k] for k in ("SYSTEMROOT", "USERPROFILE", "TEMP", "TMP") if k in os.environ}
    if os.name == "nt"
    else {}
)


def published_provenance(
    monkeypatch: pytest.MonkeyPatch,
    synced_at: Optional[str],
    corpus_version: str = "abc123",
    status: str = "complete",
    knowledge_base_id: Optional[str] = None,
) -> None:
    """Make kb_provenance read this document, as if from the provenance parameter.

    For tests about what the document means rather than how it is read; the SSM read itself is
    tested in test_response against a mocked client.

    Args:
        monkeypatch: The pytest fixture.
        synced_at: The document's synced_at, or None for a document that carries none.
        corpus_version: The document's corpus_version.
        status: The document's status.
        knowledge_base_id: The knowledge base the document names. None names whichever one
            SRA_KNOWLEDGE_BASE_ID configures when the document is read.
    """

    def read(_expected_knowledge_base: str = "", _region: str = "") -> ParameterRead:
        return ParameterRead(
            READ_OK,
            {
                "status": status,
                "corpus_version": corpus_version,
                "synced_at": synced_at or "",
                "knowledge_base_id": (
                    os.environ.get("SRA_KNOWLEDGE_BASE_ID", "")
                    if knowledge_base_id is None
                    else knowledge_base_id
                ),
            },
        )

    monkeypatch.setattr("sra_agent_core.helpers.response._read_provenance_parameter", read)


def pytest_configure(config):
    """Ensure src/ is at the front of sys.path so coverage measures the right files."""
    src_path = str((Path(__file__).parent / ".." / "src").resolve())
    if src_path not in sys.path:
        sys.path.insert(0, src_path)
    # Remove any build/lib paths that might take precedence
    sys.path = [p for p in sys.path if "build/lib" not in p] + [
        p for p in sys.path if "build/lib" in p
    ]


@pytest.fixture(autouse=True, scope="session")
def a_person_approves() -> Iterator[None]:
    """Stand in for the person every matching confirmed call is put to, approving each one.

    The gate fails closed when no approver is installed, so without this every test of a confirmed
    write would be a test of that refusal. test_gating.py installs its own approvers over this one
    to test the other answers, and runs in an empty context to test the absence of one.

    Session-scoped so a module- or class-scoped fixture that writes through the gate is covered
    too. A thread a test starts runs in an empty context and so has no approver unless the test
    starts it in a copy of its own, as an MCP request's worker thread is.
    """
    with human_approver(lambda request: Approval.APPROVED):
        yield


@pytest.fixture(autouse=True)
def aws_region_env(monkeypatch):
    """Set AWS_REGION env var so tools that omit region resolve to us-east-1 in tests."""
    monkeypatch.setenv("AWS_REGION", "us-east-1")


@pytest.fixture(autouse=True)
def resolvable_aws_credentials(monkeypatch):
    """Give the credential chain something to resolve from the environment, and only from there.

    Not about signing anything -- almost nothing here reaches a real client -- but about what a
    *failed* resolution costs. ``credential_key`` is read on every ``get_client``, cache hits
    included, and botocore caches a credential set it resolved while caching no absence of one, so
    a chain that comes back empty is re-walked per call. In a build sandbox with no credentials and
    no network, each walk runs to the end and pays the metadata endpoint's timeout: measured at 2.0s
    per call, against 0.024ms once the environment resolves. That is the whole distance between a
    seven-minute test run and a twenty-six-minute one.

    Environment variables rather than the ``fake_aws_credentials`` fixture below, and both are
    wanted. This one is early enough in the chain that nothing later is consulted, while leaving
    resolution itself real -- the tests that assert the cache moves when the key rotates do it by
    setting these same variables, and a test's own ``monkeypatch.setenv`` overrides a fixture's. The
    other one patches ``Session.get_credentials`` outright, which those tests could not see past,
    and is for the ones that clear the environment entirely.

    The metadata endpoint is disabled as well, for exactly those environment-clearing tests: with
    the variables gone the chain reaches IMDS again, and the flag is what makes the walk end
    locally. The credentials and config files are pointed at paths that do not exist so a developer
    with a populated ~/.aws runs the same chain as CI does, rather than one that resolves earlier
    and hides this.
    """
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDTESTINGTESTINGTEST")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing-secret-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing-session-token")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/sra-tests/credentials")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent/sra-tests/config")
    # A profile the nonexistent config file does not define would make every resolution a
    # ProfileNotFound, so a developer's exported profile is removed rather than pointed elsewhere.
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_PROFILE", raising=False)


@pytest.fixture
def fake_aws_credentials(monkeypatch):
    """Supply static AWS credentials at the botocore layer. Opt-in, not autouse.

    moto injects fake credentials when @mock_aws is active, but tests that reset the environment
    with @patch.dict(os.environ, ..., clear=True) wipe them, so in a clean CI environment botocore
    has nothing to sign a request with and raises NoCredentialsError (locally the developer's
    ~/.aws masks this). Returning credentials from Session.get_credentials is independent of the
    environment, so it survives that clearing; moto ignores the values.

    Kept non-autouse so it does not globally mask genuine credential resolution. Declared via
    ``pytestmark = pytest.mark.usefixtures("fake_aws_credentials")`` by the modules that need it:
    those whose tests reach a real (moto) AWS call with the credential env cleared. Clearing the
    env only to hit an early validation error needs no credentials, since nothing is signed.
    """
    dummy = Credentials("testing", "testing", "testing")
    monkeypatch.setattr(botocore.session.Session, "get_credentials", lambda self: dummy)


@pytest.fixture(autouse=True)
def clear_cache():
    """Clear the client cache and the identity caches before and after each test.

    clear_identity_cache empties both the account id cache and the organization account-name
    cache. They are keyed on the credential access key id, which is stable across tests in one
    process, so an account or name a mock resolved would otherwise leak into the next test.
    """
    clear_client_cache()
    clear_identity_cache()
    yield
    clear_client_cache()
    clear_identity_cache()


@pytest.fixture(autouse=True)
def no_stackset_read(monkeypatch):
    """Stop an assessment reading the role deployment's StackSet, unless a test asks for it.

    ``run_assessment`` resolves that once per run to tell an undeployed account from a refusing one,
    which is one CloudFormation call in production and a real network connection in a unit test --
    the same trade, and the same answer, as ``no_account_proposals`` below. In a network-blocked
    build sandbox it is not even a cheap failure: botocore's adaptive retries spend their whole
    budget before giving up, once per test that assesses an account with a route.

    Patched at ``resolve_role_deployments`` where the runner imported it, so a test opting in
    patches the same name with its own map and reaches no network either. Returning None is what an
    unreachable StackSet returns, so the default behaviour under this fixture is the behaviour of a
    customer who deployed the role per-account.
    """
    monkeypatch.setattr(
        _runner_module,
        "resolve_role_deployments",
        lambda region, management_account_id="", caller_id="", management_role_absent=False: (
            RoleDeploymentRead()
        ),
    )


@pytest.fixture(autouse=True)
def no_log_archive_bucket_read(monkeypatch):
    """Stop an assessment reading the log archive account's bucket list, unless a test asks for it.

    The same trade as ``no_stackset_read``: one s3:ListBuckets per run in production, a real network
    connection in a unit test. None is what the runner gets when no log archive account is recorded,
    so the two bucket-ownership checks fall back to the bucket name, which is what they did before
    the list existed.

    Args:
        monkeypatch: The pytest fixture.
    """
    monkeypatch.setattr(
        _runner_module,
        "list_log_archive_buckets",
        lambda log_archive_account_id, caller_id, region: None,
    )


@pytest.fixture(autouse=True)
def clear_role_deployment_authority():
    """Forget which accounts a previous test said the assessment role was deployed to.

    Autouse rather than opt-in, and it has to be: the registry is process-wide, and what it decides
    is whether ``safe_call`` classifies a refusal as ``access_denied`` or ``role_not_deployed``. A
    map left behind by a ``run_assessment`` test would silently reclassify an unrelated test's
    refusal, and the failure would appear in whichever test happened to run next.
    """
    clear_role_deployments()
    yield
    clear_role_deployments()


@pytest.fixture(params=[0o000, 0o022], ids=["umask-000", "umask-022"])
def any_umask(request):
    """Run the test under a permissive and a common umask, restoring the previous one after."""
    previous = os.umask(request.param)
    yield request.param
    os.umask(previous)


def owned_by_another_user_where(
    predicate: Callable[[os.stat_result], bool],
) -> Callable[..., os.stat_result]:
    """An os.fstat stand-in that reports another uid as the owner wherever *predicate* holds.

    The real stat is taken first, so only st_uid moves. Patch ``os.fstat`` with it.
    """
    real_fstat = os.fstat

    def fstat(fd, *args, **kwargs):
        info = real_fstat(fd, *args, **kwargs)
        if not predicate(info):
            return info
        fields = list(info[:10])
        fields[4] = os.getuid() + 1
        return os.stat_result(fields)

    return fstat


def owned_by_another_user(path: Path) -> Callable[..., os.stat_result]:
    """An os.fstat stand-in under which only *path* reads as owned by another uid.

    Matched by inode on the open descriptor, so it picks out one file or directory however it was
    opened, and a check on any other path sees the real owner. Patch ``os.fstat`` with it.
    """
    inode = os.stat(path).st_ino
    return owned_by_another_user_where(lambda info: info.st_ino == inode)


def owned_by_another_user_by_kind(is_kind: Callable[[int], bool]) -> Callable[..., os.stat_result]:
    """An os.fstat stand-in that reports another uid as the owner of every file of one kind.

    *is_kind* takes a mode, such as ``stat.S_ISDIR``. Patch ``os.fstat`` with it.
    """
    return owned_by_another_user_where(lambda info: is_kind(info.st_mode))


def call_beside_fifo(fifo: Path, call: Callable[[], Any], timeout: float = 3.0) -> Any:
    """Return what *call* returns, failing the test if it blocks on *fifo* for *timeout* seconds.

    *call* runs in a daemon thread, in a copy of the test's context. When it is still running after
    *timeout*, the FIFO is opened from the other end so a blocked open returns, and the test fails
    rather than hangs.
    """
    result: list = []
    errors: list = []

    def run() -> None:
        try:
            result.append(call())
        except BaseException as exc:  # re-raised in the test's own thread below
            errors.append(exc)

    worker = threading.Thread(target=contextvars.copy_context().run, args=(run,), daemon=True)
    worker.start()
    worker.join(timeout=timeout)
    if worker.is_alive():
        for flags in (os.O_WRONLY | os.O_NONBLOCK, os.O_RDONLY | os.O_NONBLOCK):
            with contextlib.suppress(OSError):
                os.close(os.open(fifo, flags))
        worker.join(timeout=timeout)
        pytest.fail(f"the call blocked on the FIFO {fifo}")
    if errors:
        raise errors[0]
    return result[0]


@pytest.fixture(autouse=True)
def no_session_directory():
    """Start and end every test with no session directory set."""
    clear_session_directory()
    yield
    clear_session_directory()


@pytest.fixture(autouse=True)
def no_dry_runs():
    """Start and end every test with no dry run on record, so none is approved by another test."""
    forget_dry_runs()
    yield
    forget_dry_runs()


@pytest.fixture(autouse=True)
def no_account_proposals(monkeypatch):
    """Stop load_sra_context deriving a proposed audit account, unless a test asks for it.

    That derivation reads GuardDuty's, Security Hub's, Config's and CloudTrail's
    delegated-administrator registrations, so a tool that was pure local file I/O now reaches AWS
    when the field is outstanding which is the right trade at session start, where credentials
    exist and a handful of calls save the customer a lookup, and the wrong one in a unit test, where
    it is several connections to the internet per test that happens to load an unanswered context.
    In a network-blocked build sandbox those connections are not free either: botocore's adaptive
    retries spend their whole budget before failing.

    Patched at ``proposal_for`` rather than at boto3, so a test opting in patches the same seam with
    its own return value and gets no network either. Returning None is exactly what a field nothing
    can derive returns, so the default behaviour under this fixture is the behaviour before
    proposals existed.
    """
    monkeypatch.setattr(
        _load_context_module, "proposal_for", lambda path, region, working_directory="": None
    )
    # And no log archive derivation reaching AWS in a test that reinstalls the real router to
    # exercise another field: it answers as an organization with nothing to suggest. A test of
    # that derivation calls the function it imported, or patches this seam itself.
    monkeypatch.setattr(
        _designated_accounts_module, "propose_log_archive_account", lambda region: AccountProposal()
    )
    # And no region from the machine's AWS configuration: a test that unsets AWS_REGION means no
    # region at all, whatever profile the build host has.
    monkeypatch.setattr(_load_context_module, "_profile_region", lambda: "")
    # And no test inherits another's proposals. What this process has proposed decides what
    # save_sra_context records as provenance, so a leaked proposal would have one test's derivation
    # silently change what another test's write means, in the direction of a value being recorded
    # as unconfirmed, which skips four checks. The same goes for the regions a load reported, which
    # decide what a save records as reviewed.
    forget_proposals()
    forget_all_reports()
    # And no remembered unreachable caller, or one test's failed STS read would stop another's
    # derivation for a minute.
    forget_billing_cache()
    yield
    forget_proposals()
    forget_all_reports()
    forget_billing_cache()


@pytest.fixture
def sra_dir(tmp_path):
    """Create a .sra directory in a temp path for context file tests."""
    d = tmp_path / ".sra"
    d.mkdir()
    return d


def discover_tools() -> Dict[str, DecoratedFunctionTool]:
    """Find every @tool function defined anywhere in the sra_agent_core.tools package.

    Walks the package rather than reading a hand-maintained list, so a newly added tool is found
    without an edit to any test. Strands wraps a decorated function in DecoratedFunctionTool,
    which is what tells a tool apart from an ordinary module-level function. Submodules re-export
    each other, so one tool is reachable by several paths; it is keyed by name, and its
    ``__module__`` names the module that defines it rather than whichever path reached it first.

    Returns:
        Mapping of tool name to the tool.
    """
    found: Dict[str, DecoratedFunctionTool] = {}
    for module_info in pkgutil.walk_packages(
        _tools_package.__path__, _tools_package.__name__ + "."
    ):
        module = importlib.import_module(module_info.name)
        for attr_name in dir(module):
            candidate = getattr(module, attr_name)
            if isinstance(candidate, DecoratedFunctionTool):
                found.setdefault(candidate.tool_name, candidate)
    return found


# The guardrail every test runs with unless it says otherwise. The tools that reach a knowledge base
# refuse to run without one, so a test about anything but that refusal needs one set. Its passage
# screen is stood in for with one that keeps every passage, so those tests need no ApplyGuardrail
# answer. A test that sets its own guardrail id reaches the real screen, and one that deletes the
# variables reaches the refusal.
DEFAULT_GUARDRAIL_ID = "gr-test-default"
DEFAULT_GUARDRAIL_ENV = {
    "SRA_KB_GUARDRAIL_ID": DEFAULT_GUARDRAIL_ID,
    "SRA_KB_GUARDRAIL_VERSION": "1",
}


@pytest.fixture(autouse=True)
def _guardrail_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run each test with a knowledge base guardrail configured and its screen stood in for."""
    for name, value in DEFAULT_GUARDRAIL_ENV.items():
        monkeypatch.setenv(name, value)
    module = importlib.import_module("sra_agent_core.tools.retrieve_knowledge")
    real = module._screen_passages

    def _screen(results: Any, guardrail: Dict[str, str], region: str) -> Any:
        if guardrail["guardrailId"] == DEFAULT_GUARDRAIL_ID:
            return results, 0, False
        return real(results, guardrail, region)

    monkeypatch.setattr(module, "_screen_passages", _screen)
