# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.credentials - whose credentials a call is made with.

Two failures are covered here, and they are opposite in character.

The first is silent: a cache keyed on less than the credential set in play serves one account's
data under another account's name, with no error anywhere. So the tests below assert that the key
changes when either half of it changes -- the ambient credentials, and the account being routed to.

The second is loud, and the tests make sure it stays loud in the right place. An AssumeRole AWS
refuses must surface inside the signing path, where safe_call classifies it into a SKIP; only what
fails before STS is reached may raise at the caller. Hence the deferral test: a session that made
its STS call eagerly would raise out of the plan instead, aborting a run over an organization on
the first account with no role deployed.
"""

import contextvars
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import boto3
import pytest
from botocore.credentials import Credentials
from botocore.exceptions import BotoCoreError, ClientError

from sra_agent_core.helpers import credentials as credentials_module
from sra_agent_core.helpers.credentials import (
    EXTERNAL_ID_ENV,
    ROLE_SESSION_NAME,
    SRA_CUSTOMER_ROLE_NAME,
    AssumeRoleFailed,
    AssumeRoleNotAttempted,
    AssumeRoleRefused,
    CredentialGeneration,
    ambient_credential_key,
    ambient_of,
    ambient_session,
    clear_credential_caches,
    compose_credential_key,
    credential_key,
    current_target_account,
    external_id_for,
    remember_unassumable,
    role_arn_for,
    session_for,
    target_account,
)

CREDENTIALS_MODULE = "sra_agent_core.helpers.credentials"

ACCOUNT = "222222222222"
OTHER_ACCOUNT = "333333333333"
REGION = "us-east-1"

# Far enough out that botocore never treats the fake credentials as needing a refresh mid-test.
NEVER = "2999-01-01T00:00:00Z"


@pytest.fixture(autouse=True)
def no_assumed_sessions():
    """Forget the assumed sessions around each test, as conftest does for the client cache."""
    clear_credential_caches()
    yield
    clear_credential_caches()


@pytest.fixture
def ambient(monkeypatch):
    """Give the process resolvable ambient credentials.

    Set in the environment rather than by patching ``boto3.Session.get_credentials``, which would
    also shadow the assumed session's credentials -- ``session_for`` returns a boto3 session
    wrapping a botocore one whose ``_credentials`` are the deferred pair, and a patched class method
    would hand back the ambient set instead, making the deferral tests assert nothing.

    Args:
        monkeypatch: The pytest fixture.
    """
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDAMBIENT")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "ambient-token")


@pytest.fixture
def no_credentials(monkeypatch):
    """Make the ambient credential chain resolve to nothing.

    Args:
        monkeypatch: The pytest fixture.
    """
    monkeypatch.setattr(boto3.Session, "get_credentials", lambda self: None)


class FakeFetcher:
    """Stands in for botocore's AssumeRoleCredentialFetcher, counting its STS calls.

    The real one is left in place everywhere except the tests that assert *when* the call happens,
    which is the property that cannot be observed from the outside: a session that assumed eagerly
    and one that assumed on first use are indistinguishable once either has been used.

    Never patched in directly. The module constructs the fetcher itself, so a test cannot hand it
    a collection to record into, and a list on this class would be one every test appended to; the
    ``fetcher`` fixture subclasses this per test instead, and ``type(self)`` below is what puts each
    fetcher in its own test's list.
    """

    built: list = []

    # What the AssumeRole raises instead of answering, when a test sets it on its own subclass.
    raises = None

    def __init__(self, **kwargs):
        """Record the arguments the module chose.

        Args:
            **kwargs: The fetcher arguments, chiefly role_arn, client_creator and extra_args.
        """
        self.kwargs = kwargs
        self.fetches = 0
        type(self).built.append(self)

    def fetch_credentials(self):
        """Stand in for the AssumeRole call.

        Reads the source first, as the real fetcher does when it builds its STS client, so a test
        can observe what the source hands it.

        Returns:
            Credentials botocore accepts, so a test may trigger the fetch and assert it happened.

        Raises:
            Exception: ``raises``, when the test set one.
        """
        self.fetches += 1
        self.kwargs["source_credentials"].get_frozen_credentials()
        if self.raises is not None:
            raise self.raises
        return {
            "access_key": "AKIDASSUMED",
            "secret_key": "assumed-secret",
            "token": "assumed-token",
            "expiry_time": NEVER,
        }


@pytest.fixture
def fetcher(monkeypatch):
    """Replace the AssumeRole fetcher with one that counts its calls.

    Args:
        monkeypatch: The pytest fixture.

    Returns:
        A FakeFetcher subclass of this test's own, whose ``built`` list holds each fetcher the test
        produced. A fresh class per test rather than a list reset on the shared one: nothing then
        depends on the reset happening, and a fetcher built by a test that has already finished --
        a session cached across tests, a thread outliving its test -- cannot appear in another
        test's list.
    """

    class CountingFetcher(FakeFetcher):
        """One test's fetchers."""

        built: list = []

    monkeypatch.setattr(f"{CREDENTIALS_MODULE}.AssumeRoleCredentialFetcher", CountingFetcher)
    return CountingFetcher


class TestExternalId:
    """Which ExternalId is presented when assuming the customer role."""

    def test_it_is_derived_from_the_account_by_default(self):
        assert external_id_for(ACCOUNT) == f"sra-agent-{ACCOUNT}"

    def test_an_env_override_wins(self, monkeypatch):
        # For a role deployed outside the shipped templates, with an ExternalId of its own.
        monkeypatch.setenv(EXTERNAL_ID_ENV, "a-deployment-specific-external-id")
        assert external_id_for(ACCOUNT) == "a-deployment-specific-external-id"

    def test_the_override_applies_to_every_account(self, monkeypatch):
        # A role deployed with a fixed ExternalId uses it everywhere, so an override that applied to
        # one account would be an override that silently did nothing for the rest.
        monkeypatch.setenv(EXTERNAL_ID_ENV, "one-id-for-the-whole-organization")
        assert external_id_for(ACCOUNT) == external_id_for(OTHER_ACCOUNT)

    def test_a_blank_override_falls_back_to_the_derived_form(self, monkeypatch):
        # An exported-but-empty variable is the shape a shell script leaves behind; reading it as an
        # ExternalId would make every account unassumable for a customer who set nothing.
        monkeypatch.setenv(EXTERNAL_ID_ENV, "   ")
        assert external_id_for(ACCOUNT) == f"sra-agent-{ACCOUNT}"


class TestRoleArn:
    """The role the agent assumes in another account."""

    def test_it_names_the_customer_role_in_the_target_account(self):
        assert role_arn_for(ACCOUNT) == f"arn:aws:iam::{ACCOUNT}:role/{SRA_CUSTOMER_ROLE_NAME}"

    def test_the_role_name_matches_the_one_the_templates_deploy(self):
        # Nothing ties this constant to the templates' RoleName at build time, so the two are kept
        # in step by hand.
        assert SRA_CUSTOMER_ROLE_NAME == "SraAgentCustomerRole"


class TestTargetAccount:
    """Marking a block of code as being about one account."""

    def test_nothing_is_targeted_by_default(self):
        assert current_target_account() == ""

    def test_a_block_targets_its_account(self):
        with target_account(ACCOUNT):
            assert current_target_account() == ACCOUNT

    def test_the_previous_target_is_restored_on_the_way_out(self):
        with target_account(ACCOUNT):
            with target_account(OTHER_ACCOUNT):
                assert current_target_account() == OTHER_ACCOUNT
            assert current_target_account() == ACCOUNT
        assert current_target_account() == ""

    def test_a_failure_inside_a_block_does_not_leak_the_account(self):
        # A pass that raised would otherwise leave the next account's evidence read with the failed
        # account's credentials, and filed under the next account's id.
        with pytest.raises(RuntimeError):
            with target_account(ACCOUNT):
                raise RuntimeError("the pass broke")
        assert current_target_account() == ""

    def test_an_empty_target_routes_nowhere(self):
        # What makes ``with target_account(target.route)`` safe to write unconditionally: the
        # caller's own pass routes nowhere rather than being a special case at every call site.
        with target_account(""):
            assert current_target_account() == ""

    def test_a_worker_thread_reads_the_target_it_was_handed(self):
        # The reason this is a ContextVar and not a module global. copy_context().run carries the
        # value across the thread boundary; a global would let one account's fan-out task read
        # another account's target mid-run.
        seen = {}

        def read(label):
            """Record what one thread sees as its target.

            Args:
                label: Which thread this is.
            """
            seen[label] = current_target_account()

        with target_account(ACCOUNT):
            first = threading.Thread(target=contextvars.copy_context().run, args=(read, "first"))
        with target_account(OTHER_ACCOUNT):
            second = threading.Thread(target=contextvars.copy_context().run, args=(read, "second"))
        for thread in (first, second):
            thread.start()
        for thread in (first, second):
            thread.join()

        assert seen == {"first": ACCOUNT, "second": OTHER_ACCOUNT}


class TestCredentialKey:
    """Naming the credential set a call made right now would use."""

    def test_it_changes_when_the_ambient_credentials_change(self, monkeypatch):
        # The stale-cache failure in one assertion: a key that did not move here is a client cache
        # that goes on serving the previous account's data under the current account's name.
        monkeypatch.setattr(
            boto3.Session, "get_credentials", lambda self: Credentials("AKIDFIRST", "s", "t")
        )
        first = credential_key()
        monkeypatch.setattr(
            boto3.Session, "get_credentials", lambda self: Credentials("AKIDSECOND", "s", "t")
        )
        assert credential_key() != first

    def test_it_changes_when_the_target_account_changes(self, ambient):
        with target_account(ACCOUNT):
            routed = credential_key()
        with target_account(OTHER_ACCOUNT):
            elsewhere = credential_key()
        assert routed != elsewhere
        assert routed != credential_key()

    def test_it_is_stable_for_one_credential_set_and_target(self, ambient):
        with target_account(ACCOUNT):
            assert credential_key() == credential_key()

    def test_it_is_never_empty_when_no_credentials_resolve(self, no_credentials):
        # A sentinel rather than "", so an unkeyable session caches exactly as it did before the
        # cache was keyed at all instead of disabling the cache.
        assert credential_key() != ""

    def test_an_unkeyable_session_still_distinguishes_targets(self, no_credentials):
        # The half of the key that does not depend on reading the credentials at all, which is the
        # half a cross-account run cannot be correct without.
        with target_account(ACCOUNT):
            routed = credential_key()
        assert routed != credential_key()


class TestAmbientCredentialKey:
    """Identifying the ambient credentials without an API call."""

    def test_the_access_key_id_is_the_key(self, ambient):
        key, reason = ambient_credential_key()
        assert key == "AKIDAMBIENT"
        assert reason == ""

    def test_an_unresolvable_chain_reports_why(self, no_credentials):
        key, reason = ambient_credential_key()
        assert key == ""
        assert "no credentials" in reason

    def test_a_raising_chain_is_reported_rather_than_propagated(self, monkeypatch):
        # An unkeyable credential set costs the caches and nothing else; the AWS call that follows
        # reports the real problem in AWS's own wording.
        def explode(self):
            """Fail the way a misconfigured SSO or process provider does.

            Raises:
                RuntimeError: Always.
            """
            raise RuntimeError("the profile is not configured")

        monkeypatch.setattr(boto3.Session, "get_credentials", explode)
        key, reason = ambient_credential_key()
        assert key == ""
        assert "not configured" in reason

    def test_it_reads_the_ambient_set_even_inside_a_routed_block(self, ambient):
        # The assumed session is derived from these credentials, so they are what a cache entry's
        # validity depends on. The target is credential_key's half of the pair.
        with target_account(ACCOUNT):
            assert ambient_credential_key()[0] == "AKIDAMBIENT"

    def test_a_fan_out_walks_the_provider_chain_once(self, monkeypatch):
        """Eight threads wanting the key between them resolve the credentials once.

        The defect this pins, found by a client-cache test that would not hold still: botocore
        memoizes the resolved chain on the session with an unlocked read-modify-write, so every
        thread that arrives before the first one finishes walks the chain too. On an instance that
        is several IMDS round trips where one was wanted, and it is worse than slow, a chain that
        answers one caller and times out another hands out two different keys for one credential
        set, which splits the client cache and builds two clients per account.

        Asserting the walk count rather than the timing, because the cost this is about is the walk.
        """

        class OneWalkSession:
            """A session that memoizes its credentials the way botocore's does."""

            def __init__(self) -> None:
                """Start with nothing resolved."""
                self.walks = 0
                self._credentials = None

            def get_credentials(self):
                """Resolve on first call and remember, counting the walks.

                Returns:
                    The credentials.
                """
                if self._credentials is None:
                    self.walks += 1
                    # Wide enough that unsynchronized callers overlap: without the lock every
                    # thread reaches this branch before any of them leaves it.
                    time.sleep(0.02)
                    self._credentials = Credentials(
                        "AKIDAMBIENT", "ambient-secret", "ambient-token"
                    )
                return self._credentials

        session = OneWalkSession()
        monkeypatch.setattr(f"{CREDENTIALS_MODULE}.ambient_session", lambda: session)
        keys = []

        def read() -> None:
            """Record the key one thread sees."""
            keys.append(ambient_credential_key()[0])

        threads = [threading.Thread(target=read) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert session.walks == 1
        assert keys == ["AKIDAMBIENT"] * 8


class TestAnAbsenceIsRememberedBriefly:
    """What it costs to ask an environment that resolves nothing, asked repeatedly.

    Botocore caches a credential set it resolved and caches no absence of one, so a chain that comes
    back empty is re-walked per call -- and this is read on every get_client, cache hits included.
    Where that chain ends in an unreachable metadata endpoint, each walk pays its timeout.
    """

    def _counting_absence(self, monkeypatch):
        """Make the chain resolve nothing, counting how often it is asked.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The list the walks are recorded in, one entry per resolution.
        """
        walks: list = []

        def resolve_nothing(self):
            """Resolve no credentials, recording that the chain was walked.

            Returns:
                None, as botocore's own chain does when no provider answers.
            """
            walks.append(1)
            return None

        monkeypatch.setattr(boto3.Session, "get_credentials", resolve_nothing)
        return walks

    def test_the_chain_is_walked_once_rather_than_per_call(self, monkeypatch):
        walks = self._counting_absence(monkeypatch)

        keys = [ambient_credential_key() for _ in range(5)]

        assert len(walks) == 1
        # Every caller is still told the same thing, which is what makes the saving invisible.
        assert keys == [("", "no credentials resolved")] * 5

    def test_a_credential_environment_that_changes_is_walked_again_at_once(self, monkeypatch):
        walks = self._counting_absence(monkeypatch)
        ambient_credential_key()

        # Not waiting out the window: the environment now names credentials the walk never saw, so
        # the remembered absence is about a state that no longer exists.
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDARRIVEDLATE")
        ambient_credential_key()

        assert len(walks) == 2

    def test_the_absence_expires_so_metadata_coming_back_is_noticed(self, monkeypatch):
        # The source no fingerprint covers: instance metadata that was unreachable and now is not,
        # where nothing observable changes and a cache kept for the process would never re-ask.
        monkeypatch.setattr(credentials_module, "_UNKEYABLE_TTL_SECONDS", 0.0)
        walks = self._counting_absence(monkeypatch)

        ambient_credential_key()
        ambient_credential_key()

        assert len(walks) == 2

    def test_clearing_the_caches_forgets_it_without_waiting(self, monkeypatch):
        # A caller clearing these knows something the key cannot see -- safe_call does it on token
        # expiry -- so being told to wait out the window would make that call a partial one.
        walks = self._counting_absence(monkeypatch)
        ambient_credential_key()

        clear_credential_caches()
        ambient_credential_key()

        assert len(walks) == 2

    def test_a_resolution_that_succeeds_leaves_nothing_remembered(self, monkeypatch):
        # With the window at zero, a remembered absence is never what answers a call. What this pins
        # is the other half: a walk that resolves something drops it, rather than leaving it for a
        # later call to find once the window is back to its real length.
        monkeypatch.setattr(credentials_module, "_UNKEYABLE_TTL_SECONDS", 0.0)
        self._counting_absence(monkeypatch)
        assert ambient_credential_key() == ("", "no credentials resolved")
        assert credentials_module._unkeyable is not None

        # The same environment throughout: what changed is the chain, which is the case no
        # fingerprint can see and the reason the window exists at all.
        monkeypatch.setattr(
            boto3.Session,
            "get_credentials",
            lambda self: Credentials("AKIDCAMEBACK", "secret", "token"),
        )

        assert ambient_credential_key() == ("AKIDCAMEBACK", "")
        assert credentials_module._unkeyable is None


class TestSessionFor:
    """Building the session that reads another account."""

    def test_a_malformed_account_id_fails_before_any_call(self, ambient):
        with pytest.raises(AssumeRoleFailed) as raised:
            session_for("the audit account", REGION)
        assert raised.value.account_id == "the audit account"
        assert "12-digit" in raised.value.reason
        # safe_reason is what reaches the caller, so it is pinned word for word.
        assert raised.value.safe_reason == "not a 12-digit AWS account id"

    def test_no_ambient_credentials_is_reported_with_the_account_named(self, no_credentials):
        # A failure that does not say which account it was about is not actionable in a run that
        # touches dozens.
        with pytest.raises(AssumeRoleFailed) as raised:
            session_for(ACCOUNT, REGION)
        assert ACCOUNT in str(raised.value)
        assert raised.value.safe_reason == "no ambient credentials resolved to assume from"
        assert SRA_CUSTOMER_ROLE_NAME in str(raised.value)

    def test_a_chain_that_raises_is_reported_as_the_same_failure_as_one_that_resolves_to_nothing(
        self, monkeypatch
    ):
        # The two ways a lazy chain declines are one fact about the run, so they are one exception.
        # An expired SSO token, a credential_process helper that exits non-zero, or a profile whose
        # source_profile is missing all raise out of get_credentials rather than returning None, and
        # safe_call classifies AssumeRoleFailed as access_denied while having no handler for what
        # botocore raised -- so an unwrapped one reported a credential problem the customer can fix
        # as a check that is broken.
        def raise_from_the_chain(self):
            """Stand in for a lazy provider that declines by raising.

            Args:
                self: The session, unused.

            Raises:
                RuntimeError: Always. A plain type on purpose: the handler catches Exception
                    because botocore raises several unrelated ones here, so pinning the test to
                    one of them would assert something narrower than the code promises.
            """
            raise RuntimeError("the SSO session has expired")

        monkeypatch.setattr(boto3.Session, "get_credentials", raise_from_the_chain)

        with pytest.raises(AssumeRoleFailed) as raised:
            session_for(ACCOUNT, REGION)
        assert "cannot resolve ambient credentials" in raised.value.reason
        # The provider's text stays in reason; the caller-safe reason names only its type.
        assert raised.value.safe_reason == "cannot resolve ambient credentials (RuntimeError)"
        assert ACCOUNT in str(raised.value)
        # Chained, not swallowed: the original is what says which provider declined and why, and it
        # is the only thing a customer's log has to go on once the reason is generic.
        assert isinstance(raised.value.__cause__, RuntimeError)

    def test_the_session_is_cached_per_account(self, ambient, fetcher):
        assert session_for(ACCOUNT, REGION) is session_for(ACCOUNT, REGION)

    def test_the_region_is_a_hint_and_not_part_of_the_identity(self, ambient, fetcher):
        # The credentials work in every region, so keying on (account, region) would turn one
        # AssumeRole per account into one per account per region -- hundreds over a 20-region run.
        assert session_for(ACCOUNT, REGION) is session_for(ACCOUNT, "eu-west-1")

    def test_two_accounts_get_two_sessions(self, ambient, fetcher):
        assert session_for(ACCOUNT, REGION) is not session_for(OTHER_ACCOUNT, REGION)

    def test_rotated_ambient_credentials_get_a_new_session_with_no_explicit_clear(
        self, ambient, fetcher, monkeypatch
    ):
        # The stale-cache failure one layer down. An assumed session is derived from the ambient
        # credentials and keeps signing with what they produced, so a cache keyed on the target
        # account alone hands back a session presenting the previous identity's derived credentials
        # -- and the client cache, which does key on the ambient credentials, would correctly miss
        # and then be handed exactly that. Nobody calls clear_credential_caches in that story: the
        # credentials simply changed.
        first = session_for(ACCOUNT, REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDROTATED")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "rotated-secret")
        assert session_for(ACCOUNT, REGION) is not first

    def test_rotating_back_to_the_previous_credentials_builds_a_fresh_session(
        self, ambient, fetcher, monkeypatch
    ):
        # The accepted cost of the generation sweep, and the one property it takes away: the entries
        # a rotation leaves behind are dropped, so credentials that come back get a new session
        # rather than the one they had before. Paid deliberately -- an ambient key that moves and
        # returns is not something a credential provider does, since refreshes go forwards, whereas
        # a generation of sessions orphaned per refresh is what a long-lived server does all day.
        first = session_for(ACCOUNT, REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDROTATED")
        session_for(ACCOUNT, REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDAMBIENT")
        assert session_for(ACCOUNT, REGION) is not first

    def test_a_rotation_drops_the_sessions_built_from_the_previous_credentials(
        self, ambient, fetcher, monkeypatch
    ):
        # Asserted on the cache itself because that is the only place the property is visible: an
        # orphaned entry changes no return value.
        session_for(ACCOUNT, REGION)
        session_for(OTHER_ACCOUNT, REGION)
        assert len(credentials_module._session_cache) == 2

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDROTATED")
        session_for(ACCOUNT, REGION)
        assert set(credentials_module._session_cache) == {("AKIDROTATED", ACCOUNT)}

    def test_the_current_credentials_own_sessions_survive_a_sweep(
        self, ambient, fetcher, monkeypatch
    ):
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDROTATED")
        kept = session_for(ACCOUNT, REGION)
        assert session_for(OTHER_ACCOUNT, REGION) is not kept
        assert session_for(ACCOUNT, REGION) is kept

    def test_the_role_and_external_id_are_what_the_customer_deployed(self, ambient, fetcher):
        session_for(ACCOUNT, REGION)
        built = fetcher.built[0]
        assert built.kwargs["role_arn"] == role_arn_for(ACCOUNT)
        assert built.kwargs["extra_args"]["ExternalId"] == external_id_for(ACCOUNT)
        assert built.kwargs["extra_args"]["RoleSessionName"] == ROLE_SESSION_NAME

    def test_the_external_id_override_reaches_the_assume_role_call(
        self, ambient, fetcher, monkeypatch
    ):
        # The override exists for a role deployed with a fixed ExternalId, so testing
        # external_id_for alone would leave the wiring between it and the AssumeRole call unproven.
        monkeypatch.setenv(EXTERNAL_ID_ENV, "a-deployment-specific-external-id")
        session_for(ACCOUNT, REGION)
        assert fetcher.built[0].kwargs["extra_args"]["ExternalId"] == (
            "a-deployment-specific-external-id"
        )

    def test_no_sts_call_is_made_until_the_credentials_are_used(self, ambient, fetcher):
        # The property the whole error story rests on. An eager AssumeRole would raise out of the
        # plan, aborting a run over an organization at the first account with no role deployed,
        # instead of surfacing inside safe_call as the SKIP an AccessDenied produces.
        session = session_for(ACCOUNT, REGION)
        assert fetcher.built[0].fetches == 0

        session.get_credentials().get_frozen_credentials()
        assert fetcher.built[0].fetches == 1

    def test_the_credentials_refresh_themselves(self, ambient, fetcher):
        # An assessment of a large organization outlives a single AssumeRole response, so static
        # keys would die partway with ExpiredToken having written some accounts and not others.
        # Asserted as a second AssumeRole rather than as the class botocore returns: the type is how
        # the refresh is arranged, and a type assertion would still pass if the fetcher it refreshes
        # through were wired to something that never called STS again.
        credentials = session_for(ACCOUNT, REGION).get_credentials()
        credentials.get_frozen_credentials()
        assert fetcher.built[0].fetches == 1

        # What an hour of assessing does to them, without waiting an hour for it.
        credentials._expiry_time = datetime.now(timezone.utc) - timedelta(minutes=1)
        credentials.get_frozen_credentials()
        assert fetcher.built[0].fetches == 2
        assert credentials.get_frozen_credentials().access_key == "AKIDASSUMED"

    def test_the_sts_client_is_pinned_to_a_region(self, ambient, fetcher):
        # A botocore session with no region configured raises NoRegionError here, and losing every
        # account to an unset AWS_REGION would be a poor trade for one fewer argument.
        session_for(ACCOUNT, "eu-west-1")
        creator = fetcher.built[0].kwargs["client_creator"]
        assert creator("sts").meta.region_name == "eu-west-1"

    def test_clearing_the_cache_forces_a_fresh_session(self, ambient, fetcher):
        # An assumed session captured the source credentials it was built from, so ambient
        # credentials that have rotated leave every derived session holding a stale source.
        first = session_for(ACCOUNT, REGION)
        clear_credential_caches()
        assert session_for(ACCOUNT, REGION) is not first

    def test_the_source_is_the_ambient_credentials_object_and_not_a_snapshot_of_it(
        self, ambient, fetcher
    ):
        # What makes building outside the lock safe, and the reason there is no per-key build lock.
        # The fetcher is handed the credentials object, so it signs its AssumeRole with whatever the
        # ambient credentials are when it fetches rather than with what they were when the session
        # was built -- which is why two racing builds cannot differ in freshness, and why a session
        # cached before a refresh is not signing with what the refresh replaced. Asserted by
        # identity because a snapshot would satisfy any assertion about the values.
        session_for(ACCOUNT, REGION)
        assert fetcher.built[0].kwargs["source_credentials"].source is (
            ambient_session().get_credentials()
        )

    def test_concurrent_callers_share_one_session(self, ambient, fetcher):
        # Two threads racing may build two sessions, but only one may be published: the other would
        # make a second AssumeRole for the same account.
        results = []

        def build():
            """Ask for one account's session."""
            results.append(session_for(ACCOUNT, REGION))

        threads = [threading.Thread(target=build) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert len(results) == 8
        assert len(set(map(id, results))) == 1
        # The other half of what makes the race benign: whatever the losers were, none of them
        # assumed anything. An AssumeRole is neither cheap nor idempotent, and none was made -- the
        # fetch is deferred, so a discarded session holds no credentials and no connection.
        assert [built.fetches for built in fetcher.built] == [0] * len(fetcher.built)


def _sts_error(code, message):
    """Build the ClientError sts:AssumeRole raises.

    Args:
        code: The AWS error code.
        message: The AWS error message.

    Returns:
        The ClientError.
    """
    return ClientError({"Error": {"Code": code, "Message": message}}, "AssumeRole")


class _Unresolvable:
    """Ambient credentials whose own refresh is refused, as an assume-role profile's can be."""

    def get_frozen_credentials(self):
        """Refuse the way the ambient profile's own AssumeRole does.

        Raises:
            ClientError: Always, naming a role in a third account.
        """
        raise _sts_error(
            "AccessDenied",
            "User: arn:aws:iam::111111111111:user/me is not authorized to perform: sts:AssumeRole "
            "on resource: arn:aws:iam::999999999999:role/MyProfileRole",
        )


class TestTheDeferredFetchSaysWhoseFailureItIs:
    """Which account a refusal is about is known from the request, not the message.

    The fetch makes two requests that can be refused. Resolving the ambient credentials can itself
    be an AssumeRole, the ambient profile's, and a refusal there is about the agent's own identity.
    The fetcher's AssumeRole is only ever for this account's customer role. Both used to surface
    as the same ClientError, told apart by a regex over the resource ARN in AWS's message.
    """

    def test_a_refused_assume_role_is_typed_as_the_target_accounts(self, ambient, fetcher):
        fetcher.raises = _sts_error("AccessDenied", "not authorized to perform: sts:AssumeRole")
        credentials = session_for(ACCOUNT, REGION).get_credentials()

        with pytest.raises(AssumeRoleRefused) as raised:
            credentials.get_frozen_credentials()

        assert raised.value.account_id == ACCOUNT
        assert "sts:AssumeRole" in raised.value.reason
        assert isinstance(raised.value.__cause__, ClientError)

    def test_the_wording_of_the_refusal_does_not_matter(self, ambient, fetcher):
        # The regex this replaced read the resource ARN out of the message, and declined to charge
        # the account when it named another one. The fetcher asked for this account's role and
        # nothing else, so whatever the message says, the refusal is about this account.
        fetcher.raises = _sts_error(
            "AccessDenied",
            "not authorized to perform: sts:AssumeRole on resource: "
            "arn:aws:iam::999999999999:role/SomethingElse",
        )
        credentials = session_for(ACCOUNT, REGION).get_credentials()

        with pytest.raises(AssumeRoleRefused) as raised:
            credentials.get_frozen_credentials()
        assert raised.value.account_id == ACCOUNT

    def test_the_refusal_is_remembered_so_the_next_read_does_not_ask_again(self, ambient, fetcher):
        fetcher.raises = _sts_error("AccessDenied", "not authorized to perform: sts:AssumeRole")
        with pytest.raises(AssumeRoleRefused):
            session_for(ACCOUNT, REGION).get_credentials().get_frozen_credentials()

        assert "sts:AssumeRole" in credentials_module._remembered_refusal(ACCOUNT)
        # A fresh build is refused from memory, before any session or fetcher is made.
        credentials_module._session_cache.clear()
        with pytest.raises(AssumeRoleRefused):
            session_for(ACCOUNT, REGION)
        assert len(fetcher.built) == 1

    def test_another_account_is_not_charged(self, ambient, fetcher):
        fetcher.raises = _sts_error("AccessDenied", "not authorized to perform: sts:AssumeRole")
        with pytest.raises(AssumeRoleRefused):
            session_for(ACCOUNT, REGION).get_credentials().get_frozen_credentials()

        assert credentials_module._remembered_refusal(OTHER_ACCOUNT) == ""
        fetcher.raises = None
        assert session_for(OTHER_ACCOUNT, REGION).get_credentials().get_frozen_credentials()

    def test_an_error_that_is_not_a_refusal_propagates_untyped(self, ambient, fetcher):
        # An expired ambient token is safe_call's to retry once with fresh credentials, and a
        # throttle is its to report as one. Neither says anything about the target account, so
        # neither is remembered against it.
        fetcher.raises = _sts_error("ExpiredToken", "The security token included is expired")
        with pytest.raises(ClientError) as raised:
            session_for(ACCOUNT, REGION).get_credentials().get_frozen_credentials()

        assert not isinstance(raised.value, AssumeRoleFailed)
        assert credentials_module._remembered_refusal(ACCOUNT) == ""

    def test_a_refusal_of_the_ambient_credentials_is_never_charged_to_the_target(
        self, ambient, fetcher, monkeypatch
    ):
        # The case the regex existed for, now decided by which step raised. The ambient refresh is
        # made before the fetcher runs, so the fetcher never sends its AssumeRole at all.
        monkeypatch.setattr(
            f"{CREDENTIALS_MODULE}.resolved_ambient_credentials", lambda: _Unresolvable()
        )
        credentials = session_for(ACCOUNT, REGION).get_credentials()

        with pytest.raises(AssumeRoleNotAttempted) as raised:
            credentials.get_frozen_credentials()

        assert raised.value.account_id == ACCOUNT
        assert not isinstance(raised.value, AssumeRoleRefused)
        assert fetcher.built[0].fetches == 0
        assert credentials_module._remembered_refusal(ACCOUNT) == ""

    def test_the_fetcher_signs_with_what_was_resolved_and_resolves_nothing_itself(
        self, ambient, fetcher
    ):
        session_for(ACCOUNT, REGION).get_credentials().get_frozen_credentials()
        handed = fetcher.built[0].kwargs["source_credentials"].get_frozen_credentials()
        assert handed.access_key == "AKIDAMBIENT"


class TestAmbientOf:
    """Reading the ambient half back out of a composed key, which is what a sweep compares on."""

    def test_it_is_the_inverse_of_composing(self):
        assert ambient_of(compose_credential_key("AKIDAMBIENT", ACCOUNT)) == "AKIDAMBIENT"

    def test_an_empty_target_does_not_change_the_ambient_half(self):
        assert ambient_of(compose_credential_key("AKIDAMBIENT", "")) == "AKIDAMBIENT"

    def test_an_unkeyable_credential_set_reads_back_as_no_key_at_all(self, no_credentials):
        # Not as a generation of its own: a sweep must treat "we could not tell" as no evidence
        # about which credentials are in play, or every hiccup in the credential chain empties the
        # caches and every recovery empties them again.
        assert ambient_of(credential_key(ACCOUNT)) == ""


class TestCredentialGeneration:
    """The bookkeeping that decides when a cache sweeps."""

    def test_the_first_key_seen_counts_as_a_move(self):
        # A cache that was populated before anything tracked it still has to be swept once.
        assert CredentialGeneration().moved("AKIDFIRST") is True

    def test_the_same_key_twice_does_not(self):
        # The hot path: one string comparison per call while nothing is rotating.
        generation = CredentialGeneration()
        generation.moved("AKIDFIRST")
        assert generation.moved("AKIDFIRST") is False

    def test_a_changed_key_moves_once_and_then_latches(self):
        generation = CredentialGeneration()
        generation.moved("AKIDFIRST")
        assert generation.moved("AKIDSECOND") is True
        assert generation.moved("AKIDSECOND") is False

    def test_an_unreadable_key_never_moves(self):
        # Sweeping on the sentinel would throw away every valid entry, twice per hiccup.
        generation = CredentialGeneration()
        generation.moved("AKIDFIRST")
        assert generation.moved("") is False
        assert generation.moved("AKIDFIRST") is False

    def test_resetting_makes_the_next_key_a_move_again(self):
        # For a cache that was cleared outright: the tracker must not claim to have swept for a
        # generation the cache no longer holds.
        generation = CredentialGeneration()
        generation.moved("AKIDFIRST")
        generation.reset()
        assert generation.moved("AKIDFIRST") is True


class TestAssumeRoleFailed:
    """What the error carries."""

    def test_it_names_the_account_the_role_and_the_reason(self):
        error = AssumeRoleFailed(ACCOUNT, "no ambient credentials resolved to assume from")
        assert error.account_id == ACCOUNT
        assert error.reason == "no ambient credentials resolved to assume from"
        assert ACCOUNT in str(error)
        assert SRA_CUSTOMER_ROLE_NAME in str(error)

    def test_it_is_not_a_botocore_error_classified_by_an_error_code(self):
        # safe_call catches this by type, ahead of the ClientError and BotoCoreError branches that
        # read an error code off the exception to classify it. Deriving it from either would send an
        # unreachable account down a branch looking for a code it does not carry, and an unreachable
        # account that classifies as "unexpected" is a check reported as broken rather than as one
        # the customer can fix by deploying the role.
        error = AssumeRoleFailed(ACCOUNT, "why")
        assert not isinstance(error, (BotoCoreError, ClientError))

    def test_the_reason_survives_being_raised_and_caught(self):
        # get_client raises this from under session_for and safe_call reports its message verbatim,
        # so a reason that does not survive the raise is a SKIP that says nothing actionable.
        with pytest.raises(AssumeRoleFailed) as raised:
            raise AssumeRoleFailed(ACCOUNT, "the role is not deployed there")
        assert raised.value.reason == "the role is not deployed there"
        assert "the role is not deployed there" in str(raised.value)


class TestAnAccountThatRefusedIsNotAskedAgain:
    """What a missing customer role costs, and what remembering it saves.

    An account with no role deployed refuses every read the run makes into it. Each refusal is
    expensive in a way that is easy to miss: the session resolves credentials lazily, so every read
    builds a client, every client resolves credentials, and every resolution is an sts:AssumeRole
    that botocore then retries on its adaptive budget. Six or seven reads per service per region
    becomes tens of doomed STS calls, per account, and an organization mid-rollout has as many such
    accounts as the deployment has not reached.

    Nothing about the report changes, the same AssumeRoleFailed, classified access_denied by
    safe_call, skipping the check with a reason naming the role. The saving is in what is not sent.
    """

    def test_the_second_read_of_a_refused_account_does_not_ask_aws_again(self, ambient):
        built = []

        def counting_session(account_id, region):
            """Stand in for the assumed-session builder, counting how often it is asked.

            Args:
                account_id: The account being assumed into.
                region: The region the AssumeRole would be made in.

            Returns:
                A session object, never used here.
            """
            built.append(account_id)
            return object()

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", counting_session):
            session_for(ACCOUNT, "us-east-1")
        assert built == [ACCOUNT]

        # Cleared before the refusal is recorded, not after: the first phase above cached a session
        # for this account, and a cached session is consulted ahead of the refusal, so leaving it in
        # place would make the second phase pass without the refusal being read at all.
        clear_credential_caches()
        remember_unassumable(ACCOUNT, "not authorized to perform: sts:AssumeRole")

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", counting_session):
            with pytest.raises(AssumeRoleFailed):
                session_for(ACCOUNT, "us-east-1")

        # Not asked a second time: the answer is the one already on record.
        assert built == [ACCOUNT]

    def test_the_refusal_it_raises_is_the_one_aws_gave(self, ambient):
        # The reason has to survive, or the second skip reads differently from the first for the
        # same cause and an operator comparing two accounts' skips would see two problems.
        remember_unassumable(ACCOUNT, "not authorized to perform: sts:AssumeRole")

        with pytest.raises(AssumeRoleFailed) as raised:
            session_for(ACCOUNT, "us-east-1")

        assert "sts:AssumeRole" in str(raised.value)
        assert ACCOUNT in str(raised.value)
        assert raised.value.account_id == ACCOUNT

    def test_another_account_is_unaffected(self, ambient):
        # Per account, not per run: one account missing the role says nothing about the next, and a
        # run over a hundred accounts on the day a StackSet lands is mostly accounts that work.
        remember_unassumable(ACCOUNT, "refused")

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", lambda a, r: object()):
            assert session_for(OTHER_ACCOUNT, "us-east-1") is not None

    def test_credentials_that_change_are_a_different_question(self, ambient, monkeypatch):
        # The refusal is about an identity as much as an account. A run that switches credentials --
        # or a second session in the same process, must not inherit a previous identity's
        # rejection, which would report a role as missing to someone who can assume it.
        remember_unassumable(ACCOUNT, "refused")
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDDIFFERENT")

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", lambda a, r: object()):
            assert session_for(ACCOUNT, "us-east-1") is not None

    def test_the_window_expires_so_a_role_deployed_since_is_noticed(self, ambient, monkeypatch):
        # The fix is quick and outside this process: someone deploys the role, or an auto-deploying
        # StackSet reaches the account. A customer who has just done that should not have to restart
        # a session to be believed.
        monkeypatch.setattr(credentials_module, "_UNASSUMABLE_TTL_SECONDS", 0.0)
        remember_unassumable(ACCOUNT, "refused")

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", lambda a, r: object()):
            assert session_for(ACCOUNT, "us-east-1") is not None

    def test_clearing_the_caches_forgets_it_without_waiting(self, ambient):
        # safe_call clears these on token expiry, which is exactly the case where an account that
        # refused the old credentials says nothing about the new ones.
        remember_unassumable(ACCOUNT, "refused")
        clear_credential_caches()

        with patch(f"{CREDENTIALS_MODULE}._assumed_session", lambda a, r: object()):
            assert session_for(ACCOUNT, "us-east-1") is not None

    def test_an_account_nobody_asks_about_again_is_swept_by_a_later_refusal(
        self, ambient, monkeypatch
    ):
        """The half of the eviction that reading cannot do.

        An expired entry is dropped when its own key is read, and the only reader of an entry is the
        account it is about -- so an account refused once and never assumed into again is never read
        and never dropped. In a one-shot CLI that costs a dict slot until exit; in the MCP server,
        which outlives every run, the map would otherwise grow with every account ever refused.
        """
        monkeypatch.setattr(credentials_module, "_UNASSUMABLE_TTL_SECONDS", 0.0)
        remember_unassumable(ACCOUNT, "refused and then forgotten about")

        monkeypatch.setattr(credentials_module, "_UNASSUMABLE_TTL_SECONDS", 120.0)
        remember_unassumable(OTHER_ACCOUNT, "refused just now")

        # Asserted on the keys rather than through session_for, which would read ACCOUNT's own key
        # and drop it on the way past -- the lazy path, which is what this test is distinguishing
        # itself from. Only the insert above can have removed it.
        assert [key[1] for key in credentials_module._unassumable] == [OTHER_ACCOUNT]

    def test_a_previous_credential_generations_entries_go_with_it(self, ambient, monkeypatch):
        """The second axis the map grows on, which no other sweep reaches.

        The key carries the ambient credential generation, and the generation-aware sweep next to
        it is deliberately about ``_session_cache`` alone; ``clear_credential_caches`` does clear
        this map but ``safe_call`` reaches it on token *expiry*, not on rotation. So credentials
        that roll over without an expiry surfacing would strand a whole generation of entries here
        for the life of the process. Expiry collects them, because the window is two minutes and a
        generation that has been replaced is long past its own.
        """
        remember_unassumable(ACCOUNT, "refused under the first identity")
        first = list(credentials_module._unassumable)
        assert len(first) == 1, first

        monkeypatch.setattr(credentials_module, "_UNASSUMABLE_TTL_SECONDS", 0.0)
        # Re-stamp the first entry as expired under its own generation, then rotate.
        remember_unassumable(ACCOUNT, "refused under the first identity")
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDDIFFERENT")
        monkeypatch.setattr(credentials_module, "_UNASSUMABLE_TTL_SECONDS", 120.0)

        remember_unassumable(OTHER_ACCOUNT, "refused under the second identity")

        remaining = list(credentials_module._unassumable)
        assert [key[1] for key in remaining] == [OTHER_ACCOUNT], remaining
        assert first[0] not in remaining

    def test_a_refusal_still_inside_its_window_is_not_swept(self, ambient):
        # The floor under the sweep: it evicts on expiry and not on being unrelated to the insert,
        # or one account's refusal would forget every other account's and the saving this exists for
        # -- tens of doomed STS calls per region per account -- would be lost on the next read.
        remember_unassumable(ACCOUNT, "refused")
        remember_unassumable(OTHER_ACCOUNT, "refused too")

        assert sorted(key[1] for key in credentials_module._unassumable) == sorted(
            [ACCOUNT, OTHER_ACCOUNT]
        )

    def test_a_malformed_account_is_not_remembered(self, ambient):
        # Asserted on the cache rather than through session_for, which validates the account id
        # before it consults the cache: that route raises "not a 12-digit" whether or not this guard
        # exists, so it cannot tell whether the entry was written. What the guard is for is an entry
        # under a key nothing would ever read again.
        remember_unassumable("not-an-account", "refused")

        assert credentials_module._unassumable == {}
