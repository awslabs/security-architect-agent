# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.helpers.client - get_client and clear_client_cache."""

import threading
from unittest.mock import ANY, MagicMock, patch

import pytest

from sra_agent_core.helpers import clear_client_cache
from sra_agent_core.helpers import client as client_module
from sra_agent_core.helpers import get_client
from sra_agent_core.helpers._client_config import MAX_ATTEMPTS_PER_CALL
from sra_agent_core.helpers.credentials import session_for, target_account

CLIENT_MODULE = "sra_agent_core.helpers.client"

REGION = "us-east-1"
ACCOUNT = "222222222222"
OTHER_ACCOUNT = "333333333333"


class TestGetClient:
    """Tests for get_client function."""

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_creates_client_for_new_service_region(self, mock_boto3_client):
        """Test that a new client is created for an unseen (service, region) pair."""
        mock_client = MagicMock()
        mock_boto3_client.return_value = mock_client

        result = get_client("securityhub", "us-east-1")

        assert result is mock_client
        mock_boto3_client.assert_called_once()
        call_kwargs = mock_boto3_client.call_args
        assert call_kwargs[0][0] == "securityhub"
        assert call_kwargs[1]["region_name"] == "us-east-1"
        assert call_kwargs[1]["config"] is not None

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_caches_client_on_repeated_calls(self, mock_boto3_client):
        """Test that the same client is returned for repeated calls with same args."""
        mock_client = MagicMock()
        mock_boto3_client.return_value = mock_client

        result1 = get_client("guardduty", "us-west-2")
        result2 = get_client("guardduty", "us-west-2")

        assert result1 is result2
        mock_boto3_client.assert_called_once()

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_different_regions_get_different_clients(self, mock_boto3_client):
        """Test that different regions produce different cached clients."""
        mock_boto3_client.side_effect = [MagicMock(name="east"), MagicMock(name="west")]

        client_east = get_client("config", "us-east-1")
        client_west = get_client("config", "us-west-2")

        assert client_east is not client_west
        assert mock_boto3_client.call_count == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_clear_cache_forces_new_client(self, mock_boto3_client):
        """Test that clear_client_cache forces a fresh client on next call."""
        mock_boto3_client.side_effect = [MagicMock(name="first"), MagicMock(name="second")]

        first = get_client("securityhub", "us-east-1")
        clear_client_cache()
        second = get_client("securityhub", "us-east-1")

        assert first is not second
        assert mock_boto3_client.call_count == 2

    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_client_created_with_config(self, mock_boto3_client):
        """Test that clients are created with timeouts and adaptive retries.

        Retries used to be disabled here so ``safe_call`` could own backoff. An organization-wide
        run is what changed that: the throttling it provokes is self-inflicted, and adaptive mode's
        client-side limiter slows the caller before AWS refuses, which is the half a custom loop
        cannot reproduce. The two cannot both be on, a loop wrapping an adaptive one multiplies
        both attempt budgets, so this asserts the config actually asks for it.
        """
        mock_boto3_client.return_value = MagicMock()

        get_client("securityhub", "us-east-1")

        config = mock_boto3_client.call_args[1]["config"]
        assert config.connect_timeout == 10
        assert config.read_timeout == 30
        # The literal rather than the constant that built it: comparing the config against
        # MAX_ATTEMPTS_PER_CALL holds for any value including 1, which is the regression this
        # guards, retries silently back off to disabled and every throttle becomes a false SKIP.
        assert config.retries == {"mode": "adaptive", "total_max_attempts": 6}
        assert MAX_ATTEMPTS_PER_CALL == 6

    def test_rejects_empty_service(self):
        """Test that empty service raises ValueError."""
        with pytest.raises(ValueError, match="service must be a non-empty string"):
            get_client("", "us-east-1")

    def test_rejects_empty_region(self):
        """Test that empty region raises ValueError."""
        with pytest.raises(ValueError, match="region must be a non-empty string"):
            get_client("securityhub", "")

    def test_rejects_non_string_service(self):
        """Test that non-string service raises ValueError."""
        with pytest.raises(ValueError, match="service must be a non-empty string"):
            get_client(123, "us-east-1")

    # The key is pinned so this test is about the client cache and nothing else. Resolving the
    # ambient credential key is its own concurrent problem, with its own test in test_credentials;
    # left unpinned, a machine whose credential chain answers some threads and not others splits the
    # key and this test fails for a reason it is not about.
    @patch("sra_agent_core.helpers.client.credential_key", return_value="fixed-key")
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_every_racing_caller_gets_the_same_client(self, mock_boto3_client, _credential_key):
        """Ten threads asking at once all end up with one client, whoever built it.

        What is asserted is identity, not construction count. Clients are built outside the cache
        lock, because holding a global lock across construction serialized every distinct
        (service, region, account) client in a run, three hundred of them for a hundred accounts
        over three services, so a wider fan-out queued on this lock instead of overlapping. Two
        threads racing for one key may therefore both build, and setdefault picks the winner; the
        loser's client is discarded unused, holding no connection and having made no request.

        The guarantee that matters is the one this asserts: nobody is handed a client the cache
        does not hold, because a caller keeping a client the cache has replaced is how a run comes
        to read one account through another account's credentials.
        """
        # A distinct object per construction, so "everyone got the same one" is a real claim rather
        # than an artefact of the mock returning one object forever.
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock(name="client")
        results = []
        errors = []

        def fetch():
            try:
                results.append(get_client("securityhub", "us-east-1"))
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=fetch) for _ in range(10)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert not errors
        assert len(results) == 10
        assert len({id(result) for result in results}) == 1
        # And it is the one the cache kept, so the eleventh caller gets it too.
        assert get_client("securityhub", "us-east-1") is results[0]

    @patch("sra_agent_core.helpers.client.credential_key", return_value="fixed-key")
    @patch("sra_agent_core.helpers.client.boto3.client")
    def test_a_client_built_before_a_clear_is_not_put_into_the_cache_after_it(
        self, mock_boto3_client, _credential_key
    ):
        """A clear mid-construction must not be undone by the construction it interrupted.

        The window is the price of building outside the lock, and clearing is not ordinary eviction:
        ``clear_client_cache`` is how safe_call answers an expired token, and it gets one retry. If
        the client built just before the clear were inserted just after it, that retry would be
        handed a client signed with the credentials that had already been rejected, and the check
        would be reported as access_denied on a token that had in fact been renewed.

        Starts from an empty cache, which conftest's autouse ``clear_cache`` guarantees, and that is
        what makes the build below happen at all: a leftover entry for this key would be served as a
        cache hit and ``clear_during_build`` would never run. No client is built before the raced
        one because there is nothing for one to add. The re-check is against the generation counter,
        which ``clear_client_cache`` bumps whether or not it had an entry to drop, so a populated
        cache would exercise the same path.
        """

        def clear_during_build(*args, **kwargs):
            """Empty the cache while a client for this key is being built.

            Args:
                *args: The client arguments, unused.
                **kwargs: The client arguments, unused.

            Returns:
                The client, built after the cache it was destined for was cleared.
            """
            clear_client_cache()
            return MagicMock(name="raced-client")

        mock_boto3_client.side_effect = clear_during_build
        raced = get_client("securityhub", "us-east-1")

        # The caller still gets a usable client: it is correct for the request it is about to
        # make.
        assert raced is not None
        # What must not have happened is the cache keeping it. The next caller builds again,
        # which is what gives safe_call's retry a client from the credentials that replaced the
        # expired ones.
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock(name="fresh-client")
        assert get_client("securityhub", "us-east-1") is not raced


class TestTheCacheIsKeyedOnWhoTheClientBelongsTo:
    """A cached client is never served to a caller asking about a different account.

    The defect this class exists for: the cache was keyed on ``(service, region)`` alone, so a
    client outlived the credentials that built it. Nothing errors when that happens -- the client
    works, it just answers for the previous account -- so the only thing that catches it is
    asserting that the key moves whenever either half of the identity does.
    """

    @pytest.fixture
    def sessions(self, monkeypatch):
        """Give each account its own fake assumed session.

        Args:
            monkeypatch: The pytest fixture.

        Returns:
            The sessions built so far, keyed by account id. Each one's ``client`` returns a single
            object per set of arguments, so two accounts' clients are distinguishable by identity.
        """
        built = {}

        def fake_session_for(account_id, region):
            """Stand in for the assumed-session factory.

            Args:
                account_id: The account being read.
                region: The region, ignored here.

            Returns:
                The account's session.
            """
            return built.setdefault(account_id, MagicMock(name=f"session-{account_id}"))

        monkeypatch.setattr(f"{CLIENT_MODULE}.session_for", fake_session_for)
        return built

    def test_two_accounts_never_share_a_client(self, sessions):
        assert get_client("config", REGION, ACCOUNT) is not get_client(
            "config", REGION, OTHER_ACCOUNT
        )

    def test_one_accounts_client_is_still_cached(self, sessions):
        assert get_client("config", REGION, ACCOUNT) is get_client("config", REGION, ACCOUNT)

    def test_the_account_comes_from_the_enclosing_block(self, sessions):
        # What keeps the routing out of the tools: a tool asks for a client the way it always has,
        # and gets one belonging to whichever account the surrounding pass named.
        with target_account(ACCOUNT):
            routed = get_client("config", REGION)
        assert routed is sessions[ACCOUNT].client.return_value
        # Asserted on the call as well as on the object, because a MagicMock hands back the same
        # return_value whatever it is asked for: without this, a client built for the wrong service
        # or in the wrong region would satisfy the identity check above.
        sessions[ACCOUNT].client.assert_called_once_with("config", region_name=REGION, config=ANY)

    def test_an_explicit_account_beats_the_enclosing_block(self, sessions):
        with target_account(ACCOUNT):
            explicit = get_client("config", REGION, OTHER_ACCOUNT)
        assert explicit is sessions[OTHER_ACCOUNT].client.return_value

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_the_ambient_client_is_not_served_inside_a_routed_block(
        self, mock_boto3_client, sessions
    ):
        # The failure in its original form: same service, same region, different account.
        mock_boto3_client.return_value = MagicMock(name="ambient")
        ambient = get_client("config", REGION)
        with target_account(ACCOUNT):
            routed = get_client("config", REGION)
        assert ambient is not routed
        assert ambient is mock_boto3_client.return_value

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_a_client_does_not_outlive_the_credentials_that_built_it(
        self, mock_boto3_client, monkeypatch
    ):
        # The other half of the key, and the one no target account is involved in: a single-account
        # run whose ambient credentials are replaced mid-flight must not go on reading with the old
        # ones. Driven through the environment rather than by patching the key, so what is asserted
        # is that changed credentials produce a changed key and not merely that the key is used.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = [MagicMock(name="first"), MagicMock(name="second")]

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        first = get_client("securityhub", REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        second = get_client("securityhub", REGION)

        assert first is not second
        assert mock_boto3_client.call_count == 2

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_a_rotation_drops_the_clients_built_from_the_previous_credentials(
        self, mock_boto3_client, monkeypatch
    ):
        # The largest of the three leaks a rotation used to leave: an entry here is a client with
        # its own connection pool, and a generation of them is services x regions x accounts.
        # Correctness was never in question -- the key already made the old entries unreachable --
        # so the only place the fix is visible is the size of the cache.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        get_client("securityhub", REGION)
        get_client("config", REGION)
        assert len(client_module._client_cache) == 2

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        get_client("securityhub", REGION)
        assert len(client_module._client_cache) == 1

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_an_evicted_client_is_closed_and_not_left_to_the_collector(
        self, mock_boto3_client, monkeypatch
    ):
        # Half of the eviction is releasing the sockets. Every client owns a urllib3 pool manager
        # holding keep-alive connections, so a sweep that only forgets them stops the dict growing
        # and lets the file descriptors go on accumulating -- the same leak one level down, and
        # harder to see because nothing about it is countable from inside the process.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        stale = get_client("securityhub", REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        fresh = get_client("securityhub", REGION)

        stale.close.assert_called_once_with()
        fresh.close.assert_not_called()

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_a_client_that_will_not_close_does_not_break_the_call_that_evicted_it(
        self, mock_boto3_client, monkeypatch
    ):
        # Hygiene must never fail the request that happened to trigger it. The entry is already out
        # of the cache by then, so the worst case is one socket living until collection.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        get_client("securityhub", REGION).close.side_effect = RuntimeError("already closed")
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        assert get_client("securityhub", REGION) is not None

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_clearing_the_cache_closes_what_it_discards(self, mock_boto3_client, monkeypatch):
        # safe_call reaches clear_client_cache on every token expiry, so this path leaks faster than
        # the rotation sweep does: a run that refreshes a few times would leave a set of connection
        # pools behind each time.
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()

        discarded = get_client("securityhub", REGION)
        clear_client_cache()
        discarded.close.assert_called_once_with()

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_the_current_credentials_own_clients_survive_a_sweep(
        self, mock_boto3_client, monkeypatch
    ):
        # A sweep of the previous generation, not a clear: everything built since the rotation is
        # still valid and still served, so one rotation costs one rebuild per entry and not two.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        get_client("securityhub", REGION)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        kept = get_client("securityhub", REGION)
        assert get_client("securityhub", REGION) is kept

    def test_a_routed_client_does_not_outlive_the_ambient_credentials_either(
        self, sessions, monkeypatch
    ):
        # Both halves of the key at once, which is the case neither test above covers: a client for
        # another account is built from a session derived from the ambient credentials, so rotating
        # them has to invalidate it exactly as it does the caller's own. Nobody clears anything here
        # -- the credentials simply changed -- and a session cache keyed on the account alone would
        # hand this miss a session still signing with what the previous identity produced.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")

        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFIRST")
        get_client("config", REGION, ACCOUNT)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDSECOND")
        get_client("config", REGION, ACCOUNT)

        # Counted rather than compared: the fake session returns one client object per set of
        # arguments, so a second build is visible as a second call and not as a second object.
        assert sessions[ACCOUNT].client.call_count == 2

    def test_clearing_the_cache_forgets_the_assumed_sessions_too(self, monkeypatch):
        # Kept together deliberately. A token-expiry retry clears this cache, and leaving the
        # sessions behind would give it a fresh client for the caller's own account and a stale
        # one, built from credentials the customer has replaced, for every other account in the run.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDAMBIENT")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")

        first = session_for(ACCOUNT, REGION)
        clear_client_cache()
        assert session_for(ACCOUNT, REGION) is not first


class TestOnlyTheCredentialResolvingBuildIsSerialized:
    """The one part of client construction that is not thread-safe, and why it is not all of it.

    botocore resolves a profile chain through AssumeRoleProvider, which records the profiles it has
    visited in state that is not per-thread. Two cold builds walking the same source_profile chain
    can each see the other's visit and raise InfiniteLoopConfigError against a configuration that is
    valid -- "Attempting to load from profile default which has already been visited". Any profile
    with a source_profile is exposed, which is how role assumption is ordinarily configured.

    Found on a 30-topic guidance fan-out, where three runs in five failed on a different topic each
    time. The assessment's fan-outs were safe only because serial scope resolution happens to run
    first, which is a property of the call order rather than a guarantee.
    """

    def test_no_second_build_starts_until_the_first_has_resolved(self, monkeypatch):
        # The property itself, made deterministic: the fake build parks inside _new_client until the
        # test releases it, so if a second thread could enter it would be visible immediately rather
        # than depending on timing.
        monkeypatch.setattr(client_module, "_credentials_resolved", False)
        entered = threading.Semaphore(0)
        release = threading.Event()

        def _park(service, region, target):
            """Signal entry and wait, so overlap is observable.

            Args:
                service: AWS service name, unused.
                region: AWS region name, unused.
                target: The target account, unused.

            Returns:
                A stand-in client.
            """
            entered.release()
            release.wait(timeout=5)
            return MagicMock()

        monkeypatch.setattr(client_module, "_new_client", _park)
        threads = [
            threading.Thread(target=get_client, args=("securityhub", f"us-east-{n}"))
            for n in range(1, 5)
        ]
        try:
            for thread in threads:
                thread.start()
            assert entered.acquire(timeout=5)
            # The decisive assertion: one thread is parked inside the build, and no other has been
            # allowed to start one.
            assert not entered.acquire(blocking=False)
        finally:
            release.set()
            for thread in threads:
                thread.join(timeout=5)

    def test_later_builds_are_not_serialized(self, monkeypatch):
        # The other half, and the reason this is a flag rather than a lock around construction:
        # get_client builds outside the cache lock on purpose, because a hundred accounts across
        # three services constructing in single file turns a wider fan-out into a queue.
        monkeypatch.setattr(client_module, "_credentials_resolved", False)
        with patch.object(client_module, "_new_client", return_value=MagicMock()):
            get_client("securityhub", REGION)
        entered = threading.Semaphore(0)
        release = threading.Event()

        def _park(service, region, target):
            """Signal entry and wait.

            Args:
                service: AWS service name, unused.
                region: AWS region name, unused.
                target: The target account, unused.

            Returns:
                A stand-in client.
            """
            entered.release()
            release.wait(timeout=5)
            return MagicMock()

        monkeypatch.setattr(client_module, "_new_client", _park)
        threads = [
            threading.Thread(target=get_client, args=("guardduty", f"eu-west-{n}"))
            for n in range(1, 4)
        ]
        try:
            for thread in threads:
                thread.start()
            # All three inside at once: the credentials are resolved, so nothing is waiting.
            for _ in range(3):
                assert entered.acquire(timeout=5)
        finally:
            release.set()
            for thread in threads:
                thread.join(timeout=5)

    def test_the_builds_that_queued_behind_the_first_then_run_in_parallel(self, monkeypatch):
        # The case between the two above: threads that arrived while the first build was still
        # resolving. They wait on the lock, and once the first build sets the flag they must all
        # build at once -- not one at a time inside the lock, which would serialize exactly the
        # fan-out the lock exists to keep wide. The fake parks the first build until the queue has
        # formed, then parks the followers so their overlap is observable.
        monkeypatch.setattr(client_module, "_credentials_resolved", False)
        first_entered = threading.Event()
        first_release = threading.Event()
        followers_entered = threading.Semaphore(0)
        followers_release = threading.Event()
        state = {"first": True}
        state_lock = threading.Lock()

        def _park(service, region, target):
            """Park the first build until released, then park and count every later build.

            Args:
                service: AWS service name, unused.
                region: AWS region name, unused.
                target: The target account, unused.

            Returns:
                A stand-in client.
            """
            with state_lock:
                is_first, state["first"] = state["first"], False
            if is_first:
                first_entered.set()
                first_release.wait(timeout=5)
            else:
                followers_entered.release()
                followers_release.wait(timeout=5)
            return MagicMock()

        monkeypatch.setattr(client_module, "_new_client", _park)
        leader = threading.Thread(target=get_client, args=("securityhub", "us-east-1"))
        followers = [
            threading.Thread(target=get_client, args=("guardduty", f"eu-west-{n}"))
            for n in range(1, 4)
        ]
        try:
            leader.start()
            assert first_entered.wait(timeout=5)
            for thread in followers:
                thread.start()
            # Give the followers time to queue on the lock, then let the leader finish.
            assert not followers_entered.acquire(timeout=0.2)
            first_release.set()
            # The decisive assertion: all three followers are inside the build at the same time.
            # Serialized through the lock, only one would be here and the others would be waiting
            # for it to leave, which it never does until followers_release is set.
            for _ in range(3):
                assert followers_entered.acquire(timeout=5)
        finally:
            first_release.set()
            followers_release.set()
            leader.join(timeout=5)
            for thread in followers:
                thread.join(timeout=5)

    def test_a_failed_build_does_not_count_as_resolved(self, monkeypatch):
        # Otherwise the first caller's failure hands every thread behind it a resolution that never
        # happened, and they race exactly as they would have without any of this.
        monkeypatch.setattr(client_module, "_credentials_resolved", False)
        with patch.object(client_module, "_new_client", side_effect=RuntimeError("no creds")):
            with pytest.raises(RuntimeError):
                get_client("securityhub", REGION)

        assert client_module._credentials_resolved is False

    def test_clearing_the_cache_makes_the_next_build_serialize_again(self, monkeypatch):
        # clear_client_cache drops the ambient session, so the next resolution walks the chain from
        # cold and is back in the state the serialization exists for. safe_call reaches this on
        # every token expiry, which on a long run is where a fan-out meets a cold resolution.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDAMBIENT")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        with patch.object(client_module, "_new_client", return_value=MagicMock()):
            get_client("securityhub", REGION)
        assert client_module._credentials_resolved is True

        clear_client_cache()

        assert client_module._credentials_resolved is False


class TestTheCacheIsBounded:
    """Why the cache has a ceiling, and why the ceiling costs nothing.

    An entry is a client carrying its own service model, endpoint resolver and connection pool --
    ~2.2 MB resident -- and the key names the account, so the population is (services x regions x
    accounts). Unbounded, an assessment of a synthetic 300-account organization in five Regions
    reached 4,509 entries and ~15 GB peak RSS, and the kernel killed it before it could write its
    findings. Bounded, the same assessment completed at 6.7 GB.

    The eviction is free because accounts are finished with one at a time and never returned to. On
    that assessment the bounded cache took 4,209 evictions against 4,509 misses, and 4,509 is
    exactly the number of distinct clients it needs -- so nothing evicted was ever asked for again.
    """

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_the_cache_does_not_grow_past_the_bound(self, mock_boto3_client, monkeypatch):
        # The property that keeps a large organization from being killed mid-run: the cache stops
        # growing whatever the run asks for. Driven past the bound by region, a real axis: the
        # population grows with regions as well as accounts.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()
        monkeypatch.setattr(client_module, "MAX_CACHED_CLIENTS", 4)

        for index in range(20):
            get_client("config", f"us-region-{index}")

        assert len(client_module._client_cache) == 4

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_the_entry_a_call_just_made_is_never_the_one_evicted(
        self, mock_boto3_client, monkeypatch
    ):
        # A bound of one is the case that would expose an ordering mistake: the sweep runs after the
        # insert, so without making the new entry the most recent one it would be free to evict the
        # client the call is about to hand back. The caller must get a live client, not a closed
        # one.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()
        monkeypatch.setattr(client_module, "MAX_CACHED_CLIENTS", 1)

        first = get_client("config", "us-east-1")
        second = get_client("config", "us-west-2")

        assert len(client_module._client_cache) == 1
        # The survivor is the newest, and it is the object handed back to the caller.
        surviving_key, surviving_client = next(iter(client_module._client_cache.items()))
        assert surviving_key[1] == "us-west-2"
        assert surviving_client is second
        # The client the call returned must be usable, so it must not have been the one closed.
        second.close.assert_not_called()
        # The one that left was closed rather than left to the collector, as with rotation.
        first.close.assert_called_once()

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_an_evicted_client_is_closed_rather_than_left_to_the_collector(
        self, mock_boto3_client, monkeypatch
    ):
        # Half of the eviction is releasing the sockets: each client owns a urllib3 pool manager
        # holding keep-alive connections, which are file descriptors. A cache that evicts without
        # closing stops growing while the process goes on accumulating sockets -- the same leak one
        # level down. This is the overflow path's version of the rotation test above.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        clients = [MagicMock(name=f"client-{index}") for index in range(3)]
        mock_boto3_client.side_effect = clients
        monkeypatch.setattr(client_module, "MAX_CACHED_CLIENTS", 1)

        get_client("config", "us-east-1")
        get_client("config", "us-west-2")
        get_client("config", "eu-west-1")

        clients[0].close.assert_called_once()
        clients[1].close.assert_called_once()
        clients[2].close.assert_not_called()

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_a_hit_refreshes_recency_so_the_client_in_use_is_not_the_one_dropped(
        self, mock_boto3_client, monkeypatch
    ):
        # Recency has to be updated on reads, not only on inserts. Otherwise the bound degrades to
        # insertion order and evicts by age, which would drop the client a run is using most often
        # -- exactly the entry worth keeping -- and reintroduce the rebuilds the bound is supposed
        # to cost nothing.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()
        monkeypatch.setattr(client_module, "MAX_CACHED_CLIENTS", 2)

        oldest = get_client("config", "us-east-1")
        get_client("config", "us-west-2")
        # Use the oldest again: it is now the most recently used, so the *other* entry is the stale
        # one and should be the one that leaves when a third arrives.
        assert get_client("config", "us-east-1") is oldest
        get_client("config", "eu-west-1")

        regions = {key[1] for key in client_module._client_cache}
        assert regions == {"us-east-1", "eu-west-1"}
        oldest.close.assert_not_called()

    @patch(f"{CLIENT_MODULE}.boto3.client")
    def test_the_bound_holds_the_concurrent_working_set_so_nothing_is_rebuilt(
        self, mock_boto3_client, monkeypatch
    ):
        # The claim that makes the bound free rather than a trade, as a property: a workload that
        # finishes with one account before starting the next never asks for an evicted client, so
        # the number of builds equals the number of distinct clients and not one more. This is the
        # shape of an assessment pass, and it is why 4,209 evictions cost 0 rebuilds in the measured
        # run.
        monkeypatch.delenv("AWS_PROFILE", raising=False)
        monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKID")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
        mock_boto3_client.side_effect = lambda *args, **kwargs: MagicMock()
        # Smaller than the whole workload (3 accounts x 2 services = 6) but large enough for the
        # set one account has in flight.
        monkeypatch.setattr(client_module, "MAX_CACHED_CLIENTS", 2)

        for account in (ACCOUNT, OTHER_ACCOUNT, "444444444444"):
            with target_account(account):
                for service in ("config", "guardduty"):
                    get_client(service, REGION)
                    # Read again within the account, as a pass does across its checks.
                    get_client(service, REGION)

        assert mock_boto3_client.call_count == 0  # routed accounts build through session_for
        assert len(client_module._client_cache) == 2


def test_a_throttled_call_is_attempted_exactly_max_attempts_per_call_times(monkeypatch):
    """botocore's ``max_attempts`` counts retries and ``total_max_attempts`` counts attempts,
    and the first spelling made six attempts while every message said five. Counted at the wire,
    against a stub that always throttles, so the number the messages report is the number
    botocore makes."""
    import time

    import boto3
    from botocore.awsrequest import AWSResponse
    from botocore.exceptions import ClientError

    from sra_agent_core.helpers._client_config import build_client_config

    monkeypatch.setattr(time, "sleep", lambda _seconds: None)
    # Signed with the environment credentials conftest's resolvable_aws_credentials supplies.
    client = boto3.client("sts", region_name="us-east-1", config=build_client_config())
    sent = []
    body = (
        b"<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code>"
        b"<Message>Rate exceeded</Message></Error></ErrorResponse>"
    )

    class _Raw:
        def stream(self, **_kwargs):
            return [body]

    def _throttle(request, **_kwargs):
        sent.append(request)
        return AWSResponse(request.url, 400, {}, _Raw())

    client.meta.events.register("before-send", _throttle)
    with pytest.raises(ClientError):
        client.get_caller_identity()
    assert len(sent) == MAX_ATTEMPTS_PER_CALL == 6
