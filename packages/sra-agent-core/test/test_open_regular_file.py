# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The bounded reads a gate makes: open_regular_file, sha256_bounded and hash_regular_file."""

import errno
import hashlib
import importlib
import os
import pathlib
import threading

import pytest

from sra_agent_core.helpers import local_io

# The module, not the tool of the same name that sra_agent_core.tools exports.
ingest_module = importlib.import_module("sra_agent_core.tools.ingest_custom_context")

_CAP = 64
_GROWN = 1024 * 1024 * 1024
_HAS_FD_LIST = pathlib.Path("/proc/self/fd").is_dir()


def _open_fds():
    return set(os.listdir("/proc/self/fd"))


def _in_time(call, seconds=5):
    """Run ``call`` in a thread, returning its result or exception, failing if it blocks."""
    box = {}

    def _run():
        try:
            box["value"] = call()
        except BaseException as exc:  # noqa: BLE001, handed back to the test
            box["error"] = exc

    worker = threading.Thread(target=_run, daemon=True)
    worker.start()
    worker.join(seconds)
    assert not worker.is_alive(), "the read blocked"
    return box


def _growing_opener(monkeypatch, size):
    """Make open_regular_file extend the file to ``size`` bytes right after its own checks."""
    real = local_io.open_regular_file

    def _open(path, max_bytes):
        fd = real(path, max_bytes)
        os.truncate(path, size)
        return fd

    monkeypatch.setattr(local_io, "open_regular_file", _open)


class TestOpenRegularFile:
    def test_a_regular_file_under_the_cap_opens(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"x" * (_CAP - 1))
        fd = local_io.open_regular_file(path, _CAP)
        try:
            assert os.fstat(fd).st_size == _CAP - 1
        finally:
            os.close(fd)

    def test_a_file_of_exactly_the_cap_opens(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"x" * _CAP)
        os.close(local_io.open_regular_file(path, _CAP))

    def test_a_file_one_byte_over_the_cap_is_refused(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"x" * (_CAP + 1))
        with pytest.raises(OSError) as raised:
            local_io.open_regular_file(path, _CAP)
        assert raised.value.errno == errno.EFBIG

    def test_a_missing_file_is_not_found(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            local_io.open_regular_file(tmp_path / "absent", _CAP)

    def test_a_directory_is_refused(self, tmp_path):
        with pytest.raises(OSError) as raised:
            local_io.open_regular_file(tmp_path, _CAP)
        assert raised.value.errno == errno.EINVAL

    @pytest.mark.skipif(os.name != "posix", reason="os.mkfifo exists only on POSIX")
    def test_a_fifo_with_no_writer_is_refused_without_waiting(self, tmp_path):
        path = tmp_path / "f"
        os.mkfifo(path)
        box = _in_time(lambda: local_io.open_regular_file(path, _CAP))
        assert isinstance(box.get("error"), OSError)
        assert box["error"].errno == errno.EINVAL

    @pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="needs the POSIX /dev/zero device")
    def test_a_link_to_a_device_is_refused(self, tmp_path):
        path = tmp_path / "f"
        path.symlink_to("/dev/zero")
        with pytest.raises(OSError) as raised:
            local_io.open_regular_file(path, _CAP)
        assert raised.value.errno == errno.EINVAL

    @pytest.mark.skipif(not _HAS_FD_LIST, reason="lists open descriptors through /proc/self/fd")
    @pytest.mark.parametrize("shape", ["directory", "oversize", "fifo"])
    def test_the_descriptor_is_closed_when_the_file_is_refused(self, tmp_path, shape):
        path = tmp_path / "f"
        if shape == "directory":
            path.mkdir()
        elif shape == "oversize":
            path.write_bytes(b"x" * (_CAP + 1))
        else:
            os.mkfifo(path)
        before = _open_fds()
        with pytest.raises(OSError):
            local_io.open_regular_file(path, _CAP)
        assert _open_fds() == before


class TestSha256Bounded:
    def test_the_digest_is_the_whole_contents_at_the_cap(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"y" * _CAP)
        with open(path, "rb") as handle:
            assert local_io.sha256_bounded(handle, _CAP) == hashlib.sha256(b"y" * _CAP).hexdigest()

    def test_one_byte_past_the_cap_is_refused(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"y" * (_CAP + 1))
        with open(path, "rb") as handle, pytest.raises(OSError) as raised:
            local_io.sha256_bounded(handle, _CAP)
        assert raised.value.errno == errno.EFBIG

    def test_a_file_grown_after_the_open_is_refused_without_reading_it_all(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"y")
        with open(path, "rb") as handle:
            os.truncate(path, _GROWN)
            box = _in_time(lambda: local_io.sha256_bounded(handle, _CAP), seconds=1)
            raised = box["error"]
            # One byte past the cap is all that was read.
            assert handle.tell() == _CAP + 1
        assert isinstance(raised, OSError) and raised.errno == errno.EFBIG


class TestHashRegularFile:
    def test_the_stat_and_digest_of_a_regular_file(self, tmp_path):
        path = tmp_path / "f"
        path.write_bytes(b"z" * 10)
        info, digest = local_io.hash_regular_file(path, _CAP)
        assert info.st_size == 10
        assert digest == hashlib.sha256(b"z" * 10).hexdigest()

    def test_a_file_grown_after_the_open_is_refused_in_bounded_time(self, tmp_path, monkeypatch):
        path = tmp_path / "f"
        path.write_bytes(b"z")
        _growing_opener(monkeypatch, _GROWN)
        box = _in_time(lambda: local_io.hash_regular_file(path, _CAP), seconds=1)
        assert isinstance(box["error"], OSError) and box["error"].errno == errno.EFBIG

    def test_the_ingest_file_state_of_a_file_grown_after_the_open_is_unreadable(
        self, tmp_path, monkeypatch
    ):
        path = tmp_path / "policy.md"
        path.write_bytes(b"z")
        monkeypatch.setattr(ingest_module, "MAX_CONTEXT_FILE_BYTES", _CAP)
        _growing_opener(monkeypatch, _GROWN)
        box = _in_time(lambda: ingest_module._file_state(path), seconds=1)
        assert box["value"] == (str(path), -1, -1, "")
