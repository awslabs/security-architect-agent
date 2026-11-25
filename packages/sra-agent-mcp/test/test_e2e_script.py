# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""bin/mcp_e2e_script.py reports every failure as FAIL and exit 1, never as a traceback.

The script is the install smoke test a release gate runs, so its failure output is its
interface. Run as a subprocess, as a pipeline would; bin/ is not an importable package.
"""

import subprocess
import sys
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "mcp_e2e_script.py"

# Answers initialize after closing its stdin, then stays alive. The script's next write (the
# initialized notification) therefore hits a pipe with no reader: a server that went away
# mid-handshake, made deterministic by ordering rather than by timing. os.close(0), because
# sys.stdin.close() leaves the descriptor open and the pipe would never break.
_CLOSES_STDIN_AFTER_INITIALIZE = """
import json, os, sys, time
sys.stdin.readline()
os.close(0)
print(json.dumps({"jsonrpc": "2.0", "id": 1,
                  "result": {"protocolVersion": "2024-11-05", "serverInfo": {}}}), flush=True)
time.sleep(60)
"""


# Answers initialize with a JSON array instead of a JSON-RPC object.
_ANSWERS_WITH_A_NON_OBJECT = """
import sys, time
sys.stdin.readline()
print("[]", flush=True)
time.sleep(60)
"""

# A valid initialize, then a tools/list whose result is a list rather than an object.
_ANSWERS_TOOLS_LIST_WITH_THE_WRONG_SHAPE = """
import json, sys, time
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") == 1:
        result = {"protocolVersion": "2024-11-05", "serverInfo": {}}
    elif msg.get("id") == 2:
        result = []
    else:
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
time.sleep(60)
"""


# Two notifications ahead of a valid initialize, then an error for tools/list. On a passing run
# the notifications are never shown; on this failing one they are, after the server stderr.
_NOTIFIES_THEN_FAILS_TOOLS_LIST = """
import json, sys, time
def out(msg):
    print(json.dumps(msg), flush=True)
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("id") == 1:
        for note in ("first-note", "second-note"):
            out({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": note}})
        out({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": "2024-11-05"}})
    elif msg.get("id") == 2:
        out({"jsonrpc": "2.0", "id": 2, "error": {"code": -1, "message": "boom"}})
time.sleep(60)
"""


def _run(*server_command: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(_SCRIPT), "--handshake-only", "--", *server_command],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_a_server_path_that_does_not_exist_is_a_fail_not_a_traceback(tmp_path):
    missing = str(tmp_path / "no-such-sra-agent-mcp")
    result = _run(missing)
    assert result.returncode == 1
    assert "FAIL: could not start" in result.stderr
    assert missing in result.stderr
    assert "Traceback" not in result.stderr


def test_a_server_that_goes_away_mid_handshake_is_a_fail_not_a_spawn_error():
    result = _run(sys.executable, "-c", _CLOSES_STDIN_AFTER_INITIALIZE)
    assert result.returncode == 1
    assert "FAIL:" in result.stderr
    assert "could not start" not in result.stderr
    assert "Traceback" not in result.stderr


def test_a_non_object_json_message_is_a_fail_not_a_traceback():
    result = _run(sys.executable, "-c", _ANSWERS_WITH_A_NON_OBJECT)
    assert result.returncode == 1
    assert "FAIL: server wrote a non-object JSON message" in result.stderr
    assert "Traceback" not in result.stderr


def test_a_response_of_the_wrong_shape_is_a_fail_not_a_traceback():
    result = _run(sys.executable, "-c", _ANSWERS_TOOLS_LIST_WITH_THE_WRONG_SHAPE)
    assert result.returncode == 1
    assert "FAIL:" in result.stderr
    assert "Traceback" not in result.stderr


def test_a_failure_report_includes_the_messages_skipped_while_waiting():
    result = _run(sys.executable, "-c", _NOTIFIES_THEN_FAILS_TOOLS_LIST)
    assert result.returncode == 1
    assert "FAIL: request 2 returned an error" in result.stderr
    assert "--- messages skipped while waiting" in result.stderr
    assert "first-note" in result.stderr and "second-note" in result.stderr
    # Diagnostics belong to the failure report on stderr, not to stdout.
    assert "--- messages skipped" not in result.stdout
