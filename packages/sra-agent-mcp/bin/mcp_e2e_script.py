#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""End-to-end check of the MCP server over its real stdio transport.

Two modes:

* Default: initialize, then call ``sra_retrieve_knowledge`` against a live Knowledge Base.
  Needs AWS credentials for the KB account and SRA_KNOWLEDGE_BASE_ID / SRA_KB_REGION.
* ``--handshake-only``: initialize, ``tools/list``, close stdin, and require a clean exit. Needs
  no AWS credentials or configuration -- unset variables only change the startup warnings, not
  whether the server serves -- so it is the install smoke test (and the publish gate).

The server command defaults to this interpreter's ``-m sra_agent_mcp``. Anything after ``--``
replaces it, which is how an installed server is tested the way a client spawns it::

    uv run --python 3.12 python bin/mcp_e2e_script.py
    python bin/mcp_e2e_script.py --handshake-only -- "$(uv tool dir --bin)/sra-agent-mcp"
    python bin/mcp_e2e_script.py --handshake-only -- C:\\Users\\me\\.local\\bin\\sra-agent-mcp.exe

Exits 0 on success and 1 with a reason on any failure, so a pipeline step can gate on it.
"""

import argparse
import contextlib
import json
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

# Long enough for a first-run server to import strands, boto3 and every tool module on a slow
# Windows laptop; a hung server still fails rather than blocking a pipeline step forever.
_RESPONSE_TIMEOUT_S = 120
_EXIT_TIMEOUT_S = 30
_SKIPPED_KEPT = 20


class _Server:
    """A spawned server with its stdout and stderr drained on background threads.

    Draining stderr matters: the server logs its configuration there at startup, and an undrained
    pipe fills (a few KB on Windows) and blocks the server mid-write -- a hang that looks like a
    transport bug. Reading stdout on a thread gives every response a timeout.
    """

    def __init__(self, command: List[str]) -> None:
        # UTF-8 explicitly: the MCP SDK writes UTF-8, while text=True alone decodes with the
        # locale encoding (cp1252 on most Windows installs) and garbles non-ASCII descriptions.
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        self.stderr: List[str] = []
        # Notifications and other ids seen while waiting for a response; printed on failure only.
        self.skipped: Deque[str] = deque(maxlen=_SKIPPED_KEPT)
        self._stdout: "queue.Queue[Optional[str]]" = queue.Queue()
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self._stdout.put(line)
        self._stdout.put(None)

    def _pump_stderr(self) -> None:
        assert self.proc.stderr is not None
        self.stderr.extend(self.proc.stderr)

    def send(self, message: Dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()

    def receive(self, request_id: int) -> Dict[str, Any]:
        """The response to ``request_id``, skipping notifications and other ids."""
        # One deadline for the whole wait: a server streaming notifications or other ids must
        # still time out.
        deadline = time.monotonic() + _RESPONSE_TIMEOUT_S
        while True:
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise queue.Empty
                line = self._stdout.get(timeout=remaining)
            except queue.Empty:
                raise _Failure(f"no response to request {request_id} in {_RESPONSE_TIMEOUT_S}s")
            if line is None:
                raise _Failure(f"server closed stdout before responding to request {request_id}")
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                # Anything else on stdout corrupts the transport for a real client too.
                raise _Failure(f"server wrote non-JSON to stdout: {line.rstrip()[:200]!r}")
            if not isinstance(message, dict):
                raise _Failure(f"server wrote a non-object JSON message: {line.rstrip()[:200]!r}")
            if message.get("id") != request_id:
                self.skipped.append(line)
                continue
            if "error" in message:
                raise _Failure(f"request {request_id} returned an error: {message['error']}")
            return message

    def close(self) -> int:
        """Close stdin (a client disconnecting) and return the exit code."""
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        try:
            return self.proc.wait(timeout=_EXIT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise _Failure(f"server did not exit within {_EXIT_TIMEOUT_S}s of stdin closing")


class _Failure(Exception):
    pass


def _initialize(server: _Server) -> Dict[str, Any]:
    server.send(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "mcp_e2e_script", "version": "1.0"},
            },
        }
    )
    result = server.receive(1)["result"]
    server.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    print("INIT:", result.get("protocolVersion"))
    print("SERVER:", result.get("serverInfo"))
    return result


def _handshake_only(server: _Server) -> None:
    server.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    tools = server.receive(2)["result"]["tools"]
    print("TOOLS:", len(tools))
    if not tools:
        raise _Failure("tools/list returned no tools")
    _disconnect(server)


def _disconnect(server: _Server) -> None:
    """Disconnect as a client does (close stdin) and require a clean exit."""
    code = server.close()
    print("EXIT:", code)
    if code != 0:
        raise _Failure(f"server exited {code} after stdin closed")


def _retrieve_knowledge(server: _Server) -> None:
    server.send(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "sra_retrieve_knowledge",
                "arguments": {"query": "SRA best practices for AWS Config"},
            },
        }
    )
    parsed = server.receive(2)
    content = json.loads(parsed["result"]["content"][0]["text"])
    print("STATUS:", content["status"])
    if content["status"] != "success":
        raise _Failure(f"sra_retrieve_knowledge failed: {content}")
    print("RESULTS:", len(content["data"]["results"]))
    for i, r in enumerate(content["data"]["results"], 1):
        print(f"\n--- Result {i} (score={r['score']}) ---")
        print(r["content"])
    _disconnect(server)


def main(argv: Optional[List[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # Split on "--" by hand rather than with argparse.REMAINDER so a server argument that looks
    # like an option (uvx --from ...) is never parsed as ours.
    if "--" in argv:
        split = argv.index("--")
        own, command = argv[:split], argv[split + 1 :]
    else:
        own, command = argv, [sys.executable, "-m", "sra_agent_mcp"]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--handshake-only",
        action="store_true",
        help="initialize and tools/list only; needs no AWS credentials",
    )
    args = parser.parse_args(own)
    if not command:
        parser.error("no server command after --")

    print("COMMAND:", command)
    # Spawning is guarded on its own: a mistyped server path is the likeliest failure of an
    # install smoke test, and it must read as one rather than as a Popen traceback.
    try:
        server = _Server(command)
    except OSError as exc:
        print(f"FAIL: could not start {command[0]!r}: {exc}", file=sys.stderr)
        return 1
    try:
        _initialize(server)
        if args.handshake_only:
            _handshake_only(server)
        else:
            _retrieve_knowledge(server)
    # OSError here is a server that went away mid-handshake (BrokenPipeError on send), not a
    # spawn failure: it takes this path so the process is killed and its stderr shown.
    # KeyError/TypeError/IndexError: a response of the wrong shape (missing key, a list where an
    # object belongs, empty content) is a FAIL, not a traceback.
    except (_Failure, KeyError, TypeError, IndexError, json.JSONDecodeError, OSError) as exc:
        server.proc.kill()
        server.proc.wait(timeout=_EXIT_TIMEOUT_S)
        # Drops the line a failed send left buffered, which interpreter shutdown would otherwise
        # retry and report as a BrokenPipeError.
        with contextlib.suppress(OSError):
            server.proc.stdin.close()
        print(f"FAIL: {exc}", file=sys.stderr)
        tail = "".join(server.stderr[-10:])
        if tail:
            print(f"--- server stderr (last lines) ---\n{tail}", file=sys.stderr)
        if server.skipped:
            skipped = "".join(server.skipped)
            print(
                f"--- messages skipped while waiting (last lines) ---\n{skipped}", file=sys.stderr
            )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
