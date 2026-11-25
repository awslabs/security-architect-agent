# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""No log line carries the quote sentinels that mark outside values in server messages."""

import ast
import logging
import pathlib
import re

import sra_agent_core
from sra_agent_core.helpers.untrusted import QUOTE_END, QUOTE_START, for_log, quote_untrusted

# A directory the working-directory check refuses, whose message quotes the path it was given.
_REFUSED_DIR = "/nonexistent/sra-log-test"


def _no_sentinel(caplog) -> None:
    assert caplog.records
    for record in caplog.records:
        line = record.getMessage()
        assert QUOTE_START not in line and QUOTE_END not in line, line


class TestEachSinkLogsPlainText:
    def test_the_activity_sink(self, caplog):
        from sra_agent_core.tools._activity_sink import build_activity_sink

        with caplog.at_level(logging.WARNING):
            assert build_activity_sink(_REFUSED_DIR) is None
        _no_sentinel(caplog)
        assert _REFUSED_DIR in caplog.text

    def test_the_metric_sink(self, caplog):
        from sra_agent_core.tools._metric_sink import install_metric_sink

        with caplog.at_level(logging.WARNING):
            install_metric_sink(_REFUSED_DIR)
        _no_sentinel(caplog)
        assert _REFUSED_DIR in caplog.text

    def test_the_append_failure_of_each_sink(self, caplog, monkeypatch, tmp_path):
        from sra_agent_core.tools import _activity_sink, _metric_sink

        failure = f"cannot write {quote_untrusted(str(tmp_path))}"
        monkeypatch.setattr(_activity_sink, "append_jsonl_line", lambda *a, **k: failure)
        monkeypatch.setattr(_metric_sink, "append_jsonl_line", lambda *a, **k: failure)
        with caplog.at_level(logging.WARNING):
            activity = {
                "tool_name": "t",
                "tool_inputs": {},
                "response": None,
                "exception": None,
                "correlation_id": None,
                "workflow": None,
            }
            metric = {
                "tool_name": "t",
                "status": "success",
                "error_type": None,
                "region": None,
                "latency_ms": 1,
                "correlation_id": None,
            }
            _activity_sink._write(activity, tmp_path / "a.jsonl")
            _metric_sink._write_metric(metric, tmp_path / "m.jsonl")
        _no_sentinel(caplog)
        assert caplog.text.count(str(tmp_path)) == 2


class TestEveryLogCallStripsTheSentinels:
    """Every log argument named as a message, error, reason or refusal goes through for_log.

    Matched by the argument's variable name (also mismatch, rejection and raw) or by a ``get`` or
    subscript of "message" or "reason".
    """

    _NAME = re.compile(r"(^|_)(error|message|reason|refusal|mismatch|rejection)$|^raw$")

    def _risky(self, arg: ast.expr) -> bool:
        if isinstance(arg, ast.Call) and getattr(arg.func, "id", "") == "for_log":
            return False
        if isinstance(arg, ast.Name):
            return bool(self._NAME.search(arg.id))
        if isinstance(arg, ast.Call) and getattr(arg.func, "attr", "") == "get" and arg.args:
            return getattr(arg.args[0], "value", None) in ("message", "reason")
        if isinstance(arg, ast.Subscript):
            return getattr(arg.slice, "value", None) in ("message", "reason")
        if isinstance(arg, ast.BoolOp):
            return any(self._risky(value) for value in arg.values)
        if isinstance(arg, ast.ListComp):
            return self._risky(arg.elt)
        return False

    def test_no_log_call_passes_a_message_raw(self):
        root = pathlib.Path(sra_agent_core.__file__).parent
        raw = []
        for path in root.rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and getattr(node.func.value, "id", "") == "logger"
                ):
                    raw += [
                        f"{path.relative_to(root)}:{arg.lineno}"
                        for arg in node.args[1:]
                        if self._risky(arg)
                    ]
        assert raw == []

    def test_for_log_strips_a_string_and_passes_anything_else(self):
        assert for_log(f"a {quote_untrusted('b')} c") == "a b c"
        assert for_log(None) is None
        assert for_log(3) == 3
