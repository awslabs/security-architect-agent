# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The check text resolver, run on a fixture tree in place of sra_agent_core/assess.

Each test writes a small fake assess/ directory under a temporary package and reads it with
_check_text_in, so the resolver's rules and bounds are checked on known ``failed(...)`` calls
rather than on whatever the real check code holds today.
"""

import logging
import pathlib
import threading

import pytest

import sra_agent_core.helpers.untrusted as untrusted_module
import sra_agent_core.helpers.untrusted_resolver as resolver
from sra_agent_core.helpers.untrusted_resolver import (
    _MAX_IMPORT_HOPS,
    _MAX_RESOLVE_DEPTH,
    _MAX_RESOLVED,
    _check_text_in,
)

# The logger the resolver's warnings go to, which is the one helpers.untrusted used before.
LOGGER = "sra_agent_core.helpers.untrusted"


def _assess(tmp_path: pathlib.Path, files: dict) -> pathlib.Path:
    """A fake package with an assess/ directory holding ``files``, by name, and its path."""
    root = tmp_path / "fakepkg" / "assess"
    root.mkdir(parents=True)
    (root.parent / "__init__.py").write_text("", encoding="utf-8")
    for name, source in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(source, bytes):
            path.write_bytes(source)
        else:
            path.write_text(source, encoding="utf-8")
    return root


# Known failed() calls, one for each way an argument is built.
KNOWN = """
from ._verdict import failed

MODULE_GAP = "the module level gap sentence"


def _phrase():
    return "a sentence a helper returns"


def check(flag, observed):
    local = "a sentence held in a local"
    yield failed("C1", "r", "a plain literal evidence sentence", "a plain literal gap sentence")
    yield failed("C2", "r", local, gap=MODULE_GAP)
    yield failed("C3", "r", evidence="one branch of it" if flag else "the other branch of it")
    yield failed("C4", "r", "the start and " + "the end of it")
    yield failed("C5", "r", _phrase())
    yield failed("C6", "r", f"an f-string with {observed} inside")
    yield failed("C7", "r", observed)
    yield failed("C8", "r", "two words")
"""

EXPECTED = {
    "a plain literal evidence sentence",
    "a plain literal gap sentence",
    "a sentence held in a local",
    "the module level gap sentence",
    "one branch of it",
    "the other branch of it",
    "the start and the end of it",
    "a sentence a helper returns",
}


class TestTheFixtureTree:
    def test_every_literal_that_reaches_failed_is_read_and_nothing_else(self, tmp_path, caplog):
        root = _assess(tmp_path, {"known.py": KNOWN, "sub/more.py": KNOWN.replace("C", "D")})

        with caplog.at_level(logging.WARNING, logger=LOGGER):
            text = _check_text_in(root)

        assert text == EXPECTED
        assert not caplog.records

    def test_a_docstring_a_log_format_and_an_exception_message_are_not_read(self, tmp_path):
        source = '''
"""A docstring of three words or more."""
import logging


def check():
    """Another docstring of many words."""
    logging.warning("a log format with %s", 1)
    raise ValueError("an exception message of words")
    return failed("C", "r", "the only finding sentence")
'''
        assert _check_text_in(_assess(tmp_path, {"a.py": source})) == {"the only finding sentence"}

    def test_the_re_export_is_the_same_function(self):
        assert untrusted_module._check_text_in is _check_text_in
        assert untrusted_module._check_text is resolver._check_text


class TestAFileThatFailsToParse:
    @pytest.mark.parametrize(
        "bad",
        [b"def broken(:\n", b"\xff\xfe not utf-8\n", "x = " + "(" * 300 + "1" + ")" * 300],
        ids=["syntax-error", "not-utf-8", "too-deep-for-the-parser"],
    )
    def test_it_is_skipped_with_a_warning_naming_it_and_the_rest_is_read(
        self, tmp_path, caplog, bad
    ):
        root = _assess(
            tmp_path,
            {
                "a_good.py": 'failed("C", "r", "the first check sentence")\n',
                "b_bad.py": bad,
                "c_good.py": 'failed("C", "r", "x", "the second check sentence")\n',
            },
        )

        with caplog.at_level(logging.WARNING, logger=LOGGER):
            text = _check_text_in(root)

        assert text == {"the first check sentence", "the second check sentence"}
        assert [r.name for r in caplog.records] == [LOGGER]
        message = caplog.records[0].getMessage()
        assert str(root / "b_bad.py") in message
        assert "could not be read or parsed" in message

    def test_a_tree_with_no_sentence_says_so(self, tmp_path, caplog):
        root = _assess(tmp_path, {"bad.py": b"def broken(:\n"})

        with caplog.at_level(logging.WARNING, logger=LOGGER):
            assert _check_text_in(root) == frozenset()

        messages = [r.getMessage() for r in caplog.records]
        assert len(messages) == 2
        assert str(root / "bad.py") in messages[0]
        assert messages[1] == (
            f"Check text: no sentence was read from {root}, so every gap and observation is "
            "wrapped."
        )


def _choices(count: int) -> str:
    """A failed() call whose evidence is a base sentence and ``count`` two-way choices.

    It can be 2 ** count different strings.
    """
    parts = " + ".join(f'("a{i} " if flags[{i}] else "b{i} ")' for i in range(count))
    return f'def check(flags):\n    return failed("C", "r", "one two three " + {parts})\n'


class TestTheValueBound:
    def test_the_bound_is_64(self):
        assert _MAX_RESOLVED == 64

    def test_an_expression_of_exactly_the_bound_is_read(self, tmp_path):
        text = _check_text_in(_assess(tmp_path, {"a.py": _choices(6)}))
        assert len(text) == 2**6 == _MAX_RESOLVED
        assert "one two three a0 b1 a2 b3 a4 b5 " in text

    def test_an_expression_over_the_bound_resolves_to_nothing(self, tmp_path):
        source = _choices(7) + 'def other():\n    return failed("C", "r", "still read here")\n'
        assert _check_text_in(_assess(tmp_path, {"a.py": source})) == {"still read here"}


def _chain(length: int) -> str:
    """A failed() call whose evidence is a name built by ``length`` appends, one per line."""
    lines = ['    v0 = "the start of a sentence"']
    lines += [f'    v{i} = v{i - 1} + " w{i}"' for i in range(1, length + 1)]
    return "def check():\n" + "\n".join(lines) + f'\n    return failed("C", "r", v{length})\n'


def _nested(depth: int) -> str:
    """A failed() call whose evidence nests ``depth`` additions inside one another."""
    expr = '"end"'
    for i in range(depth):
        expr = f'("p{i} " + {expr})'
    return f'failed("C", "r", "one two " + {expr})\n'


class TestTheDepthBound:
    def test_the_bound_is_100(self):
        assert _MAX_RESOLVE_DEPTH == 100

    def test_a_short_chain_is_read(self, tmp_path):
        text = _check_text_in(_assess(tmp_path, {"a.py": _chain(10)}))
        assert text == {"the start of a sentence" + "".join(f" w{i}" for i in range(1, 11))}

    def test_a_chain_past_the_bound_resolves_to_nothing(self, tmp_path):
        source = _chain(_MAX_RESOLVE_DEPTH) + 'failed("C", "r", "a sentence beside it")\n'
        assert _check_text_in(_assess(tmp_path, {"a.py": source})) == {"a sentence beside it"}

    def test_shallow_nesting_is_read(self, tmp_path):
        text = _check_text_in(_assess(tmp_path, {"a.py": _nested(20)}))
        assert text == {"one two " + "".join(f"p{i} " for i in reversed(range(20))) + "end"}

    def test_nesting_past_the_bound_resolves_to_nothing(self, tmp_path):
        source = _nested(_MAX_RESOLVE_DEPTH + 1) + 'failed("C", "r", "a sentence beside it")\n'
        assert _check_text_in(_assess(tmp_path, {"a.py": source})) == {"a sentence beside it"}

    def test_a_cycle_ends(self, tmp_path):
        source = (
            "def check(flag):\n"
            '    a = "the start of a sentence"\n'
            '    a = a + " more"\n'
            '    return failed("C", "r", a)\n'
        )
        text = _check_text_in(_assess(tmp_path, {"a.py": source}))
        # The name met again inside its own resolution adds nothing, so the loop stops at one step.
        assert text == {"the start of a sentence", "the start of a sentence more"}


_VERDICT = "def failed(*args, **kwargs):\n    return args\n"

# Two files that each define text(), only one of which reaches failed().
_ALPHA = (
    "from ._verdict import failed\n\n\n"
    'GAP = "alpha module level gap"\n\n\n'
    'def text():\n    return "alpha sentence from a"\n\n\n'
    'def check():\n    return failed("C", "r", text(), GAP)\n'
)
_BETA = (
    "import logging\n\n\n"
    'GAP = "beta module level gap"\n\n\n'
    'def text():\n    return "beta sentence from b"\n\n\n'
    "def log():\n    logging.info(text(), GAP)\n"
)


class TestACallResolvesWhereTheCallingFileSeesTheFunction:
    """A function of the same name in an unrelated file adds nothing to the set."""

    def test_a_same_named_function_in_another_file_is_not_read(self, tmp_path):
        root = _assess(tmp_path, {"_verdict.py": _VERDICT, "a.py": _ALPHA, "b.py": _BETA})
        text = _check_text_in(root)
        assert "alpha sentence from a" in text
        assert "beta sentence from b" not in text

    def test_a_same_named_module_level_name_in_another_file_is_not_read(self, tmp_path):
        root = _assess(tmp_path, {"_verdict.py": _VERDICT, "a.py": _ALPHA, "b.py": _BETA})
        text = _check_text_in(root)
        assert "alpha module level gap" in text
        assert "beta module level gap" not in text

    @pytest.mark.parametrize(
        "importer",
        [
            "from .b import text\n",
            "from .b import text as text\n",
            "from fakepkg.assess.b import text\n",
            "from . import b\n",
            "import fakepkg.assess.b as b\n",
        ],
    )
    def test_the_function_a_file_imports_is_read(self, tmp_path, importer):
        call = "b.text()" if " b\n" in importer else "text()"
        files = {
            "_verdict.py": _VERDICT,
            "b.py": _BETA,
            "c.py": f'from ._verdict import failed\n{importer}\nfailed("C", "r", {call})\n',
        }
        assert "beta sentence from b" in _check_text_in(_assess(tmp_path, files))

    def test_a_relative_import_from_a_subpackage_and_a_re_export_are_followed(self, tmp_path):
        files = {
            "_verdict.py": _VERDICT,
            "b.py": _BETA,
            "sub/__init__.py": "from ..b import text\n",
            "sub/more.py": "from .._verdict import failed\nfrom . import text\n"
            'failed("C", "r", text())\n',
        }
        assert "beta sentence from b" in _check_text_in(_assess(tmp_path, files))

    def test_a_module_level_name_a_file_imports_is_read(self, tmp_path):
        files = {
            "_verdict.py": _VERDICT,
            "b.py": _BETA,
            "c.py": 'from ._verdict import failed\nfrom .b import GAP\nfailed("C", "r", GAP)\n',
        }
        text = _check_text_in(_assess(tmp_path, files))
        assert "beta module level gap" in text and "alpha module level gap" not in text

    def test_the_cap_is_5_imports(self):
        assert _MAX_IMPORT_HOPS == 5

    @staticmethod
    def _chain(length):
        """c.py calls text(), imported from m1, which imports it from m2 and so on to m<length>."""
        files = {"_verdict.py": _VERDICT}
        for number in range(1, length):
            files[f"m{number}.py"] = f"from .m{number + 1} import text\n"
        files[f"m{length}.py"] = 'def text():\n    return "the sentence at the chain end"\n'
        files["c.py"] = (
            'from ._verdict import failed\nfrom .m1 import text\nfailed("C", "r", text())\n'
        )
        return files

    def test_a_name_is_followed_through_exactly_the_cap_of_imports(self, tmp_path):
        """c imports from m1 (one import), so a definition in m<cap> is cap imports away."""
        files = self._chain(_MAX_IMPORT_HOPS)
        assert _check_text_in(_assess(tmp_path, files)) == {"the sentence at the chain end"}

    def test_a_name_one_import_past_the_cap_resolves_to_nothing(self, tmp_path):
        files = self._chain(_MAX_IMPORT_HOPS + 1)
        assert _check_text_in(_assess(tmp_path, files)) == frozenset()

    def test_files_that_import_a_name_from_each_other_end_without_it(self, tmp_path):
        """The cap is all that stops this loop, so a hang has to fail and not stall the run."""
        files = {
            "_verdict.py": _VERDICT,
            "x.py": "from .y import text\n",
            "y.py": "from .x import text\n",
            "c.py": 'from ._verdict import failed\nfrom .x import text\nfailed("C", "r", text())\n',
        }
        root = _assess(tmp_path, files)
        found = []
        worker = threading.Thread(target=lambda: found.append(_check_text_in(root)), daemon=True)
        worker.start()
        worker.join(timeout=10)
        assert not worker.is_alive(), "the import cycle was followed without end"
        assert found == [frozenset()]

    def test_the_calling_files_own_function_comes_before_an_imported_one(self, tmp_path):
        source = (
            "from ._verdict import failed\nfrom .b import text\n\n\n"
            'def text():\n    return "the own sentence of c"\n\n\n'
            'failed("C", "r", text())\n'
        )
        files = {"_verdict.py": _VERDICT, "b.py": _BETA, "c.py": source}
        text = _check_text_in(_assess(tmp_path, files))
        assert "the own sentence of c" in text and "beta sentence from b" not in text

    def test_a_method_called_on_an_object_is_looked_up_in_the_calling_file(self, tmp_path):
        source = (
            "from ._verdict import failed\n\n\nclass K:\n"
            '    def text(self):\n        return "a method sentence of k"\n\n'
            '    def check(self):\n        return failed("C", "r", self.text())\n'
        )
        files = {"_verdict.py": _VERDICT, "b.py": _BETA, "k.py": source}
        text = _check_text_in(_assess(tmp_path, files))
        assert "a method sentence of k" in text and "beta sentence from b" not in text

    def test_a_method_called_on_a_local_object_is_looked_up_in_the_calling_file_too(self, tmp_path):
        source = (
            "from ._verdict import failed\n\n\n"
            'def text():\n    return "a function sentence of k"\n\n\n'
            'def check(probe):\n    return failed("C", "r", probe.text())\n'
        )
        files = {"_verdict.py": _VERDICT, "b.py": _BETA, "k.py": source}
        text = _check_text_in(_assess(tmp_path, files))
        assert "a function sentence of k" in text and "beta sentence from b" not in text

    @pytest.mark.parametrize("call", ["status.text()", "self.status.text()", "b.other.text()"])
    def test_a_call_on_an_object_never_reaches_another_file(self, tmp_path, call):
        source = f'from ._verdict import failed\n\nfailed("C", "r", {call})\n'
        files = {"_verdict.py": _VERDICT, "a.py": _ALPHA, "b.py": _BETA, "c.py": source}
        text = _check_text_in(_assess(tmp_path, files))
        assert "beta sentence from b" not in text
        assert text == {"alpha sentence from a", "alpha module level gap"}


_NESTED = """
from ._verdict import failed


def outer(flag):
    x = "the outer assigned value"

    def helper():
        x = "the inner assigned value"
        return "the inner helper return"

    async def later():
        return "the inner async return"

    class Holder:
        x = "the class level assigned value"

        def method(self):
            return "the class method return"

    return "the outer own return" if flag else x


def check(flag):
    return failed("C", "r", outer(flag))
"""


class TestAFunctionContributesOnlyItsOwnBody:
    def test_the_returns_and_names_of_nested_scopes_are_not_collected(self, tmp_path):
        files = {"_verdict.py": _VERDICT, "n.py": _NESTED}
        assert _check_text_in(_assess(tmp_path, files)) == {
            "the outer own return",
            "the outer assigned value",
        }

    def test_a_nested_function_called_by_name_still_gives_its_own_returns(self, tmp_path):
        source = (
            "from ._verdict import failed\n\n\ndef outer():\n"
            '    def helper():\n        return "the helper own return"\n\n'
            '    return failed("C", "r", helper())\n'
        )
        files = {"_verdict.py": _VERDICT, "n.py": source}
        assert _check_text_in(_assess(tmp_path, files)) == {"the helper own return"}

    def test_a_return_in_an_inner_branch_of_the_function_is_collected(self, tmp_path):
        source = (
            "from ._verdict import failed\n\n\ndef pick(flag):\n"
            '    if flag:\n        return "the first branch return"\n'
            '    for _ in range(2):\n        return "the loop body return"\n'
            '    try:\n        return "the try body return"\n    finally:\n        pass\n\n\n'
            'failed("C", "r", pick(1))\n'
        )
        files = {"_verdict.py": _VERDICT, "n.py": source}
        assert _check_text_in(_assess(tmp_path, files)) == {
            "the first branch return",
            "the loop body return",
            "the try body return",
        }

    def test_a_nested_function_inside_a_block_of_the_function_is_left_out_too(self, tmp_path):
        source = (
            "from ._verdict import failed\n\n\ndef outer(flag):\n"
            '    y = "the outer assigned name"\n'
            "    if flag:\n"
            "        def helper():\n"
            '            y = "the helper assigned name"\n'
            '            return "the helper return in a block"\n\n'
            "    with open(flag):\n"
            "        class Holder:\n"
            '            y = "the class assigned name"\n\n'
            '    return "the outer own return" if flag else y\n\n\n'
            'failed("C", "r", outer(1))\n'
        )
        files = {"_verdict.py": _VERDICT, "n.py": source}
        assert _check_text_in(_assess(tmp_path, files)) == {
            "the outer own return",
            "the outer assigned name",
        }
