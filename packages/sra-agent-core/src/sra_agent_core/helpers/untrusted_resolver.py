# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Reading, from the check code's source, every sentence it passes to ``failed()``.

helpers/untrusted.py leaves a gap description or an observation of run_gap_analysis bare when it
is exactly one of these sentences (see _CHECK_TEXT_PATHS in helpers/untrusted_rules.py), and wraps
it otherwise. The sentences are read with ``ast`` from every ``.py`` file under
sra_agent_core/assess on first use, so a sentence added to a check is covered without a list to keep
in step. Each file is parsed on its own: one that cannot be read or parsed is skipped with a
warning naming it, and the rest are still read. The resolution of one argument is bounded twice:
an expression that could be more than _MAX_RESOLVED strings, or that is nested more than
_MAX_RESOLVE_DEPTH expressions deep, resolves to nothing, so its values are wrapped.

A call resolves to the functions its own file can see, never to a function of the same name in
another file: a function of that name defined in the calling file, else the one the file imports
under that name, or, for ``module.function(...)``, the one in the module it imports as ``module``.
A call on any other object, ``obj.function(...)``, looks only in the calling file, where a method
of that name would be defined. A module-level name is looked up the same way. A function
contributes the values it returns itself, not those of a function defined inside it, and a name
inside it means what it is assigned in its own body.

The warnings are logged under the name of helpers.untrusted, where they were logged before this
module was split from it.
"""

import ast
import functools
import logging
import pathlib
from typing import Any, Dict, FrozenSet, Iterator, List, Set, Tuple

logger = logging.getLogger("sra_agent_core.helpers.untrusted")

# How many words a string the check code gives failed() needs to stay bare. A one or two word
# observation, such as a status a check reports as it is, could equally be a value read from AWS.
_MIN_CHECK_TEXT_WORDS = 3


@functools.lru_cache(maxsize=1)
def _check_text() -> FrozenSet[str]:
    """Every sentence the check code in sra_agent_core/assess writes as a finding's text.

    Read from the source on first use, so a sentence added to a check is covered without a list to
    keep in step. Only string literals that reach the ``evidence`` or ``gap`` of a ``failed(...)``
    call count, so a docstring, a log format or an exception message never does. An f-string is not
    a literal, so an observation or gap holding a value read from AWS never matches. A file that
    cannot be read or parsed is skipped, and when no source can be read the set is empty and every
    value is wrapped.
    """
    return _check_text_in(pathlib.Path(__file__).resolve().parent.parent / "assess")


# The parameters of assess._verdict.failed that become a finding's text, by name and position.
_FINDING_TEXT_ARGS = {"evidence": 2, "gap": 3}

# How many distinct strings one expression may resolve to. An expression that could be more, such
# as a string built by many conditional appends, is given up on and resolves to nothing, so its
# values are wrapped.
_MAX_RESOLVED = 64

# How many expressions deep one resolution may follow. Past it the expression resolves to nothing,
# so a very long chain of appends is wrapped rather than exhausting the interpreter's stack.
_MAX_RESOLVE_DEPTH = 100


def _check_text_in(root: pathlib.Path) -> FrozenSet[str]:
    """The sentences _check_text reads, from every ``.py`` file under ``root``."""
    # Imported here: helpers.untrusted imports this module.
    from sra_agent_core.helpers.untrusted import for_log

    trees = []
    for path in sorted(root.rglob("*.py")):
        try:
            trees.append((path, ast.parse(path.read_text(encoding="utf-8"))))
        except (OSError, SyntaxError, UnicodeDecodeError, RecursionError, MemoryError) as exc:
            logger.warning(
                "Check text: skipped %s, which could not be read or parsed (%s).",
                for_log(str(path)),
                type(exc).__name__,
            )
    found = {
        text
        for text in _finding_text_literals(trees, root)
        if len(text.split()) >= _MIN_CHECK_TEXT_WORDS
    }
    if not found:
        logger.warning(
            "Check text: no sentence was read from %s, so every gap and observation is wrapped.",
            for_log(str(root)),
        )
    return frozenset(found)


# The nodes that open a scope of their own: what they hold is not part of the function around them.
_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)

# How many imports one name is followed through, from the calling file to the file that defines it:
# 5 reaches a definition five files away, so a name a package's __init__ re-exports is found. It is
# also what ends a cycle of files that import a name from each other, which resolves to nothing.
_MAX_IMPORT_HOPS = 5


def _own_nodes(function: Any) -> Iterator[Any]:
    """Every node of a function's own body, leaving out functions, lambdas and classes in it."""
    stack = [node for node in function.body if not isinstance(node, _SCOPES)]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(
            child for child in ast.iter_child_nodes(node) if not isinstance(child, _SCOPES)
        )


def _dotted(path: pathlib.Path, root: pathlib.Path) -> Tuple[str, ...]:
    """The module name of a file under ``root``, as the package that holds root names it."""
    parts = list(path.relative_to(root.parent.parent).with_suffix("").parts)
    return tuple(parts[:-1] if parts[-1] == "__init__" else parts)


def _finding_text_literals(trees: Any, root: pathlib.Path) -> FrozenSet[str]:
    """Every string the ``evidence`` and ``gap`` arguments of a ``failed(...)`` call can be.

    An argument is followed through what it is built from: a literal, a name assigned in the same
    function or at module level, either branch of a conditional, the concatenation of two such
    parts, and the return values of a function defined in the check code. Anything else, an
    f-string with a value in it or a parameter, resolves to nothing, so it is wrapped. Each
    expression is resolved once and remembered, so a long chain of appends costs time in
    proportion to its length, and one met again while it is being resolved, a cycle, resolves to
    nothing.

    A function and a module-level name are looked up where the calling file can see them, never by
    the bare name alone: the calling file's own definitions of that name (any function, method or
    nested function in it), else what it imports under that name (``from .x import name``,
    absolute or relative, followed through up to _MAX_IMPORT_HOPS imports, which also ends an
    import cycle), and for ``module.name`` the one in the module it imports as ``module``. A call
    on any other object, such as ``status.get(...)``, looks only in the calling file's own
    definitions of that name. The rule keeps a function of the same name in an unrelated file
    from adding its sentences to the set. It is wider than Python's own for a bare call inside one
    file, which also collects a method or a nested function of that name: it can only add the
    package's own sentences, never a value from outside. A
    function's returns and the names it assigns are those of its own body, not of a function,
    lambda or class defined inside it.

    Args:
        trees: The (path, parsed module) pairs of every file under ``root``.
        root: The directory read, which names the package its files import one another through.
    """
    functions: Dict[Tuple[pathlib.Path, str], List[Any]] = {}
    module_names: Dict[Tuple[pathlib.Path, str], List[Any]] = {}
    path_of: Dict[int, pathlib.Path] = {}
    scopes: Dict[int, Any] = {}
    calls = []
    by_module = {_dotted(path, root): path for path, _ in trees}
    # Per file: a local name -> (file, name there), and a local name -> the module file it is.
    imported_names: Dict[pathlib.Path, Dict[str, Tuple[pathlib.Path, str]]] = {}
    imported_modules: Dict[pathlib.Path, Dict[str, pathlib.Path]] = {}
    for path, tree in trees:
        imported_names[path] = {}
        imported_modules[path] = {}
        package = _dotted(path, root)[: -1 if path.name != "__init__.py" else None] or ()
        for node in tree.body:
            for target, value in _assignments(node):
                module_names.setdefault((path, target), []).append((value, None, path))
            if isinstance(node, ast.ImportFrom):
                base = (package[: len(package) - node.level + 1] if node.level else ()) + tuple(
                    (node.module or "").split(".") if node.module else ()
                )
                if node.level and node.level - 1 > len(package):
                    continue
                for alias in node.names:
                    local = alias.asname or alias.name
                    as_module = by_module.get(base + (alias.name,))
                    if as_module is not None:
                        imported_modules[path][local] = as_module
                    elif base in by_module:
                        imported_names[path][local] = (by_module[base], alias.name)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    target_file = by_module.get(tuple(alias.name.split(".")))
                    if target_file is not None and alias.asname:
                        imported_modules[path][alias.asname] = target_file
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.setdefault((path, node.name), []).append(node)
                path_of[id(node)] = path
                for inner in ast.walk(node):
                    scopes[id(inner)] = node
            if isinstance(node, ast.Call):
                callee = node.func
                name = getattr(callee, "id", None) or getattr(callee, "attr", None)
                if name == "failed":
                    calls.append((path, node))

    def visible(
        table: Dict[Tuple[pathlib.Path, str], List[Any]], path: Any, name: str
    ) -> List[Any]:
        """What ``name`` is in ``table`` for a file: its own, else through its imports."""
        for _ in range(_MAX_IMPORT_HOPS + 1):
            if (path, name) in table:
                return table[(path, name)]
            if name not in imported_names.get(path, {}):
                return []
            path, name = imported_names[path][name]
        return []

    names_of: Dict[int, Dict[str, Any]] = {}

    def local_names(function: Any) -> Dict[str, Any]:
        if id(function) not in names_of:
            arguments = function.args
            # A parameter binds to nothing, so it never falls back to a module name.
            names: Dict[str, Any] = {
                argument.arg: []
                for argument in arguments.posonlyargs + arguments.args + arguments.kwonlyargs
            }
            for node in _own_nodes(function):
                for target, value in _assignments(node):
                    names.setdefault(target, []).append((value, function, path_of[id(function)]))
            names_of[id(function)] = names
        return names_of[id(function)]

    resolved: Dict[Tuple[int, int], FrozenSet[str]] = {}
    resolving: Set[Tuple[int, int]] = set()

    def resolve(expr: Any, function: Any, path: Any) -> FrozenSet[str]:
        key = (id(expr), id(function))
        if key in resolved:
            return resolved[key]
        if key in resolving or len(resolving) >= _MAX_RESOLVE_DEPTH:
            return frozenset()
        resolving.add(key)
        try:
            values = resolve_once(expr, function, path)
        finally:
            resolving.discard(key)
        result = frozenset(values) if len(values) <= _MAX_RESOLVED else frozenset()
        # A result the depth bound cut is remembered too, so it depends on which call came first.
        resolved[key] = result
        return result

    def callees(callee: Any, path: Any) -> List[Any]:
        """The functions a call's target can be, as the calling file sees it."""
        if isinstance(callee, ast.Name):
            return visible(functions, path, callee.id)
        if isinstance(callee, ast.Attribute):
            receiver = callee.value
            if isinstance(receiver, ast.Name) and receiver.id in imported_modules[path]:
                return visible(functions, imported_modules[path][receiver.id], callee.attr)
            # A method called on an object: one of the calling file's own functions of that name,
            # such as a method of a class defined there, and never one of another file.
            return functions.get((path, callee.attr), [])
        return []

    def resolve_once(expr: Any, function: Any, path: Any) -> Set[str]:
        if isinstance(expr, ast.Constant):
            return {expr.value} if isinstance(expr.value, str) else set()
        if isinstance(expr, ast.IfExp):
            return set(resolve(expr.body, function, path) | resolve(expr.orelse, function, path))
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left = resolve(expr.left, function, path)
            right = resolve(expr.right, function, path)
            return {a + b for a in left for b in right}
        values: Set[str] = set()
        if isinstance(expr, ast.Name):
            bound = (local_names(function) if function is not None else {}).get(expr.id)
            for value, scope, where in (
                visible(module_names, path, expr.id) if bound is None else bound
            ):
                values |= resolve(value, scope, where)
        elif isinstance(expr, ast.Call):
            for definition in callees(expr.func, path):
                for node in _own_nodes(definition):
                    if isinstance(node, ast.Return) and node.value is not None:
                        values |= resolve(node.value, definition, path_of[id(definition)])
        return values

    found: FrozenSet[str] = frozenset()
    for path, call in calls:
        arguments = [
            call.args[position]
            for position in _FINDING_TEXT_ARGS.values()
            if position < len(call.args)
        ]
        arguments += [k.value for k in call.keywords if k.arg in _FINDING_TEXT_ARGS]
        for argument in arguments:
            found |= resolve(argument, scopes.get(id(call)), path)
    return found


def _assignments(node: Any) -> Any:
    """The (name, value) pairs one statement binds by plain assignment."""

    if isinstance(node, ast.Assign):
        for target in node.targets:
            if isinstance(target, ast.Name):
                yield target.id, node.value
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        if isinstance(node.target, ast.Name):
            yield node.target.id, node.value
