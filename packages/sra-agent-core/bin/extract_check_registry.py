#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Regenerate src/sra_agent_core/checks/checks.json from an sraverify checkout.

Developer tool, not part of the build. sra-verify is not a dependency of sra-agent-core,
so nothing runs this script automatically. Run it by hand when picking up a new
upstream revision, then commit the regenerated JSON.

Checkout to extract from: the public awslabs/sra-verify repository. Forks of it can add
instrumentation or drop services, so extract only from upstream: it carries all 18 services,
and where a fork's text disagrees, upstream agrees with the published check list.

Two extraction passes:

1. Metadata: each check class declares ``meta = CheckMeta(...)`` (check_id, title,
   description, check_logic, severity, account_type, service, resource_type and a default
   ``remediation``), and ``sraverify.core.registry.all_checks()`` returns every class once the
   service packages are imported. Read without constructing anything, so no AWS call is made.
2. Abstract Syntax Tree: remediation text differs per failure branch and is passed to
   ``self.failed(...)`` inside ``execute()``. This pass walks each check module for those calls
   and renders the ``remediation`` argument, keeping f-string placeholders literal
   ("{region}") so the consumer can format them against a real finding. A call with no
   ``remediation`` argument uses ``meta.remediation.text``, as upstream's ``failed()`` does, and
   a ``remediation=<name>`` argument is rendered from every assignment to that name in the
   module.

**Variant indices are stable across regenerations.** A predicate in this package selects a
remediation by its index in ``remediation_variants``, so an index that moves silently changes the
advice a finding carries. The previous checks.json is read first and every variant keeps the index
it had: a text upstream still emits stays where it was, a slot whose text upstream reworded (a
renamed placeholder, a lost newline) takes the reworded text, and a slot whose text upstream
dropped outright keeps the previous text, because a predicate here may still select it for a
branch upstream no longer reports as a FAIL. Every other new text is appended. Every slot whose
text changed or was retained is printed, so the regeneration can be reviewed against the
predicates that select those indices. Pass ``--no-previous`` to emit upstream's own order.

Usage::

    git clone --depth 1 https://github.com/awslabs/sra-verify.git /tmp/sra-verify
    python3.12 -m venv /tmp/sraverify-venv    # upstream needs Python 3.10 or later
    /tmp/sraverify-venv/bin/pip install colorama==0.4.6 tabulate==0.10.0 click==8.5.0 \
        boto3==1.43.116
    /tmp/sraverify-venv/bin/python bin/extract_check_registry.py \
        --sraverify-root /tmp/sra-verify/sraverify
"""

import argparse
import ast
import datetime
import difflib
import glob
import importlib
import json
import os
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

# Services ported into the registry: the five services this package assesses. Ordering here
# fixes the order of the emitted rows so regenerating against an unchanged upstream produces a
# byte-identical file (clean diffs).
#
# Upstream implements 18 services / 158 checks. Widening scope is just adding a name here --
# the remaining thirteen are accessanalyzer, account, auditmanager, ec2, firewallmanager, iam,
# inspector, macie, s3, securityincidentresponse, securitylake, shield and waf.
SERVICES = ["config", "cloudtrail", "guardduty", "securityhub", "organizations"]

# Fields copied verbatim off a check class's ``meta``. severity and account_type are enums
# upstream and are written as their values.
META_FIELDS = [
    "check_id",
    "title",
    "description",
    "check_logic",
    "severity",
    "service",
    "resource_type",
    "account_type",
]

# How close a new variant has to be to a dropped one to take its slot: close enough that the
# difference is a renamed placeholder or a lost newline, not a different instruction.
SAME_SLOT_SIMILARITY = 0.9

# Enums and sentinels written into the emitted rows. These duplicate the constants in
# sra_agent_core.checks deliberately: this script runs under a bare interpreter carrying only
# SRAVerify's dependencies, so it cannot import the package it writes for. test_checks_registry
# asserts the two sets of values agree, which is what keeps the duplication honest.
VALID_SEVERITIES = {"HIGH", "MEDIUM", "LOW"}
VALID_ACCOUNT_TYPES = {"application", "audit", "management", "log-archive"}
SCHEMA_VERSION = "1.0"
ORIGIN_SRAVERIFY = "sraverify"
SCOPE_REGIONAL = "regional"
SCOPE_GLOBAL = "global"

# Provenance recorded in the emitted file, so a registry can always be traced to the code it
# came from and regenerated against it.
UPSTREAM_REPO = "https://github.com/awslabs/sra-verify"


def render_str(node: Optional[ast.AST]) -> Optional[str]:
    """Render a string-valued AST node to text, keeping f-string placeholders literal.

    Handles plain string constants, f-strings, implicit concatenation and ``+``
    concatenation of the above -- the forms upstream actually uses for remediation text.
    An f-string's interpolations are rendered back as ``{expression}`` rather than
    evaluated, since their values only exist during a real check run.

    Renders nothing rather than something approximate. A form this cannot represent exactly
    returns None, which the caller turns into a named extraction failure, text that is
    quietly a little different from upstream is worse than a build that stops, because it
    reaches a customer as remediation advice.

    Args:
        node: The AST node for the argument, or None if the argument was absent.

    Returns:
        The rendered text, or None if the node is absent or is a form we cannot render
        exactly: a call or name lookup (needs executing), or an interpolation carrying a
        conversion or format spec (cannot survive as a literal placeholder).
    """
    if node is None:
        return None
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, str) else None
    if isinstance(node, ast.JoinedStr):
        parts: List[str] = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                parts.append(value.value)
            elif isinstance(value, ast.FormattedValue):
                if value.conversion != -1 or value.format_spec is not None:
                    return None
                parts.append("{" + ast.unparse(value.value) + "}")
            else:
                return None
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = render_str(node.left)
        right = render_str(node.right)
        return None if left is None or right is None else left + right
    return None


def _assignments(nodes: Iterable[ast.AST]) -> Dict[str, List[ast.AST]]:
    """Map every simply-assigned name among ``nodes`` to the values assigned to it.

    Args:
        nodes: The nodes to search, e.g. ``ast.walk`` of one function.

    Returns:
        Name to the list of assigned value nodes, in the order given.
    """
    assigned: Dict[str, List[ast.AST]] = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
    return assigned


def _failed_calls(tree: ast.AST) -> List[Tuple[ast.Call, Dict[str, List[ast.AST]]]]:
    """Pair each ``failed()`` call with the assignments a ``remediation=<Name>`` can mean there.

    A name is resolved in the innermost function containing the call, so an assignment to the same
    name in another function cannot become a variant. A name that function never assigns falls back
    to the module's top-level assignments, which is how a module-level constant would be passed.

    Args:
        tree: The parsed module.

    Returns:
        ``(call, assignments)`` pairs, in walk order.
    """
    module_level = _assignments(tree.body if isinstance(tree, ast.Module) else ())
    # ast.walk is breadth-first, so an inner function is visited after the one containing it and
    # its entry overwrites the outer one: each call ends up mapped to its innermost function.
    enclosing: Dict[int, Dict[str, List[ast.AST]]] = {}
    for function in ast.walk(tree):
        if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            local = _assignments(ast.walk(function))
            for node in ast.walk(function):
                if isinstance(node, ast.Call):
                    enclosing[id(node)] = local
    calls = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "failed":
            local = enclosing.get(id(node), {})
            calls.append((node, {**module_level, **local}))
    return calls


def extract_module_ast(path: str, default_remediation: str) -> Dict[str, Any]:
    """Extract the AST-only facts for one check module: FAIL remediations and scope.

    Args:
        path: Path to a single sra_<service>_<nn>.py check module.
        default_remediation: ``meta.remediation.text``, which upstream's ``failed()`` uses when
            a call passes no remediation of its own.

    Returns:
        A dict with ``remediation_variants`` (deduped FAIL-branch strings in walk order),
        ``unrendered`` (count of FAIL remediations we could not render) and ``scope``.
    """
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    variants: List[str] = []
    unrendered = 0

    def add(text: Optional[str]) -> None:
        nonlocal unrendered
        if text is None:
            unrendered += 1
        elif text not in variants:
            variants.append(text)

    for node, assigned in _failed_calls(tree):
        kwargs = {kw.arg: kw.value for kw in node.keywords}
        remediation = kwargs.get("remediation")
        if remediation is None:
            add(default_remediation or None)
        elif isinstance(remediation, ast.Name):
            values = assigned.get(remediation.id)
            if not values:
                add(None)
            for value in values or ():
                add(render_str(value))
        else:
            add(render_str(remediation))

    # Scope: a check that iterates the caller's region list emits one finding per region
    # and is therefore regional. A check that never touches the region list reports once
    # for the whole account, upstream marks those findings with region="global".
    execute = next(
        (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "execute"),
        None,
    )
    body = ast.unparse(execute) if execute is not None else ""
    regional = "self.regions" in body or "_get_regions" in body

    return {
        "remediation_variants": variants,
        "unrendered": unrendered,
        "scope": SCOPE_REGIONAL if regional else SCOPE_GLOBAL,
    }


def stable_variants(
    check_id: str, previous: List[str], extracted: List[str]
) -> Tuple[List[str], List[str]]:
    """Order a check's variants so every index the previous registry used keeps its meaning.

    Args:
        check_id: The check, for the report.
        previous: The variants the previous checks.json carried, in index order.
        extracted: The variants upstream emits now, in upstream order.

    Returns:
        The ordered variants, and one report line per slot that was reworded, retained or added.
    """
    fresh = [text for text in extracted if text not in previous]
    ordered: List[str] = []
    report: List[str] = []
    for index, text in enumerate(previous):
        if text in extracted:
            ordered.append(text)
            continue
        scored = [
            (difflib.SequenceMatcher(None, text, candidate).ratio(), candidate)
            for candidate in fresh
        ]
        best_score, best = max(scored, key=lambda pair: pair[0], default=(0.0, ""))
        if best_score >= SAME_SLOT_SIMILARITY:
            fresh.remove(best)
            ordered.append(best)
            report.append(f"{check_id}[{index}] reworded: {text[:70]!r} -> {best[:70]!r}")
        else:
            ordered.append(text)
            report.append(f"{check_id}[{index}] RETAINED, upstream dropped it: {text[:80]!r}")
    for text in fresh:
        report.append(f"{check_id}[{len(ordered)}] added: {text[:80]!r}")
        ordered.append(text)
    return ordered, report


def load_checks() -> Mapping[str, Any]:
    """Import the ported service packages and return upstream's check registry.

    Returns:
        ``sraverify.core.registry.all_checks()``: check id to check class, for every check the
        imported packages registered.
    """
    for service in SERVICES:
        importlib.import_module(f"sraverify.services.{service}")
    registry = importlib.import_module("sraverify.core.registry")
    return registry.all_checks()


def _service_package(cls: Any) -> Optional[str]:
    """The service package a registered check class is filed under.

    Args:
        cls: A class from ``all_checks()``.

    Returns:
        ``<service>`` for a class in ``sraverify.services.<service>.checks``, otherwise None.
    """
    parts = cls.__module__.split(".")
    if len(parts) == 5 and parts[:2] == ["sraverify", "services"] and parts[3] == "checks":
        return parts[2]
    return None


def _enum_value(value: Any) -> Any:
    """Read an enum member's value, passing anything else through.

    Args:
        value: A metadata field.

    Returns:
        ``value.value`` for an enum member, otherwise ``value``.
    """
    return getattr(value, "value", value)


def build_rows(
    sraverify_root: str, previous: Optional[Mapping[str, List[str]]] = None
) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Build one registry row per check across every service in SERVICES.

    Args:
        sraverify_root: Path to the directory containing the importable ``sraverify``
            package (the one holding setup.py).
        previous: Each check's variants in the previous checks.json, to keep their indices
            stable; None to emit upstream's own order.

    Returns:
        The list of check rows, ordered by service then check id, and the variant report.

    Raises:
        ValueError: If an upstream check is missing a field the registry requires, has a
            severity or account_type outside the documented enums, or has a FAIL-branch
            remediation this script cannot render. Failing loudly is deliberate: a silent
            default here becomes an empty required field in an exported finding, which is
            the exact defect this registry exists to prevent.
    """
    services_dir = os.path.join(sraverify_root, "sraverify", "services")
    checks = load_checks()
    rows: List[Dict[str, Any]] = []
    report: List[str] = []

    for service in SERVICES:
        modules = {
            # sra_config_01.py -> SRA-CONFIG-01, matching the id the class declares.
            os.path.basename(p)[: -len(".py")].upper().replace("_", "-"): p
            for p in glob.glob(os.path.join(services_dir, service, "checks", "sra_*.py"))
        }

        # Both directions: all_checks() holds every upstream service, so the loop starts from
        # this service's modules and would skip a registered check whose module it didn't find.
        registered = {cid for cid, cls in checks.items() if _service_package(cls) == service}
        if registered != set(modules):
            raise ValueError(
                f"{service}: registered with no sra_<id>.py module: "
                f"{sorted(registered - set(modules))}; module with no registered check: "
                f"{sorted(set(modules) - registered)}"
            )
        for check_id in sorted(modules):
            meta = checks[check_id].meta
            row: Dict[str, Any] = {}
            for field in META_FIELDS:
                value = _enum_value(getattr(meta, field, None))
                if not value:
                    raise ValueError(f"{check_id}: upstream check has no {field}")
                row[field] = value

            if row["check_id"] != check_id:
                raise ValueError(
                    f"{check_id}: module name disagrees with meta check_id {row['check_id']!r}"
                )
            if row["severity"] not in VALID_SEVERITIES:
                raise ValueError(f"{check_id}: severity {row['severity']!r} is not HIGH/MEDIUM/LOW")
            if row["account_type"] not in VALID_ACCOUNT_TYPES:
                raise ValueError(f"{check_id}: unknown account_type {row['account_type']!r}")

            default = getattr(getattr(meta, "remediation", None), "text", "") or ""
            facts = extract_module_ast(modules[check_id], default)
            if facts["unrendered"]:
                raise ValueError(
                    f"{check_id}: {facts['unrendered']} FAIL remediation(s) could not be "
                    "rendered; extend render_str() rather than dropping them"
                )
            if not facts["remediation_variants"]:
                raise ValueError(f"{check_id}: no FAIL-branch remediation found")
            variants = facts["remediation_variants"]
            if previous is not None and check_id in previous:
                variants, lines = stable_variants(check_id, previous[check_id], variants)
                report.extend(lines)
            elif previous is not None:
                report.append(f"{check_id}: new check, {len(variants)} variant(s)")

            rows.append(
                {
                    "check_id": row["check_id"],
                    "title": row["title"],
                    "service": row["service"],
                    "account_type": row["account_type"],
                    "severity": row["severity"],
                    "scope": facts["scope"],
                    "resource_type": row["resource_type"],
                    "description": row["description"],
                    "check_logic": row["check_logic"],
                    "remediation_variants": variants,
                    "origin": ORIGIN_SRAVERIFY,
                }
            )

    return rows, report


def upstream_commit(sraverify_root: str) -> str:
    """Return the git commit of the sraverify checkout, or "unknown" if not a repo.

    Args:
        sraverify_root: Path inside the upstream checkout.

    Returns:
        The full commit sha, or "unknown".
    """
    try:
        out = subprocess.run(
            ["git", "-C", sraverify_root, "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (subprocess.CalledProcessError, OSError):
        return "unknown"


def main() -> int:
    """Parse arguments, build the registry and write checks.json.

    Returns:
        A process exit status: 0 on success, 1 if extraction failed.
    """
    default_out = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "src",
        "sra_agent_core",
        "checks",
        "checks.json",
    )
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sraverify-root",
        required=True,
        help="Directory holding the importable sraverify package (contains setup.py)",
    )
    parser.add_argument("--out", default=default_out, help="Output path for checks.json")
    parser.add_argument(
        "--no-previous",
        action="store_true",
        help="Emit upstream's variant order instead of keeping the previous file's indices",
    )
    args = parser.parse_args()

    previous: Optional[Dict[str, List[str]]] = None
    if not args.no_previous and os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as handle:
            previous = {
                row["check_id"]: list(row["remediation_variants"])
                for row in json.load(handle)["checks"]
            }

    root = os.path.abspath(args.sraverify_root)
    sys.path.insert(0, root)

    try:
        rows, report = build_rows(root, previous)
    except ValueError as exc:
        print(f"extraction failed: {exc}", file=sys.stderr)
        return 1

    document = {
        "schema_version": SCHEMA_VERSION,
        "source": {
            "repo": UPSTREAM_REPO,
            "commit": upstream_commit(root),
            "extracted": datetime.date.today().isoformat(),
            "services": list(SERVICES),
        },
        "checks": rows,
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    for line in report:
        print(line)
    print(f"wrote {args.out}: {len(rows)} checks across {len(SERVICES)} services")
    return 0


if __name__ == "__main__":
    sys.exit(main())
