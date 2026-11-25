# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pins every count in README.md that comes from the registry or the assessment engine.

``readme = "README.md"`` in pyproject makes this file the distribution's long description, so a
number in it is packaging metadata a customer reads without ever opening the repository. Nothing
checked those numbers before this file. The counts here are built from the registry and the
assessment engine and searched for in the README, so a regeneration, a new predicate or a new check
fails the build until the prose is updated.

The one figure that cannot come from the code is upstream's own size (how many checks and services
awslabs/sra-verify implements). The README may state it only beside the upstream commit and
extraction date the registry records, so the claim is dated and goes stale visibly when the
registry is regenerated.
"""

import importlib
import inspect
import pkgutil
import re
from pathlib import Path
from typing import Dict, List, Tuple

import pytest
from conftest import discover_tools

import sra_agent_core.agents as agents
from sra_agent_core.assess import SERVICE_MODULES, _plan, _regions, _runner
from sra_agent_core.assess._sources import account_local_checks
from sra_agent_core.checks import REGISTRY_SOURCE, all_checks, checks_for_service
from sra_agent_core.checks.coverage import coverage_report
from sra_agent_core.helpers import client
from sra_agent_core.tools._context_io import (
    _ACTIVITY_LOG_FILE,
    CUSTOM_CONTENT_PREFIX,
    CUSTOM_CONTEXT_DIR,
)
from sra_agent_core.tools.plan import _guidance

README = Path(__file__).parents[1] / "README.md"

# The registry spells the service "SecurityHub"; prose spells it the way AWS does.
_PROSE_NAME = {"SecurityHub": "Security Hub"}


def _prose() -> str:
    """The README with every run of whitespace collapsed to one space, for sentences and inline
    fragments, so a claim wrapped across lines is matched as one. Tables go through _table_rows."""
    return re.sub(r"\s+", " ", README.read_text(encoding="utf-8"))


_HEADING = re.compile(r"^#{1,6} ")


def _table_rows(section_heading: str, header_row: str) -> List[str]:
    """The body rows of the table headed ``header_row`` in the section ``section_heading``.

    The table is read from its header to the first line that is not a table row, so what follows
    it in the README does not decide where it ends. A missing section, header or body fails here,
    naming which, rather than surfacing as a README row that seems to be missing.
    """
    lines = README.read_text(encoding="utf-8").splitlines()
    assert section_heading in lines, f"README has no {section_heading!r} section"
    start = lines.index(section_heading) + 1
    end = next((i for i in range(start, len(lines)) if _HEADING.match(lines[i])), len(lines))
    section = lines[start:end]
    assert header_row in section, f"no {header_row!r} table under {section_heading!r}"
    header = section.index(header_row)
    assert section[header + 1].startswith("|-"), f"{header_row!r} is not followed by a separator"
    rows = []
    for line in section[header + 2 :]:
        if not line.startswith("|"):
            break
        rows.append(line)
    assert rows, f"the {header_row!r} table under {section_heading!r} has no rows"
    return rows


def _first_cells(rows: List[str], cell: str) -> List[str]:
    """The first cell of each row, which must match ``cell``; a row that does not fails, named."""
    found = []
    for row in rows:
        match = re.match(rf"\| `({cell})` \|", row)
        assert match, f"unexpected table row: {row}"
        found.append(match.group(1))
    return found


def _services_in_registry_order():
    seen = []
    for check in all_checks():
        if check.service not in seen:
            seen.append(check.service)
    return seen


class TestTheRegistryCounts:
    def test_the_total_check_count(self):
        word = _NUMBER_WORDS[len(_services_in_registry_order())]
        assert f"{len(all_checks())} checks across {word} services:" in _prose()

    def test_the_per_service_counts_in_registry_order(self):
        expected = ", ".join(
            f"{_PROSE_NAME.get(svc, svc)} {len(checks_for_service(svc))}"
            for svc in _services_in_registry_order()
        )
        assert expected in _prose()

    def test_the_multi_variant_count(self):
        # Stated twice, in the Remediation section and again in the Design notes.
        checks = all_checks()
        multi = sum(1 for check in checks if len(check.remediation_variants) > 1)
        assert f"{multi} of the {len(checks)} checks have more than one" in _prose()
        assert f"{multi} of {len(checks)} rows have more than one" in _prose()

    def test_the_audit_account_row_count(self):
        checks = all_checks()
        audit = sum(1 for check in checks if check.account_type == "audit")
        assert f"{audit} of the {len(checks)} rows are audit-account rows" in _prose()

    def test_the_whole_registry_totals(self):
        # Two places that say "the whole registry" as a number rather than by name.
        checks = all_checks()
        total = len(checks)
        regional = sum(1 for check in checks if check.is_regional)
        assert f"{total} in the home Region's run" in _prose()
        assert f"the {regional} regional checks in a run for any other" in _prose()
        assert f"The {total - regional} organization-wide checks" in _prose()
        assert f"at most {total} per plan" in _prose()

    def test_the_coverage_report_example(self):
        report = coverage_report()
        assert f'"total": {report["total"]}, "covered": {report["covered"]}' in _prose()
        if not report["uncovered"]:
            assert "Nothing is uncovered." in _prose()


class TestTheAssessmentCounts:
    def test_the_predicate_total(self):
        predicates = sum(len(module.predicates) for module in SERVICE_MODULES)
        claim = f"{predicates} predicates over the registry's {len(all_checks())} checks"
        assert claim in _prose()

    def test_the_ported_services_table(self):
        rows = _table_rows("### Ported services", "| Service | Checks | Predicates |")
        expected = {
            f"| {module.service} | {len(checks_for_service(module.service))} "
            f"| {len(module.predicates)} |"
            for module in SERVICE_MODULES
        }
        assert {row.strip() for row in rows} == expected

    def test_the_ported_service_count_in_words(self):
        word = _NUMBER_WORDS[len(SERVICE_MODULES)]
        assert f"All {word} services the package has tools for are ported" in _prose()

    def test_the_coverage_row_names_every_registry_service(self):
        names = [_PROSE_NAME.get(svc, svc) for svc in _services_in_registry_order()]
        listed = ", ".join(names[:-1]) + " and " + names[-1]
        assert f"the checks this package carries for {listed}." in _prose()

    def test_every_service_in_the_registry_has_a_module_and_no_other(self):
        # The table above is compared with SERVICE_MODULES; this closes the other side, so a
        # registry service with no module cannot be missing from both and still agree.
        ported = {module.service for module in SERVICE_MODULES}
        assert ported == set(_services_in_registry_order())


# The prose spells out the service count and the account-local count.
_NUMBER_WORDS = {
    1: "one",
    2: "two",
    3: "three",
    4: "four",
    5: "five",
    6: "six",
    7: "seven",
    8: "eight",
    9: "nine",
    10: "ten",
    11: "eleven",
    12: "twelve",
}


def _account_local_table_checks():
    """The check ids in the "Why it stays account-local" table, with ``-01/02/03`` expanded."""
    rows = _table_rows(
        "### Reading the organization instead of every account",
        "| Check | Why it stays account-local |",
    )
    found = set()
    for cell in _first_cells(rows, r"SRA-[A-Z]+-[\d/]+"):
        prefix, numbers = cell.rsplit("-", 1)
        found.update(f"{prefix}-{number}" for number in numbers.split("/"))
    return found


class TestTheAccountLocalClaims:
    def test_the_table_is_exactly_the_account_local_checks(self):
        assert _account_local_table_checks() == set(account_local_checks())

    def test_the_org_level_count(self):
        total = len(all_checks())
        org_level = total - len(account_local_checks())
        readme = _prose()
        assert f"{org_level} of the {total} rows now cost the same" in readme
        assert f"still graded for the other {org_level}," in readme

    def test_the_account_local_count_in_words(self):
        word = _NUMBER_WORDS[len(account_local_checks())]
        readme = _prose()
        assert f"{word.capitalize()} rows still need a principal inside the account" in readme
        assert f"costs {word} checks per account" in readme
        assert f"those {word} checks" in readme


def _family_names(
    numbers_by_family: Dict[str, List[str]], family_size: Dict[str, int]
) -> List[str]:
    """Name each family as the README does: ``SRA-X-*`` when all of it is here, else its numbers."""
    return sorted(
        (
            f"`{family}-*`"
            if len(numbers) == family_size[family]
            else f"`{family}-{'/'.join(sorted(numbers))}`"
        )
        for family, numbers in numbers_by_family.items()
    )


def _management_pass_families() -> Tuple[List[str], List[str]]:
    """The check families each of the management account's two passes from audit grades.

    Split as ``_plan`` splits them, by ``EVIDENCE_GATED_SERVICES`` and ``EVIDENCE_GATED_CHECKS``:
    the first pass reads Organizations with the agent's own credentials, the second everything
    else through the management account's role.
    """
    family_size: Dict[str, int] = {}
    gated: Dict[str, List[str]] = {}
    routed: Dict[str, List[str]] = {}
    for check in all_checks():
        family, number = check.check_id.rsplit("-", 1)
        family_size[family] = family_size.get(family, 0) + 1
        if check.account_type != "management":
            continue
        in_gated_pass = (
            check.service in _plan.EVIDENCE_GATED_SERVICES
            or check.check_id in _plan.EVIDENCE_GATED_CHECKS
        )
        (gated if in_gated_pass else routed).setdefault(family, []).append(number)
    return _family_names(gated, family_size), _family_names(routed, family_size)


def _between(start: str, end: str) -> str:
    """The README prose from ``start`` up to the next ``end``."""
    prose = _prose()
    begin = prose.index(start)
    return prose[begin : prose.index(end, begin)]


class TestTheAuditAccountPasses:
    def test_each_pass_names_exactly_the_check_families_it_grades(self):
        gated, routed = _management_pass_families()
        organizations = _between(
            "**The Organizations reads**", "**Everything else about the management account**"
        )
        everything_else = _between(
            "**Everything else about the management account**", "A customer who leaves"
        )

        for families, bullet in ((gated, organizations), (routed, everything_else)):
            assert sorted(set(re.findall(r"`SRA-[A-Z]+-[\d/*]+`", bullet))) == families


# Every module constant the README quotes as `NAME` (value), with its value.
_QUOTED_CONSTANTS = {
    "MAX_ACCOUNT_WORKERS": _runner.MAX_ACCOUNT_WORKERS,
    "MAX_REGION_WORKERS": _regions.MAX_REGION_WORKERS,
    "MAX_CACHED_CLIENTS": client.MAX_CACHED_CLIENTS,
    "_MAX_RETRIEVAL_WORKERS": _guidance._MAX_RETRIEVAL_WORKERS,
}

_QUOTED_CONSTANT = re.compile(r"`([A-Z_]{4,})` \(([\d,]+)\)")


class TestTheQuotedConstants:
    def test_every_quoted_constant_is_known(self):
        quoted = {name for name, _ in _QUOTED_CONSTANT.findall(_prose())}
        assert quoted == set(_QUOTED_CONSTANTS)

    def test_every_quoted_constant_has_its_value(self):
        for name, value in _QUOTED_CONSTANT.findall(_prose()):
            assert int(value.replace(",", "")) == _QUOTED_CONSTANTS[name], name

    def test_the_account_cap(self):
        # Quoted by value rather than as `NAME` (value), so the pattern above does not see it.
        assert f"that cap is now {_plan.MAX_ACCOUNTS_PER_RUN}:" in _prose()


class TestTheUpstreamClaimIsDated:
    @staticmethod
    def _upstream_figures():
        """Upstream's check and service counts, read from the one sentence that dates them.

        Upstream's size is not in the code, so the README states it as of the commit and date the
        registry was extracted from, in the same sentence as the registry's share of it.
        """
        total = len(all_checks())
        services = len(_services_in_registry_order())
        sentence = re.search(
            rf"At the commit it was extracted from \(`{REGISTRY_SOURCE['commit'][:7]}`,"
            rf" extracted {REGISTRY_SOURCE['extracted']}\), upstream implemented (\d+) checks"
            rf" across (\d+) services, so this registry carries {total} of \1 checks,"
            rf" {services} of \2 services\.",
            _prose(),
        )
        assert sentence, "the dated upstream sentence is missing or no longer matches the registry"
        return int(sentence.group(1)), int(sentence.group(2))

    def test_the_upstream_figures_are_dated_beside_the_registrys_share(self):
        self._upstream_figures()

    def test_every_restatement_of_the_coverage_ratio_matches_the_dated_figures(self):
        upstream_checks, upstream_services = self._upstream_figures()
        total = len(all_checks())
        services = len(_services_in_registry_order())
        readme = _prose()
        checks_ratios = re.findall(r"\b(\d+) of (\d+) checks\b", readme)
        services_ratios = re.findall(r"\b(\d+) of (\d+) services\b", readme)
        others = re.findall(r"\bother (\d+) services\b", readme)
        # The dated sentence and the Limitations row, at least.
        assert len(checks_ratios) >= 2 and len(services_ratios) >= 2 and others
        assert set(checks_ratios) == {(str(total), str(upstream_checks))}, checks_ratios
        assert set(services_ratios) == {(str(services), str(upstream_services))}, services_ratios
        assert set(others) == {str(upstream_services - services)}, others

    def test_the_limitations_row_dates_its_ratio(self):
        assert f"services, as of upstream commit `{REGISTRY_SOURCE['commit'][:7]}`." in _prose()


def _modules_under(package):
    for module_info in pkgutil.walk_packages(package.__path__, package.__name__ + "."):
        yield importlib.import_module(module_info.name)


def _tools_taking_working_directory():
    """Every @tool under sra_agent_core.tools and every public function under sra_agent_core.agents
    whose signature has a ``working_directory`` parameter."""
    found = {
        name
        for name, tool in discover_tools().items()
        if "working_directory" in inspect.signature(tool).parameters
    }
    for module in _modules_under(agents):
        for name, candidate in inspect.getmembers(module, inspect.isfunction):
            # Defined here rather than imported, so a helper re-exported from tools is not
            # counted twice under its plain name.
            if name.startswith("_") or candidate.__module__ != module.__name__:
                continue
            if "working_directory" in inspect.signature(candidate).parameters:
                found.add(name)
    return found


# MCP names for the three tools sra-agent-mcp's ``_TOOLS`` renames.
_MCP_NAME = {
    "load_sra_context": "sra_load_context",
    "save_sra_context": "sra_save_context",
    "reset_sra_state": "sra_reset_state",
}


def _mcp_name(tool_name: str) -> str:
    return _MCP_NAME.get(tool_name, f"sra_{tool_name}")


def _local_session_table_rows():
    rows = _table_rows("### Local session tools", "| Tool | Description |")
    return set(_first_cells(rows, r"sra_\w+"))


class TestTheLocalSessionToolsTable:
    def test_discovery_finds_the_tools_the_table_is_about(self):
        # Guards the comparison below against passing over two empty sets.
        assert len(_tools_taking_working_directory()) >= 10

    def test_the_table_lists_every_tool_that_takes_a_working_directory_and_no_other(self):
        # A tool missing from the table is a write the customer was not told about.
        expected = {_mcp_name(name) for name in _tools_taking_working_directory()}
        assert _local_session_table_rows() == expected

    def test_list_sra_checks_takes_no_directory(self):
        assert "list_sra_checks" not in _tools_taking_working_directory()
        assert (
            "`sra_list_sra_checks` sits beside these in a session but takes no directory: it lists"
            " the check registry, which is package data, and calls no AWS API. Its only write is"
            " that activity-log line."
        ) in _prose()

    def test_the_note_names_the_file_tools_outside_the_table_write(self):
        assert (
            "the tools outside this table still write to `.sra/`: each of their calls is appended"
            f" to `.sra/{_ACTIVITY_LOG_FILE}` in the server's directory"
        ) in _prose()


class TestTheCustomContextRetentionParagraph:
    @pytest.mark.parametrize(
        "fact",
        [
            "any later session that uses this Knowledge Base can retrieve the document, including"
            " other people's sessions and from any working directory.",
            "The retrieved passages go to the model of the client that retrieved them.",
            f"Deleting the file from `.sra/{CUSTOM_CONTEXT_DIR}/` does not remove the document from"
            " the Knowledge Base, and no tool removes it.",
            "start an ingestion job on the data source (`aws bedrock-agent start-ingestion-job`)",
            f"The object's key is `{CUSTOM_CONTENT_PREFIX}` followed by the file's path under"
            f" `.sra/{CUSTOM_CONTEXT_DIR}/`, and the upload's response reports it as"
            " `uploaded[].key`.",
            "It may still be retrieved until that job is `COMPLETE`.",
            f"Delete the file from `.sra/{CUSTOM_CONTEXT_DIR}/` too, or a later upload that"
            " includes it puts it back.",
            "it starts one only when it uploads at least one document, and even then, an upload"
            " identical to an earlier one may replay that earlier job instead of starting a new"
            " one",
            "with your own credentials rather than the operator role's, delete its object",
            "The bucket is versioned, so the deleted object's versions stay in it, no longer"
            " indexed, until you remove them: list them with `aws s3api list-object-versions`,"
            " then remove each version and delete marker with"
            " `aws s3api delete-object --version-id`.",
            "The bucket's access logs record the object's key with each request for it and keep"
            " each log for ten years, so the key stays in them after the document is removed.",
        ],
    )
    def test_the_paragraph_states(self, fact):
        assert fact in _prose()


class TestTheGuardrailKeyParameterIsNamedAlike:
    """The README row and the error text point at the same operator stack parameter."""

    def test_the_readme_names_the_parameter_the_error_names(self):
        from sra_agent_core.tools.retrieve_knowledge import _GUARDRAIL_KEY_HINT

        in_hint = set(re.findall(r"\bpGuardrail\w+", _GUARDRAIL_KEY_HINT))
        assert "pGuardrailKeyId" in in_hint
        row = next(
            line
            for line in README.read_text().splitlines()
            if line.startswith("| `SRA_KB_GUARDRAIL_ID`")
        )
        in_row = set(re.findall(r"\bpGuardrail\w+", row))
        assert in_row == {"pGuardrailKeyId"}
        assert in_hint >= in_row

    def test_no_published_text_names_a_guardrail_arn_parameter_or_output(self):
        text = README.read_text()
        for stale in ("pGuardrailKeyArn", "pGuardrailArn", "SraGuardrailKeyArn"):
            assert stale not in text, stale
