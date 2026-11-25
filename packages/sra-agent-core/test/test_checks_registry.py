# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.checks (the SRA check registry) and its coverage map.

The registry's whole purpose is to guarantee a finding never carries an empty check_id,
title, severity or remediation, so most of these tests are invariants over the shipped
checks.json rather than mocked unit tests: if a regenerated registry breaks an invariant,
the build should fail here rather than a customer receiving a hollow finding.
"""

import ast
import dataclasses
import importlib.util
import json
from pathlib import Path

import pytest
from conftest import discover_tools

import sra_agent_core.tools as tools
from sra_agent_core.checks import (
    EVIDENCE_SOURCE_ACCOUNT_LOCAL,
    EVIDENCE_SOURCE_AGGREGATOR,
    EVIDENCE_SOURCE_ORG_ADMIN,
    ORIGIN_DOCS,
    ORIGIN_SRAVERIFY,
    REGISTRY_SOURCE,
    SCOPE_GLOBAL,
    SCOPE_REGIONAL,
    SUPPORTED_SCHEMA_VERSION,
    VALID_ACCOUNT_TYPES,
    VALID_SEVERITIES,
    CheckDefinition,
    all_checks,
    checks_for_service,
    coverage,
    get_check,
    known_check_ids,
)
from sra_agent_core.checks._evidence_sources import EVIDENCE_SOURCES, assert_declarations

# The loader internals are imported from ._registry, not the package shim: monkeypatching
# _CHECKS_DIR has to hit the name _load_registry actually reads, and patching a re-exported
# copy on the shim would leave the loader reading the real directory and pass vacuously.
from sra_agent_core.checks._registry import (
    _CHECK_LOGIC_OVERRIDES,
    _CHECKS_DIR,
    _REMEDIATION_ADDITIONS,
    _REMEDIATION_OVERRIDES,
    _SCOPE_OVERRIDES,
    VARIANT_ACCOUNT_ABSENT,
    _load_registry,
    added_variant,
)
from sra_agent_core.checks.coverage import (
    EVIDENCE_ONLY_TOOLS,
    checks_for_tool,
    coverage_report,
    tools_for_check,
    unnamed_tools,
)

# Counts of the registry as ported from awslabs/sra-verify commit 121271f. Asserted so that
# regenerating against a newer upstream is a deliberate, visible change rather than a silent
# drift in what the product claims to assess.
EXPECTED_SERVICE_COUNTS = {
    "Config": 10,
    "CloudTrail": 14,
    "GuardDuty": 26,
    "SecurityHub": 14,
    "Organizations": 12,
}
EXPECTED_TOTAL = 76

# The checks no tool can supply evidence for, asserted as an exact set rather than a count.
# EXPECTED_TOTAL makes a new check visible, but says nothing about whether it got a mapping, and
# nothing at all about an existing check losing one, the registry is unchanged in that case.
# Naming the two means both directions have to be edited here deliberately: a check leaving the
# set is coverage to celebrate, a check joining it is a gap to justify in the review.
#
# Empty, and that is the whole registry covered. SRA-CONFIG-09 was the first of the three to go,
# when check_config_aggregator_sources_status landed; SRA-ORGANIZATIONS-06 and -07 were the last
# two, waiting on a tool for organizations:ListPolicies, which list_organization_policies is.
EXPECTED_UNCOVERED: set = set()

# Services with no regional endpoint, whose checks must therefore all be global-scoped.
GLOBAL_ONLY_SERVICES = frozenset({"Organizations"})

# Every shipped row, as parametrize cases named by check id. Built once at collection so the
# per-check invariants below report as "test_severity_is_in_the_enum[SRA-CONFIG-09]".
EVERY_CHECK = [pytest.param(c, id=c.check_id) for c in all_checks()]

# A minimal valid row, copied rather than shared by the tests that build synthetic registries.
_TEST_ROW = {
    "check_id": "SRA-TEST-01",
    "title": "t",
    "service": "Test",
    "account_type": "audit",
    "scope": SCOPE_REGIONAL,
    "origin": ORIGIN_DOCS,
}


def write_registry(
    tmp_path,
    monkeypatch,
    rows,
    scope_overrides=None,
    evidence_sources=None,
    logic_overrides=None,
    remediation_overrides=None,
    remediation_additions=None,
):
    """Point the loader at a synthetic checks.json and control the overlays it applies.

    The overlays have to be given explicitly, because each is complete-by-construction over the
    shipped registry: leaving the real _SCOPE_OVERRIDES or EVIDENCE_SOURCES in place against
    synthetic rows fails on the shipped ids being absent, which is a different error than whatever
    the test meant to provoke.

    Patched on ._registry rather than the package shim: the loader reads these names in its own
    module, so patching a re-exported copy would leave it reading the real ones and pass vacuously.

    Args:
        tmp_path: The pytest tmp_path fixture.
        monkeypatch: The pytest monkeypatch fixture.
        rows: The ``checks`` list to write.
        scope_overrides: What to use as _SCOPE_OVERRIDES, defaulting to none.
        evidence_sources: What to use as EVIDENCE_SOURCES, defaulting to account_local for every
            row written, which is the declaration that asserts nothing about a synthetic id.
        logic_overrides: What to use as _CHECK_LOGIC_OVERRIDES, defaulting to none.
        remediation_overrides: What to use as _REMEDIATION_OVERRIDES, defaulting to none.
        remediation_additions: What to use as _REMEDIATION_ADDITIONS, defaulting to none.
    """
    registry = tmp_path / "checks.json"
    registry.write_text(json.dumps({"schema_version": SUPPORTED_SCHEMA_VERSION, "checks": rows}))
    if evidence_sources is None:
        evidence_sources = {
            row["check_id"]: (EVIDENCE_SOURCE_ACCOUNT_LOCAL,)
            for row in rows
            if isinstance(row, dict) and "check_id" in row
        }
    monkeypatch.setattr("sra_agent_core.checks._registry._CHECKS_DIR", tmp_path)
    monkeypatch.setattr("sra_agent_core.checks._registry._SCOPE_OVERRIDES", scope_overrides or {})
    monkeypatch.setattr(
        "sra_agent_core.checks._registry._CHECK_LOGIC_OVERRIDES", logic_overrides or {}
    )
    monkeypatch.setattr(
        "sra_agent_core.checks._registry._REMEDIATION_OVERRIDES", remediation_overrides or {}
    )
    monkeypatch.setattr(
        "sra_agent_core.checks._registry._REMEDIATION_ADDITIONS", remediation_additions or {}
    )
    monkeypatch.setattr("sra_agent_core.checks._registry.EVIDENCE_SOURCES", evidence_sources)


class TestRegistryFile:
    """Tests for the checks.json data file itself."""

    def test_registry_file_exists(self):
        """checks.json ships alongside the loader module."""
        assert (_CHECKS_DIR / "checks.json").exists()

    def test_registry_declares_supported_schema_version(self):
        """The shipped file's schema_version is the one the loader supports."""
        raw = json.loads((_CHECKS_DIR / "checks.json").read_text(encoding="utf-8"))
        assert raw["schema_version"] == SUPPORTED_SCHEMA_VERSION

    def test_source_records_upstream_provenance(self):
        """REGISTRY_SOURCE pins the upstream repo and commit it was extracted from."""
        assert REGISTRY_SOURCE["repo"] == "https://github.com/awslabs/sra-verify"
        assert REGISTRY_SOURCE["commit"] != "unknown"
        assert REGISTRY_SOURCE["extracted"]

    def test_source_records_the_services_in_scope(self):
        """The provenance names exactly the services the rows come from.

        Derived from EXPECTED_SERVICE_COUNTS rather than a second hardcoded list, so widening
        scope is a one-line edit. The provenance uses upstream's lowercase package names
        against the rows' display names ("config" vs "Config").
        """
        expected = {svc.lower() for svc in EXPECTED_SERVICE_COUNTS}
        assert set(REGISTRY_SOURCE["services"]) == expected
        assert {c.service.lower() for c in all_checks()} == expected

    def test_total_check_count(self):
        """The registry holds the expected number of checks."""
        assert len(all_checks()) == EXPECTED_TOTAL

    def test_every_check_is_extracted_from_upstream_code(self):
        """Every row came from upstream code, so none is missing severity or remediation.

        The registry is extracted from awslabs/sra-verify, which implements all five in-scope
        services. A docs-origin row appearing here means a service regressed to
        title-only metadata and can no longer back a finding.
        """
        assert all(c.origin == ORIGIN_SRAVERIFY for c in all_checks())
        assert all(c.is_complete for c in all_checks())

    def test_per_service_counts(self):
        """Each service contributes the expected number of checks."""
        actual = {svc: len(checks_for_service(svc)) for svc in EXPECTED_SERVICE_COUNTS}
        assert actual == EXPECTED_SERVICE_COUNTS

    def test_check_ids_are_unique(self):
        """No check id appears twice."""
        ids = [c.check_id for c in all_checks()]
        assert len(ids) == len(set(ids))


@pytest.mark.parametrize("check", EVERY_CHECK)
class TestRegistryInvariants:
    """Invariants every registry row must satisfy, asserted once per check.

    Parametrized rather than looped so a bad row fails as its own named test
    ("...[SRA-CONFIG-09]") instead of aborting the loop at the first offender: a regenerated
    registry that breaks three checks should report three failures, not one.

    None of these filter on origin. Every shipped row is extracted from upstream code, so
    each field below is required of all of them; the docs-origin path is exercised against
    synthetic rows in TestCheckDefinition instead.
    """

    def test_has_an_id_and_title(self, check):
        """No check has an empty check_id or title."""
        assert check.check_id
        assert check.title

    def test_id_follows_the_sra_scheme(self, check):
        """The id looks like SRA-<SERVICE>-<NN>, matching the AWS-published scheme."""
        parts = check.check_id.split("-")
        assert parts[0] == "SRA"
        assert len(parts) == 3
        assert parts[2].isdigit() and len(parts[2]) == 2

    def test_title_does_not_repeat_the_check_id(self, check):
        """title is the bare check name.

        Upstream's create_finding() builds its Title as "<check_id> <check_name>"; the
        registry keeps the id in check_id only, so a consumer rendering both does not
        produce "SRA-CONFIG-01 SRA-CONFIG-01 ...".
        """
        assert not check.title.startswith(check.check_id)
        assert "SRA-" not in check.title

    def test_account_type_is_in_the_enum(self, check):
        """account_type is one of the four documented SRA account roles."""
        assert check.account_type in VALID_ACCOUNT_TYPES

    def test_scope_is_in_the_enum(self, check):
        """scope is regional or global."""
        assert check.scope in {SCOPE_REGIONAL, SCOPE_GLOBAL}

    def test_origin_is_known(self, check):
        """origin is either sraverify or docs."""
        assert check.origin in {ORIGIN_SRAVERIFY, ORIGIN_DOCS}

    def test_severity_is_in_the_enum(self, check):
        """Severity is HIGH/MEDIUM/LOW.

        Upstream's SecurityCheck defaults severity to "Unknown"; a row carrying that would
        violate the findings schema's severity enum, so the extraction must never let one
        through.
        """
        assert check.severity in VALID_SEVERITIES

    def test_has_description_and_logic(self, check):
        """The check carries the prose a finding's rationale is built from."""
        assert check.description
        assert check.check_logic

    def test_has_at_least_one_remediation(self, check):
        """The check has non-blank remediation text for its failure branches."""
        assert check.remediation_variants
        assert all(v.strip() for v in check.remediation_variants)

    def test_remediation_variants_are_deduped(self, check):
        """The check's remediation variants are distinct."""
        variants = check.remediation_variants
        assert len(variants) == len(set(variants))

    def test_has_an_aws_resource_type(self, check):
        """The check names the AWS resource type its findings are about."""
        assert check.resource_type
        assert check.resource_type.startswith("AWS::")

    def test_global_services_are_never_regional(self, check):
        """A check for a global service reports once per account, never per region.

        Organizations has no regional endpoint, so a row claiming regional scope would make
        its findings carry a concrete region name that means nothing.
        """
        if check.service in GLOBAL_ONLY_SERVICES:
            assert check.scope == SCOPE_GLOBAL
            assert not check.is_regional


class TestCheckDefinition:
    """Tests for the CheckDefinition dataclass."""

    def test_is_frozen(self):
        """A looked-up definition cannot be mutated by a caller.

        Asserts FrozenInstanceError specifically: a bare Exception would also pass if the
        assignment failed for some unrelated reason, which is not what this guards.
        """
        check = get_check("SRA-CONFIG-01")
        with pytest.raises(dataclasses.FrozenInstanceError):
            check.severity = "LOW"  # type: ignore[misc]

    def test_is_complete_true_for_ported_check(self):
        """A fully populated ported check is complete."""
        assert get_check("SRA-CONFIG-01").is_complete is True

    def test_is_complete_false_for_docs_only_row(self):
        """A docs-origin row is not complete even when it carries a severity.

        No shipped row has this origin today; the guard matters because a partial upstream
        would reintroduce one, and such a row must never back an exported finding.
        """
        check = CheckDefinition.from_json(
            {
                "check_id": "SRA-TEST-04",
                "title": "t",
                "service": "Test",
                "account_type": "management",
                "severity": "HIGH",
                "scope": SCOPE_GLOBAL,
                "origin": ORIGIN_DOCS,
            }
        )
        assert check.is_complete is False

    def test_is_complete_false_when_severity_missing(self):
        """A sraverify-origin row with no severity is still incomplete."""
        check = CheckDefinition.from_json(
            {
                "check_id": "SRA-TEST-01",
                "title": "t",
                "service": "Test",
                "account_type": "audit",
                "severity": None,
                "scope": SCOPE_REGIONAL,
                "resource_type": None,
                "origin": ORIGIN_SRAVERIFY,
            }
        )
        assert check.is_complete is False

    def test_is_regional_true_for_regional_check(self):
        """A per-region check reports as regional."""
        assert get_check("SRA-CONFIG-01").is_regional is True

    def test_is_regional_false_for_global_check(self):
        """A delegated-admin check is account-wide, so not regional.

        Its findings carry region="global" rather than a concrete region name, which is what
        makes a global check reporting "us-west-2" detectable as a bug.
        """
        assert get_check("SRA-CONFIG-07").is_regional is False

    def test_from_json_defaults_optional_fields(self):
        """from_json tolerates a row omitting the optional prose and remediation fields."""
        check = CheckDefinition.from_json(
            {
                "check_id": "SRA-TEST-02",
                "title": "t",
                "service": "Test",
                "account_type": "audit",
                "scope": SCOPE_GLOBAL,
                "origin": ORIGIN_DOCS,
            }
        )
        assert check.description == ""
        assert check.check_logic == ""
        assert check.remediation_variants == ()
        assert check.severity is None
        assert check.resource_type is None

    def test_from_json_converts_remediation_to_tuple(self):
        """remediation_variants is a tuple, keeping the frozen dataclass hashable."""
        check = CheckDefinition.from_json(
            {
                "check_id": "SRA-TEST-03",
                "title": "t",
                "service": "Test",
                "account_type": "audit",
                "scope": SCOPE_REGIONAL,
                "origin": ORIGIN_SRAVERIFY,
                "remediation_variants": ["a", "b"],
            }
        )
        assert check.remediation_variants == ("a", "b")
        assert hash(check)


class TestFromJsonRejectsWrongTypes:
    """from_json enforces the string contract its consumers assume.

    The extraction script validates what it writes, but this loader is the other producer of
    CheckDefinitions and holds the same contract. A wrong type is the case a presence check
    cannot see -- severity 3 is as truthy as "HIGH", so it satisfies is_complete and then
    fails in whichever consumer first treats it as a string, a long way from the bad row.
    Rejected at load so a regenerated registry fails the import instead.
    """

    @staticmethod
    def _row(**overrides):
        """Build a well-formed row, overridden per case.

        Args:
            **overrides: Fields to replace or, with a None value, to delete.

        Returns:
            The row dict.
        """
        row = {
            "check_id": "SRA-TEST-05",
            "title": "t",
            "service": "Test",
            "account_type": "audit",
            "scope": SCOPE_REGIONAL,
            "origin": ORIGIN_SRAVERIFY,
        }
        row.update(overrides)
        return row

    @pytest.mark.parametrize(
        "field", ["check_id", "title", "service", "account_type", "scope", "origin"]
    )
    @pytest.mark.parametrize("bad", [3, None, "", ["SRA-TEST-05"], {}])
    def test_a_required_field_must_be_a_non_empty_string(self, field, bad):
        """Every field a consumer reads as a string is rejected when it is not one.

        Empty and None are in the same table as the wrong types: the guard is one check, and
        a missing field arrives as None anyway, so absence and mistyping fail identically.

        Matched at the position the guard names the field, not on the field name alone. The
        message appends the whole row, whose dict keys are every field name, so an unanchored
        search is satisfied by the repr and would pass on a guard that named the wrong field.
        """
        with pytest.raises(ValueError, match=rf"non-string {field}:"):
            CheckDefinition.from_json(self._row(**{field: bad}))

    def test_a_missing_required_field_is_rejected(self):
        """A row omitting a required field fails the same guard a mistyped one does.

        Anchored like the case above. This one would pass unanchored -- the deleted key is
        absent from the row repr too -- but only by accident, and not for the next field.
        """
        row = self._row()
        del row["scope"]
        with pytest.raises(ValueError, match=r"non-string scope:"):
            CheckDefinition.from_json(row)

    @pytest.mark.parametrize("field", ["severity", "resource_type", "description", "check_logic"])
    def test_an_optional_field_must_be_a_string_when_present(self, field):
        """An optional field may be absent or None, but not another type.

        severity is why this matters: 3 would pass is_complete on truthiness alone and reach
        a finding's severity field as an int.

        Anchored for the same reason as the required cases. This message does not embed the
        row, so the field name alone is currently unambiguous, but that is a property of the
        message rather than of the test -- adding the row to it later would silently hollow
        this out.
        """
        with pytest.raises(ValueError, match=rf"non-string {field}:"):
            CheckDefinition.from_json(self._row(**{field: 3}))
        assert CheckDefinition.from_json(self._row(**{field: None})) is not None

    @pytest.mark.parametrize("bad", [[1], ["ok", None], "not-a-list", 3, {"a": "b"}])
    def test_remediation_variants_must_be_a_list_of_strings(self, bad):
        """Rejects a non-list and a list holding a non-string.

        The sequence itself is checked before its members because a bare string is iterable:
        a row writing one variant unwrapped would otherwise become one variant per character.
        """
        with pytest.raises(ValueError, match=r"has remediation_variants that are"):
            CheckDefinition.from_json(self._row(remediation_variants=bad))

    def test_the_shipped_registry_satisfies_the_guard(self):
        """Every shipped row loads, so the guard is not stricter than the data it validates.

        _load_registry ran at import, which already proves this; asserted explicitly because
        the guard and checks.json are regenerated independently and a guard nothing can
        satisfy would fail as an import error somewhere unrelated.
        """
        assert len(all_checks()) == EXPECTED_TOTAL


class TestGetCheck:
    """Tests for get_check()."""

    def test_returns_definition_for_known_id(self):
        """A known id resolves to its definition."""
        check = get_check("SRA-CONFIG-01")
        assert check is not None
        assert check.check_id == "SRA-CONFIG-01"
        assert check.service == "Config"
        assert check.severity == "HIGH"
        assert check.title == "AWS Config recorder is configured in this region"

    def test_returns_none_for_unknown_id(self):
        """An unknown id resolves to None rather than raising."""
        assert get_check("SRA-NOPE-99") is None

    def test_lookup_is_case_sensitive(self):
        """Ids are matched exactly, so a lowercased id does not resolve."""
        assert get_check("sra-config-01") is None


class TestChecksForService:
    """Tests for checks_for_service()."""

    def test_returns_checks_for_known_service(self):
        """A known service returns only its own checks."""
        checks = checks_for_service("Config")
        assert len(checks) == EXPECTED_SERVICE_COUNTS["Config"]
        assert all(c.service == "Config" for c in checks)

    def test_match_is_case_insensitive(self):
        """Service matching ignores case, so "config" finds the "Config" rows."""
        assert checks_for_service("config") == checks_for_service("Config")

    def test_returns_empty_for_unknown_service(self):
        """An unported service returns no checks rather than raising."""
        assert checks_for_service("Macie") == []

    def test_preserves_registry_order(self):
        """Checks come back in id order within the service."""
        ids = [c.check_id for c in checks_for_service("Config")]
        assert ids == sorted(ids)


class TestKnownCheckIds:
    """Tests for known_check_ids()."""

    def test_contains_every_registry_id(self):
        """The id set matches the registry contents."""
        assert known_check_ids() == frozenset(c.check_id for c in all_checks())

    def test_is_immutable(self):
        """The returned set is a frozenset, so a validating caller cannot corrupt it."""
        assert isinstance(known_check_ids(), frozenset)


class TestLoadRegistryValidation:
    """Tests for _load_registry()'s failure modes."""

    def test_rejects_unsupported_schema_version(self, tmp_path, monkeypatch):
        """A registry from a future writer is rejected rather than half-read."""
        registry = tmp_path / "checks.json"
        registry.write_text(json.dumps({"schema_version": "99.0", "checks": []}))
        monkeypatch.setattr("sra_agent_core.checks._registry._CHECKS_DIR", tmp_path)
        with pytest.raises(ValueError, match="schema_version"):
            _load_registry()

    def test_rejects_duplicate_check_ids(self, tmp_path, monkeypatch):
        """A duplicated id fails loudly instead of one row silently winning."""
        write_registry(tmp_path, monkeypatch, [dict(_TEST_ROW), dict(_TEST_ROW)])
        with pytest.raises(ValueError, match="duplicate check id"):
            _load_registry()

    def test_missing_file_names_the_package_data_setting(self, tmp_path, monkeypatch):
        """A missing registry points at the pyproject.toml entry that would cause it.

        The realistic way this file disappears is the checks/*.json package-data line being
        dropped, which only shows up in an installed artifact, so the error says so.
        """
        monkeypatch.setattr("sra_agent_core.checks._registry._CHECKS_DIR", tmp_path)
        with pytest.raises(FileNotFoundError, match="package-data"):
            _load_registry()

    @pytest.mark.parametrize(
        "checks",
        [
            pytest.param({}, id="empty-dict-iterates-nothing"),
            pytest.param({"SRA-CONFIG-01": {}}, id="dict-iterates-its-keys"),
            pytest.param("garbage", id="string-iterates-its-characters"),
            pytest.param(None, id="null-is-not-a-missing-key"),
            pytest.param([], id="empty-list"),
            pytest.param("absent", id="key-omitted-entirely"),
        ],
    )
    def test_rejects_a_checks_block_that_is_not_a_non_empty_list(
        self, checks, tmp_path, monkeypatch
    ):
        """A registry that would load zero checks fails at import instead.

        The two halves fail differently and the quiet one is worse. ``"garbage"`` and a
        populated dict iterate something, so they reach from_json and fail on a value that says
        nothing about the real problem; ``{}``, ``null``, ``[]`` and an omitted key iterate
        nothing, so the registry loads with no error at all and every lookup misses. Null and
        omitted are both here because ``.get("checks", [])`` defaults only on a missing key.
        """
        document = {"schema_version": SUPPORTED_SCHEMA_VERSION}
        if checks != "absent":
            document["checks"] = checks
        registry = tmp_path / "checks.json"
        registry.write_text(json.dumps(document))
        monkeypatch.setattr("sra_agent_core.checks._registry._CHECKS_DIR", tmp_path)
        with pytest.raises(ValueError, match="must be a non-empty list"):
            _load_registry()

    def test_a_registry_with_one_valid_row_loads(self, tmp_path, monkeypatch):
        """The guard is a floor, not a minimum count: one row is a usable registry.

        Paired with the rejection cases so the non-empty assertion cannot be satisfied by
        rejecting everything.
        """
        write_registry(tmp_path, monkeypatch, [dict(_TEST_ROW)])
        source, checks = _load_registry()
        assert source == {}
        assert list(checks) == ["SRA-TEST-01"]

    def test_a_correction_for_a_row_that_is_gone_is_rejected(self, tmp_path, monkeypatch):
        """A stale override fails loudly instead of applying to nothing.

        The row it was written for was renumbered or removed, so it is back to the extracted
        scope with nothing left to say so, which is the flip-flopping identity the corrections
        exist to prevent, returning silently.
        """
        # A populated registry, because an empty one is rejected by the non-empty guard first
        # and would pass this test on the wrong error. The row deliberately is not the one the
        # override names: that is the whole condition being tested.
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW)],
            scope_overrides={"SRA-GONE-01": SCOPE_GLOBAL},
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _load_registry()


class TestScopeOverrides:
    """The extracted scopes the AST heuristic gets wrong, and the corrections applied over them.

    The extractor decides scope by asking whether ``execute()`` touches ``self.regions``. A check
    that touches it to *search*, "does the organization have an aggregator anywhere", is
    extracted as regional, but upstream emits a single finding for it. Left as extracted, the
    region lands in the finding's identity, so re-ordering ``approved_regions`` in context.json
    resolves the gap under one region and re-records it under another: first_seen_at lost, and an
    unchanged environment reported as fixed.
    """

    def test_every_corrected_row_reads_as_global(self):
        for check_id in _SCOPE_OVERRIDES:
            check = get_check(check_id)
            assert check is not None, check_id
            assert check.scope == SCOPE_GLOBAL, check_id
            assert not check.is_regional, check_id

    def test_the_corrections_are_the_config_aggregator_and_central_configuration_reads(self):
        # Named so that widening the set is a deliberate edit with a test to update, not a
        # quiet reclassification of a check's identity.
        assert set(_SCOPE_OVERRIDES) == {
            "SRA-CONFIG-04",
            "SRA-CONFIG-05",
            "SRA-CONFIG-09",
            "SRA-SECURITYHUB-13",
        }

    def test_the_rows_that_really_iterate_regions_are_left_regional(self):
        # The correction is narrow. A recorder, a delivery channel and a retention period are
        # per-region facts, and folding them into one global verdict would report a gap in one
        # region as an organization-wide one.
        for check_id in ("SRA-CONFIG-01", "SRA-CONFIG-02", "SRA-CONFIG-03", "SRA-CONFIG-06"):
            assert get_check(check_id).is_regional, check_id

    def test_a_correction_only_fires_where_the_extraction_disagrees(self, tmp_path, monkeypatch):
        """A row already carrying the corrected scope is left exactly as extracted."""
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, scope=SCOPE_GLOBAL)],
            scope_overrides={"SRA-TEST-01": SCOPE_GLOBAL},
        )
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].scope == SCOPE_GLOBAL

    def test_a_regional_row_named_by_an_override_is_rewritten(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, scope=SCOPE_REGIONAL)],
            scope_overrides={"SRA-TEST-01": SCOPE_GLOBAL},
        )
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].scope == SCOPE_GLOBAL

    def test_an_unnamed_row_keeps_its_extracted_scope(self, tmp_path, monkeypatch):
        write_registry(tmp_path, monkeypatch, [dict(_TEST_ROW, scope=SCOPE_REGIONAL)])
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].scope == SCOPE_REGIONAL


class TestCheckLogicOverrides:
    """The rows whose upstream check_logic describes a different check, and the corrections."""

    def test_the_corrections_are_the_named_rows(self):
        # Named so that adding one is a deliberate edit with a test to update.
        assert set(_CHECK_LOGIC_OVERRIDES) == {
            "SRA-GUARDDUTY-03",
            "SRA-CLOUDTRAIL-14",
            "SRA-CONFIG-10",
            "SRA-SECURITYHUB-02",
        }

    def test_cloudtrail_14_says_a_narrowed_selector_does_not_count(self):
        assert "does not count" in get_check("SRA-CLOUDTRAIL-14").check_logic

    def test_config_10_describes_the_one_customer_managed_recorder(self):
        logic = get_check("SRA-CONFIG-10").check_logic
        assert "customer-managed recorder" in logic
        assert "any recorder" not in logic

    def test_securityhub_02_names_both_settings_and_central_configuration(self):
        logic = get_check("SRA-SECURITYHUB-02").check_logic
        assert "AutoEnable is true" in logic
        assert "central configuration" in logic

    def test_guardduty_03_describes_the_detector_status_not_the_frequency(self):
        logic = get_check("SRA-GUARDDUTY-03").check_logic
        assert "Status" in logic
        assert "FindingPublishingFrequency" not in logic

    def test_guardduty_02_keeps_the_frequency_text_the_correction_was_copied_from(self):
        assert "FindingPublishingFrequency" in get_check("SRA-GUARDDUTY-02").check_logic

    def test_the_shipped_file_still_carries_the_upstream_text_being_corrected(self):
        # Pins that upstream is still wrong. When a regenerated checks.json stops carrying the
        # copied text, this fails alongside the loader, and the override should be removed.
        rows = json.loads((_CHECKS_DIR / "checks.json").read_text(encoding="utf-8"))["checks"]
        shipped = {row["check_id"]: row["check_logic"] for row in rows}
        for check_id, (upstream, _) in _CHECK_LOGIC_OVERRIDES.items():
            assert shipped[check_id] == upstream, check_id

    def test_a_matching_row_is_rewritten(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, check_logic="wrong")],
            logic_overrides={"SRA-TEST-01": ("wrong", "right")},
        )
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].check_logic == "right"

    def test_a_row_upstream_has_changed_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, check_logic="reworded upstream")],
            logic_overrides={"SRA-TEST-01": ("wrong", "right")},
        )
        with pytest.raises(ValueError, match="no longer carries"):
            _load_registry()

    def test_an_override_for_a_missing_row_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW)],
            logic_overrides={"SRA-GONE-01": ("wrong", "right")},
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _load_registry()

    def test_an_unnamed_row_keeps_its_extracted_text(self, tmp_path, monkeypatch):
        write_registry(tmp_path, monkeypatch, [dict(_TEST_ROW, check_logic="as extracted")])
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].check_logic == "as extracted"


class TestRemediationOverrides:
    """The remediation variants whose upstream text is broken, and the corrections."""

    def test_the_only_correction_is_securityhub_06_variant_1(self):
        # Named so that adding one is a deliberate edit with a test to update.
        assert set(_REMEDIATION_OVERRIDES) == {("SRA-SECURITYHUB-06", 1)}

    def test_securityhub_06_keeps_its_two_commands_apart(self):
        variant = get_check("SRA-SECURITYHUB-06").remediation_variants[1]
        assert "amazonaws.comThen" not in variant
        assert "--service-principal securityhub.amazonaws.com\nThen, set" in variant

    def test_the_shipped_file_still_carries_the_upstream_text_being_corrected(self):
        # Fails once a regenerated checks.json stops carrying the broken text, alongside the loader.
        rows = json.loads((_CHECKS_DIR / "checks.json").read_text(encoding="utf-8"))["checks"]
        shipped = {row["check_id"]: row["remediation_variants"] for row in rows}
        for (check_id, index), (upstream, _) in _REMEDIATION_OVERRIDES.items():
            assert shipped[check_id][index] == upstream, (check_id, index)

    def test_a_matching_variant_is_rewritten_and_the_others_are_kept(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, remediation_variants=["kept", "broken"])],
            remediation_overrides={("SRA-TEST-01", 1): ("broken", "fixed")},
        )
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].remediation_variants == ("kept", "fixed")

    def test_a_variant_upstream_has_changed_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, remediation_variants=["kept", "reworded upstream"])],
            remediation_overrides={("SRA-TEST-01", 1): ("broken", "fixed")},
        )
        with pytest.raises(ValueError, match=r"SRA-TEST-01\[1\].*no longer carries"):
            _load_registry()

    def test_an_override_for_a_missing_variant_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, remediation_variants=["kept"])],
            remediation_overrides={("SRA-TEST-01", 1): ("broken", "fixed")},
        )
        with pytest.raises(ValueError, match="no such variant"):
            _load_registry()

    def test_an_override_for_a_missing_row_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW)],
            remediation_overrides={("SRA-GONE-01", 0): ("broken", "fixed")},
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _load_registry()


class TestEvidenceSourceDeclarations:
    """Where each check's evidence can be read from, and what the loader refuses to import without.

    The declaration decides what assessing an organization costs: a check readable from an
    organization-level source is graded once, and one readable only inside the account it is about
    is graded once per member account, which is the O(1)-against-O(N) difference the account cap
    exists because of. A row with no declaration would be routed by whichever branch happens to be
    the default -- the expensive one -- chosen by omission rather than by anyone deciding it, so the
    loader refuses to hand out a check that has not been classified.
    """

    # The application-typed checks with an organization-level path, named rather than counted. Both
    # directions matter: a check leaving this set is a fan-out the run has to pay for again, and one
    # joining it is a claim about an AWS API that needs justifying in review.
    ORG_READABLE_APPLICATION_CHECKS = {
        "SRA-CONFIG-01",
        "SRA-CONFIG-02",
        "SRA-CONFIG-03",
        "SRA-GUARDDUTY-01",
        "SRA-GUARDDUTY-02",
        "SRA-GUARDDUTY-03",
        "SRA-GUARDDUTY-04",
        "SRA-GUARDDUTY-05",
        "SRA-GUARDDUTY-06",
        "SRA-GUARDDUTY-07",
        "SRA-GUARDDUTY-08",
        "SRA-GUARDDUTY-09",
        "SRA-GUARDDUTY-10",
        "SRA-GUARDDUTY-11",
        "SRA-GUARDDUTY-12",
        "SRA-GUARDDUTY-17",
        "SRA-GUARDDUTY-18",
        "SRA-GUARDDUTY-19",
        "SRA-SECURITYHUB-01",
        "SRA-SECURITYHUB-12",
    }

    # The one check no organization-level API answers at all. CONFIG-06 reads the delivery
    # channel's bucket, and Config does not record AWS::Config::DeliveryChannel as a resource type,
    # so no aggregator query returns it. GUARDDUTY-02 used to be here too: GetMemberDetectors does
    # not report FindingPublishingFrequency, but an enrolled member uses the administrator's.
    ACCOUNT_LOCAL_ONLY_CHECKS = {"SRA-CONFIG-06", "SRA-CONFIG-10", "SRA-SECURITYHUB-14"}

    # No per-check test that a declaration is non-empty, in the enum, ordered or free of repeats:
    # ``assert_declarations`` rejects all four at load, so a violation is a collection error in this
    # module rather than a failing test, and a test that cannot fail is worse than no test because
    # it reads as coverage. The rejections are exercised against synthetic declarations below.
    #
    # This is why the per-check severity and account_type invariants above are *not* redundant in
    # the same way: ``from_json`` treats severity as an optional string and never compares it to
    # VALID_SEVERITIES, so those tests are the only thing checking it.

    def test_the_declaration_covers_exactly_the_registry(self):
        # Both directions, because the loader enforces both and each catches a different edit: a
        # missing declaration is an upstream regeneration that added a check, and a spare one is a
        # renumbering, where the id the declaration was written for is now some other check.
        assert set(EVIDENCE_SOURCES) == known_check_ids()

    def test_every_designated_account_check_is_organization_level_only(self):
        # The 47 rows organization size costs nothing for. An audit- or management-typed check reads
        # from one designated account, so it needs exactly one credential set whether the
        # organization has 3 accounts or 300, and there is no per-account path for it to fall back
        # to because there is only ever one account it is about.
        designated = [c for c in all_checks() if c.account_type in {"audit", "management"}]
        assert len(designated) == 53
        for check in designated:
            assert check.evidence_sources == (EVIDENCE_SOURCE_ORG_ADMIN,), check.check_id

    def test_every_application_check_can_be_read_inside_its_own_account(self):
        # The other 20, and the invariant that keeps the per-account role load-bearing: an
        # application-typed check is about one member account's own state, so however good the
        # organization-level coverage gets, reading it from inside the account must stay available.
        # Without this an organization-level path that turns out not to answer -- an aggregator the
        # account is not authorized to, central configuration the organization does not use --
        # leaves the check with nowhere to be graded from.
        application = [c for c in all_checks() if c.account_type == "application"]
        assert len(application) == 23
        for check in application:
            assert check.evidence_sources[-1] == EVIDENCE_SOURCE_ACCOUNT_LOCAL, check.check_id

    def test_the_organization_readable_application_checks_are_the_named_ones(self):
        actual = {
            c.check_id
            for c in all_checks()
            if c.account_type == "application" and len(c.evidence_sources) > 1
        }
        assert actual == self.ORG_READABLE_APPLICATION_CHECKS

    def test_the_checks_with_no_organization_level_path_are_the_named_ones(self):
        actual = {
            c.check_id
            for c in all_checks()
            if c.evidence_sources == (EVIDENCE_SOURCE_ACCOUNT_LOCAL,)
        }
        assert actual == self.ACCOUNT_LOCAL_ONLY_CHECKS

    def test_the_config_recorder_checks_read_through_the_aggregator(self):
        # Named as aggregator rather than org_admin because the two say different things about the
        # verdict: the aggregator reports whether data is arriving, not how the recorder is
        # configured, so a verdict grounded in it is proxy evidence and has to say so.
        for check_id in ("SRA-CONFIG-01", "SRA-CONFIG-02", "SRA-CONFIG-03"):
            assert get_check(check_id).evidence_sources == (
                EVIDENCE_SOURCE_AGGREGATOR,
                EVIDENCE_SOURCE_ACCOUNT_LOCAL,
            ), check_id

    def test_the_declaration_is_not_stored_in_the_registry_file(self):
        """checks.json carries no evidence source, so regenerating it cannot drop one.

        The reason the declaration lives in a module: bin/extract_check_registry.py writes the
        whole file from upstream, which has no notion of an evidence source, so a value in the JSON
        would survive exactly until the next regeneration and then vanish silently.
        """
        raw = json.loads((_CHECKS_DIR / "checks.json").read_text(encoding="utf-8"))
        for row in raw["checks"]:
            assert "evidence_source" not in row, row["check_id"]
            assert "evidence_sources" not in row, row["check_id"]

    @pytest.mark.parametrize("key", ["evidence_source", "evidence_sources"])
    def test_a_row_carrying_an_overlaid_field_is_rejected(self, key):
        """A hand edit that adds the field to the JSON fails instead of being ignored.

        The failure worth catching: the value would look like it had taken effect, and the check
        would keep being routed by whatever the module declares, which is not what the file says.
        """
        with pytest.raises(ValueError, match=key):
            CheckDefinition.from_json(dict(_TEST_ROW, **{key: ("org_admin",)}))

    def test_a_row_with_no_declaration_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(tmp_path, monkeypatch, [dict(_TEST_ROW)], evidence_sources={})
        with pytest.raises(ValueError, match="no evidence source declared"):
            _load_registry()

    def test_a_declaration_for_a_row_that_is_gone_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW)],
            evidence_sources={
                "SRA-TEST-01": (EVIDENCE_SOURCE_ACCOUNT_LOCAL,),
                "SRA-GONE-01": (EVIDENCE_SOURCE_ORG_ADMIN,),
            },
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _load_registry()

    @pytest.mark.parametrize(
        "declared, expected",
        [
            pytest.param((), "empty evidence source tuple", id="empty-tuple"),
            pytest.param(("cheap",), "unknown evidence source", id="unknown-value"),
            pytest.param(
                (EVIDENCE_SOURCE_ACCOUNT_LOCAL, EVIDENCE_SOURCE_ORG_ADMIN),
                "out of order",
                id="expensive-first",
            ),
            pytest.param(
                (EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ORG_ADMIN),
                "duplicate evidence source",
                id="repeated",
            ),
        ],
    )
    def test_a_malformed_declaration_is_rejected(self, declared, expected):
        """Each way a hand-maintained declaration goes wrong, and none of them is visible in output.

        An unknown value matches no branch in selection; an expensive-first ordering picks the
        expensive path; a repeat makes one fallback look like two options. All three produce correct
        verdicts at the wrong cost, which is why they are caught at load rather than reviewed.

        Asserted against ``assert_declarations`` rather than through ``_load_registry``, because
        none of these is a question about the registry: the table is malformed on its own terms, and
        the loader's job is only to ask before it reads.
        """
        with pytest.raises(ValueError, match=expected):
            assert_declarations({"SRA-TEST-01": declared})

    def test_a_well_formed_declaration_is_accepted(self):
        """Paired with the rejections, so they cannot pass by rejecting everything."""
        assert_declarations(
            {
                "SRA-TEST-01": (EVIDENCE_SOURCE_ORG_ADMIN, EVIDENCE_SOURCE_ACCOUNT_LOCAL),
                "SRA-TEST-02": (EVIDENCE_SOURCE_ACCOUNT_LOCAL,),
            }
        )

    def test_a_hand_built_definition_declares_nothing(self):
        """The default is empty, so nothing can mistake a fixture for a classified check.

        ``select_source`` refuses such a definition rather than guessing, which is what keeps the
        default from quietly becoming "account_local" for a caller that stepped around the registry.
        """
        assert CheckDefinition.from_json(dict(_TEST_ROW)).evidence_sources == ()


class TestExtractionScriptConstants:
    """Guards that the extraction script's enums still agree with this package's.

    bin/extract_check_registry.py duplicates VALID_SEVERITIES, VALID_ACCOUNT_TYPES, the scope
    and origin sentinels and the schema version, because it runs under a bare interpreter
    holding only sraverify's dependencies and so cannot import sra_agent_core. That
    duplication can drift silently, a schema bump on one side only would be caught nowhere
    until a regenerated registry failed to load. These tests read the script's literals
    without importing it, so they need none of its dependencies.
    """

    @staticmethod
    def _script_constants():
        """Read the script's module-level literal assignments via AST.

        Returns:
            A dict of constant name to literal value, for every module-level assignment
            whose value is a literal.

        Raises:
            AssertionError: If the script is absent. Not a skip: test/ is excluded from the
                built artifact and pytest collects from the package root, so this file and
                bin/ are always co-located -- a missing script means the drift guard these
                five tests are has stopped guarding, which should be loud.
        """
        script = Path(__file__).parent.parent / "bin" / "extract_check_registry.py"
        assert script.exists(), (
            f"no extraction script at {script}; the five enum-drift tests below assert "
            f"nothing without it"
        )
        tree = ast.parse(script.read_text(encoding="utf-8"))
        constants = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    try:
                        constants[target.id] = ast.literal_eval(node.value)
                    except ValueError:
                        pass
        return constants

    def test_severity_enum_matches(self):
        """The script validates against the same severities this package accepts."""
        assert self._script_constants()["VALID_SEVERITIES"] == set(VALID_SEVERITIES)

    def test_account_type_enum_matches(self):
        """The script validates against the same account types this package accepts."""
        assert self._script_constants()["VALID_ACCOUNT_TYPES"] == set(VALID_ACCOUNT_TYPES)

    def test_schema_version_matches(self):
        """The version the script writes is the version the loader supports.

        Bumping one without the other makes every regenerated registry unloadable.
        """
        assert self._script_constants()["SCHEMA_VERSION"] == SUPPORTED_SCHEMA_VERSION

    def test_sentinels_match(self):
        """The scope and origin strings the script emits are the ones the loader compares to."""
        constants = self._script_constants()
        assert constants["SCOPE_REGIONAL"] == SCOPE_REGIONAL
        assert constants["SCOPE_GLOBAL"] == SCOPE_GLOBAL
        assert constants["ORIGIN_SRAVERIFY"] == ORIGIN_SRAVERIFY

    def test_services_match_the_registry_provenance(self):
        """The script's SERVICES list is what the shipped registry records extracting."""
        assert self._script_constants()["SERVICES"] == list(REGISTRY_SOURCE["services"])


def _extraction_script():
    """Load bin/extract_check_registry.py by path; its own imports are all stdlib.

    Returns:
        The module.
    """
    script = Path(__file__).parent.parent / "bin" / "extract_check_registry.py"
    assert script.exists(), f"no extraction script at {script}"
    spec = importlib.util.spec_from_file_location("_extract_check_registry", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestStableVariants:
    """A regeneration keeps every remediation variant at the index the previous registry gave it.

    Predicates select a remediation by index, so an index that moves changes the advice a finding
    carries with nothing to say so. Upstream 121271f inserted a default remediation into 63 rows at
    varying positions, which is what this guards against.
    """

    def test_a_text_upstream_still_emits_keeps_its_index(self):
        ordered, report = _extraction_script().stable_variants("X", ["a", "b"], ["new", "b", "a"])
        assert ordered == ["a", "b", "new"]
        assert report == ["X[2] added: 'new'"]

    def test_a_reworded_text_takes_its_old_slot(self):
        old = "Register the audit account {self._audit_accounts[0]} as administrator"
        new = "Register the audit account {self.audit_accounts[0]} as administrator"
        ordered, report = _extraction_script().stable_variants("X", [old, "b"], ["b", new])
        assert ordered == [new, "b"]
        assert "reworded" in report[0]

    def test_a_dropped_text_is_retained_so_its_index_still_means_it(self):
        ordered, report = _extraction_script().stable_variants(
            "X", ["Check permissions", "b"], ["Enable it in {region}", "b"]
        )
        assert ordered == ["Check permissions", "b", "Enable it in {region}"]
        assert any("RETAINED" in line for line in report)


class TestExtractModuleAst:
    """The AST pass over one upstream check module, as upstream writes them at 121271f."""

    def test_failed_calls_are_read_with_the_default_for_one_passing_none(self, tmp_path):
        module = tmp_path / "sra_x_01.py"
        module.write_text(
            "class C:\n"
            "    def execute(self):\n"
            "        for region in self.regions:\n"
            "            yield self.failed(region=region)\n"
            "            yield self.failed(region=region, remediation=f'Fix {region}')\n"
            "            yield self.passed(region=region)\n"
        )
        facts = _extraction_script().extract_module_ast(str(module), "The default")
        assert facts["remediation_variants"] == ["The default", "Fix {region}"]
        assert facts["scope"] == "regional"
        assert facts["unrendered"] == 0

    def test_a_remediation_passed_by_name_is_read_from_its_assignments(self, tmp_path):
        module = tmp_path / "sra_x_02.py"
        module.write_text(
            "class C:\n"
            "    def execute(self):\n"
            "        if x:\n"
            "            remediation = 'Wait'\n"
            "        else:\n"
            "            remediation = f'Re-enable in {region}'\n"
            "        yield self.failed(region='global', remediation=remediation)\n"
        )
        facts = _extraction_script().extract_module_ast(str(module), "")
        assert sorted(facts["remediation_variants"]) == ["Re-enable in {region}", "Wait"]
        assert facts["scope"] == "global"

    def test_a_name_is_resolved_in_the_function_that_passes_it(self, tmp_path):
        # The same name assigned in another function is not advice this call can give.
        module = tmp_path / "sra_x_03.py"
        module.write_text(
            "class C:\n"
            "    def helper(self):\n"
            "        remediation = 'Unrelated advice'\n"
            "        return remediation\n"
            "    def execute(self):\n"
            "        remediation = 'Fix it'\n"
            "        yield self.failed(region='global', remediation=remediation)\n"
        )
        facts = _extraction_script().extract_module_ast(str(module), "")
        assert facts["remediation_variants"] == ["Fix it"]

    def test_a_name_the_function_never_assigns_falls_back_to_the_module(self, tmp_path):
        module = tmp_path / "sra_x_04.py"
        module.write_text(
            "ADVICE = 'Module-level advice'\n"
            "class C:\n"
            "    def execute(self):\n"
            "        yield self.failed(region='global', remediation=ADVICE)\n"
        )
        facts = _extraction_script().extract_module_ast(str(module), "")
        assert facts["remediation_variants"] == ["Module-level advice"]


class TestBuildRowsMatchesRegistryToModules:
    """build_rows compares upstream's registry with each ported service's check modules.

    Run against a stubbed registry and an empty sraverify tree, so no upstream checkout is needed.
    """

    @staticmethod
    def _check(service: str, number: str) -> type:
        module = f"sraverify.services.{service}.checks.sra_{service}_{number}"
        return type(f"SRA_{service.upper()}_{number}", (), {"__module__": module})

    def test_a_registered_check_with_no_module_fails_the_extraction(self, tmp_path, monkeypatch):
        script = _extraction_script()
        orphan = self._check("config", "99")
        monkeypatch.setattr(script, "load_checks", lambda: {"SRA-CONFIG-99": orphan})
        with pytest.raises(
            ValueError, match=r"registered with no sra_<id>\.py module: \['SRA-CONFIG-99'\]"
        ):
            script.build_rows(str(tmp_path))

    def test_a_module_with_no_registered_check_fails_the_extraction(self, tmp_path, monkeypatch):
        checks_dir = tmp_path / "sraverify" / "services" / "config" / "checks"
        checks_dir.mkdir(parents=True)
        (checks_dir / "sra_config_01.py").write_text("")
        script = _extraction_script()
        monkeypatch.setattr(script, "load_checks", lambda: {})
        with pytest.raises(
            ValueError, match=r"module with no registered check: \['SRA-CONFIG-01'\]"
        ):
            script.build_rows(str(tmp_path))

    def test_a_check_in_a_service_outside_services_is_not_compared(self, tmp_path, monkeypatch):
        # all_checks() returns every upstream service once any one is imported.
        script = _extraction_script()
        shield = self._check("shield", "01")
        monkeypatch.setattr(script, "load_checks", lambda: {"SRA-SHIELD-01": shield})
        assert script.build_rows(str(tmp_path)) == ([], [])


class TestRenderStr:
    """Tests for the extraction script's remediation renderer.

    Loaded by file path rather than imported: bin/ is not a package, and the script's own
    imports are all stdlib, so executing it needs none of sraverify's dependencies.

    What these pin down is that the renderer either reproduces upstream's text exactly or
    renders nothing. Returning None is not a loss -- build_rows turns it into a failed
    extraction naming the check -- whereas text that is subtly different from the source ships
    to a customer as remediation advice with nothing anywhere to indicate it was approximated.
    """

    @staticmethod
    def _render(source):
        """Render one expression's source through the script's render_str.

        Args:
            source: Python source for a single expression, e.g. ``'f"{region}"'``.

        Returns:
            The rendered text, or None if render_str refused the form.
        """
        script = Path(__file__).parent.parent / "bin" / "extract_check_registry.py"
        assert script.exists(), f"no extraction script at {script}"
        spec = importlib.util.spec_from_file_location("_extract_check_registry", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.render_str(ast.parse(source, mode="eval").body)

    @pytest.mark.parametrize(
        "source,expected",
        [
            pytest.param('"plain text"', "plain text", id="constant"),
            pytest.param('f"enable it in {region} now"', "enable it in {region} now", id="fstring"),
            pytest.param('"one " "two"', "one two", id="implicit-concat"),
            pytest.param('f"in {region}" + " then retry"', "in {region} then retry", id="add"),
            pytest.param('f"{self.account_id}"', "{self.account_id}", id="attribute-access"),
        ],
    )
    def test_renders_the_forms_upstream_uses(self, source, expected):
        """The forms upstream's remediation text actually takes render to literal placeholders.

        Asserted alongside the refusals below so the conversion guard cannot be satisfied by
        refusing everything: an interpolation with no conversion still has to render.
        """
        assert self._render(source) == expected

    @pytest.mark.parametrize(
        "source",
        [
            pytest.param('f"{value!r}"', id="conversion-repr"),
            pytest.param('f"{value!s}"', id="conversion-str"),
            pytest.param('f"{value!a}"', id="conversion-ascii"),
            pytest.param('f"{n:02d}"', id="format-spec"),
            pytest.param('f"{pct:.1%}"', id="format-spec-percent"),
            pytest.param('f"ok {a} and bad {b!r}"', id="one-bad-interpolation-taints-the-string"),
        ],
    )
    def test_refuses_an_interpolation_carrying_a_conversion_or_format_spec(self, source):
        """A conversion or format spec cannot survive as a literal placeholder, so it refuses.

        Unparsing the interpolation's value alone would drop the ``!r`` or ``:02d`` and emit
        text that differs from upstream with nothing to flag it. The caller counts a None as
        unrendered and fails the extraction naming the check instead.
        """
        assert self._render(source) is None

    @pytest.mark.parametrize(
        "source",
        [
            pytest.param("build_advice()", id="call-needs-executing"),
            pytest.param("ADVICE", id="name-lookup"),
            pytest.param('f"prefix {call()!r}"', id="call-with-conversion"),
        ],
    )
    def test_refuses_a_form_it_cannot_render_without_executing_it(self, source):
        """A value that only exists at runtime renders as nothing rather than a guess."""
        assert self._render(source) is None

    def test_every_shipped_remediation_variant_rendered(self):
        """The guard is not stricter than the data: all 67 shipped rows have remediation text.

        A guard that refused a form upstream really uses would have emptied a row's variants
        during extraction, and build_rows raises on that -- but the registry in the tree was
        generated before the guard existed, so this asserts the two still agree.
        """
        assert all(c.remediation_variants for c in all_checks())


class TestCoverageMap:
    """Tests for the check-to-tool coverage map."""

    def test_every_mapped_id_exists_in_the_registry(self):
        """The map has no entry for a check id the registry does not define.

        This is the test that catches a stale map after an upstream renumbering: a mapping
        keyed on a retired id silently covers nothing.

        Iterates the map, not the registry. Walking the registry and looking each id up
        cannot see a key the registry lacks, so it would pass on exactly the drift this is
        meant to catch.
        """
        stale = set(coverage._CHECK_TOOLS) - known_check_ids()
        assert stale == set(), f"mapping keyed on unknown check ids: {sorted(stale)}"

    def test_every_mapped_tool_is_an_exported_tool(self):
        """Every tool named in the map is really exported from sra_agent_core.tools.

        A typo'd or renamed tool name would otherwise inflate the coverage figure. Iterates
        the map for the same reason as above, a name reachable only from a stale key still
        has to resolve.
        """
        for check_id, names in coverage._CHECK_TOOLS.items():
            for name in names:
                assert hasattr(tools, name), f"{check_id} maps to unknown tool {name}"

    def test_tools_for_check_returns_empty_for_uncovered_check(self):
        """An uncovered check maps to no tools rather than raising."""
        assert tools_for_check("SRA-NOPE-99") == frozenset()

    def test_tools_for_check_returns_named_tools(self):
        """A covered check names the tools that supply its evidence."""
        assert "check_config_recorder_status" in tools_for_check("SRA-CONFIG-01")

    def test_checks_for_tool_is_the_inverse_mapping(self):
        """checks_for_tool lists exactly the checks whose mapping names that tool."""
        for check_id in checks_for_tool("get_guardduty_detector_configuration"):
            assert "get_guardduty_detector_configuration" in tools_for_check(check_id)

    def test_checks_for_tool_returns_empty_for_unmapped_tool(self):
        """A tool no check depends on returns no checks."""
        assert checks_for_tool("retrieve_knowledge") == []

    def test_coverage_report_totals_are_consistent(self):
        """covered + uncovered accounts for every registry check."""
        report = coverage_report()
        assert report["total"] == EXPECTED_TOTAL
        assert report["covered"] + len(report["uncovered"]) == report["total"]

    def test_uncovered_set_is_exactly_the_three_known_gaps(self):
        """Coverage moving in either direction has to be acknowledged in EXPECTED_UNCOVERED.

        The counts above cannot see this. A new check with no mapping only moves EXPECTED_TOTAL,
        which a developer edits to make the suite green again and in doing so absorbs the gap;
        an existing check losing its mapping moves no count at all, because the registry is
        unchanged. Both show up here as a set difference naming the check.
        """
        uncovered = set(coverage_report()["uncovered"])
        assert uncovered == EXPECTED_UNCOVERED, (
            f"coverage changed: no longer covered {sorted(uncovered - EXPECTED_UNCOVERED)}, "
            f"newly covered {sorted(EXPECTED_UNCOVERED - uncovered)}; update EXPECTED_UNCOVERED "
            f"and say which in the review"
        )

    def test_coverage_report_uncovered_checks_have_no_tools(self):
        """Every id the report calls uncovered really maps to nothing."""
        for check_id in coverage_report()["uncovered"]:
            assert tools_for_check(check_id) == frozenset()

    def test_coverage_report_incomplete_checks_are_covered_but_unusable(self, monkeypatch):
        """An incomplete row that tools cover is reported as incomplete, not as covered."""
        hollow = CheckDefinition.from_json(
            {
                "check_id": "SRA-CONFIG-01",
                "title": "t",
                "service": "Config",
                "account_type": "audit",
                "scope": SCOPE_REGIONAL,
                "origin": ORIGIN_DOCS,
            }
        )
        monkeypatch.setattr(
            "sra_agent_core.checks.coverage.all_checks",
            lambda: [hollow],
        )
        report = coverage_report()
        assert report["incomplete"] == ["SRA-CONFIG-01"]
        assert report["uncovered"] == []
        assert report["covered"] == 1


class TestReverseCoverage:
    """Tests the map read backwards: evidence attached to no check.

    The opposite mistake from ``uncovered``, and the one adding a tool gets wrong. A tool added
    to supply a check's evidence but never listed in ``_CHECK_TOOLS`` leaves that check reported
    as uncovered while the evidence for it is sitting right there, and nothing on the
    check-side of the report can see that, because the check looks exactly as uncovered as one
    no tool retrieves.

    Tools are discovered by walking the package rather than listed here, so a new one is
    accounted for automatically or fails with its own name.
    """

    def test_tools_are_discoverable(self):
        """Discovery finds tools at all, so the test below cannot pass vacuously.

        Every assertion here is driven by the walk. If it silently returned nothing, a moved
        __path__, a Strands change to the decorator's type, the completeness test would pass
        while accounting for no tools whatsoever.
        """
        assert len(set(discover_tools())) > 30

    def test_every_tool_is_either_cited_by_a_check_or_declared_evidence_only(self):
        """The reverse-coverage gate. A new tool must be accounted for in one place or the other.

        Which of the two it is, is a decision only whoever added the tool can make, so this
        fails with the name rather than guessing.
        """
        unnamed = unnamed_tools(set(discover_tools()))
        assert unnamed == [], (
            f"tools accounted for nowhere: {unnamed}. Either map each to the check(s) whose "
            f"evidence it supplies in coverage._CHECK_TOOLS, or add it to EVIDENCE_ONLY_TOOLS "
            f"with a comment saying why no check cites it."
        )

    def test_the_report_carries_the_unnamed_list_when_given_tool_names(self):
        report = coverage_report(set(discover_tools()))
        assert report["unnamed"] == []
        assert report["evidence_only"] == len(EVIDENCE_ONLY_TOOLS)

    def test_an_unaccounted_tool_is_reported_by_name(self):
        """Proves the gate can fail: without this, the assertion above could be vacuous.

        A test asserting an empty list is only worth as much as the evidence that a non-empty
        one is reachable.
        """
        assert unnamed_tools(["a_brand_new_tool"]) == ["a_brand_new_tool"]

    def test_a_cited_tool_is_not_reported(self):
        assert unnamed_tools(["check_config_recorder_status"]) == []

    def test_a_declared_evidence_only_tool_is_not_reported(self):
        assert unnamed_tools(["retrieve_knowledge"]) == []

    def test_no_tool_is_both_cited_and_declared_evidence_only(self):
        """The two lists are alternatives, and a tool in both makes the declaration a lie.

        Evidence-only means "no check's verdict may depend on this". A tool that is also mapped
        to a check has that dependency, and the comment saying otherwise would go unread.
        """
        cited = {tool for tools in coverage._CHECK_TOOLS.values() for tool in tools}
        both = sorted(cited & EVIDENCE_ONLY_TOOLS)
        assert both == [], f"declared evidence-only but cited by a check: {both}"

    def test_every_declared_evidence_only_tool_still_exists(self):
        """A stale name in the list silently exempts nothing and hides a real omission."""
        missing = sorted(name for name in EVIDENCE_ONLY_TOOLS if not hasattr(tools, name))
        assert missing == [], f"EVIDENCE_ONLY_TOOLS names tools that no longer exist: {missing}"

    def test_no_tool_names_are_required_to_read_the_report(self):
        """The registry must not import the tools it is a catalog for, so the argument is opt-in."""
        assert coverage_report()["unnamed"] == []


class TestRemediationAdditions:
    """The variants this package adds for a failure branch upstream has no FAIL for."""

    def test_the_only_additions_are_the_missing_account_variants(self):
        assert {name for added in _REMEDIATION_ADDITIONS.values() for name in added} == {
            VARIANT_ACCOUNT_ABSENT
        }
        assert set(_REMEDIATION_ADDITIONS) == {"SRA-ORGANIZATIONS-08", "SRA-ORGANIZATIONS-09"}

    @pytest.mark.parametrize("check_id", ["SRA-ORGANIZATIONS-08", "SRA-ORGANIZATIONS-09"])
    def test_the_addition_is_not_in_the_shipped_file(self, check_id):
        # Applied at load, never written into checks.json, which is regenerated from upstream.
        rows = json.loads((_CHECKS_DIR / "checks.json").read_text(encoding="utf-8"))["checks"]
        shipped = {row["check_id"]: row["remediation_variants"] for row in rows}
        text = _REMEDIATION_ADDITIONS[check_id][VARIANT_ACCOUNT_ABSENT]
        assert text not in shipped[check_id]
        assert get_check(check_id).remediation_variants[: len(shipped[check_id])] == tuple(
            shipped[check_id]
        )

    @pytest.mark.parametrize("check_id", ["SRA-ORGANIZATIONS-08", "SRA-ORGANIZATIONS-09"])
    def test_the_named_variant_resolves_to_its_text(self, check_id):
        index = added_variant(check_id, VARIANT_ACCOUNT_ABSENT)
        assert index != 0
        assert get_check(check_id).remediation_variants[index] == (
            _REMEDIATION_ADDITIONS[check_id][VARIANT_ACCOUNT_ABSENT]
        )

    def test_an_addition_lands_after_the_extracted_variants(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, remediation_variants=["first", "second"])],
            remediation_additions={"SRA-TEST-01": {"extra": "added"}},
        )
        _, checks = _load_registry()
        assert checks["SRA-TEST-01"].remediation_variants == ("first", "second", "added")

    def test_an_addition_upstream_now_ships_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW, remediation_variants=["first", "added"])],
            remediation_additions={"SRA-TEST-01": {"extra": "added"}},
        )
        with pytest.raises(ValueError, match="already carries"):
            _load_registry()

    def test_an_addition_for_a_missing_row_fails_the_load(self, tmp_path, monkeypatch):
        write_registry(
            tmp_path,
            monkeypatch,
            [dict(_TEST_ROW)],
            remediation_additions={"SRA-GONE-01": {"extra": "added"}},
        )
        with pytest.raises(ValueError, match="SRA-GONE-01"):
            _load_registry()

    def test_an_unknown_addition_name_is_refused(self):
        with pytest.raises(KeyError):
            added_variant("SRA-ORGANIZATIONS-08", "no_such_variant")
