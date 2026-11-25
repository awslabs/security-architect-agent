# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Loading and lookup for the check registry.

Reads checks.json once at import and exposes the lookups over the resulting index. The file
is a few hundred rows of static reference data, so paying the read at import keeps every
lookup a dict hit and surfaces a corrupt or missing file immediately rather than on the
first finding.

A load failure is deliberately fatal, not caught. Every way _load_registry can fail is a
build defect rather than a runtime condition: the file is static data shipped by the
pyproject.toml package-data entry, and the failures are an absent file, unparseable JSON, an
unsupported schema_version, a duplicate check id, and a row this package's own overlays,
_SCOPE_OVERRIDES, _CHECK_LOGIC_OVERRIDES, _REMEDIATION_OVERRIDES, _REMEDIATION_ADDITIONS
and _evidence_sources.EVIDENCE_SOURCES, do not agree with. None is transient, so there is nothing
to retry and no fallback data to fall back to; the only thing an ``except`` could install is
an empty registry, which is the bug this package exists to close. Every get_check would
return None, so a caller either emits findings with an empty check_id, title and severity, or
refuses to emit any and reports an assessment that silently recorded nothing.

Deferring the read to the first lookup relocates the same exception rather than removing it,
into the middle of an assessment, after tool calls have been made and possibly with a
partially written findings.json. The one failure that can actually reach production is the
argument for reading at import: the others are deterministic and cannot pass CI and then fail
in the field, but a dropped package_data line only manifests in an installed artifact. Doing
it here means such an artifact dies on import naming the setting that caused it, instead of
starting up healthy and producing empty output.
"""

import json
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from sra_agent_core.checks._constants import SCOPE_GLOBAL, SUPPORTED_SCHEMA_VERSION
from sra_agent_core.checks._evidence_sources import EVIDENCE_SOURCES, assert_declarations
from sra_agent_core.checks._models import CheckDefinition

_CHECKS_DIR = Path(__file__).parent
_REGISTRY_FILE = "checks.json"

# Rows whose extracted ``scope`` the AST heuristic gets wrong, and the scope upstream actually
# reports them at.
#
# The extractor decides scope by asking whether ``execute()`` touches ``self.regions``. The three
# Config aggregator checks touch it to *search* -- "does the organization have an aggregator
# anywhere" -- and upstream emits a single finding for each, not one per region. Left as extracted,
# the region lands in the finding's identity, so re-ordering ``approved_regions`` in context.json
# would resolve the gap under one region and re-record it under another, losing first_seen_at and
# reporting an unchanged environment as fixed.
#
# Applied here rather than edited into checks.json so that regenerating the file with
# bin/extract_check_registry.py cannot silently drop the correction. Remove an entry only when the
# extractor learns to tell searching the region list from iterating it.
#
# SRA-SECURITYHUB-13 is the same shape: it touches the region list to pick a probe Region and to
# confirm the home Region is among those scanned, then reads the configuration policies once, in
# the home Region. Its answer is about the organization's central configuration, and a finding
# keyed on whichever approved region came first would move when the list is reordered.
_SCOPE_OVERRIDES: Mapping[str, str] = {
    "SRA-CONFIG-04": SCOPE_GLOBAL,
    "SRA-CONFIG-05": SCOPE_GLOBAL,
    "SRA-CONFIG-09": SCOPE_GLOBAL,
    "SRA-SECURITYHUB-13": SCOPE_GLOBAL,
}

# Rows whose extracted ``check_logic`` does not describe what the predicate tests, mapped to the
# text upstream ships and the text that does: either a copy of another check's text, or a test this
# package's predicate deliberately departs from.
#
# SRA-GUARDDUTY-03 tests that the detector is enabled, but upstream's docstring for it is a copy of
# SRA-GUARDDUTY-02's, which tests the finding-publishing frequency. The text reaches the customer:
# record_findings copies check_logic into every finding and both exports carry it, so a gap saying
# "detector not enabled" would explain itself as a frequency check.
#
# SRA-CLOUDTRAIL-14 counts a resource type selected by any Data selector, so a selector narrowed to
# one model's ARN would pass as capturing every model. The predicate counts only unnarrowed ones.
#
# SRA-CONFIG-10 passes if any recorder covers the types. The predicate reads the one
# customer-managed recorder DescribeConfigurationRecorders returns with no names.
#
# SRA-SECURITYHUB-02 reads AutoEnableStandards alone. The predicate also requires AutoEnable,
# without which no hub is created, and does not read either setting under central configuration.
#
# Each entry pins the text it corrects, not only the correction. When upstream fixes or rewords the
# row, the pinned text no longer matches and the load fails, so the override is revisited rather
# than silently overwriting whatever upstream now says. Applied here rather than edited into
# checks.json for the same reason as _SCOPE_OVERRIDES: regenerating the file must not drop it.
_CHECK_LOGIC_OVERRIDES: Mapping[str, Tuple[str, str]] = {
    "SRA-GUARDDUTY-03": (
        "Get detector details in each Region. Check value of FindingPublishingFrequency.",
        "Get detector details in each Region. Check fails if the detector's Status is not "
        "ENABLED. For a member account read through the delegated administrator, check fails "
        "if its member relationship status is not Enabled.",
    ),
    "SRA-CLOUDTRAIL-14": (
        "For each organization trail call cloudtrail:GetEventSelectors with the TrailARN in its "
        "HomeRegion. Collect resources.type Equals values from AdvancedEventSelectors whose "
        "eventCategory equals Data. Passes if all 32 Bedrock and BedrockAgentCore types are "
        "present. Fails listing the missing types, or if only basic EventSelectors are configured.",
        "For each organization trail call cloudtrail:GetEventSelectors with the TrailARN in its "
        "HomeRegion. Collect resources.type Equals values from AdvancedEventSelectors whose "
        "eventCategory equals Data and which carry no other field selector, so a "
        "selector narrowed by resources.ARN, eventName, readOnly or similar does not count. Passes "
        "if all 32 Bedrock and BedrockAgentCore types are present. Fails listing the missing "
        "types, naming those selected only in part, or if only basic EventSelectors are "
        "configured.",
    ),
    "SRA-CONFIG-10": (
        "Call config:DescribeConfigurationRecorders and inspect each recorder's recordingGroup. "
        "ALL_SUPPORTED_RESOURCE_TYPES covers all 13. INCLUSION_BY_RESOURCE_TYPES must list all 13 "
        "in resourceTypes. EXCLUSION_BY_RESOURCE_TYPES must list none of the 13 in "
        "exclusionByResourceTypes.resourceTypes. Passes if any recorder covers all 13.",
        "Call config:DescribeConfigurationRecorders, which returns the region's customer-managed "
        "recorder (a service-linked recorder is returned only when named, and is not read), and "
        "inspect its recordingGroup. ALL_SUPPORTED_RESOURCE_TYPES covers all 13. "
        "INCLUSION_BY_RESOURCE_TYPES must list all 13 in resourceTypes. "
        "EXCLUSION_BY_RESOURCE_TYPES must list none of the 13 in "
        "exclusionByResourceTypes.resourceTypes. Fails if there is no recorder or it leaves any of "
        "the 13 out.",
    ),
    "SRA-SECURITYHUB-02": (
        "Check evaluates if Security Hub describe organization configuration has "
        "AutoEnableStandards set to true.",
        "Call securityhub:DescribeOrganizationConfiguration. Under central configuration the check "
        "passes, since configuration policies rather than AutoEnableStandards decide the standards "
        "new member accounts receive. Under local configuration it fails unless AutoEnable is true "
        "and AutoEnableStandards is DEFAULT.",
    ),
}

# Remediation variants whose extracted text is broken, keyed by (check id, variant index) and
# mapped to the text upstream ships and the text that replaces it. Pinned the same way as
# _CHECK_LOGIC_OVERRIDES: the load fails once upstream's text changes.
#
# SRA-SECURITYHUB-06[1] holds two CLI commands, and upstream's sra_securityhub_06.py joins them with
# no separator, so the first command's --service-principal reads "securityhub.amazonaws.comThen,".
_REMEDIATION_OVERRIDES: Mapping[Tuple[str, int], Tuple[str, str]] = {
    ("SRA-SECURITYHUB-06", 1): (
        "Ensure the same account is used as both the Security Hub admin and the Organizations "
        "delegated admin. First, remove the current delegated admin using: aws organizations "
        "deregister-delegated-administrator --account-id {org_admin_id} --service-principal "
        "securityhub.amazonaws.comThen, set the Security Hub admin account as the delegated "
        "admin: aws organizations register-delegated-administrator --account-id {sh_admin_id} "
        "--service-principal securityhub.amazonaws.com",
        "Ensure the same account is used as both the Security Hub admin and the Organizations "
        "delegated admin. First, remove the current delegated admin using: aws organizations "
        "deregister-delegated-administrator --account-id {org_admin_id} --service-principal "
        "securityhub.amazonaws.com\nThen, set the Security Hub admin account as the delegated "
        "admin: aws organizations register-delegated-administrator --account-id {sh_admin_id} "
        "--service-principal securityhub.amazonaws.com",
    ),
}

# The name of the variant ``_REMEDIATION_ADDITIONS`` gives SRA-ORGANIZATIONS-08 and -09 for an
# organization that has no such account at all.
VARIANT_ACCOUNT_ABSENT = "account_absent"

# Remediation variants this package adds for a failure branch upstream has no FAIL for, keyed by
# check id and then by name, and appended after the extracted variants when the registry loads.
# Applied here rather than written into checks.json for the same reason as _REMEDIATION_OVERRIDES:
# regenerating the file must not drop them.
#
# Selected by name through ``added_variant``, never by a literal index, because a regeneration
# appends upstream's new variants after the extracted ones and so moves where an addition lands.
#
# SRA-ORGANIZATIONS-08 and -09 test "this account is in the Security OU". When the customer has
# recorded that the organization has no such account, that is definitively unmet, and upstream's
# variants all assume the account exists (variant 0 is its "--audit-account" CLI artifact).
_REMEDIATION_ADDITIONS: Mapping[str, Mapping[str, str]] = {
    "SRA-ORGANIZATIONS-08": {
        VARIANT_ACCOUNT_ABSENT: (
            "Create a security tooling (audit) account and place it in the Security "
            "organizational unit, creating the Security OU under the organization root first if "
            "it does not exist. In AWS Organizations, create the account (or use Control Tower's "
            "account factory), move it into the Security OU, delegate administration of the "
            "security services to it, and record its 12-digit id as the organization's security "
            "tooling account so the checks that depend on it can be assessed."
        ),
    },
    "SRA-ORGANIZATIONS-09": {
        VARIANT_ACCOUNT_ABSENT: (
            "Create a log archive account and place it in the Security organizational unit, "
            "creating the Security OU under the organization root first if it does not exist. In "
            "AWS Organizations, create the account (or use Control Tower's account factory), move "
            "it into the Security OU, deliver the organization's CloudTrail and Config logs to "
            "it, and record its 12-digit id as the organization's log archive account so the "
            "checks that depend on it can be assessed."
        ),
    },
}


def _load_registry() -> Tuple[Dict[str, Any], Dict[str, CheckDefinition]]:
    """Read and validate checks.json, returning its source block and check index.

    Returns:
        A ``(source, checks_by_id)`` pair.

    Raises:
        FileNotFoundError: If checks.json is missing from the installed package, which means
            the pyproject.toml package-data entry for ``checks/*.json`` was dropped.
        ValueError: If the file declares a schema version this module does not support, its
            ``checks`` key is not a non-empty list, it contains duplicate check ids, or the
            registry and this package's overlays do not cover exactly the same check ids.
    """
    path = _CHECKS_DIR / _REGISTRY_FILE
    if not path.exists():
        raise FileNotFoundError(
            f"check registry not found at {path}; confirm pyproject.toml "
            "[tool.setuptools.package-data] still lists checks/*.json"
        )

    document = json.loads(path.read_text(encoding="utf-8"))
    version = document.get("schema_version")
    if version != SUPPORTED_SCHEMA_VERSION:
        raise ValueError(
            f"check registry schema_version {version!r} is not the supported "
            f"{SUPPORTED_SCHEMA_VERSION!r}; regenerate with bin/extract_check_registry.py"
        )

    # Checked as a non-empty list before it is iterated. A missing key defaults, but a null or
    # wrong-typed one does not: ``{}`` iterates nothing and ``"garbage"`` iterates characters, so
    # a corrupt file would either load a registry of zero checks with no error at all or fail
    # much later, inside from_json, on a value that says nothing about what was actually wrong.
    checks = document.get("checks")
    if not isinstance(checks, list) or not checks:
        # The type names the corruption without quoting the value, which for a "garbage" string
        # would be the whole corrupt file.
        raise ValueError(
            f"check registry 'checks' must be a non-empty list, got {type(checks).__name__}; "
            "regenerate with bin/extract_check_registry.py"
        )

    # Once, before the rows are read, rather than per row: whether a declaration is well formed is
    # a question about the table alone, so ``_evidence_sources`` owns it and this only has to say
    # when to ask.
    assert_declarations(EVIDENCE_SOURCES)

    index: Dict[str, CheckDefinition] = {}
    for row in checks:
        check = CheckDefinition.from_json(row)
        if check.check_id in index:
            raise ValueError(f"duplicate check id in registry: {check.check_id}")
        corrected = _SCOPE_OVERRIDES.get(check.check_id)
        if corrected and corrected != check.scope:
            check = replace(check, scope=corrected)
        check = _correct_check_logic(check)
        check = _correct_remediations(check)
        check = _add_remediations(check)
        sources = EVIDENCE_SOURCES.get(check.check_id)
        if not sources:
            # A check with no declared source is one the planner cannot cost, so it
            # would be routed by whatever the default branch happens to be, the per-account path,
            # the expensive one, chosen by omission rather than by anyone deciding it.
            raise ValueError(
                f"check {check.check_id!r} has no evidence source declared; add it to "
                "checks/_evidence_sources.py, which must classify every row in the registry"
            )
        index[check.check_id] = replace(check, evidence_sources=sources)

    undeclared = sorted(set(EVIDENCE_SOURCES) - set(index))
    if undeclared:
        # The other direction of the gate. A declaration for a row that no longer exists is
        # harmless on its own, but it is also the shape a renumbering takes: the id it was written
        # for is now some other check, whose own declaration this one does not cover.
        raise ValueError(
            f"checks/_evidence_sources.py declares evidence sources for check id(s) not in the "
            f"registry: {undeclared}; the rows were renumbered or removed"
        )

    missing = sorted(set(_SCOPE_OVERRIDES) - set(index))
    if missing:
        # A correction for a row that no longer exists is a correction nothing applies, and the
        # renumbered row it was written for is back to the wrong scope with nothing to say so.
        raise ValueError(
            f"_SCOPE_OVERRIDES names check id(s) not in the registry: {missing}; the rows were "
            f"renumbered or removed, so the corrections need revisiting"
        )

    stale = sorted(
        (
            set(_CHECK_LOGIC_OVERRIDES)
            | {check_id for check_id, _ in _REMEDIATION_OVERRIDES}
            | set(_REMEDIATION_ADDITIONS)
        )
        - set(index)
    )
    if stale:
        raise ValueError(
            f"_CHECK_LOGIC_OVERRIDES, _REMEDIATION_OVERRIDES or _REMEDIATION_ADDITIONS names check "
            f"id(s) not in the registry: {stale}; the rows were renumbered or removed, so the "
            f"corrections need revisiting"
        )

    return document.get("source", {}), index


def _correct_check_logic(check: CheckDefinition) -> CheckDefinition:
    """Replace a row's check_logic when _CHECK_LOGIC_OVERRIDES corrects it.

    Args:
        check: The row as extracted.

    Returns:
        The row with its corrected check_logic, or unchanged when no override names it.

    Raises:
        ValueError: When an override names the row but the extracted text is no longer the text
            it was written to correct, which means upstream changed the row.
    """
    override = _CHECK_LOGIC_OVERRIDES.get(check.check_id)
    if override is None:
        return check
    upstream, corrected = override
    if check.check_logic != upstream:
        raise ValueError(
            f"_CHECK_LOGIC_OVERRIDES corrects {check.check_id!r} from text the registry no longer "
            f"carries; upstream changed the row to {check.check_logic!r}, so review whether the "
            f"override is still needed"
        )
    return replace(check, check_logic=corrected)


def _correct_remediations(check: CheckDefinition) -> CheckDefinition:
    """Replace each of a row's remediation variants that _REMEDIATION_OVERRIDES corrects.

    Args:
        check: The row as extracted.

    Returns:
        The row with its corrected variants, or unchanged when no override names it.

    Raises:
        ValueError: When an override names a variant the row does not have, or whose extracted
            text is no longer the text it was written to correct.
    """
    variants = list(check.remediation_variants)
    for (check_id, index), (upstream, corrected) in _REMEDIATION_OVERRIDES.items():
        if check_id != check.check_id:
            continue
        if index >= len(variants) or variants[index] != upstream:
            found = repr(variants[index]) if index < len(variants) else "no such variant"
            raise ValueError(
                f"_REMEDIATION_OVERRIDES corrects {check_id}[{index}] from text the registry no "
                f"longer carries ({found}), so review whether the override is still needed"
            )
        variants[index] = corrected
    return replace(check, remediation_variants=tuple(variants))


def _add_remediations(check: CheckDefinition) -> CheckDefinition:
    """Append the variants _REMEDIATION_ADDITIONS gives a row.

    Args:
        check: The row, already corrected.

    Returns:
        The row with its added variants after the extracted ones, or unchanged when none is added.

    Raises:
        ValueError: When an added text is already one of the row's variants, which means upstream
            now ships it and the addition would list the same advice twice.
    """
    additions = _REMEDIATION_ADDITIONS.get(check.check_id)
    if not additions:
        return check
    variants = list(check.remediation_variants)
    for name, text in additions.items():
        if text in variants:
            raise ValueError(
                f"_REMEDIATION_ADDITIONS adds {check.check_id} {name!r}, which the registry "
                f"already carries, so remove the addition"
            )
        variants.append(text)
    return replace(check, remediation_variants=tuple(variants))


REGISTRY_SOURCE, _CHECKS = _load_registry()


def get_check(check_id: str) -> Optional[CheckDefinition]:
    """Look up one check by id.

    Args:
        check_id: An SRA check id, e.g. "SRA-CONFIG-01".

    Returns:
        The CheckDefinition, or None if the id is not in the registry.
    """
    return _CHECKS.get(check_id)


def added_variant(check_id: str, name: str) -> int:
    """Look up the index of a remediation variant this package added to a row.

    Args:
        check_id: The check the variant was added to.
        name: The addition's name in ``_REMEDIATION_ADDITIONS``, e.g. ``VARIANT_ACCOUNT_ABSENT``.

    Returns:
        The variant's 0-based index, which is what ``failed(variant=...)`` takes.

    Raises:
        KeyError: When no such addition exists. A predicate naming one that does not is a defect
            here, and an index guessed instead would put another branch's advice on the finding.
    """
    # Looked up on each call in the row get_check returns, not stored at load.
    return _CHECKS[check_id].remediation_variants.index(_REMEDIATION_ADDITIONS[check_id][name])


def all_checks() -> List[CheckDefinition]:
    """Return every check in the registry, in registry order.

    Returns:
        A list of all CheckDefinitions.
    """
    return list(_CHECKS.values())


def checks_for_service(service: str) -> List[CheckDefinition]:
    """Return every check for one service, matched case-insensitively.

    Args:
        service: A service name as it appears in the registry, e.g. "Config".

    Returns:
        The service's checks in registry order; empty if the service is unknown.
    """
    wanted = service.lower()
    return [c for c in _CHECKS.values() if c.service.lower() == wanted]


def known_check_ids() -> frozenset:
    """Return every check id in the registry.

    Returns:
        A frozenset of check ids, for validating a caller-supplied id.
    """
    return frozenset(_CHECKS)
