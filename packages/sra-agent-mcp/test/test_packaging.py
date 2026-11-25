# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Packaging metadata for the public install path.

Mirrors sra-agent-core's test/test_packaging.py; see its docstring for why these fields are
tested here and not by the internal build. This package adds one thing: its dependency on
sra-agent-core is a direct git URL into the same repository (nothing is on an index to
resolve against), and the ref in that URL is the only thing tying the two distributions to
the same release.
"""

import ast
import configparser
import os
import re
import shutil
import sys
import tarfile
import tomllib
import zipfile
from importlib.metadata import packages_distributions, version
from pathlib import Path
from typing import Dict, Iterable, List, Set

import pytest
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from setuptools import build_meta

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
IMPORT_NAME = "sra_agent_mcp"
DIST_NAME = "sra-agent-mcp"
SIBLING_DIST = "sra-agent-core"

# Test files the public tree does not ship, mirroring the `source = "mcp"` test grant's excludes in
# the publish manifest. Each needs something only the internal build has: a file or sibling package
# that is not published, or a test dependency the [test] extra does not declare.
WITHHELD_TESTS = frozenset(
    {
        "test/test_public_tree.py",
        "test/test_publish_src_drift.py",
        "test/test_publish_src.py",
        "test/test_published_text.py",
        "test/test_dependency_parity.py",
        "test/test_kiro_power.py",
        "test/resources/agent-plugins-1.0.0/README.md",
        "test/resources/agent-plugins-1.0.0/mcp.schema.json",
        "test/resources/agent-plugins-1.0.0/plugin.schema.json",
    }
)

# Only the typing marker ships as data; the server has no prompt or check files of its own.
_REQUIRED_DATA = {"py.typed"}

# name @ git+<url>@<ref>#subdirectory=<path>. The ref group is what the sibling test asserts.
_DIRECT_URL = re.compile(
    r"^(?P<name>[A-Za-z0-9._-]+)\s*@\s*git\+(?P<url>\S+?)"
    r"(?:@(?P<ref>[^#\s]+))?(?:#(?P<fragment>\S+))?$"
)


def _requirement_name(spec: str) -> str:
    """The canonical distribution name of a PEP 508 requirement string."""
    return canonicalize_name(Requirement(spec.strip()).name)


# Specifier operators that cap the version from above. A requirement with none of them accepts
# every future release.
_UPPER_BOUND_OPERATORS = frozenset({"<", "<=", "==", "===", "~="})


def _declared_requirements(pyproject: dict) -> List[str]:
    """Every requirement a public build reads: build-system, dependencies and every extra."""
    project = pyproject["project"]
    extras = project.get("optional-dependencies", {})
    return [
        *pyproject["build-system"]["requires"],
        *project["dependencies"],
        *(spec for specs in extras.values() for spec in specs),
    ]


def _unbounded(specs: Iterable[str]) -> List[str]:
    """The requirements in ``specs`` with no upper version bound.

    A direct-URL requirement names one artifact, so it has no version range to bound.
    """
    unbounded = []
    for spec in specs:
        requirement = Requirement(spec)
        operators = {specifier.operator for specifier in requirement.specifier}
        if requirement.url is None and not operators & _UPPER_BOUND_OPERATORS:
            unbounded.append(spec)
    return unbounded


def _assert_the_readme_is_the_long_description(metadata: str) -> None:
    """The README is packaging metadata, not documentation beside it.

    ``readme = "README.md"`` in pyproject makes the file the distribution's Description field, so
    it is read by whoever installs the package whether or not they ever open the repository, and
    a malformed declaration surfaces as a packaging warning rather than a display bug. Checked on
    the built metadata, the wheel's METADATA and the sdist's PKG-INFO, which is what a client
    sees, not the file on disk.
    """
    # A build that writes CRLF would otherwise leave no "\n\n" to split headers from body on.
    metadata = metadata.replace("\r\n", "\n")
    assert "Description-Content-Type: text/markdown" in metadata
    headers, _, body = metadata.partition("\n\n")
    assert "Description:" not in headers, "the README was folded into a header, not the body"
    readme = (PACKAGE_ROOT / "README.md").read_text(encoding="utf-8")
    assert body.strip() == readme.strip(), "METADATA's Description is not the README"


def test_the_readme_check_accepts_metadata_written_with_crlf() -> None:
    readme = (PACKAGE_ROOT / "README.md").read_text(encoding="utf-8")
    metadata = "Metadata-Version: 2.4\nDescription-Content-Type: text/markdown\n\n" + readme
    _assert_the_readme_is_the_long_description(metadata.replace("\n", "\r\n"))


@pytest.fixture(scope="module")
def pyproject() -> dict:
    return tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def sibling_requirement(pyproject: dict) -> str:
    specs = [
        r for r in pyproject["project"]["dependencies"] if _requirement_name(r) == SIBLING_DIST
    ]
    assert len(specs) == 1, f"expected exactly one {SIBLING_DIST} requirement, got {specs}"
    return specs[0]


@pytest.fixture(scope="module")
def built_distributions(tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Path]:
    """Build the wheel and sdist once, from a copy of the source tree.

    setup.cfg is left out because the public tree does not carry it, so these distributions are
    what a public install builds.
    """
    work = tmp_path_factory.mktemp("src-copy")
    for name in ("pyproject.toml", "setup.py", "README.md", "LICENSE", "NOTICE"):
        shutil.copy(PACKAGE_ROOT / name, work / name)
    shutil.copytree(
        PACKAGE_ROOT / "src",
        work / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"),
    )
    out = tmp_path_factory.mktemp("dist")
    cwd = os.getcwd()
    os.chdir(work)
    try:
        wheel = build_meta.build_wheel(str(out))
        sdist = build_meta.build_sdist(str(out))
    finally:
        os.chdir(cwd)
    return {"wheel": out / wheel, "sdist": out / sdist}


def _coverage_value(value: object) -> object:
    """Read a coverage setting: true or false as a boolean, anything else as a list of entries."""
    if isinstance(value, bool):
        return value
    if isinstance(value, list):
        return [str(item) for item in value]
    text = str(value).strip()
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    return [entry.strip() for entry in re.split(r"[,\n]", text) if entry.strip()]


# What setup.cfg may hold: the internal build's own settings. pytest reads pyproject.toml first,
# so a [tool:pytest] section here is ignored; a setuptools [metadata] or [options] entry would
# change the internal build only, because setup.cfg is not published.
_SETUP_CFG_SECTIONS = frozenset(
    {
        "options",
        "aliases",
        "coverage:run",
        "coverage:paths",
        "coverage:html",
        "coverage:xml",
        "flake8",
    }
)
# The build tool's formatter, flake8 and doc build sections, matched by shape so this file, which
# is published, does not name the tools.
_BUILD_TOOL_SECTION = re.compile(r"\w+python_(?:formatters|flake8)|\w+_doc_utils_build_sphinx")
_SETUP_CFG_OPTIONS = frozenset(
    {
        "root_script_source_version",
        "test_command",
        "doc_command",
        "check_format",
        "test_mypy",
        "test_flake8",
    }
)


def _setup_cfg() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.read(PACKAGE_ROOT / "setup.cfg", encoding="utf-8")
    return parser


def _setup_cfg_coverage(section: str) -> Dict[str, object]:
    return {key: _coverage_value(value) for key, value in _setup_cfg()[section].items()}


class TestManifest:
    def test_build_system_is_setuptools_pep517(self, pyproject: dict) -> None:
        assert pyproject["build-system"]["build-backend"] == "setuptools.build_meta"
        assert any(r.startswith("setuptools") for r in pyproject["build-system"]["requires"])

    def test_test_extra_declares_what_a_public_clone_needs_to_run_pytest(
        self, pyproject: dict
    ) -> None:
        extra = {
            _requirement_name(r) for r in pyproject["project"]["optional-dependencies"]["test"]
        }
        assert {"pytest", "pytest-cov", "setuptools", "packaging"} <= extra

    def test_zip_safe_is_false(self, pyproject: dict) -> None:
        assert pyproject["tool"]["setuptools"]["zip-safe"] is False

    @pytest.mark.skipif(
        not (PACKAGE_ROOT / "Config").is_file(),
        reason="internal build only: Config is not part of the published tree",
    )
    def test_config_interfaces_major_matches_release_major(self, pyproject: dict) -> None:
        config = (PACKAGE_ROOT / "Config").read_text(encoding="utf-8")
        match = re.search(r"^\s*interfaces\s*=\s*\((\d+)\.(\d+)\)\s*;", config, re.MULTILINE)
        assert match, "Config has no interfaces declaration"
        assert match.group(1) == pyproject["project"]["version"].split(".")[0]

    @pytest.mark.skipif(
        not (PACKAGE_ROOT / "setup.cfg").is_file(),
        reason="internal build only: setup.cfg is not part of the published tree",
    )
    def test_setup_cfg_measures_what_pyproject_measures(self, pyproject: dict) -> None:
        # coverage.py reads only the first of setup.cfg and pyproject.toml with coverage settings,
        # so the internal build never reads [tool.coverage.run].
        tables = set(pyproject["tool"]["coverage"])
        assert tables <= {"run", "paths"}, (
            f"[tool.coverage] tables {sorted(tables)}: a table other than run and paths needs a "
            "matching setup.cfg section and a check here"
        )
        expected = {
            key: _coverage_value(value)
            for key, value in pyproject["tool"]["coverage"]["run"].items()
        }
        assert _setup_cfg_coverage("coverage:run") == expected

    @pytest.mark.skipif(
        not (PACKAGE_ROOT / "setup.cfg").is_file(),
        reason="internal build only: setup.cfg is not part of the published tree",
    )
    def test_setup_cfg_maps_every_path_pyproject_maps(self, pyproject: dict) -> None:
        internal = _setup_cfg_coverage("coverage:paths")
        for name, aliases in pyproject["tool"]["coverage"]["paths"].items():
            assert name in internal, f"setup.cfg [coverage:paths] has no {name}"
            # coverage.py reports every alias under the first entry, so the two must agree on it.
            assert internal[name][0] == aliases[0], name
            assert set(aliases) <= set(internal[name]), name

    @pytest.mark.skipif(
        not (PACKAGE_ROOT / "setup.cfg").is_file(),
        reason="internal build only: setup.cfg is not part of the published tree",
    )
    def test_setup_cfg_holds_only_the_internal_build_settings(self) -> None:
        cfg = _setup_cfg()
        sections = [
            name
            for name in cfg.sections()
            if name not in _SETUP_CFG_SECTIONS and not _BUILD_TOOL_SECTION.fullmatch(name)
        ]
        assert not sections, f"setup.cfg sections that belong in pyproject.toml: {sections}"
        options = sorted(set(cfg["options"]) - _SETUP_CFG_OPTIONS)
        assert not options, f"setup.cfg [options] keys that belong in pyproject.toml: {options}"


class TestVersionBounds:
    @staticmethod
    def _manifest() -> dict:
        return {
            "build-system": {"requires": ["setuptools>=77,<85"]},
            "project": {
                "dependencies": ["boto3>=1,<2"],
                "optional-dependencies": {"test": ["pytest>=8,<9"]},
            },
        }

    def test_every_declared_requirement_has_an_upper_bound(self, pyproject: dict) -> None:
        requirements = _declared_requirements(pyproject)
        assert requirements
        assert not _unbounded(requirements), "requirements with no upper bound"

    def test_the_test_extra_setuptools_range_equals_build_system_requires(
        self, pyproject: dict
    ) -> None:
        def setuptools_ranges(specs: Iterable[str]) -> List[SpecifierSet]:
            return [Requirement(s).specifier for s in specs if _requirement_name(s) == "setuptools"]

        build = setuptools_ranges(pyproject["build-system"]["requires"])
        test = setuptools_ranges(pyproject["project"]["optional-dependencies"]["test"])
        assert len(build) == 1
        assert test == build

    @pytest.mark.parametrize(
        "path",
        [
            ("build-system", "requires"),
            ("project", "dependencies"),
            ("project", "optional-dependencies", "test"),
        ],
    )
    def test_an_unbounded_requirement_is_found_in_every_section(self, path: tuple) -> None:
        manifest = self._manifest()
        section = manifest
        for key in path:
            section = section[key]
        section.append("wheel>=0.40")
        assert _unbounded(_declared_requirements(manifest)) == ["wheel>=0.40"]

    def test_a_manifest_without_extras_is_read(self) -> None:
        manifest = self._manifest()
        del manifest["project"]["optional-dependencies"]
        assert _declared_requirements(manifest) == ["setuptools>=77,<85", "boto3>=1,<2"]

    @pytest.mark.parametrize(
        "path",
        [
            ("build-system",),
            ("build-system", "requires"),
            ("project",),
            ("project", "dependencies"),
        ],
    )
    def test_a_manifest_missing_a_required_table_is_rejected(self, path: tuple) -> None:
        manifest = self._manifest()
        parent = manifest
        for key in path[:-1]:
            parent = parent[key]
        del parent[path[-1]]
        with pytest.raises(KeyError):
            _declared_requirements(manifest)

    @pytest.mark.parametrize("spec", ["setuptools>=77", "packaging", "mcp>1", "boto3>=1,!=1.5"])
    def test_a_range_without_an_upper_bound_is_reported(self, spec: str) -> None:
        assert _unbounded([spec]) == [spec]

    @pytest.mark.parametrize(
        "spec",
        [
            "setuptools>=77,<85",
            "boto3==1.43.116",
            "click~=8.5",
            "pytest<=9",
            "jsonschema==4.*",
            "sra-agent-core @ git+https://example.com/repo@v1#subdirectory=core",
        ],
    )
    def test_a_bounded_or_direct_url_requirement_is_accepted(self, spec: str) -> None:
        assert _unbounded([spec]) == []

    def test_a_malformed_requirement_is_rejected(self) -> None:
        with pytest.raises(InvalidRequirement):
            _unbounded(["setuptools >>= 77"])


class TestSiblingRelease:
    """The two distributions release in lockstep and nothing generates either version.

    The installed sra-agent-core is read rather than its source tree: in the internal build the
    sibling's checkout is not available, but its installed build is, and that is
    also what an internal change to Core's version looks like from here.
    """

    def test_versions_match_the_installed_sibling(self, pyproject: dict) -> None:
        assert pyproject["project"]["version"] == version(SIBLING_DIST), (
            "sra-agent-mcp and sra-agent-core declare different versions; both pyproject.toml "
            "files are bumped together"
        )

    def test_sibling_dependency_is_a_direct_url_pinned_to_this_release(
        self, pyproject: dict, sibling_requirement: str
    ) -> None:
        # GIT-CHANNEL-SPECIFIC (see pyproject.toml): remove before any PyPI upload.
        match = _DIRECT_URL.match(sibling_requirement)
        assert match, f"not a direct git URL requirement: {sibling_requirement!r}"
        # An omitted ref resolves the repository's default branch, which installs mcp at a
        # release tag against unreleased core with no error. Verified with uv 0.12.
        assert match.group("ref"), f"no @<ref> in {sibling_requirement!r}"
        assert match.group("ref") == f"v{pyproject['project']['version']}"
        assert match.group("fragment") == f"subdirectory=packages/{SIBLING_DIST}"

    def test_uv_resolves_the_sibling_from_the_published_checkout_layout(
        self, pyproject: dict
    ) -> None:
        # The path is relative to packages/sra-agent-mcp in the published tree, so it must name
        # the sibling's published directory, not its internal package name. It cannot be checked
        # against the filesystem here: the internal checkout names the sibling differently.
        source = pyproject["tool"]["uv"]["sources"][SIBLING_DIST]
        assert source["path"] == f"../{SIBLING_DIST}", source
        assert source.get("editable") is True


class TestDeclaredDependenciesMatchImports:
    """The deptry check, in-process: deptry is not available to the internal build."""

    @staticmethod
    def _imported_top_levels(paths: Iterable[Path] = ()) -> Set[str]:
        names: Set[str] = set()
        for path in paths or (PACKAGE_ROOT / "src" / IMPORT_NAME).rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names.update(alias.name.split(".")[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names.add(node.module.split(".")[0])
        names -= sys.stdlib_module_names
        names.discard(IMPORT_NAME)
        return names

    def test_every_third_party_import_is_a_declared_dependency(self, pyproject: dict) -> None:
        declared = {_requirement_name(r) for r in pyproject["project"]["dependencies"]}
        dist_of = packages_distributions()
        undeclared = {}
        for module in sorted(self._imported_top_levels()):
            dists = {canonicalize_name(d) for d in dist_of.get(module, [])}
            if not dists & declared:
                undeclared[module] = sorted(dists) or "<no installed distribution>"
        assert not undeclared, f"imported from src/ but not in [project.dependencies]: {undeclared}"

    def test_every_declared_dependency_is_imported(self, pyproject: dict) -> None:
        imported = self._imported_top_levels()
        import_names_by_dist: Dict[str, Set[str]] = {}
        for module, dists in packages_distributions().items():
            for dist in dists:
                import_names_by_dist.setdefault(canonicalize_name(dist), set()).add(module)
        unused = [
            r
            for r in pyproject["project"]["dependencies"]
            if not import_names_by_dist.get(_requirement_name(r), set()) & imported
        ]
        assert not unused, f"declared in [project.dependencies] but never imported: {unused}"

    def test_every_third_party_import_in_a_shipped_test_is_declared(self, pyproject: dict) -> None:
        # A public clone's `pytest` has only [project.dependencies] and the [test] extra, while
        # the internal build has every test-dependency, so a missing [test] entry fails nowhere
        # but the public CI.
        project = pyproject["project"]
        requirements = project["dependencies"] + project["optional-dependencies"]["test"]
        declared = {_requirement_name(r) for r in requirements}
        tests = PACKAGE_ROOT / "test"
        shipped = [
            path
            for path in tests.rglob("*.py")
            if path.relative_to(PACKAGE_ROOT).as_posix() not in WITHHELD_TESTS
        ]
        local = {path.stem for path in shipped}
        dist_of = packages_distributions()
        undeclared = {}
        for module in sorted(self._imported_top_levels(shipped) - local):
            dists = {canonicalize_name(d) for d in dist_of.get(module, [])}
            if not dists & declared:
                undeclared[module] = sorted(dists) or "<no installed distribution>"
        assert not undeclared, f"imported from a shipped test but not declared: {undeclared}"


class TestBuiltDistributions:
    def test_wheel_metadata_carries_the_public_install_fields(
        self, built_distributions: Dict[str, Path], sibling_requirement: str
    ) -> None:
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            names = whl.namelist()
            metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
            metadata = whl.read(metadata_name).decode("utf-8")
            entry_points_name = next(n for n in names if n.endswith(".dist-info/entry_points.txt"))
            entry_points = whl.read(entry_points_name).decode("utf-8")
        assert f"Name: {DIST_NAME}" in metadata
        assert "Requires-Python: >=3.12" in metadata
        _assert_the_readme_is_the_long_description(metadata)
        # The direct URL must reach METADATA with its ref and subdirectory intact; that is
        # what uv resolves. setuptools re-spells `name @ url` as `name@ url`, so compare the
        # parsed parts rather than the string.
        sibling_lines = [
            line[len("Requires-Dist:") :].strip()
            for line in metadata.splitlines()
            if line.startswith("Requires-Dist:") and _requirement_name(line[14:]) == SIBLING_DIST
        ]
        assert len(sibling_lines) == 1, sibling_lines
        written = _DIRECT_URL.match(sibling_lines[0])
        expected = _DIRECT_URL.match(sibling_requirement)
        assert written and expected, (sibling_lines[0], sibling_requirement)
        assert written.group("url", "ref", "fragment") == expected.group("url", "ref", "fragment")
        assert f"{DIST_NAME} = {IMPORT_NAME}.server:main" in entry_points

    def test_wheel_carries_the_license_and_notice(
        self, built_distributions: Dict[str, Path]
    ) -> None:
        # Compared byte for byte with the committed files, so the wheel cannot ship a stale or
        # edited copy of either.
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            names = whl.namelist()
            metadata_name = next(n for n in names if n.endswith(".dist-info/METADATA"))
            metadata = whl.read(metadata_name).decode("utf-8").splitlines()
            dist_info = metadata_name.rsplit("/", 1)[0]
            shipped = {
                name: whl.read(f"{dist_info}/licenses/{name}") for name in ("LICENSE", "NOTICE")
            }
        assert "License-Expression: Apache-2.0" in metadata
        assert "License-File: LICENSE" in metadata
        assert "License-File: NOTICE" in metadata
        # PEP 639 forbids a License classifier beside License-Expression; nothing should add one.
        assert not [line for line in metadata if line.startswith("Classifier: License ::")]
        for name, content in shipped.items():
            assert content == (PACKAGE_ROOT / name).read_bytes(), f"{name} in wheel differs"

    def test_wheel_contains_py_typed_and_nothing_else_as_data(
        self, built_distributions: Dict[str, Path]
    ) -> None:
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            names = set(whl.namelist())
        prefix = f"{IMPORT_NAME}/"
        for rel in _REQUIRED_DATA:
            assert prefix + rel in names, f"{rel} missing from wheel"
        non_py = {n for n in names if n.startswith(prefix) and not n.endswith(".py")}
        assert non_py == {prefix + rel for rel in _REQUIRED_DATA}, non_py

    def test_sdist_contains_the_same_data_files(self, built_distributions: Dict[str, Path]) -> None:
        with tarfile.open(built_distributions["sdist"]) as tar:
            names = set(tar.getnames())
        roots = {n.split("/")[0] for n in names}
        assert len(roots) == 1, roots
        root = next(iter(roots))
        assert root.startswith(f"{DIST_NAME.replace('-', '_')}-"), root
        prefix = f"{root}/src/{IMPORT_NAME}/"
        for rel in _REQUIRED_DATA:
            assert prefix + rel in names, f"{rel} missing from sdist"
        assert f"{root}/pyproject.toml" in names
        assert f"{root}/LICENSE" in names
        assert f"{root}/NOTICE" in names

    def test_sdist_metadata_carries_the_public_install_fields(
        self, built_distributions: Dict[str, Path]
    ) -> None:
        # The same checks as the wheel's METADATA, on the sdist's root PKG-INFO: that is the copy
        # build tools and package indexes read, where the one under src/*.egg-info is setuptools'
        # own. A wheel built from this sdist takes its Description from the README.md inside it,
        # so the file has to ship too, not only the PKG-INFO that already carries it.
        with tarfile.open(built_distributions["sdist"]) as tar:
            names = set(tar.getnames())
            root = next(iter({n.split("/")[0] for n in names}))
            assert f"{root}/PKG-INFO" in names, "the sdist has no root PKG-INFO"
            member = tar.extractfile(f"{root}/PKG-INFO")
            assert member is not None, "the sdist's root PKG-INFO is not a regular file"
            metadata = member.read().decode("utf-8")
        assert f"{root}/README.md" in names
        assert f"Name: {DIST_NAME}" in metadata
        assert "Requires-Python: >=3.12" in metadata
        _assert_the_readme_is_the_long_description(metadata)
