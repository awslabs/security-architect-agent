# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Packaging metadata for the public install path.

pyproject.toml carries the metadata a standard build frontend (uv, pip, build) consumes:
[build-system], requires-python, dependencies, and the test extra. The internal build never
reads those fields, so nothing in it fails when they are wrong -- the failure lands on
a customer's first `uvx` install. These tests are the only thing standing between the two.

The wheel and sdist are built in-process with the PEP 517 backend the public install would
call (setuptools.build_meta), from a copy of the tree in a tmp dir so the build touches
neither the source tree nor its build/ directory. That is the same backend version the
internal build uses, so what passes here is what a customer's frontend builds -- with the
one caveat that uv resolves `[build-system] requires` from PyPI, and may pick a newer one.
"""

import ast
import configparser
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from importlib.metadata import packages_distributions
from pathlib import Path
from typing import Dict, Iterable, List, Set

import pytest
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from setuptools import build_meta

PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def is_internal_build(package_root: Path = PACKAGE_ROOT) -> bool:
    """Whether this package is the internal build rather than the published tree.

    Config marks the internal build: the publish step never ships it, so a tree with Config is
    the internal build and a tree without it is the published one. This says nothing about
    whether the build step has run.
    """
    return (package_root / "Config").is_file()


# setup.cfg is committed beside Config and the publish step never ships it either.
_needs_setup_cfg = pytest.mark.skipif(
    not is_internal_build(),
    reason="internal build only: setup.cfg is not part of the published tree",
)


def repo_root(package_root: Path = PACKAGE_ROOT) -> Path:
    """Where the files the public tree puts at its repository root are read from.

    In the internal build they sit inside this package. In the published tree they sit at the
    repository root, two levels above it.
    """
    return package_root if is_internal_build(package_root) else package_root.parents[1]


IMPORT_NAME = "sra_agent_core"
DIST_NAME = "sra-agent-core"

# Imports resolved transitively through a declared dependency rather than their own entry:
# import name -> the declared distribution whose install_requires guarantees it. botocore is
# pinned to an exact minor by boto3, so declaring it separately adds nothing to resolution and
# would drift from Config, which makes the same choice explicitly. s3transfer is boto3's upload
# manager, which test_ingest_custom_context.py drives for real. Add an entry here only for
# an import the provider requires unconditionally; test_provided_by_names_real_transitive_
# dependencies fails on one it does not, so the map cannot outlive the dependency tree.
_PROVIDED_BY = {"botocore": "boto3", "s3transfer": "boto3"}

# Test files the public tree does not ship.
WITHHELD_TESTS = frozenset(
    {
        "test/test_publish_src.py",
        "test/test_published_text.py",
        "test/test_dependency_parity.py",
    }
)

# Files that must ship in every built distribution. prompts/__init__.py loads every prompt at
# import via Path(__file__).parent, so a missing one is a FileNotFoundError on import, not a
# missing feature. checks/ holds exactly one data file, asserted by name rather than by glob.
_REQUIRED_DATA = {"py.typed", "checks/checks.json"}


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


# One `pip install` command, with backslash-continued lines joined.
_PIP_INSTALL = re.compile(r"pip install ((?:[^\n\\]|\\\n)+)")
# An exact pin: a distribution name, optional extras, `==` and a version without a wildcard.
_EXACT_PIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?==[^\s*,<>=!~]+")


def _pip_install_arguments(text: str) -> List[List[str]]:
    """The arguments of each ``pip install`` command in ``text``."""
    return [match.group(1).replace("\\\n", " ").split() for match in _PIP_INSTALL.finditer(text)]


def _unpinned(arguments: Iterable[str]) -> List[str]:
    """The arguments that are not an exact ``name==version`` pin, options included."""
    return [argument for argument in arguments if not _EXACT_PIN.fullmatch(argument)]


def _prompt_names(names: Set[str], prefix: str) -> Set[str]:
    """The prompt file names under ``<prefix>prompts/`` in an archive listing."""
    head = f"{prefix}prompts/"
    return {n[len(head) :] for n in names if n.startswith(head) and n.endswith(".txt")}


def _source_prompts() -> Set[str]:
    return {p.name for p in (PACKAGE_ROOT / "src" / IMPORT_NAME / "prompts").glob("*.txt")}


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
def built_distributions(tmp_path_factory: pytest.TempPathFactory) -> Dict[str, Path]:
    """Build the wheel and sdist once, from a copy of the source tree.

    Only what the public build reads is copied (manifests, README, license files, src/). setup.cfg
    is left out because the public tree does not carry it, so these distributions are what a
    public install builds. test/ is left out so the copy stays small. setup.py walks
    configuration/ relative to cwd, hence the chdir.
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
        # prompts/__init__.py and checks/_registry.py read files via Path(__file__).parent at
        # import. pip and uv unpack wheels regardless; this pins the declaration, not the install.
        assert pyproject["tool"]["setuptools"]["zip-safe"] is False

    @pytest.mark.skipif(
        not is_internal_build(),
        reason="internal build only: Config is not part of the published tree",
    )
    def test_config_interfaces_major_matches_release_major(self, pyproject: dict) -> None:
        # Asserted, not generated: the interface declaration stays fixed across releases
        # and moves only on a breaking interface change.
        config = (PACKAGE_ROOT / "Config").read_text(encoding="utf-8")
        match = re.search(r"^\s*interfaces\s*=\s*\((\d+)\.(\d+)\)\s*;", config, re.MULTILINE)
        assert match, "Config has no interfaces declaration"
        assert match.group(1) == pyproject["project"]["version"].split(".")[0]

    @_needs_setup_cfg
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

    @_needs_setup_cfg
    def test_setup_cfg_maps_every_path_pyproject_maps(self, pyproject: dict) -> None:
        internal = _setup_cfg_coverage("coverage:paths")
        for name, aliases in pyproject["tool"]["coverage"]["paths"].items():
            assert name in internal, f"setup.cfg [coverage:paths] has no {name}"
            # coverage.py reports every alias under the first entry, so the two must agree on it.
            assert internal[name][0] == aliases[0], name
            assert set(aliases) <= set(internal[name]), name

    @_needs_setup_cfg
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


class TestPinnedInstallCommands:
    @pytest.mark.parametrize("relpath", ["README.md", "bin/extract_check_registry.py"])
    def test_every_pip_install_pins_each_package(self, relpath: str) -> None:
        commands = _pip_install_arguments((PACKAGE_ROOT / relpath).read_text(encoding="utf-8"))
        assert commands, f"{relpath} has no pip install command"
        for arguments in commands:
            assert arguments, f"{relpath}: a pip install command names no package"
            assert not _unpinned(arguments), f"{relpath}: not pinned: {_unpinned(arguments)}"

    def test_continued_lines_are_read_as_one_command(self) -> None:
        text = "pip install a==1 \\\n    b==2\nnext line\npip install c==3\n"
        assert _pip_install_arguments(text) == [["a==1", "b==2"], ["c==3"]]

    def test_text_without_a_pip_install_has_no_commands(self) -> None:
        assert _pip_install_arguments("python -m venv /tmp/venv\n") == []

    @pytest.mark.parametrize(
        "argument",
        [
            "colorama",
            "boto3>=1",
            "click==8.*",
            "boto3==1.43.116,<2",
            "boto3==1,>=0.9",
            "-r",
            "requirements.txt",
            "tabulate=0.10.0",
        ],
    )
    def test_an_argument_that_is_not_an_exact_pin_is_reported(self, argument: str) -> None:
        assert _unpinned([argument]) == [argument]

    @pytest.mark.parametrize(
        "argument", ["colorama==0.4.6", "boto3[crt]==1.43.116", "tabulate==0.10.0"]
    )
    def test_an_exact_pin_is_accepted(self, argument: str) -> None:
        assert _unpinned([argument]) == []


class TestDeclaredDependenciesMatchImports:
    """The deptry check, in-process: deptry is not available to the internal build.

    Every third-party top-level import under src/ must map to a declared dependency, and
    every declared dependency must be imported. typing_extensions is the instance this
    exists to stop recurring -- it resolved only through the internal build's closure, which a
    customer's install does not have.
    """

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

    @pytest.mark.parametrize("module, provider", sorted(_PROVIDED_BY.items()))
    def test_provided_by_names_real_transitive_dependencies(
        self, module: str, provider: str, pyproject: dict
    ) -> None:
        # The provider must be a declared dependency, and the module's distribution must be in
        # the provider's unconditional requirements -- not behind an extra, which a plain
        # install does not pull in. Read from the installed metadata, so a provider that drops
        # the dependency fails here on the next dependency bump rather than on a customer.
        assert canonicalize_name(provider) in {
            _requirement_name(r) for r in pyproject["project"]["dependencies"]
        }, f"{provider} is not in [project.dependencies]"
        requirements = [Requirement(r) for r in importlib.metadata.requires(provider) or []]
        unconditional = {
            canonicalize_name(req.name)
            for req in requirements
            if req.marker is None or req.marker.evaluate({"extra": ""})
        }
        module_dists = {canonicalize_name(d) for d in packages_distributions().get(module, [])}
        assert module_dists, f"{module} is not installed, so nothing can provide it"
        assert module_dists & unconditional, f"{provider} does not require {module_dists}"

    def test_every_third_party_import_is_a_declared_dependency(self, pyproject: dict) -> None:
        declared = {_requirement_name(r) for r in pyproject["project"]["dependencies"]}
        dist_of = packages_distributions()
        undeclared = {}
        for module in sorted(self._imported_top_levels()):
            if module in _PROVIDED_BY:
                assert canonicalize_name(_PROVIDED_BY[module]) in declared, module
                continue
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
        local = {path.stem for path in shipped} | {
            path.name for path in tests.rglob("*") if path.is_dir()
        }
        dist_of = packages_distributions()
        undeclared = {}
        for module in sorted(self._imported_top_levels(shipped) - local):
            if module in _PROVIDED_BY:
                assert canonicalize_name(_PROVIDED_BY[module]) in declared, module
                continue
            dists = {canonicalize_name(d) for d in dist_of.get(module, [])}
            if not dists & declared:
                undeclared[module] = sorted(dists) or "<no installed distribution>"
        assert not undeclared, f"imported from a shipped test but not declared: {undeclared}"


class TestBuiltDistributions:
    def test_wheel_metadata_carries_the_public_install_fields(
        self, built_distributions: Dict[str, Path], pyproject: dict
    ) -> None:
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            metadata_name = next(n for n in whl.namelist() if n.endswith(".dist-info/METADATA"))
            metadata = whl.read(metadata_name).decode("utf-8")
        assert f"Name: {DIST_NAME}" in metadata
        assert "Requires-Python: >=3.12" in metadata
        _assert_the_readme_is_the_long_description(metadata)
        requires_dist = {
            _requirement_name(line.split(":", 1)[1])
            for line in metadata.splitlines()
            if line.startswith("Requires-Dist:")
        }
        for requirement in pyproject["project"]["dependencies"]:
            assert _requirement_name(requirement) in requires_dist, requirement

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

    def test_wheel_contains_every_prompt_and_the_checks_data(
        self, built_distributions: Dict[str, Path]
    ) -> None:
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            names = set(whl.namelist())
        prefix = f"{IMPORT_NAME}/"
        prompts = _prompt_names(names, prefix)
        assert prompts == _source_prompts()
        for rel in _REQUIRED_DATA:
            assert prefix + rel in names, f"{rel} missing from wheel"

    def test_sdist_contains_the_same_data_files(self, built_distributions: Dict[str, Path]) -> None:
        # A git install builds from source, so this is the customer path, not a secondary
        # artifact. No MANIFEST.in exists: setuptools includes package_data in sdists on its
        # own, and this pins that behaviour to the backend version we build with.
        with tarfile.open(built_distributions["sdist"]) as tar:
            names = set(tar.getnames())
        roots = {n.split("/")[0] for n in names}
        assert len(roots) == 1, roots
        root = next(iter(roots))
        assert root.startswith(f"{DIST_NAME.replace('-', '_')}-"), root
        prefix = f"{root}/src/{IMPORT_NAME}/"
        assert _prompt_names(names, prefix) == _source_prompts()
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

    def test_wheel_imports_and_loads_its_data_in_a_fresh_interpreter(
        self, built_distributions: Dict[str, Path], tmp_path: Path
    ) -> None:
        """Imports the unpacked wheel in a subprocess so prompts and checks load their data from it.

        Unpacked by hand because the internal test lane has no pip; a wheel is a zip in installed
        layout.
        """
        site = tmp_path / "site"
        with zipfile.ZipFile(built_distributions["wheel"]) as whl:
            whl.extractall(site)
        probe = (
            "import json, sra_agent_core\n"
            "from sra_agent_core import prompts\n"
            "from sra_agent_core.checks import _registry\n"
            "print(json.dumps({"
            "'file': sra_agent_core.__file__, "
            "'prompt_bytes': len(prompts.FULL_SYSTEM_PROMPT), "
            "'check_count': len(_registry.all_checks())}))\n"
        )
        # pytest-cov passes COV_CORE_* to children so they report coverage too. Here that would
        # measure the unpacked copy as a second, untested sra_agent_core and halve the total.
        env = {k: v for k, v in os.environ.items() if not k.startswith("COV_CORE")}
        result = subprocess.run(
            [sys.executable, "-c", probe],
            cwd=site,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stderr
        report = json.loads(result.stdout)
        assert Path(report["file"]).resolve().is_relative_to(site.resolve()), report["file"]
        assert report["prompt_bytes"] > 0
        assert report["check_count"] > 0


@pytest.mark.parametrize("internal", [True, False])
def test_the_config_marker_decides_the_internal_build(tmp_path: Path, internal: bool) -> None:
    if internal:
        (tmp_path / "Config").write_text("")
    assert is_internal_build(tmp_path) is internal
