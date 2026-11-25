This package's tests are pytest tests (http://pytest.org/). They ship with the source, and the
`test` extra in `pyproject.toml` declares what they need, so from the package directory:

```
$ uv run --python 3.12 --extra test pytest
```

To run a single test, or a subset of tests, use pytest's own selection options
(`-k TEST_PATTERN`); `--pdb` drops into the Python debugger on a failure. The suite must pass
on Linux, macOS and Windows; the package README's "Running the tests" section says which skips
are legitimate and how to keep a new test portable.

## Mocking Strategy

Tests prefer **moto** (`@mock_aws`) for realistic AWS service simulation over
`unittest.mock.patch`. Moto gives real boto3 client behavior without fragile
patch paths. Use patching only when moto cannot support the scenario:

| Test file | Approach | Reason |
|---|---|---|
| `test_config_service.py` | moto (`@mock_aws`) | Config APIs are fully supported |
| `test_organizations.py` | moto (`@mock_aws`) | Organizations APIs are fully supported |
| `test_retrieve_knowledge.py` | `@patch` | moto does not support `bedrock-agent-runtime:Retrieve` |
| `test_safe_call.py` | `@patch` | Error-injection paths (throttle retries, expired creds, partial failures) require precise control over error codes that moto cannot simulate |
| `test_client.py` | `@patch` | Asserts on the boto3 client cache and its `Config`, so it must observe the constructor call itself |
| `test_export_schema_conformance.py` | `@patch` on the findings seeding path only | Exports are local file I/O, so both export paths and the whole user-story half run unmocked. The three patches (`caller_account_id`, `account_names`, `now_iso`) cover the one AWS call `record_findings` makes plus its clock, same as `test_export_findings.py` |

`test_response.py`, `test_contracts.py`, and `test_constants.py` need no mocking, they
exercise pure helpers.

## Export conformance

`test_export_schema_conformance.py` pins the *shape* of the four export files against the schemas
in `export_schemas.py`, which is a helper module rather than a test module. Two things to know
before editing either:

- **The schemas are written out by hand and must not be derived from `CSV_COLUMNS` /
  `STORY_FIELD_NAMES`.** A derived schema would lose a column at the same moment the export does,
  leaving the suite green while a customer's importer broke.
- **`TestTheSchemaMatchesTheCodesDeclarations` is what keeps that hand copy honest.** A column
  added on either side fails there, naming which side moved. Do not delete it to "remove
  duplication" — the duplication is the mechanism.

When adding new service tools, prefer moto if the service is supported.
Check [moto's implementation status](https://docs.getmoto.org/en/latest/docs/services/index.html)
before choosing a mocking approach.

## Layout

Most tests live directly in this directory. `assess/` is the one subdirectory: the files
covering `sra_agent_core.assess` plus `assess_shape.py`, the shared verdict-shape properties the
five service files call. It exists because those tests are one subsystem and the flat directory
was becoming hard to scan, not because pytest needs it.

Two things to know before adding a subdirectory of your own:

- **No `__init__.py`.** Pytest's default import mode puts each test file's own directory on
  `sys.path`, which is what lets `assess/test_assess_config.py` do `from assess_shape import ...`
  and lets several files here do `from conftest import ...`. Adding `__init__.py` would make those
  package-relative and break them.
- **Basenames must stay unique across the whole tree** for the same reason — two files named
  `test_scope.py` in different subdirectories collide on import.

Fixtures in this directory's `conftest.py` are visible to subdirectories, so `assess/` needs no
`conftest.py` of its own.

## Writing tests

Place test files in this directory, using file names that start with `test_`. Shared fixtures
live in `conftest.py`, which subdirectories see without one of their own. Do not add
`__init__.py` to this directory or any subdirectory: see [Layout](#layout) for why the imports
depend on its absence.
