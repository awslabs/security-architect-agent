This package's tests are pytest tests (http://pytest.org/). They ship with the source, and the
`test` extra in `pyproject.toml` declares what they need, so from this package's directory:

```
$ uv run --python 3.12 --extra test pytest
```

To run a single test, or a subset of tests, use pytest's own selection options:

```
$ uv run --python 3.12 --extra test pytest -k TEST_PATTERN
```

To debug a failing test, `--pdb` drops into the Python debugger on the failure.

## Writing tests

Place test files in this directory, using file names that start with `test_`. Fixtures shared
across files live in `conftest.py`. The suite must pass on Linux, macOS and Windows: read and
write text with `encoding="utf-8"`, build paths with `pathlib`, and skip only where the behaviour
under test does not exist on that platform, never because the setup was written for one.

The `test` module is not directly importable from a test; use relative imports inside test cases.
