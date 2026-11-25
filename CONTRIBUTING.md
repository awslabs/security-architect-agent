# Contributing

Bug reports, fixes and improvements are welcome. Please read how pull requests are handled first,
because it is not the usual flow.

## How pull requests are handled

This repository is published from a source tree maintained elsewhere. Each release replaces the
published tree with a fresh snapshot that has no commit history, so a pull request merged here would
be overwritten by the next release. Accepted changes are therefore ported rather than merged:

1. A maintainer reviews the pull request here, in the open, as normal.
2. If it is accepted, the change is ported into the source tree and you are credited in
   [CONTRIBUTORS.md](CONTRIBUTORS.md).
3. The pull request is **closed, not merged**, with a comment naming the release the change will ship
   in. A closed pull request with that comment has been accepted.
4. The change appears here when that release is published.

**A maintainer responds to each pull request within 5 business days.** That includes approving the
CI run of a first-time contributor, which does not start until a maintainer approves it.
Business days are Monday to Friday, US Eastern time, excluding US public holidays.

**Turnaround follows the release cadence, not review speed.** Releases ship as needed, with no fixed
schedule, and an accepted change ships with the next one however quickly it was reviewed.

## Before you open one

- For anything larger than a small fix, open an issue first so the approach can be agreed before you
  write it.
- Run the test suite of each package you changed, twice: in `packages/<package>`, run
  `uv run --python 3.12 --extra test pytest -q`. The second run catches tests that only pass on a
  clean directory.
- Under `uv`, `packages/sra-agent-mcp` takes `sra-agent-core` from the sibling
  `packages/sra-agent-core` directory of your checkout (`[tool.uv.sources]` in its
  `pyproject.toml`), so a change to Core is visible to the MCP tests without a tag or a reinstall.
  `pip` ignores that table and installs Core from the tagged URL in `dependencies`, so use `uv run`
  when a change spans both packages.
- Pull requests run both packages' test suites with that same command, on Linux, macOS and Windows
  with each Python version in `.github/workflows/test.yml`. Each combination reports as its own
  check. A first-time contributor's run starts once a maintainer approves it. The workflow has
  read-only access and no secrets or AWS credentials. A red check is something to fix before review.
- A second check scans the files the pull request changes with detect-secrets, and fails on a
  secret the pull request adds. AWS's documented example access keys are allowed, so use those in
  tests and docs.
- Keep real account IDs, ARNs and output from assessments of real organizations out of tests,
  fixtures and the pull request description.

Security issues do not go through pull requests or issues. See [SECURITY.md](SECURITY.md).

## Licensing

This project is licensed under the [Apache License, Version 2.0](LICENSE). There is no contributor
license agreement to sign. The pull request template carries one sentence confirming that your
contribution can be used, modified, copied and redistributed under the terms of our choice; opening
the pull request with that sentence in place is the confirmation.

Contributors keep the copyright in what they write. If you want that recorded, add a
`Portions Copyright <year> <you or your employer>` line to [NOTICE](NOTICE) in the same pull
request rather than a header on individual files, so the attribution stays in one place. Your
line in [CONTRIBUTORS.md](CONTRIBUTORS.md) is added when the change is ported.

## Code of conduct

This project has adopted the [Amazon Open Source Code of Conduct](https://aws.github.io/code-of-conduct).
