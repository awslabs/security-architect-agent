# Changelog

Every release is listed here, newest first, in the
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) format, and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). One version covers the server, the
tool library, the templates and the corpus. See
[SUPPORT.md](SUPPORT.md#versions-and-compatibility) for what each part of the version promises.

Read a release's entry before you update. These sections say what you have to do, not only what
changed, and a section appears only when the release has something under it:

- **Breaking changes:** what stops working until you change your setup. Only in a major version.
- **Deprecated:** what a later major version will remove, and what to use instead.
- **Templates changed:** which stacks to update ([Updating](README.md#updating)).
- **Permissions added:** each new action a role needs, and which role.
- **Corpus changed:** whether to upload and ingest the corpus again.
- **Checks changed:** checks added, removed or graded differently, which can change a report
  without anything in your organization changing.
- **File-format changes:** files in `.sra/` that this release writes differently. Copy `.sra/`
  first if you might go back to an earlier release.
- **Added**, **Changed**, **Fixed** and **Security**, as Keep a Changelog defines them.

## [Unreleased]

## [1.0.0]

### Added

- The first public release: the MCP server and tool library, the assessment and operator role
  templates, the knowledge base template, and the SRA corpus.
