# Support

## Where to go

- **Bugs and questions:** open an issue using one of the templates. Issues are triaged by the
  project's maintainers, listed in [CONTRIBUTORS.md](CONTRIBUTORS.md).
- **Security vulnerabilities:** follow [SECURITY.md](SECURITY.md). Never a public issue.
- **AWS Support does not handle this project.** Open an issue here, or follow
  [SECURITY.md](SECURITY.md) for a vulnerability.

## What to expect

There are three separate commitments here, because they answer three different questions.

1. **Vulnerability reports** are handled by AWS Security under [SECURITY.md](SECURITY.md). Their
   response and disclosure timeline is theirs, not this project's.
2. **First response to an issue:** an acknowledgement within 5 business days. An
   acknowledgement means someone has read it. It is not a diagnosis or a fix date.
   Business days are Monday to Friday, US Eastern time, excluding US public holidays.
3. **Fixes carry no delivery commitment.** A fix ships in a release, and it reaches your
   installation only when you reinstall at that release's tag. Nothing updates an existing
   installation for you, so watch this repository's releases to learn when one is available.

## Versions and compatibility

- **One version for everything.** Each release has one version number, `vMAJOR.MINOR.PATCH`,
  covering the server, the tool library, the templates and the corpus.
- **Use one release throughout.** A release's server, templates and corpus are tested together,
  and only that combination is. Install the server, deploy the templates and upload the corpus
  from the same release.
- **Breaking changes wait for a major version.** Removing or renaming a tool, a tool parameter, a
  setting, or a template parameter or output, and any change that stops a release reading files an
  earlier one saved in `.sra/`, happens only in a new major version.
- **Deprecation comes first.** Anything to be removed is marked deprecated in
  [CHANGELOG.md](CHANGELOG.md) for at least one release before the major version that removes it.
- **A minor release can add permissions.** Its changelog lists them, and until you update the
  template, the agent names each missing one in the check it could not run.

## Before you file

The natural things to attach to a bug report here are the worst things to post publicly. The
contents of `.sra/`, findings exports, and the activity log are a written record of an
organization's security gaps. Describe what happened instead, and redact account IDs and ARNs
from anything you paste. The issue templates repeat this.

If an issue or comment does expose account IDs, ARNs, `.sra/` contents or exports, a maintainer
edits it to remove them or hides the comment. If an issue reports a vulnerability, a maintainer
removes the details and points you to [SECURITY.md](SECURITY.md).
