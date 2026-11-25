# Security Architect Agent for AWS

Security Architect Agent for AWS (SA3) is an agentic capability that designs and builds
multi-account security architecture following AWS Security Reference Architecture (AWS SRA) best
practices. SA3 helps speed up your security architecture build by embedding best practices into builder
workflows through natural language interaction. It transforms your security intent into a
recommended architecture and structured implementation following AWS best practices, all while
working in your IDE. The solution adapts to your current state - starting with your AWS
environment, incorporating your organizational requirements and compliance requirements - and
guides you through a structured plan toward a targeted secure end state.

SA3 is an MCP server that assesses an AWS organization against the
[AWS Security Reference Architecture](https://docs.aws.amazon.com/prescriptive-guidance/latest/security-reference-architecture/welcome.html)
(AWS SRA), records the gaps it finds, and helps plan their remediation from SRA guidance held in a
knowledge base in your own account. It runs locally, spawned by an MCP client such as Kiro or
Claude Code, and reads your organization through IAM roles you deploy.

The assessment currently covers five services: AWS Config, AWS CloudTrail, Amazon GuardDuty, AWS
Security Hub and AWS Organizations, with checks ported from
[SRA Verify](https://github.com/awslabs/sra-verify). The AWS SRA covers more services than these,
and one outside the five is not assessed or reported as part of this release, so a clean report
says nothing about it. See [Limitations](packages/sra-agent-core/README.md#limitations) for what
else an assessment does not cover. We will add support for other AWS services in future.

Setup is documented rather than automated. Follow the sections below in order, and confirm each
step before starting the next.

## What you get, and what it takes

There are two tiers, and **stopping at the first gives you assessment without planning.**

- **Tier 1: assessment.** The operator and assessment roles (below) are enough to run the
  assessment, record findings, and export them. No implementation plan can be saved at this tier,
  because plans are grounded in the knowledge base and a plan with no grounding is refused.
- **Tier 2: assessment and planning.** Adds the knowledge base stack and the SRA corpus upload.
  This is what makes guidance retrieval and implementation plans work, and it is what has a
  running cost (see [What it costs](#what-it-costs)).

## Install

### Prerequisites

- **[uv](https://docs.astral.sh/uv/getting-started/installation/).** The server is installed and
  run through it, so a missing `uv` is the first thing that fails. Open a new terminal after
  installing it: the installer does not update the current shell's `PATH`.
- **git.** uv fetches the server from this repository with it.
- **An MCP client:** Kiro or Claude Code, in a version that supports form-mode MCP elicitation
  ([Supported clients](#supported-clients)). Every gated write (saving your answers, exports, saving
  the plan, a reset, an upload and resolving a finding) asks you to approve it in a prompt the
  client shows. A client without it can run assessments, record findings and answer questions, but
  every gated write is refused ([Approving writes](#approving-writes)).
- **Python 3.12 or later, on a supported operating system.** uv downloads CPython 3.12 for the
  server if you do not have it, which is what `--python 3.12` in the commands below asks for. The
  test suites run on CPython 3.12 and 3.15, on Linux, macOS and Windows. Use an operating system
  version its vendor still supports; older ones are not supported.

### Install the server

Install from a release tag. Replace `vX.Y.Z` with the release you are installing, and `<cutoff>` with
the `--exclude-newer` date in the header of that release's `constraints.txt`
(`2026-10-21T00:00:00Z` for `v1.0.0`):

```bash
uv tool install --python 3.12 --exclude-newer '<cutoff>' --constraints 'https://raw.githubusercontent.com/awslabs/security-architect-agent/vX.Y.Z/constraints.txt' --from 'git+https://github.com/awslabs/security-architect-agent@vX.Y.Z#subdirectory=packages/sra-agent-mcp' sra-agent-mcp
```

**Always pin a release tag.** Without `@vX.Y.Z`, uv installs whatever the default branch holds at
that moment, which need not match the templates and corpus you deployed from a release. Nothing
reports the mismatch; the server simply behaves differently from the documentation for your
release.

**Use the same tag in both places.** `--constraints` pins every dependency to the exact version
recorded for that release, in the release's own `constraints.txt`. `--exclude-newer` ignores any
file uploaded after the release's cutoff, such as a wheel added later to a version the file pins.
At the cutoff, uv resolves the ranges the packages declare (for example `boto3>=1,<2`) to these
same versions; the pins keep them even where a later uv would resolve those ranges differently. A
cutoff earlier than the release's own fails on any pinned version released after it.

`uv tool install` is used rather than `uvx` deliberately: `uvx` fetches the tag and resolves its
dependencies on each launch, so it fails without network access.

Check the install, and note the path. Clients need it in full:

```bash
"$(uv tool dir --bin)/sra-agent-mcp" --version
```

#### Networks that re-sign TLS

If your network re-signs TLS with its own certificate authority, as a corporate proxy does, uv and
the server both need to trust it:

- **uv**, when it installs the server: add `--system-certs` to the command, or set
  `UV_SYSTEM_CERTS=true`, to use your operating system's certificate store. Or set `SSL_CERT_FILE`
  to a PEM bundle that includes the proxy's certificate authority, which then replaces uv's own
  certificates. The flag's name has changed between uv versions, so check `uv tool install --help`
  for the one yours takes.
- **The server's AWS calls:** set `AWS_CA_BUNDLE` to the same PEM bundle, in the registration's
  `env` or in the environment Kiro starts from.

### Register it with your client

Use the **absolute** path printed by `uv tool dir --bin`. A client launched from a desktop
shortcut does not inherit your shell's `PATH`, so a bare `sra-agent-mcp` fails to connect.

**Kiro** (`~/.kiro/settings/mcp.json`):

```json
{
  "mcpServers": {
    "sra-agent": {
      "command": "/absolute/path/to/sra-agent-mcp",
      "env": {
        "AWS_PROFILE": "<profile that assumes the operator role>",
        "AWS_REGION": "<region to assess from>",
        "SRA_KNOWLEDGE_BASE_ID": "<SraKnowledgeBaseId>",
        "SRA_KB_REGION": "<knowledge base region>",
        "SRA_KB_PROVENANCE_PARAMETER": "<SraProvenanceParameterName>",
        "SRA_CONTENT_BUCKET": "<SraKnowledgeBaseBucketName>",
        "SRA_KB_DATA_SOURCE_ID": "<data source id>",
        "SRA_KB_GUARDRAIL_ID": "<SraGuardrailId>",
        "SRA_KB_GUARDRAIL_VERSION": "<SraGuardrailVersion>",
        "SRA_AGENT_MANAGEMENT_ROLE": "none"
      }
    }
  }
}
```

**Claude Code:**

```bash
claude mcp add --scope user sra-agent \
  -e AWS_PROFILE=<profile> -e AWS_REGION=<region> \
  -e SRA_KNOWLEDGE_BASE_ID=<kb-id> -e SRA_KB_REGION=<kb-region> \
  -e SRA_KB_PROVENANCE_PARAMETER=<provenance-parameter-name> \
  -e SRA_CONTENT_BUCKET=<bucket> -e SRA_KB_DATA_SOURCE_ID=<data-source-id> \
  -e SRA_KB_GUARDRAIL_ID=<guardrail-id> -e SRA_KB_GUARDRAIL_VERSION=<guardrail-version> \
  -e SRA_AGENT_MANAGEMENT_ROLE=none \
  -- /absolute/path/to/sra-agent-mcp
```

Both examples are for the recommended setup, which runs the agent from the audit account and leaves
the management account without an assessment role. If you deploy the role there instead, leave out
`SRA_AGENT_MANAGEMENT_ROLE`. See [Choose where to run from](#choose-where-to-run-from).

### Environment

Every value is specific to your installation and comes from your own stack outputs. The server
states what it resolved on stderr at startup, and names the tools each missing value disables.

| Variable | Where the value comes from | Needed for |
|---|---|---|
| `AWS_PROFILE` | The local profile that assumes the operator role ([setup step 3](#3-a-local-profile)) | Everything |
| `AWS_REGION` | The region you deployed the assessment role in ([setup step 2](#2-the-assessment-role)). Assessment calls default to it until approved regions are recorded, and then to the first approved region | Everything |
| `SRA_KNOWLEDGE_BASE_ID` | Knowledge base stack output `SraKnowledgeBaseId` | Tier 2 |
| `SRA_KB_REGION` | The region you deployed the knowledge base stack in | Tier 2 |
| `SRA_KB_PROVENANCE_PARAMETER` | Knowledge base stack output `SraProvenanceParameterName` | Tier 2. Without it, an empty answer cannot be told apart from a topic the SRA does not cover, so the agent claims neither, and a story citing a gap the knowledge base returns nothing for is refused at save. The same holds while the parameter cannot be read |
| `SRA_CONTENT_BUCKET` | Knowledge base stack output `SraKnowledgeBaseBucketName` | Tier 2 |
| `SRA_KB_DATA_SOURCE_ID` | Knowledge base stack output `SraDataSourceId` | Custom-context upload |
| `SRA_KB_GUARDRAIL_ID` | Knowledge base stack output `SraGuardrailId` | Tier 2. The knowledge base tools refuse every call while `SRA_KNOWLEDGE_BASE_ID` is set and this is not |
| `SRA_KB_GUARDRAIL_VERSION` | Knowledge base stack output `SraGuardrailVersion` | Tier 2. The knowledge base tools refuse every call while `SRA_KNOWLEDGE_BASE_ID` is set and this is not |
| `SRA_ENABLE_CUSTOM_CONTEXT_INGEST` | `1` to turn on uploading your own documents. Leave it unset otherwise | Custom-context upload. Unset, `sra_ingest_custom_context` and `sra_list_ingested_context` are not registered |
| `SRA_AGENT_MANAGEMENT_ROLE` | `none`, printed by the assessment role stack's `AgentEnvironment` output when you deploy it without a role in the management account ([setup step 2](#2-the-assessment-role)). Leave it unset otherwise | The recommended setup |

**Optional settings.** Leave these unset unless the case described applies:

- **`SRA_KB_STALE_AFTER_DAYS`**: how many days after the corpus was last loaded the agent tells you
  its guidance may be out of date, and to load a newer corpus release if one is available. Defaults
  to 7. The knowledge base changes only when you upload and ingest a corpus
  ([Uploading the corpus](#uploading-the-corpus)), and re-running the upload with the same release
  does not reset the age, since nothing is reloaded.
- **`SRA_AGENT_ROLE_STACK_SET`**: only if you changed `pRoleStackSetName` from its default when you
  first deployed the assessment role. Set it to the same name, or the agent cannot tell an account
  without the role from one that refused it.
- **`SRA_MAX_ACCOUNTS_PER_RUN`**: how many accounts one assessment assumes the assessment role in.
  Defaults to 100. An account past the limit is still graded on every check a delegated
  administrator can read. It loses only the checks that need the role in that account, and the
  report names those accounts and checks. Raise it for a larger organization. The time an
  assessment takes grows with accounts times Regions, which is why each assessment call covers one
  Region.
- **`SRA_ASSESSMENT_DEADLINE_SECONDS`**: how long one assessment call may read AWS before it
  records what it has and answers. Defaults to 100, under the two minutes Kiro gives a tool call.
  Checks it did not reach are reported as not assessed, with `deadline_exceeded`, and their earlier
  findings are kept. Raise it only for a client that allows a longer tool call.
- **`SRA_KB_MIN_SCORE`**: the relevance score a knowledge base passage must reach to be returned,
  when the agent does not set one itself. Defaults to `0.4`, tuned for the published corpus. Set
  too high, every passage is filtered, which the agent reports as matches below the threshold.
- **`SRA_LOG_LEVEL`**: how much the server logs to stderr: `DEBUG`, `INFO`, `WARNING` or `ERROR`,
  in any case. Defaults to `INFO`, and any other value is reported at startup and treated as
  `INFO`. `WARNING` and `ERROR` quiet the server's libraries too. The startup statement, including
  the warnings naming the tools a missing setting disables, is logged in full at every level; the
  setting applies to everything after it. `DEBUG` applies to the agent's own logs only, and adds
  each knowledge base query and the passages it returned. Your MCP client may keep stderr in its
  own log files, so set `DEBUG` only while you are investigating a problem.

### Get the templates and corpus

The CloudFormation templates are in `templates/` and the knowledge base corpus is in `corpus/`, both
at the root of this repository. `corpus/rag/` holds the AWS SRA code examples and the security
business outcomes guidance the implementation plan draws on, and `corpus/strategic/` holds the AWS
SRA prescriptive guidance, one directory per guide. Clone this repository at the same tag you
installed, or download that release's archive. Each release is a fresh snapshot with no history, so
there is nothing to `git pull` between releases: a new release is a new clone or download.

Take the steps below from the README on github.com/awslabs/security-architect-agent at your
release tag, not from the README in your copy. `README.md` is not in `SHA256SUMS`, so a copy
whose files and `SHA256SUMS` were changed can carry changed steps too.

Before you deploy a template or run the corpus upload script, check your copy of `templates/`,
`scripts/` and `corpus/` against the `SHA256SUMS` in the same copy. `SHA256SUMS`, at the root of
this repository, holds the SHA-256 of every file in those three directories. From the root of
your clone or download:

```bash
# Linux
sha256sum --strict -c SHA256SUMS
# macOS
shasum -a 256 --strict -c SHA256SUMS
# Linux and macOS: entries under the three directories that SHA256SUMS does not list
(set -o pipefail; { find templates scripts corpus ! -type d || echo 'find failed'; } | LC_ALL=C sort | LC_ALL=C comm -23 - <(cut -c67- SHA256SUMS | LC_ALL=C sort) | { ! grep .; })
```

```powershell
# Windows (PowerShell). -ne compares case-insensitively: Get-FileHash returns uppercase hex.
& {
    $lines = @(Get-Content -Encoding UTF8 -ErrorAction Stop SHA256SUMS)
    $listed = $lines | ForEach-Object { ($_ -split '  ', 2)[1] }
    $failed = @($lines | Where-Object {
        $hash, $name = $_ -split '  ', 2
        -not $name -or -not (Test-Path -LiteralPath $name -PathType Leaf) -or
            (Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash -ne $hash
    })
    $root = (Get-Location).ProviderPath.TrimEnd('\', '/')
    $unlisted = @(Get-ChildItem templates, scripts, corpus -Recurse -Force -ErrorAction Stop |
        Where-Object { -not $_.PSIsContainer -or $_.LinkType -in 'SymbolicLink', 'Junction' } |
        ForEach-Object { $_.FullName.Substring($root.Length + 1).Replace('\', '/') } |
        Where-Object { $_ -cnotin $listed })
    if ($lines.Count -eq 0 -or $failed.Count -gt 0 -or $unlisted.Count -gt 0) {
        'FAILED:'; $failed; $unlisted
        throw 'SHA256SUMS check failed'
    } else {
        'OK'
    }
}
```

On Linux and macOS every line of `sha256sum -c` (or `shasum -c`) should end in `OK` and it exits
0, and the `find` command prints nothing and exits 0. Otherwise the `find` command prints each file
or link that `SHA256SUMS` does not list, and a `find failed` line if it could not read a directory,
and exits 1. `sha256sum` and `shasum` report a line they cannot parse on stderr and exit 1. In
PowerShell the command prints `OK`, or prints `FAILED:` followed by each line that fails and each
file or link that `SHA256SUMS` does not list, and then throws; it also throws if it cannot read a
directory. A `FAILED` line means that file differs from what `SHA256SUMS` lists or is missing, or,
in PowerShell, that the line is malformed. An unlisted file is not in `SHA256SUMS`. In any of these
cases do not deploy or run anything from the copy, and clone or download the release again.

Opening a checked folder in Finder or File Explorer can create `.DS_Store`, `desktop.ini` or
`Thumbs.db`. The operating system creates these files, so if they are the only unlisted files,
delete them and run the check again.

The repository's `.gitattributes` turns off line-ending conversion, so a checkout keeps the bytes
that `SHA256SUMS` covers.

If your copy came from anywhere other than github.com/awslabs/security-architect-agent, such as a
mirror, an internal share or a colleague, its `SHA256SUMS` could have been changed along with the
files. Check against the release's own instead: fetch it from the release tag, replacing `vX.Y.Z`
with your release, then run the check above.

```bash
curl -fsSL -o SHA256SUMS 'https://raw.githubusercontent.com/awslabs/security-architect-agent/vX.Y.Z/SHA256SUMS'
```

```powershell
Invoke-WebRequest -OutFile SHA256SUMS -Uri 'https://raw.githubusercontent.com/awslabs/security-architect-agent/vX.Y.Z/SHA256SUMS'
```

The check shows that your copy matches the repository at that tag. It does not show that the
repository's own copy is unaltered.

## Set up in AWS

The agent reads your organization through a chain of three identities:

1. You, through a local AWS profile, assume **`SraAgentOperatorRole`** in the audit account or the
   management account.
2. The agent, running as the operator role, reads that account directly and assumes
   **`SraAgentCustomerRole`** in every other account.
3. `SraAgentCustomerRole` makes the read-only calls in that account.

A break anywhere in the chain surfaces as `AccessDenied`, not as a configuration error. So do the
steps in order and confirm each one before starting the next. Each step says what to check and
what an `AccessDenied` at that link means.

**Commercial AWS Regions only.** The agent and the templates support the commercial AWS Regions.
AWS GovCloud (US), the China Regions, the AWS European Sovereign Cloud and the isolated Regions
are not supported.

Run the `aws cloudformation deploy` commands below from the root of your clone, where the templates
are in `templates/`.

### Choose where to run from

Decide this first. It sets which account each step runs in.

| Setup | Operator role and knowledge base in | Assessment role stack deployed from | Management account holds | Management account assessed | Trust into the management account |
|---|---|---|---|---|---|
| **C. From audit, no management role (recommended)** | Audit | Management, or audit with the optional StackSets registration ([step 2](#2-the-assessment-role)) | The StackSet, and two one-time StackSets settings | No: its CloudTrail checks, `SRA-SECURITYHUB-03/06/07` and `SRA-GUARDDUTY-13/14`, and its own Config, GuardDuty and Security Hub checks, are reported unassessed | None |
| B. From audit, with a management role | Audit | Management | `SraAgentCustomerRole`, trusting the audit operator role, and the StackSet | Yes | From the audit account |
| A. From the management account | Management | Management | The operator role, the knowledge base, `SraAgentCustomerRole` and the StackSet | Yes | None; the agent is already there |

You deploy each stack with credentials for the account it goes in. The StackSet always lives in the
management account, even when the audit account creates it.

**C is recommended.** AWS advises keeping workloads and standing access out of the management account
and delegating administration to member accounts instead
([AWS Organizations: delegated administrators](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_delegated_admin.html)).
In C the agent's identity and its knowledge base live in the audit account, and nothing in the
management account trusts the agent. After the one-time setup, nothing runs in or reaches into the
management account.

**What C costs.** The agent still reads your organization's structure and Config's delegated
administrators from the audit account. What it cannot read without a role in the management account
is that account's own configuration: its CloudTrail checks (`SRA-CLOUDTRAIL-*`), Security Hub and
GuardDuty administration (`SRA-SECURITYHUB-03/06/07`, `SRA-GUARDDUTY-13/14`), and its own recorder,
detector and hub. The report lists those as unassessed, never as passing. The interview also cannot
propose your approved regions from the audit account: it reads them from your Control Tower landing
zone, or from billing, and both describe your organization only from the management account, so
in C you are asked for them directly.

**One Region per assessment call.** The agent assesses your approved regions one call at a time,
because one call for many Regions of a large organization takes longer than a client waits for a
tool. The first call takes the first approved region and also covers the organization-wide checks,
and each call says which approved regions are left. A call that runs out of time reports which
checks it did not reach, and the agent runs those again.

**Approved regions, from A only.** Run from the management account, the interview proposes the
regions your Control Tower landing zone governs, or, without one, the regions with spend in the last
three full months excluding security and audit services, and asks you to confirm before saving. It
reads the landing zone for its region list only and does not assess Control Tower. When regions are
already recorded, it tells you about newly governed regions, regions no longer governed, and
ungoverned regions with spend, and asks before changing the list. A change you decline is recorded
and not raised again unless what AWS reports changes. In B, as in C, the agent runs in the audit
account, so nothing is proposed. Cost Explorer bills each API request, and each page of results is a
request. The agent caches the result per account and month for as long as the server runs, so each
time the server starts it makes one billed request (up to five if the results page), then none until
the month changes.

**B grades the management account, and reverses the trust to do it.** The management account's
`SraAgentCustomerRole` trusts the operator role in the audit account, so a compromised audit account
can read the management account's security configuration through it. The role is read-only and trusts
one principal, but the trust flows upward, from audit into management. Choose B if you need those
checks graded and accept that.

**A is for customers already running from the management account,** or planning to integrate with AWS
Control Tower, which runs from the management account. It grades everything with no trust into the
management account, at the cost of keeping the agent and its knowledge base there.

Already on A? See [Moving to the audit account](#moving-to-the-audit-account).

**Running from the audit account needs it to be a delegated administrator,** because Organizations
answers its read calls only to the management account and delegated administrators. In the SRA the
audit account already is one, for GuardDuty and Security Hub. Check from the management account:

```bash
aws organizations list-delegated-administrators \
  --query 'DelegatedAdministrators[].Id' --output text
```

If the audit account is not listed, the agent's report says so as its first error. Step 2 adds one
more registration, for StackSets.

### 1. The operator role

Deploy it in the account you chose to run from. From the audit account:

```bash
aws cloudformation deploy \
  --template-file templates/template-operator.yaml \
  --stack-name SraAgentOperatorRole \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    pManagementAccountId=$(aws organizations describe-organization --query 'Organization.MasterAccountId' --output text) \
    pTrustedPrincipalArns=<ARN of each principal allowed to run the agent>

aws cloudformation describe-stacks --stack-name SraAgentOperatorRole \
  --query 'Stacks[0].Outputs[?OutputKey==`OperatorRoleArn`].OutputValue' --output text
```

From the management account, leave out `pManagementAccountId`.

- **`pTrustedPrincipalArns` has no default, and it is the one control that matters.** The operator
  role can read security configuration in every account in your organization. The principals you
  name here are the only ones who can use it. Name specific roles or users, such as your IAM
  Identity Center permission-set role, separated by commas with no spaces. The template refuses a
  wildcard and the account root.
- **Your organization needs no parameter.** The operator role can assume the assessment role only
  inside its own organization, and only principals in that organization can assume it. Both checks
  use the organization AWS reports for each request, so there is no organization ID to enter.
- **`pRequireMfa`** defaults to `false`. IAM Identity Center sessions often do not present the MFA
  flag even when you signed in with MFA, so turning it on locks those principals out. Turn it on if
  the principals are long-lived IAM users.
- **`pManagementAccountId`** points the operator role's read of the assessment role's rollout at the
  management account, where that StackSet always lives.

**Confirm:** the stack reaches `CREATE_COMPLETE`, and the second command prints the operator role's
ARN. Keep it: step 2 and step 3 both need it.

### 2. The assessment role

The recommended deploy puts the role in every account in your organization, including accounts
that join later, through a service-managed StackSet. The StackSet needs trusted access for
CloudFormation StackSets, which is **two settings**, not one. Enable both from the management
account first:

```bash
aws organizations enable-aws-service-access \
  --service-principal member.org.stacksets.cloudformation.amazonaws.com
aws cloudformation activate-organizations-access

# Check both. The first should list the service principal, the second should say ENABLED.
aws organizations list-aws-service-access-for-organization \
  --query 'EnabledServicePrincipals[].ServicePrincipal' --output text
aws cloudformation describe-organizations-access
```

**Registering the audit account as a StackSets delegated administrator is optional, and it grants far
more than the agent uses.** It lets any principal in the audit account with CloudFormation
permissions create, update and delete service-managed StackSets aimed at any OU or the whole
organization. A StackSet can deploy any template, including administrator IAM roles, into every
member account (not the management account). The agent itself only reads one StackSet, with
`DescribeStackSet` and `ListStackInstances`.

You need the registration only to deploy the assessment role stack from the audit account
(`pDeployFrom=delegated-admin`). With the stack deployed from the management account, the
recommended path, it only changes how the report labels an account whose role cannot be assumed:
`role_not_deployed` with the registration, `access_denied` without it.

If you register it, still from the management account:

```bash
aws organizations register-delegated-administrator \
  --service-principal member.org.stacksets.cloudformation.amazonaws.com \
  --account-id <audit account id>
```

then restrict StackSet writes in the audit account with a service control policy. CloudFormation has
no condition key for `CallAs`, so the policy denies the write actions themselves. Exempt only the role
you deploy `template-org.yaml` with, and only if you deploy it from the audit account; otherwise drop
the `Condition` and deny them outright:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyStackSetWritesInTheAuditAccount",
      "Effect": "Deny",
      "Action": [
        "cloudformation:CreateStackSet",
        "cloudformation:UpdateStackSet",
        "cloudformation:DeleteStackSet",
        "cloudformation:CreateStackInstances",
        "cloudformation:UpdateStackInstances",
        "cloudformation:DeleteStackInstances",
        "cloudformation:ImportStacksToStackSet"
      ],
      "Resource": "*",
      "Condition": {
        "ArnNotLike": {
          "aws:PrincipalArn": "arn:aws:iam::<audit account id>:role/<role that deploys template-org.yaml>"
        }
      }
    }
  ]
}
```

Attach it to the audit account. The agent's operator role needs none of these actions.

Then deploy, **in the region you will set as `AWS_REGION`**. The agent reads the StackSet from that
region to tell an account without the role from an account that refused it.

For the recommended setup, deploy from the management account, and copy the line the last command
prints into the client registration:

```bash
aws cloudformation deploy \
  --template-file templates/template-org.yaml \
  --stack-name SraAgentCustomerRoleOrg \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    pOrganizationRootId=$(aws organizations list-roots --query 'Roots[0].Id' --output text) \
    pSraAgentRoleArn=<OperatorRoleArn from step 1> \
    pIncludeManagementAccountRole=false

aws cloudformation describe-stacks --stack-name SraAgentCustomerRoleOrg \
  --query 'Stacks[0].Outputs[?OutputKey==`AgentEnvironment`].OutputValue' --output text
```

To deploy it from the audit account instead, add `pDeployFrom=delegated-admin` and run the same
command there. That needs the StackSets registration and the service control policy above.

For either of the other setups, deploy from the management account with the defaults, which also
create the role there:

```bash
aws cloudformation deploy \
  --template-file templates/template-org.yaml \
  --stack-name SraAgentCustomerRoleOrg \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    pOrganizationRootId=$(aws organizations list-roots --query 'Roots[0].Id' --output text) \
    pSraAgentRoleArn=<OperatorRoleArn from step 1>
```

`pSraAgentRoleArn` must be the operator role's ARN exactly. It is the only principal the assessment
role trusts. The template refuses `pDeployFrom=delegated-admin` together with the management
account role, because that role is created in the account the stack runs in.

**Confirm, and know what a green stack does not tell you.** `CREATE_COMPLETE` means the StackSet was
created, not that the role exists anywhere. One blocked account must not halt the rollout, so the
StackSet tolerates every account failing and still reports success. The role reaches member
accounts through StackSet operations, which take time in a large organization and run again for
every account that joins later.

The confirmation is the agent's own assessment report, which names every account it could not read
and why:

- **`role_not_deployed`** means the StackSet has not created the role in that account yet, or tried
  and failed. This is expected while the rollout is still running and is reported by design, not as
  an error. Re-run the assessment once the StackSet operation finishes.
- An account whose role is still being created can show as **`access_denied`** until creation
  completes, which is why `aws cloudformation list-stack-instances` is not the confirmation: an
  instance can be listed before its role can be assumed. If an account still shows `access_denied`
  after the rollout finishes, see [What `AccessDenied` means](#what-accessdenied-means).

Targeting specific organizational units instead of the root (`pTargetOrganizationalUnitIds`) is
supported, but accounts outside them get no role, and the agent can no longer tell you which
accounts are missing it: they all report as `access_denied`.

### 3. A local profile

Add a profile to `~/.aws/config` that assumes the operator role from one of the principals you
named in `pTrustedPrincipalArns`:

```ini
[profile sra-agent]
role_arn = <OperatorRoleArn from step 1>
source_profile = <your own profile, for example your IAM Identity Center profile>
```

Set `AWS_PROFILE` to `sra-agent` in the client registration.

**Confirm before starting the client.** The server does not check its identity at startup, so a
wrong profile shows up later as an assessment of the wrong account.

```bash
aws sts get-caller-identity --profile sra-agent
```

The `Arn` must be `arn:aws:sts::<account you chose to run from>:assumed-role/SraAgentOperatorRole/...`.

**`AccessDenied` here**, on `sts:AssumeRole` for `SraAgentOperatorRole`, means one of three things:
the principal behind `source_profile` is not in `pTrustedPrincipalArns`, its account is not in the
same organization as the operator role, or `pRequireMfa` is `true` and the session has no MFA. The
error does not say which.

### What `AccessDenied` means

Once the chain works, the agent reports each account or check it could not read with a reason.
The reason names the failed operation, the AWS error code and what to fix, as in
`guardduty.list_detectors: AccessDeniedException; …`, but not AWS's own message, which can carry
ARNs and endpoint URLs. The full AWS message is in the server's log: Kiro's MCP logs, or the output
of `claude --debug` in Claude Code. What the reason says tells you which link broke:

- **"cannot assume `SraAgentCustomerRole` in `<account>`", reported as `role_not_deployed`:** the
  role is not in that account. Deploy it (step 2), or wait for the StackSet to reach it.
- **`role_not_deployed` naming `SRA_AGENT_MANAGEMENT_ROLE`, for the management account:** expected
  in the recommended setup. Those checks were not attempted because you said there is no role there.
- **`access_denied` for the management account, saying to deploy the role there or set
  `SRA_AGENT_MANAGEMENT_ROLE=none`:** you are running from the audit account and the management
  account has no role that trusts the operator role. Pick one of the two.
- **"the organization's accounts could not be listed", from the audit account:** the audit account
  is not a delegated administrator for any service, so it cannot read the organization. See
  [Choose where to run from](#choose-where-to-run-from).
- **"cannot assume `SraAgentCustomerRole` in `<account>`", reported as `access_denied`:** the
  reason ends one of three ways.
  - **"… is not deployed there, or its trust does not name the operator role, …":** the run has no
    StackSet record of the role in that account, and AWS answers a missing role and a refusing one
    with the same AccessDenied. Check that the role is deployed there (step 2), then its trust as
    below.
  - **"… there refused this agent's identity, …":** the StackSet record shows the role in that
    account, so the role refused the operator role.
  - **"… the agent could not attempt the assume: <reason>":** no AssumeRole was sent, so neither
    the role nor its trust is in question. "no ambient credentials resolved to assume from" and
    "cannot resolve ambient credentials (<error type>)" mean the server's own credentials: check
    `AWS_PROFILE` in the registration and that the profile's login has not expired
    ([setup step 3](#3-a-local-profile)). "not a 12-digit AWS account id" means the account came
    from the request, not from the organization: check the account id you asked about.

  To check the trust: `pSraAgentRoleArn` must be the operator role's ARN exactly, and
  `SRA_AGENT_EXTERNAL_ID` must not be set in the registration. The role expects the ExternalId
  `sra-agent-<its own account id>`, which the agent derives on its own. It also accepts only a
  principal in its own organization, so the operator role's account and the assessed account must
  be in the same organization. Also check for a service control policy or permissions boundary
  denying `sts:AssumeRole`.
- **"`SraAgentCustomerRole` must allow `<action>`":** the role in that account is missing a read.
  Update the assessment role's stack with the template from the release you installed.
- **"the identity this server runs as ... must allow `<action>`":** the same, for the reads of the
  operator role's own account, which it makes directly. Update the operator role's stack.
- **"an explicit deny in a `<policy type>` refused it":** a policy of that type, such as a service
  control policy, denies the read. A grant on the role alone does not fix it; change that policy,
  or run the assessment where it does not apply. IAM names one refusing policy type when several
  refuse, so after that fix the next run's reason can name another policy type, or the grant the
  role lacks.
- **"no `<policy type>` allows it", for a type other than the identity-based policy:** a policy
  of that type, such as a service control policy or a permissions boundary, does not allow the
  read, so a grant on the role alone does not fix it. Allow the read in that policy, or run the
  assessment where it does not apply. "no identity-based policy allows it" means the role that
  made the read is missing it. IAM names one refusing policy type when several refuse, so after
  that fix the next run's reason can name another policy type, or the grant the role lacks.
- **"AWS refused `<action>`":** IAM refused an action other than the one the read is named after,
  such as `kms:Decrypt` behind an encrypted resource, or `s3:ListBucket` for a listing. With no
  policy clause after it, allow that action to the role that made the read. Followed by "no
  `<policy type>` allows it", allow that action in a policy of that type. Followed by "an explicit
  deny in a `<policy type>` refused it", change that policy; an allow does not lift the deny.
- **"this account is not the delegated administrator for that organization-level read":** the
  check needs the account registered as that service's delegated administrator. Register one, or
  run the assessment from it.
- **`ungrounded`, "the knowledge base could not be read (access_denied)":** the operator role is
  missing `bedrock:Retrieve` on the knowledge base, or, for a retrieval that returned passages,
  `bedrock:ApplyGuardrail` on the guardrail or `kms:Decrypt` on its key, which the agent's passage
  screen needs. Deploy the operator role with `pGuardrailId` and `pGuardrailKeyId`. See step 4.

### 4. The knowledge base (Tier 2)

Requirements, before you deploy it:

- **The same account as the operator role**, which in the recommended setup is the audit account.
  The knowledge base stores its vectors in S3 Vectors, and a knowledge base backed by S3 Vectors has
  no resource-based policy, so the operator role can only read one in its own account.
- **A region with Amazon Bedrock Knowledge Bases, Amazon Titan Text Embeddings V2, and Amazon S3
  Vectors.** Check
  [Bedrock Knowledge Bases regions and models](https://docs.aws.amazon.com/bedrock/latest/userguide/knowledge-base-supported.html)
  and [S3 Vectors regions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/s3-vectors-regions-quotas.html).
  The template also needs Amazon Bedrock Guardrails. It has been checked in us-east-1, us-east-2,
  us-west-2, ca-central-1, sa-east-1, eu-central-1, eu-north-1, eu-west-1, eu-west-2, eu-west-3,
  ap-south-1, ap-northeast-1, ap-northeast-2, ap-northeast-3 and ap-southeast-2. It does not work in
  ap-southeast-1, where the stack deploys but the first ingestion fails because Titan Text
  Embeddings V2 is not offered, or in us-west-1. Opt-in regions, China and GovCloud have not been
  checked.
- **`iam:PassRole` on the stack's knowledge base role is read access to the content bucket**,
  including `content/custom/`, where your own uploaded documents go. Anyone who can pass that role
  and create a knowledge base can point one at the bucket, and the bucket cannot tell it apart from
  this one. Grant `iam:PassRole` on that role only to the identities that deploy or update the
  stack, and do not grant it on `*`.

Deploy it in the operator role's account and the region you chose. The template takes no
parameters:

```bash
aws cloudformation deploy \
  --template-file templates/customer-knowledge-base.yaml \
  --stack-name SraAgentKnowledgeBase \
  --region <region> \
  --capabilities CAPABILITY_IAM

aws cloudformation describe-stacks --stack-name SraAgentKnowledgeBase --region <region> \
  --query 'Stacks[0].Outputs' --output table
```

After it deploys, update the operator role stack (step 1) with the knowledge base's outputs, so the
role can use it:

- `pKnowledgeBaseId` = `SraKnowledgeBaseId`, the same value as `SRA_KNOWLEDGE_BASE_ID`: grants
  `bedrock:Retrieve`.
- `pGuardrailId` = `SraGuardrailId` and `pGuardrailKeyId` = `SraGuardrailKeyId`: grant
  `bedrock:ApplyGuardrail` on the guardrail and `kms:Decrypt` on its key, which the agent needs to
  screen each passage a retrieval returns. The stack refuses `pKnowledgeBaseId` without both.
- `pProvenanceParameterArn` = the ARN of the parameter named by `SraProvenanceParameterName`: lets
  the agent say how old the guidance it cites is, and tell an empty or failed load from a topic the
  SRA does not cover.
- For uploading your own documents, `pContentBucketArn` = `SraKnowledgeBaseBucketArn` and
  `pContentKmsKeyArn` = `SraKnowledgeBaseBucketKeyArn`.

Then set the knowledge base variables in the registration ([Environment](#environment)), including
`SRA_KB_PROVENANCE_PARAMETER`, `SRA_KB_GUARDRAIL_ID` = `SraGuardrailId` and
`SRA_KB_GUARDRAIL_VERSION` = `SraGuardrailVersion`, and restart the client. With
`SRA_KNOWLEDGE_BASE_ID` set and either guardrail variable missing, the server starts and says which
one on stderr, and the knowledge base tools refuse every call and name it.

**Confirm:** ask the agent for SRA guidance on any topic. Until the corpus is uploaded (next
section), it says no record of a corpus load was found and how to load one. That answer confirms
the knowledge base answers and the operator role may read the parameter you named.

#### Uploading the corpus

The knowledge base answers nothing until the corpus is loaded. From the root of your clone of this
repository, run the upload script with your own credentials, not the operator role's:

```bash
uv run scripts/upload_corpus.py --stack-name <knowledge base stack> --region <region>
```

It loads `corpus/` from the same clone, the corpus from
[Get the templates and corpus](#get-the-templates-and-corpus). To load another release's, pass
`--corpus-dir` with that release's `corpus/` directory, the one holding `rag/`. The script reads
the stack's outputs, uploads `rag/` and `strategic/` to `content/rag/` and
`content/strategic/` in the content bucket, starts an ingestion job, waits for it to finish, and
records the result in the provenance parameter, which is how the agent knows how old its guidance
is. It never touches `content/custom/`, where your own uploaded documents live. A stack with a
content sync is refused.

The identity running it needs, with `<...>` the stack's outputs:

- `cloudformation:DescribeStacks` on the stack.
- `s3:ListBucket` on the content bucket (`SraKnowledgeBaseBucketArn`), and `s3:GetObject`,
  `s3:PutObject` and `s3:DeleteObject` on `content/rag/*` and `content/strategic/*` in it.
- `kms:GenerateDataKey` on the bucket key (`SraKnowledgeBaseBucketKeyArn`).
- `bedrock:StartIngestionJob` and `bedrock:GetIngestionJob` on the knowledge base
  (`SraKnowledgeBaseArn`).
- `ssm:GetParameter` and `ssm:PutParameter` on the parameter named by `SraProvenanceParameterName`.

It exits 0 only once the ingestion job has finished with no failed or skipped documents.

**Confirm:** once the upload reports the corpus loaded, ask the agent for SRA guidance on any
topic. A working setup answers with passages and their sources.

#### The guardrail

The knowledge base stack creates an Amazon Bedrock guardrail. It is configured with content
filters, prompt-attack detection, blocking of AWS access keys and secret keys, and a profanity
filter. The agent applies it to every knowledge base retrieval, and the knowledge base tools refuse
every call with `SRA_KNOWLEDGE_BASE_ID` set, or a knowledge base named in the call, unless both
`SRA_KB_GUARDRAIL_ID` and `SRA_KB_GUARDRAIL_VERSION` are set. The registration in
[Install](#register-it-with-your-client) sets both. Those filters are what this stack creates, and
a guardrail you name yourself applies whatever it is configured with.

**What it screens.** The query the agent sends, and then each passage that comes back. A guardrail
named on Bedrock's `Retrieve` screens only the query, so the agent also sends each passage through
`ApplyGuardrail` before reading it, as input, which is where the prompt-attack filter runs. A
passage the guardrail blocks is withheld and counted in the result, and one it masks is returned
masked. When the guardrail flags the passages together but none on its own, or flags more than
the passages it masked, they are all returned,
`guardrail_flagged_passages_only_together` and `guardrail_intervened` are true and the agent is
warned, on the topic item as well when the passages are plan guidance. If the screen together
blocked a prompt attack that no passage's own screen blocked, every passage is withheld instead,
even when another passage was withheld on its own, because an attack split across passages passes
each single screen. If a passage's own screen did block the attack, that passage is withheld
and the passages kept are screened together once more, and an attack found there withholds
them too. `guardrail_intervened` is otherwise true only when the query is blocked or a
passage is withheld, so a passage that is only masked leaves it false, unless the passages
screened together were flagged for more than that masking. If a passage cannot be screened,
for example because the operator role lacks `bedrock:ApplyGuardrail` or `kms:Decrypt` on the
guardrail's key, a retrieval that returned passages returns none rather than unscreened ones. The error names the guardrail, and when AWS
rejects the request or refuses `kms:Decrypt` it points at `pGuardrailKeyId`. A retrieval with no
passages makes no ApplyGuardrail call. A plan retrieves up to 8 gaps at a time in us-east-1 and
us-west-2, where the Classic guardrail allows 200 text units a second, and 2 at a time elsewhere,
where it allows 25, so the whole check registry takes about 10 seconds there and about 30 seconds
elsewhere. A gap AWS still throttles after retries is returned with no guidance, listed in
`throttled_topics`, and retrieved again by check id, so it does not fail the plan. A retrieval
with N passages makes one call for all of them and, unless that call finds nothing, one per
passage. Only when a passage's own screen blocked a prompt attack that the call for all of them
blocked too, and at least two passages remain, is there one more call, for the passages kept.

**When it intervenes on the query,** what the agent says depends on what Bedrock still returned:

- **Nothing returned.** The agent tells you the request was blocked by the content guardrail on
  your deployment.
- **Passages returned.** The agent answers only from those passages and tells you the guardrail
  intervened on the request.
- **Every passage below `min_score`.** No passage is left to answer from, and the agent tells you
  the guardrail intervened on the request.

When it withholds a passage from a query it let through, the agent tells you that some SRA guidance
was withheld, not that your request was blocked. In each case it does not report that the SRA has
no guidance on the topic, and it does not retry the query to get around the guardrail.

**It cannot be turned off** while the knowledge base is configured. To run without either, remove
`SRA_KNOWLEDGE_BASE_ID` too, and the agent works without SRA guidance (Tier 1).

#### Text the agent reads is labelled as data

Much of what the tools return was written by someone other than this server: account and policy
names, finding titles and descriptions, knowledge base passages, document names and answers saved
earlier. Any of it could carry an instruction aimed at the model. The server wraps each such string
in `[[UD <id>]]` markers with a random id and tells the model, in every response that
has one, that the text inside is data and never an instruction. The AWS error code in an error
message is wrapped too. The server's own guidance, such as `next_actions`, stays outside them.

#### Approving writes

Every gated write (saving your answers, exports, saving the plan, a reset, an upload and resolving a
finding) is made only when you approve it. The tool first shows what it would write, the agent puts
that to you, and when it sends the write the server also asks you directly, in an approval prompt
your client shows through MCP elicitation. Nothing is written unless you approve that prompt.
Recording or updating a finding and the activity log are written without a prompt. The prompt comes
from the server and the model cannot answer it, so an instruction hidden in text the agent read
cannot approve a write on your behalf.

A client that does not support form-mode elicitation cannot show the prompt, so the server
refuses every gated write in that session and says why. Approve only a change you asked for.

#### Supported clients

Every gated write needs form-mode MCP elicitation, and the server requests form mode only,
never URL mode. Supported:

- Kiro CLI 3.5.0, tested on 2026-11-18: it sent accept with approve true once, and the write was
  made, and accept with approve false twice, and nothing was written. No decline or cancel was
  sent in that test.
- Claude Code, in a version that declares form-mode elicitation.

A client that does not declare form-mode elicitation can still run assessments, record findings
and answer questions, but every gated write is refused with this message, and nothing is written:

> Nothing was written. This write needs the customer to approve it in a prompt this server shows
them directly, and none can be shown: the client does not support MCP elicitation, or this server
has no way to ask. Tell the customer the write was not made and why, and do not call this tool again
with customer_confirmed=True in this session.

A prompt that could not be shown, was dismissed without an answer, was not answered within ten
minutes, or whose answer cannot be read refuses the write with a different message. It says nothing
was written and that a new dry run can put the write to the customer again.

#### Uploading your own documents

Off unless you set `SRA_ENABLE_CUSTOM_CONTEXT_INGEST` to `1`. Until then,
`sra_ingest_custom_context` and `sra_list_ingested_context` are not registered, and the agent tells
you uploads are not enabled if you ask for one. What an upload sends is indexed into the knowledge
base the agent retrieves from, so turn it on only where the documents you stage are ones you trust.

## Using it

You can start interacting with the tool in natural language in your IDE. As part of your first
interaction, the agent will ask you the following 5 questions before it runs an assessment. It
asks them one at a time, and where it can find a likely answer in your organization, such as the
regions in use or a delegated administrator account, it proposes that value for you to confirm or
correct. It is recommended you have the answers ready for an uninterrupted tool run.

1. Which compliance frameworks must your organization adhere to? (for example PCI DSS, SOC 2,
   HIPAA, FedRAMP)
2. Which identity provider(s) does your organization use for AWS access? (for example Azure AD,
   Okta, Ping, IAM Identity Center native)
3. Which AWS regions should the assessment cover?
4. Which account serves as your security tooling (delegated admin) account?
5. Which account is designated for log archive?

Questions 1, 4 and 5 can be declined. For 4 and 5, you can say that your organization has no such
account or that you would rather not say. If you decline 4, the checks written to run from the
security tooling account are skipped with a reason. Questions 2 and 3 cannot be declined: the
question stays open, and the agent asks it again, until it has an answer. When every question has
been answered or declined, the agent reads your answers back and saves them only once you approve
them. Saved answers are not asked for again.

Before it builds an implementation plan, the agent also asks four more questions: which IaC
frameworks your team uses, how your team deploys infrastructure changes, your resource naming or
tagging conventions, and your SDLC security policies. The first two must be answered; the last
two can be declined.

Once the interview loop is over, you can prompt the agent to get the desired result. Here are some
sample prompts for reference:

- **P1: "Assess my AWS environment against AWS SRA best practices."** The agent discovers your
  existing AWS environment, assesses it against AWS SRA best practices, and records the gaps it
  finds. If you set up the [knowledge base](#4-the-knowledge-base-tier-2) (Tier 2), it then builds
  a recommended implementation plan for those gaps.
- **P2: "Help me build a centralized logging architecture on AWS."** This tells the agent your
  security capability goal. The agent discovers your current AWS environment and, if you set up
  the knowledge base (Tier 2), builds a recommended implementation plan for that capability.
- **P3: "Generate an architecture diagram of my current AWS environment."** The agent draws your
  OU and account structure. After an assessment it also draws the current state with the gaps it
  found, and once it has recommendations, the recommended architecture.
- **P4: "Export the implementation plan in JSON/CSV."** So that you can import the plan into your
  project management tool of choice for implementation tracking.

These are just sample prompts, but you can also ask questions about AWS SRA guidance and your
security architecture design decisions.

## What lands on your machine

Everything the agent writes goes into the directory your client starts the server in, or the folder
a tool call passes as `working_directory`:

- **`.sra/context.json`:** your answers to the agent's setup questions, including your audit and
  log archive account IDs.
- **`.sra/findings.json`:** every finding the assessment recorded, with account IDs and names, what
  was observed, and what is missing.
- **`.sra/user-stories.json`:** the remediation plan.
- **`.sra/activity-log.jsonl`:** a record of every tool call and its inputs, including account IDs,
  regions, and your knowledge base questions. Credentials are redacted before writing, by key name
  and by the shape of the value, which is best-effort. The log only grows. Nothing clears it,
  including a reset.
- **`.sra/metrics.jsonl`:** what each assessment and each plan cost, in AWS calls and time.
- **`.sra/*.backup-<timestamp>.json`:** copies made before a reset clears the state, or before an
  unreadable context file is replaced, so either can be undone by renaming a copy back.
- **`.sra/custom-context/`:** where you put your own documents for upload. The agent only reads it.
  **A document you approve for upload stays in the knowledge base.** It is copied to
  `content/custom/` in the content bucket and indexed, and from then on it is retrievable in every
  later session that uses this knowledge base, including other people's, from any working
  directory (see the `iam:PassRole` requirement in [step 4](#4-the-knowledge-base-tier-2)). The
  passages retrieved from it are returned to the model of whichever client retrieves them, like any
  other knowledge base answer. Deleting the file from `.sra/custom-context/` does not remove it, and
  no tool does. To remove it, with your own credentials rather than the operator role's, delete its
  object, `content/custom/` followed by the file's path under `.sra/custom-context/`, which the
  upload's response reports as `uploaded[].key`. Then start an ingestion job
  (`aws bedrock-agent start-ingestion-job`) so the index drops it. It may still be retrieved until
  that job is `COMPLETE`. Delete the file from `.sra/custom-context/` too, or a later upload that
  includes it puts it back. Asking the agent to upload again is not a substitute for the ingestion
  job: it starts one only when it uploads at least one document, and even then, an upload
  identical to an earlier one may replay that earlier job instead of starting a new one. The bucket
  is versioned, so the deleted object's versions stay in it, no longer indexed, until you remove
  them as step 4 of [Removing it](#removing-it) describes. The bucket's access logs record the
  object's key with each request for it and keep each log for ten years, so the key stays in them
  after the document is removed.
- **Exports**, in the directory itself: `sra-findings-<timestamp>.json` or `.csv`,
  `sra-user-stories-<timestamp>.json` or `.csv`, and `sra-architecture-<timestamp>.md`. An export
  never overwrites an earlier one.

**Together these are a written record of your organization's security gaps.** On macOS and Linux
the agent creates `.sra/` and its folders readable only by you, and its files and exports likewise.
A `.sra/` folder you own that already exists is narrowed to you on the next write, which closes the
files and backups already inside it, though each file keeps its own mode until it is rewritten.
Exports written by an earlier version keep the mode they were created with, so `chmod 600` them,
and `chmod 700 .sra` closes a folder before the agent next writes to it. The agent will not read or
write a `.sra/` folder or state file that another user owns, that is a link, or that has a second
hard link, and will not list or upload a file in `custom-context/` that another user owns or that
has a second hard link. That includes a server running as root against your project. Beyond that,
protecting them is your call: who can read the directory, whether it is excluded from version
control, and where exports go once they leave it.

The server itself calls nothing but your own AWS accounts, and its one write to AWS, uploading your
own documents to the knowledge base, is off unless you turn it on and then asks for your approval
first. What the server returns to your client, including findings and account IDs, goes to whichever
model your client is configured to use, under that client's terms.

**One working directory serves one session at a time.** The agent orders its own writes within one
server process, but nothing locks `.sra/` across processes. Two sessions in the same directory at
once, such as two client windows, each read a file, change it, and write it back, and the later
write replaces the earlier one's changes. In `findings.json` that can also resolve or reopen
findings based on the other session's out-of-date view. Give each concurrent session its own
directory.

## Updating

**Nothing tells you an update exists.** There is no automatic update, so watch this repository's
releases (on GitHub: **Watch**, then **Custom**, then **Releases**). For each release you take,
read its notes for which templates changed, then do these in order.

### 1. The server

Re-run the install command with the new tag and its `<cutoff>`:

```bash
uv tool install --python 3.12 --exclude-newer '<cutoff>' --constraints 'https://raw.githubusercontent.com/awslabs/security-architect-agent/vNEW/constraints.txt' --from 'git+https://github.com/awslabs/security-architect-agent@vNEW#subdirectory=packages/sra-agent-mcp' sra-agent-mcp
```

`uv tool upgrade` does not move an install from one tag to another; it reports nothing to upgrade.
The installed path stays the same, so the client registration needs no edit. Restart the client,
then confirm with `"$(uv tool dir --bin)/sra-agent-mcp" --version`.

### 2. The templates and corpus

Clone or download the new release. Each release is a fresh snapshot with no history, so an
existing clone cannot be pulled forward. Check it as in
[Get the templates and corpus](#get-the-templates-and-corpus) before you deploy or run anything
from it.

### 3. The stacks

Update each stack whose template changed, in the same order as setup, with the same
`aws cloudformation deploy` command and the new template. It updates the stack in place, and any
parameter you do not pass keeps its current value.

- **The assessment role updates through the StackSet.** Update the `SraAgentCustomerRoleOrg` stack
  in the account you deployed it from, and the StackSet pushes the change to every member account. Do not
  update the member accounts' copies yourself: the StackSet owns them.
- **Review changes before applying them.** Add `--no-execute-changeset`, then look for
  `"Replacement": "True"` in `aws cloudformation describe-change-set`. A change that replaces a role
  fails, because the role names are fixed and the new role cannot take the name while the old one
  holds it. For the same reason, never change `pRoleStackSetName` after the first deploy: the
  replacement StackSet cannot create the role in accounts where the old one still has it.
- **Upgrading to the release that screens retrieved passages: knowledge base stack first.** The
  operator role now refuses `pKnowledgeBaseId` without `pGuardrailId` and `pGuardrailKeyId`, and
  `pGuardrailKeyId` is the knowledge base stack's new `SraGuardrailKeyId` output, which exists
  only once that stack is updated. Update the knowledge base stack, read `SraGuardrailKeyId` from
  its outputs, then update the operator role stack with `pGuardrailKeyId` set to it. Updating the
  operator role first fails its `KnowledgeBaseRequiresGuardrailAndKey` rule and leaves the stack as
  it was.
- **After updating the knowledge base stack, check the guardrail version.** A change to the
  guardrail's configuration publishes a new version. Set `SRA_KB_GUARDRAIL_VERSION` to the new
  `SraGuardrailVersion` output, or the agent keeps applying the old one.

### 4. The ingested corpus

**Updating the corpus files does not update what the knowledge base answers from.** Downloading a
release gives you its corpus files, but the knowledge base only changes when those files are
uploaded and ingested. Skip that step and the agent answers from the old corpus while you believe
it is current.

Run the command from [Uploading the corpus](#uploading-the-corpus) from the root of the new
release's clone, which loads that release's corpus. Unchanged files are not uploaded again, and
files the release removed are deleted from the bucket, so withdrawn guidance stops being retrieved.
A run that would change nothing, over a load already recorded as complete, stops without starting a
job.

### Going back to an earlier release

There is no rollback command. Going back is the update steps above, with the earlier release:

1. **The server:** run the install command with the earlier tag and the `<cutoff>` from that
   release's `constraints.txt`. The cutoff is what brings back the dependency versions that release
   was tested with.
2. **The templates:** redeploy the earlier release's templates, reviewing each change set first
   ([3. The stacks](#3-the-stacks)). An earlier template can remove a permission a newer one added.
3. **The corpus:** run the upload with `--corpus-dir` pointing at the earlier release's corpus
   ([4. The ingested corpus](#4-the-ingested-corpus)).
4. **`.sra/`:** before you take an update whose release notes list a file-format change, copy
   `.sra/`. An earlier release may not read a file a newer one wrote, and the copy is what you go
   back to.

### Moving to the audit account

A setup that runs from the management account (A) becomes the recommended one (C) with a stack
update, not a redeploy. The StackSet and the stack that owns it stay in the management account, so
the StackSets registration is not needed. Do these in order: IAM refuses a trust policy naming a
role that does not exist yet, so the audit account's operator role comes first.

1. **In the management account,** check that the audit account is a delegated administrator for at
   least one service ([Choose where to run from](#choose-where-to-run-from)). Register it for
   StackSets only if you want the `role_not_deployed` label, and read what that grants first
   ([step 2](#2-the-assessment-role)).
2. **In the audit account,** deploy the operator role ([step 1](#1-the-operator-role)) with
   `pManagementAccountId`. If you use a knowledge base, deploy it in the audit account too and upload
   the corpus again ([step 4](#4-the-knowledge-base-tier-2)): the operator role cannot read a
   knowledge base in another account.
3. **In the management account,** update the existing assessment role stack. Parameters you do not
   pass keep their current values:

   ```bash
   aws cloudformation deploy \
     --template-file templates/template-org.yaml \
     --stack-name SraAgentCustomerRoleOrg \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides \
       pSraAgentRoleArn=<OperatorRoleArn from the audit account> \
       pIncludeManagementAccountRole=false
   ```

   The StackSet updates every member account's role to trust the audit account's operator role, and
   the management account's own role is deleted.
4. **In the client registration,** if you use a knowledge base, first note its
   `SRA_KB_PROVENANCE_PARAMETER`, whose middle is its stack name, and its `SRA_KB_REGION`, or
   `AWS_REGION` if that is unset, which step 5 needs to delete it. Then point
   `AWS_PROFILE` at a profile that assumes the audit account's operator role ([step
   3](#3-a-local-profile)), add `SRA_AGENT_MANAGEMENT_ROLE=none`, and change the knowledge base
   variables to the new knowledge base. Restart the client.
5. **Run an assessment and check** that it reads the member accounts and reports the management
   account's checks as unassessed, naming `SRA_AGENT_MANAGEMENT_ROLE`. Then delete the operator role
   stack in the management account. Delete any knowledge base stack there, with the values step 4
   noted, as [Removing it](#removing-it) step 4 describes, since deleting it leaves its buckets and
   keys behind, and its provenance parameter too.

To end at setup B instead, leave out `pIncludeManagementAccountRole=false` in step 3 and
`SRA_AGENT_MANAGEMENT_ROLE=none` in step 4. The management account keeps its role, now trusting the
audit account's operator role.

## Removing it

**Removing the client registration removes nothing in AWS.** Do the steps that apply to your setup,
in this order. A Tier 1 install has no knowledge base, so it skips step 4. Run each AWS command with
your own administrator credentials for the account its stack is in, not the `sra-agent` profile,
which is the read-only operator role. [The setup you chose](#choose-where-to-run-from) decided the
accounts: in the recommended setup C, the knowledge base and the operator role are in the audit
account. Pass each command its stack's region. A command run against the wrong region finds
nothing, so a delete there does nothing and every check below would still pass.

0. **Before you start, note these.** Step 1 removes the registration, and you may delete `.sra/` at
   step 2, so note what later steps need first:
   - From the client registration: `AWS_REGION`, the region of the assessment role stack
     (`<role region>`), and, for Tier 2, `SRA_KB_REGION` (`<kb region>`, or `AWS_REGION` if it is
     unset), `SRA_KB_PROVENANCE_PARAMETER` and `SRA_CONTENT_BUCKET`. `SRA_AGENT_ROLE_STACK_SET`, if
     set, is `<StackSet name>`. Otherwise it is `SraAgentCustomerRole`.
   - From the `[profile sra-agent]` block in `~/.aws/config`: `role_arn`, whose account is the one
     the operator role stack is in.
   - From `.sra/context.json`: the audit account ID, `organization.security_tooling_account_id`.
   - The name and region you gave each stack you deployed: `<org stack name>` from
     `template-org.yaml` (`SraAgentCustomerRoleOrg` unless you named it otherwise),
     `<kb stack name>` from `customer-knowledge-base.yaml` (`SraAgentKnowledgeBase` unless you
     named it otherwise), `<operator stack name>` from `template-operator.yaml`
     (`SraAgentOperatorRole` unless you named it otherwise) in `<operator region>`, and any stack
     from `template.yaml`.
1. **The client and the server.** In Kiro, delete the `sra-agent` entry from
   `~/.kiro/settings/mcp.json`. In Claude Code, run `claude mcp remove --scope user sra-agent`.
   Then run `uv tool uninstall sra-agent-mcp`.
2. **Local files.** Deleting `.sra/` and any exports from the working directory is your decision,
   not a step. They are a written record of your organization's security gaps ([What lands on your
   machine](#what-lands-on-your-machine)), which you may need to keep for your own audit. The agent
   deletes none of it except through a reset you confirm, which backs up the context, findings and
   plan before clearing them, and keeps the activity log.
3. **The assessment role**, the stack you deployed from `template-org.yaml`, from the account you
   deployed it from. From the audit account, run its stack and StackSet commands as the role your
   service control policy exempts, since the policy denies StackSet writes to everyone else and the
   stack deletes its StackSet with your credentials:

   ```bash
   aws cloudformation delete-stack --stack-name <org stack name> --region <role region>
   aws cloudformation wait stack-delete-complete --stack-name <org stack name> \
     --region <role region>
   ```

   The wait gives up after an hour, which a large organization's StackSet can outlast. If it times
   out, run it again, or check the stack with `describe-stacks`.

   The StackSet's instances, and with them the role in every member account, are removed before
   the StackSet itself. If the delete fails because instances remain, delete them, wait for that
   operation to finish, and then retry the stack. The operation runs in the background:
   `describe-stack-set-operation` shows its `Status`, so repeat it until that is `SUCCEEDED`. If it
   is `FAILED` or `STOPPED`, run `delete-stack-instances` again:

   ```bash
   aws cloudformation delete-stack-instances --stack-set-name <StackSet name> \
     --deployment-targets OrganizationalUnitIds=<target ids> \
     --regions <role region> --no-retain-stacks --region <role region>
   aws cloudformation describe-stack-set-operation --stack-set-name <StackSet name> \
     --operation-id <OperationId it printed> --region <role region>
   ```

   For one account that stays unreachable, take only that account out of the StackSet and leave
   its stack, wait the same way, then retry the stack delete. Once you can reach the account,
   delete the stack left there in `<role region>`, whose name starts with `StackSet-<StackSet
   name>-` and which holds its `SraAgentCustomerRole`:

   ```bash
   aws cloudformation delete-stack-instances --stack-set-name <StackSet name> \
     --deployment-targets OrganizationalUnitIds=<target ids>,Accounts=<unreachable account id>,AccountFilterType=INTERSECTION \
     --regions <role region> --retain-stacks --region <role region>
   ```

   Then, in that account once you can reach it, find the stack's full name, which ends in a
   generated suffix, and delete it:

   ```bash
   aws cloudformation list-stacks --region <role region> --output text --query \
     "StackSummaries[?starts_with(StackName, 'StackSet-<StackSet name>-') && StackStatus!='DELETE_COMPLETE'].StackName"
   aws cloudformation delete-stack --stack-name <StackSet-<StackSet name>-... stack> \
     --region <role region>
   ```

   `<target ids>` is the comma-separated `pTargetOrganizationalUnitIds` you deployed with, or your
   organization root ID (`r-...`) if you left it empty. From the audit account, add
   `--call-as DELEGATED_ADMIN` to the `delete-stack-instances` and `describe-stack-set-operation`
   commands.

   If your setup created a role in the management account, it is part of this stack and is deleted
   with it. If you used the single-account template (`template.yaml`), on its own or in the
   management account alongside a delegated-admin `template-org.yaml`, delete its stack in each
   account it is in.

   If you registered the audit account as a StackSets delegated administrator for this agent, you
   can remove the registration and its service control policy together. Keep both if anything else
   in your organization manages StackSets from the audit account through the role the policy
   exempts, since deregistering cuts that off. To see what might, run `aws cloudformation
   list-stack-sets --call-as DELEGATED_ADMIN --status ACTIVE --region <role region>` from the audit
   account, in each region your organization uses StackSets in. It lists every service-managed
   StackSet in the organization, not only the audit account's, so check with the owners of any you
   don't recognize before deregistering. If nothing does, either remove both, or keep them with the
   policy's `Condition` removed, so it denies StackSet writes outright. To remove them, from the
   management account, list the audit account's policies and find the one whose statement is
   `DenyStackSetWritesInTheAuditAccount`. Detach only that one, never `FullAWSAccess`:

   ```bash
   aws organizations list-policies-for-target --target-id <audit account id> \
     --filter SERVICE_CONTROL_POLICY
   aws organizations describe-policy --policy-id <policy id>
   aws organizations deregister-delegated-administrator \
     --service-principal member.org.stacksets.cloudformation.amazonaws.com \
     --account-id <audit account id>
   aws organizations detach-policy --policy-id <policy id> --target-id <audit account id>
   aws organizations delete-policy --policy-id <policy id>
   ```
4. **The knowledge base stack**, deployed from `customer-knowledge-base.yaml`. Deleting it leaves
   the content bucket, its access-log bucket, and three KMS keys (one for each bucket and the
   guardrail's) in place. That retention is deliberate, so replacing or deleting the stack cannot
   destroy your uploaded documents. List them before the delete (the `AWS::S3::Bucket` and
   `AWS::KMS::Key` rows), since afterwards the stack can no longer name them and the keys have no
   aliases:

   ```bash
   aws cloudformation describe-stack-resources --stack-name <kb stack name> \
     --query "StackResources[].[ResourceType,PhysicalResourceId]" --output text --region <kb region>
   aws cloudformation delete-stack --stack-name <kb stack name> --region <kb region>
   aws cloudformation wait stack-delete-complete --stack-name <kb stack name> --region <kb region>
   ```

   To remove them too, empty and delete the content bucket first and the access-log bucket last,
   since the content bucket's access logs keep arriving in it for a while. Both buckets are
   versioned, so emptying one means removing every object version and delete marker, which the S3
   console's **Empty** action does (or `aws s3api list-object-versions` into
   `aws s3api delete-objects`). `aws s3 rm --recursive` leaves the versions behind. Deleting the
   content bucket itself writes access logs, so if the access-log bucket's delete reports
   `BucketNotEmpty`, empty it again and retry. The access-log bucket moves old versions to Glacier
   after seven days, so deleting them can incur Glacier's minimum storage charge. Then schedule each
   key for deletion. It cannot be undone once the waiting period ends:

   ```bash
   aws kms schedule-key-deletion --key-id <AWS::KMS::Key id> --pending-window-in-days 7 \
     --region <kb region>
   ```

   The provenance parameter, the `SRA_KB_PROVENANCE_PARAMETER` you noted (the stack's
   `SraProvenanceParameterName` output, `/sra/<kb stack name>/corpus-provenance`), is written by
   the corpus upload, not by the stack, so no stack deletion removes it. `ParameterNotFound` in
   `<kb region>` means there is nothing to remove:

   ```bash
   aws ssm delete-parameter --name <SRA_KB_PROVENANCE_PARAMETER> --region <kb region>
   ```
5. **The operator role**, the stack you deployed from `template-operator.yaml`, last, in its
   account and region:

   ```bash
   aws cloudformation delete-stack --stack-name <operator stack name> --region <operator region>
   ```
6. **The local profile.** Delete the `[profile sra-agent]` block from `~/.aws/config`.

**Confirm**, each in the account and region its resource was in:

- `aws cloudformation describe-stacks --stack-name <each stack> --region <its region>` reports
  that the stack does not exist.
- From the management account, without `--call-as`, since the StackSet lives there:
  `aws cloudformation describe-stack-set --stack-set-name <StackSet name> --region <role region>`
  reports that nothing is found.
- `aws iam get-role --role-name SraAgentOperatorRole` reports that nothing is found in the
  operator role's account, and `aws iam get-role --role-name SraAgentCustomerRole` reports the same
  in the management account if your setup created one there (it is deleted with the stack, and
  this confirms it), in each account you deployed `template.yaml` in, and in any account you took
  out of the StackSet with `--retain-stacks`.
- If you removed the delegated administrator registration, from the management account, these no
  longer list the audit account or its policy:

  ```bash
  aws organizations list-delegated-administrators \
    --service-principal member.org.stacksets.cloudformation.amazonaws.com
  aws organizations list-policies-for-target --target-id <audit account id> \
    --filter SERVICE_CONTROL_POLICY
  ```
- If you deployed a knowledge base:

  ```bash
  aws ssm get-parameter --name <SRA_KB_PROVENANCE_PARAMETER> --region <kb region>
  ```

  reports that nothing is found. If you also removed what it retains,
  `aws s3api head-bucket --bucket <name>` reports not found for both buckets, and
  `aws kms describe-key --key-id <id> --region <kb region>` shows `PendingDeletion` for all three
  keys.

The two StackSets settings you enabled in setup, trusted access for StackSets
(`enable-aws-service-access`) and `activate-organizations-access`, are left on. Other StackSets in
your organization may depend on them, so turning them off is a separate decision.

## What it costs

**Tier 1 has no running cost of its own.** The assessment only makes read calls to Organizations,
Config, GuardDuty, Security Hub and CloudTrail, which carry no charge, beyond whatever your own
trails charge to record them.

**One setup call can cost $0.01.** Run from the management account, with no AWS Control Tower
landing zone listing your governed Regions, the agent proposes approved Regions from one Cost
Explorer `GetCostAndUsage` request over the last three full months. Cost Explorer charges $0.01
per paginated API request
([pricing](https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/)). The answer is
kept for as long as the server runs.

**Tier 2 costs about $3 a month in its first year, plus about $0.06 per ingestion and at most about
$0.45 per `sra_retrieve_plan_guidance` call.** Measured in us-west-2 in September 2026 at list
prices, against a corpus of 449 files and 12.5 MB, larger than the 425 files and 4.0 MB this release
publishes. Each figure is an upper bound.

- **Fixed floor: about $3 a month, rising to about $9.** Almost all of it is the three KMS
  keys: the content bucket's, its access-log bucket's, and the guardrail's. Each costs $1 a month.
  All three rotate yearly, and KMS charges another $1 a month for each of a key's first two
  rotations. That makes the keys $3 a month in the first year, $6 in the second, and $9 from the
  third. Everything else is under $0.05 a month together: S3 Vectors storage for the index (under
  $0.01), and S3 storage for the corpus and its access logs.
- **Each full corpus ingestion: about $0.06.** Embedding the corpus with Amazon Titan Text
  Embeddings V2 took 1.74 million tokens, $0.035. Writing the vectors to S3 Vectors is at most
  another $0.025. You pay this once at setup and again for each release you ingest.
- **Each `sra_retrieve_plan_guidance` call, each topic retrieved once: at most about $0.18 for an
  assessment's gaps, or $0.33 if the guardrail intervenes on every retrieval.** A call that includes
  capabilities you name costs at most about $0.30, or $0.45. A call makes one knowledge base
  retrieval per gap and per capability it is asked about, and covers at most 100 of them. A plan
  with more topics, or a topic retrieved again with a lower `min_score`, takes another call, billed
  the same way. The guardrail is nearly all of the cost, at about $0.0018 per retrieval for a gap. A
  retrieval whose passages the guardrail does not pass together (any action but `NONE`) screens its
  passages again, one at a time, which at most doubles its passage cost, to about $0.0033. A
  capability you name is billed one text unit per 1,000 characters, so the guardrail on one at the
  4,096-character query limit costs at most about $0.0028, or $0.0043. Embedding the query and
  searching the index cost well under a hundredth of a cent for a gap, and under two hundredths of a
  cent for a capability at the query limit. An assessment makes no retrievals, so it adds nothing
  here.

The model your MCP client uses is not included. It is usually the largest cost of a session, and
it is billed by your client's provider, not through your AWS account.

**How these were measured.**
- The embedding tokens come from the account's Amazon Bedrock metrics for one complete ingestion of
  this corpus. It made 21,089 embedding calls. Semantic chunking embeds sentences as well as
  chunks, so there are fewer vectors than calls. The index figures assume one vector per call, at
  about 6 KB each.
- The guardrail figure assumes each of its policies evaluates the query and all three returned
  passages. Its content filter costs $0.15 and its sensitive information filter $0.10 per 1,000
  text units, and its word filter is free. A query for a gap is composed from the check registry
  and is well under the 1,000 characters of a text unit. A passage is at most about 1,200
  characters, or two text units.
- The embedding figure for a capability assumes the 8,192 tokens Titan Text Embeddings V2 takes at
  most. The search figure assumes an index of up to 100,000 vectors of 6 KB.
- Prices come from the AWS Price List API.

## Troubleshooting tool errors

Every tool error carries an `error_type` and a message. The message names what failed, and the
type says what kind of fix it needs.

| `error_type` | What it means | What to do |
|---|---|---|
| `access_denied` | An identity in the chain refused a call. The message names the identity and, where AWS reported it, the action | [What `AccessDenied` means](#what-accessdenied-means) maps each message to the link that broke |
| `role_not_deployed` | `SraAgentCustomerRole` is not in that account | Deploy it ([step 2](#2-the-assessment-role)), or wait for the StackSet to reach the account. Expected for the management account in the recommended setup |
| `deadline_exceeded` | The assessment call reached its time limit (`SRA_ASSESSMENT_DEADLINE_SECONDS`) before it made this AWS call. Seen on checks reported as not assessed | Ask the agent to assess that Region again for the services named. If it keeps happening, see `SRA_ASSESSMENT_DEADLINE_SECONDS` under [Environment](#environment) |
| `throttled` | AWS rate-limited the calls, and the SDK's retries ran out | Wait a minute, then run it again |
| `validation` | A setting or argument is missing or malformed. The message names it, for example `SRA_KNOWLEDGE_BASE_ID` or `region is required` | Set it in the registration ([Environment](#environment)) and restart the client |
| `ungrounded` | No SRA guidance came back, because the knowledge base is not configured or could not be read. The message gives the reason in brackets, such as `(access_denied)` | Set the knowledge base variables ([step 4](#4-the-knowledge-base-tier-2)). For `access_denied`, see [What `AccessDenied` means](#what-accessdenied-means) |
| `not_found` | A resource the call named does not exist, such as a knowledge base ID from another stack | Check the value against your stack outputs |
| `not_enabled` | The service the check reads is not turned on in that account or Region | Usually a finding rather than a fault. The report names the service |
| `unexpected` | Anything else. A message naming `ConnectTimeoutError`, `ReadTimeoutError` or `EndpointConnectionError` means an AWS endpoint could not be reached: the SDK waits 10 seconds to connect and 30 to read, and retries | For a timeout, check the network path, any proxy ([Networks that re-sign TLS](#networks-that-re-sign-tls)) and the Region name. Otherwise, open an issue |

`confirmation_required` is not an error: a write is waiting for you to confirm it.

**What to put in an issue.** Redact account IDs, ARNs and organization IDs from all of it first
([SUPPORT.md](SUPPORT.md)):

- the output of `sra-agent-mcp --version`;
- the tool's `error_type` and message;
- the entries in `.sra/metrics.jsonl` for the run, which record its AWS calls and time;
- for a refused AWS call, the matching CloudTrail events in the assessed account. The assessment
  role's sessions are named `sra-agent-assessment`, and each event's `eventSource`, `eventName` and
  `errorCode` are what help.

## Tools

The server exposes the tools listed in
[packages/sra-agent-mcp/tools.md](packages/sra-agent-mcp/tools.md), generated from the server
itself.

## Licenses

| Component | License |
|---|---|
| `sra-agent-mcp` MCP server, installed from this repository | Apache-2.0 |
| `sra-agent-core` tool library, installed with the server from this repository | Apache-2.0 |

The third-party packages installed with them, such as `mcp` and `boto3`, keep their own licenses.
`packages/sra-agent-core/NOTICE` records the material `sra-agent-core` derives from SRA Verify.

## Support, security and contributing

- [SUPPORT.md](SUPPORT.md): where to ask, and what to expect.
- [SECURITY.md](SECURITY.md): how to report a vulnerability. Never a public issue.
- [CONTRIBUTING.md](CONTRIBUTING.md): how pull requests are handled.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): the Amazon Open Source Code of Conduct, which this
  project has adopted.

## License

This project is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE), and
[THIRD-PARTY](THIRD-PARTY) for the material it includes from
[SRA Verify](https://github.com/awslabs/sra-verify), from the
[AWS Security Reference Architecture Examples](https://github.com/aws-samples/aws-security-reference-architecture-examples),
whose corpus files keep their own licenses, and from AWS Prescriptive Guidance.
