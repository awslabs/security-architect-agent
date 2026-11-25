# SRA Agent — Required IAM Permissions

## Phase 1: User-Attached Policy

In Phase 1, users authenticate to their AWS accounts with their own credentials, for example an
IAM Identity Center session. The SRA agent uses those active credentials directly to make
read-only API calls. No cross-account role is required.

Attach the policy below to your existing IAM role or user, or create a dedicated least-privilege
role if preferred.

---

## Minimum Required Permissions

<!-- generated:read-only-policy -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecurityHubReadOnly",
      "Effect": "Allow",
      "Action": [
        "securityhub:DescribeHub",
        "securityhub:DescribeOrganizationConfiguration",
        "securityhub:DescribeSecurityHubV2",
        "securityhub:GetConfigurationPolicy",
        "securityhub:GetEnabledStandards",
        "securityhub:GetFindings",
        "securityhub:ListConfigurationPolicies",
        "securityhub:ListConfigurationPolicyAssociations",
        "securityhub:ListEnabledProductsForImport",
        "securityhub:ListFindingAggregators",
        "securityhub:ListMembers",
        "securityhub:ListOrganizationAdminAccounts"
      ],
      "Resource": "*"
    },
    {
      "Sid": "GuardDutyReadOnly",
      "Effect": "Allow",
      "Action": [
        "guardduty:DescribeOrganizationConfiguration",
        "guardduty:DescribePublishingDestination",
        "guardduty:GetDetector",
        "guardduty:GetFindings",
        "guardduty:GetFindingsStatistics",
        "guardduty:GetMemberDetectors",
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:ListMembers",
        "guardduty:ListOrganizationAdminAccounts",
        "guardduty:ListPublishingDestinations"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ConfigReadOnly",
      "Effect": "Allow",
      "Action": [
        "config:DescribeConfigRules",
        "config:DescribeConfigurationAggregatorSourcesStatus",
        "config:DescribeConfigurationAggregators",
        "config:DescribeConfigurationRecorderStatus",
        "config:DescribeConfigurationRecorders",
        "config:DescribeConformancePacks",
        "config:DescribeDeliveryChannelStatus",
        "config:DescribeDeliveryChannels",
        "config:DescribeOrganizationConfigRules",
        "config:DescribeOrganizationConformancePacks",
        "config:GetComplianceSummaryByConfigRule"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CloudTrailReadOnly",
      "Effect": "Allow",
      "Action": [
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:GetInsightSelectors",
        "cloudtrail:GetTrailStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "S3BucketListReadOnly",
      "Effect": "Allow",
      "Action": ["s3:ListAllMyBuckets"],
      "Resource": "*"
    },
    {
      "Sid": "OrganizationsReadOnly",
      "Effect": "Allow",
      "Action": [
        "organizations:DescribeEffectivePolicy",
        "organizations:DescribeOrganization",
        "organizations:ListAWSServiceAccessForOrganization",
        "organizations:ListAccounts",
        "organizations:ListAccountsForParent",
        "organizations:ListDelegatedAdministrators",
        "organizations:ListOrganizationalUnitsForParent",
        "organizations:ListPolicies",
        "organizations:ListRoots"
      ],
      "Resource": "*"
    }
  ]
}
```

<!-- /generated:read-only-policy -->

> **Note:** The policy above is generated from the same definitions that produce the role
> templates, and an internal build check fails if they disagree. The definitions in turn are asserted against
> `sra-agent-core`'s `helpers.actions` manifest, so this list grants exactly the actions the tools
> call — no more, no less.

`s3:ListAllMyBuckets` is granted wherever the role is deployed, because one template deploys it in
every account, but the agent calls it only in the log archive account, to learn which buckets that
account owns for SRA-CONFIG-06 and SRA-CLOUDTRAIL-11. It returns bucket names only and cannot be
scoped to a resource.

---

## Phase 2: Cross-Account Role

Phase 2 is available: `templates/template.yaml` is a CloudFormation template that
creates a dedicated `SraAgentCustomerRole` in the customer account. The role:

- Trusts the SRA agent's role ARN (`pSraAgentRoleArn`) for cross-account `sts:AssumeRole`,
  conditioned on the ExternalId `sra-agent-<the role's own account id>`, derived from
  `AWS::AccountId`, and on the assuming principal being in the role's own organization
  (`aws:PrincipalOrgID` equal to `${aws:ResourceOrgID}`)
- Attaches the least-privilege policy above as the `SraAgentReadOnly` inline policy

See the repository README for parameters and the deploy command. Prefer the cross-account role
over Phase 1's user-attached policy: it is scoped, externally-ID-gated, and assessable across
accounts.

---

## Operator Role — the grants beyond the read-only set

`SraAgentOperatorRole`, created by `template-operator.yaml`, carries the read-only policy above as
`SraAgentOperatorReadOnly`, and the custom-context policy below when it is configured. The table
lists every other action it can grant: the policy that grants it, the resource it is scoped to, the
template condition under which that policy is attached, and the `sra-agent-core` code that performs
the call. A policy whose condition is false is not attached at all, so a stack deployed without
`pKnowledgeBaseId` does not hold `bedrock:Retrieve`. The guardrail a Retrieve names is applied as
the knowledge base's own service role, but the agent's passage screen calls ApplyGuardrail directly
as this role, so `bedrock:ApplyGuardrail`, and `kms:Decrypt` on the guardrail key through Bedrock
only, are granted when `pGuardrailId` is set. The role's trust policy admits only the principals in
`pTrustedPrincipalArns` whose `aws:PrincipalOrgID` is the role's own organization, and requires
`aws:MultiFactorAuthPresent` only when `pRequireMfa` is `true`; `pPermissionsBoundaryArn` attaches
an optional permissions boundary.

<!-- generated:operator-grants -->

<!-- prettier-ignore -->
| Action | Policy | Resource | Granted when | Performed by | Why |
| --- | --- | --- | --- | --- | --- |
| `sts:AssumeRole` | `SraAgentOperatorFanOut` | `arn:${AWS::Partition}:iam::*:role/SraAgentCustomerRole`, condition `{"StringEquals":{"aws:ResourceOrgID":"${aws:PrincipalOrgID}"}}` | Always | — | Assumes SraAgentCustomerRole in each account the assessment reads other than this role's own, with the ExternalId `sra-agent-<that account's id>`. Made by botocore's `AssumeRoleCredentialFetcher`, which `_assumed_session` in `sra_agent_core.helpers.credentials` builds so the credentials refresh during a long run. |
| `cloudformation:DescribeStackSet` | `SraAgentOperatorFanOut` | `arn:${AWS::Partition}:cloudformation:*:${StackSetAccount}:stackset/${pRoleStackSetName}:*`, where `${StackSetAccount}` is `pManagementAccountId` when `pManagementAccountId` is set, otherwise `AWS::AccountId` | Always | `sra_agent_core.assess._role_rollout` → `describe_stack_set` | Reads the role-deployment StackSet's permission model and targets, to tell whether an account missing from its instances is one the role was never sent to. Made as a StackSets delegated administrator when this role is not in the management account. |
| `cloudformation:ListStackInstances` | `SraAgentOperatorFanOut` | `arn:${AWS::Partition}:cloudformation:*:${StackSetAccount}:stackset/${pRoleStackSetName}:*`, where `${StackSetAccount}` is `pManagementAccountId` when `pManagementAccountId` is set, otherwise `AWS::AccountId` | Always | `sra_agent_core.assess._role_rollout` → `list_stack_instances` | Lists the StackSet's instances, so an account the rollout has not reached is reported as `role_not_deployed` rather than as a refused call. |
| `controltower:ListLandingZones` | `SraAgentOperatorApprovedRegions` | `*` | `pManagementAccountId` is empty, which the template expects only in the management account | `sra_agent_core.tools._approved_regions` → `list_landing_zones` | Finds the Control Tower landing zone whose governed regions the interview proposes as approved regions. |
| `ce:GetCostAndUsage` | `SraAgentOperatorApprovedRegions` | `*` | `pManagementAccountId` is empty, which the template expects only in the management account | `sra_agent_core.tools._approved_regions` → `get_cost_and_usage` | Without a landing zone, reads the regions with spend in the last three full months, excluding security and audit services, to propose as approved regions. Cost Explorer bills each request. |
| `controltower:GetLandingZone` | `SraAgentOperatorApprovedRegions` | `arn:${AWS::Partition}:controltower:*:${AWS::AccountId}:landingzone/*` | `pManagementAccountId` is empty, which the template expects only in the management account | `sra_agent_core.tools._approved_regions` → `get_landing_zone` | Reads that landing zone's manifest for its governed regions. |
| `bedrock:Retrieve` | `SraAgentOperatorRetrieveGuidance` | `arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:knowledge-base/${pKnowledgeBaseId}` | `pKnowledgeBaseId` is set | `sra_agent_core.tools.retrieve_knowledge` → `retrieve` | Queries the SRA guidance knowledge base. Called on a bedrock-agent-runtime client; the mapping from that client's operation to this action is `sra-agent-core`'s `_IAM_ACTION`. |
| `bedrock:ApplyGuardrail` | `SraAgentOperatorApplyGuardrail` | `arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:guardrail/${pGuardrailId}` | `pGuardrailId` is set, which the template accepts only with `pKnowledgeBaseId` | `sra_agent_core.tools.retrieve_knowledge` → `apply_guardrail` | Screens each passage a retrieval returns, as source INPUT, before the model reads it, when both `SRA_KB_GUARDRAIL_ID` and `SRA_KB_GUARDRAIL_VERSION` are set. That direct ApplyGuardrail call is authorized as the caller, unlike the guardrail a Retrieve names, which Bedrock applies as the knowledge base's service role. |
| `kms:Decrypt` | `SraAgentOperatorApplyGuardrail` | `arn:${AWS::Partition}:kms:*:${AWS::AccountId}:key/${pGuardrailKeyId}`, condition `{"StringLike":{"kms:ViaService":{"Fn::Sub":"bedrock.*.${AWS::URLSuffix}"}}}` | `pGuardrailId` is set, which the template accepts only with `pKnowledgeBaseId` | — | Bedrock checks it as the caller when the passage screen applies the guardrail, which is encrypted with a customer managed key. Granted only through Bedrock. No `sra-agent-core` code calls KMS. |
| `ssm:GetParameter` | `SraAgentOperatorReadProvenance` | `pProvenanceParameterArn` | `pProvenanceParameterArn` is set | `sra_agent_core.helpers.parameters` → `get_parameter` | Reads the corpus provenance parameter named by `SRA_KB_PROVENANCE_PARAMETER` on the retrieval path, so the agent can report the load status and age of the guidance it cites. |

<!-- /generated:operator-grants -->

---

## Custom Context Upload — the operator role's S3, KMS and Bedrock grants

`SraAgentOperatorCustomContextUpload` is attached to `SraAgentOperatorRole` by
`template-operator.yaml`, only when `pContentBucketArn`, `pContentKmsKeyArn` and
`pKnowledgeBaseId` are all supplied. Every other grant on that role is read-only apart from
`sts:AssumeRole` into the assessment role, and every grant on the assessment role in
`template.yaml` is read-only.

<!-- generated:custom-context-policy -->

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CustomContextS3Upload",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:AbortMultipartUpload"],
      "Resource": {
        "Fn::Join": [
          "",
          [
            {
              "Ref": "pContentBucketArn"
            },
            "/content/custom/*"
          ]
        ]
      }
    },
    {
      "Sid": "CustomContextS3List",
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": {
        "Ref": "pContentBucketArn"
      },
      "Condition": {
        "StringLike": {
          "s3:prefix": "content/custom/*"
        }
      }
    },
    {
      "Sid": "CustomContextKmsEncrypt",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": {
        "Ref": "pContentKmsKeyArn"
      }
    },
    {
      "Sid": "CustomContextKbIngestion",
      "Effect": "Allow",
      "Action": ["bedrock:StartIngestionJob"],
      "Resource": {
        "Fn::Sub": "arn:${AWS::Partition}:bedrock:*:${AWS::AccountId}:knowledge-base/${pKnowledgeBaseId}"
      }
    }
  ]
}
```

<!-- /generated:custom-context-policy -->

These actions are outside the read-only reconciliation above, which asserts that policy grants no
write. They are reconciled separately, and not all of them the same way.

Four are traced to the code that performs them, mechanically: `sra-agent-core` declares them,
rediscovers each from a call site in its own source, and a test suite compares that set against
this policy in both directions. The two KMS actions cannot be traced that way, because no code
calls them: S3 requires them of whatever principal uploads an object into a bucket with SSE-KMS
default encryption. For those two, the reason in the table below is the entire trace; there is no
call site for a test to compare them against.

<!-- generated:custom-context-trace -->

| Action                      | Performed by                                                         | Why                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------------- | -------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `s3:PutObject`              | `sra_agent_core.tools.ingest_custom_context` → `upload_fileobj`      | Uploads one staged document per accepted file, from the handle that was checked. Below the transfer threshold the request is PutObject; above it, CreateMultipartUpload, UploadPart and CompleteMultipartUpload, each of which authorizes under s3:PutObject (https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html). Called as `client.upload_fileobj`, which is not a botocore operation; the mapping from that method to this action is `sra-agent-core`'s `_COMPOSITE_METHODS`.                                                                                                                       |
| `s3:AbortMultipartUpload`   | `sra_agent_core.tools.ingest_custom_context` → `upload_fileobj`      | The same call on its multipart path: s3transfer registers abort_multipart_upload as the failure cleanup for an upload it started, and stopping a multipart upload authorizes under s3:AbortMultipartUpload (https://docs.aws.amazon.com/AmazonS3/latest/userguide/mpuoverview.html). A file is checked to be under the 50 MiB limit, below the 100 MiB threshold, but s3transfer sizes the open handle again when it sends it, so a file that grows past the threshold in between still goes multipart. Mapped from `upload_fileobj` by `sra-agent-core`'s `_COMPOSITE_METHODS`, the same entry that carries s3:PutObject. |
| `s3:ListBucket`             | `sra_agent_core.tools.list_ingested_context` → `paginate`            | Pages `list_objects_v2` over the uploaded prefix to report which context documents have been ingested. The action authorizes on the bucket rather than on its objects, so the s3:prefix condition is what confines it to content/custom/; without it the grant would enumerate the whole bucket. S3 authorizes both ListObjects and ListObjectsV2 under s3:ListBucket, a name neither API carries; the mapping is `sra-agent-core`'s `_IAM_ACTION`.                                                                                                                                                                        |
| `kms:GenerateDataKey`       | —                                                                    | Not a call the agent makes. S3 requires it of the uploading principal to wrap the object's data key under the bucket's SSE-KMS default encryption (https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html).                                                                                                                                                                                                                                                                                                                                                                                         |
| `kms:Decrypt`               | —                                                                    | Not a call the agent makes. S3 requires it of the uploading principal on UploadPart, which unwraps the data key for each part of a multipart upload (https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingKMSEncryption.html).                                                                                                                                                                                                                                                                                                                                                                                       |
| `bedrock:StartIngestionJob` | `sra_agent_core.tools.ingest_custom_context` → `start_ingestion_job` | Re-indexes the data source that serves the uploaded prefix, for a batch in which at least one upload succeeded. Called on a bedrock-agent client; the mapping from that client's operation to this action is `sra-agent-core`'s `_IAM_ACTION`.                                                                                                                                                                                                                                                                                                                                                                             |

<!-- /generated:custom-context-trace -->

> **Note:** The policy, the table and the gaps below are generated from the same definitions that
> produce `templates/template-operator.yaml`, and an internal build check fails if they disagree.

<!-- generated:custom-context-gaps -->

> **Residual gaps:**
>
> - `ingest_custom_context` and `list_ingested_context` perform these calls with the credentials the MCP server was started with. `helpers.safe_call` asks for a client without an account, and outside an assessment's `target_account` block that resolves to the ambient credentials — no `sra-agent-core` path assumes `SraAgentOperatorRole`. So this policy authorizes the calls only when the server was started under a session that assumed that role.
> - `sra-agent-core`'s tests rediscover each traced call from its source, and internal tests pin this document and `template-operator.yaml` to the same definitions. The comparison between the two, which fails when this policy grants an action no call accounts for or lacks one a call needs, runs in an internal test suite that is not published with this repository.

<!-- /generated:custom-context-gaps -->
