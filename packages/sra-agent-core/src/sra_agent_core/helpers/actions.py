# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Which IAM actions the tools call, and which of them SraAgentCustomerRole has to grant.

NOT exposed as @tool functions. Every AWS call in this package goes through ``safe_call`` --
``paginate_all`` included, since it wraps it -- so the set of IAM actions an assessment needs is
fully determined by the ``operation`` names that reach that one function. Nothing in the code path
declared them, and the failure mode when the role is missing one is the quietest available: the
call returns AccessDenied, ``safe_call`` classifies it, and the evidence layer turns it into a SKIP
naming the account. The run completes and the report is honest about not knowing -- but the reason
recorded is indistinguishable from a service the customer never enabled, which is a gap they should
act on, rather than a permission we forgot to ask for, which is one we should. Ten actions the
tools call today were in exactly that state when this module was written.

So the actions are declared here, and the test discovers them from the code rather than trusting
this table: it walks the package for string literals, matches each against botocore's offline
service models, and fails on any operation it finds that is not declared below. Code first, table
second, which is what keeps the table from going stale -- a new ``safe_call`` fails the build with
the action name in the message. The same shape as ``checks.coverage``, and for the same reason: a
declarative table is only trustworthy if something reads it backwards.

What that gate proves is bounded, and worth knowing before trusting this table as complete.
Discovery attributes an operation to every service its module calls, so a module calling two
services declares any shared operation name for both -- over-declaring, which reaches a customer as
an over-grant rather than as a failure. It also cannot read a call whose service argument is
computed rather than written, and asserts separately that no such call exists. Neither is a
limitation of this table; both are limits on how much rediscovering it can prove, and the second
is the one that would make it silently incomplete.

The table is read the other way too, by integration tests that run against a deployed role and are
not part of this repository, comparing it with what that role grants. ``required_actions`` is that
comparison's left-hand side, and it is narrower than everything the code calls, by two sets:
``NO_CUSTOMER_GRANT``, the actions ``SraAgentCustomerRole`` does not grant, and
``CUSTOM_CONTEXT_GRANTS``, the called actions ``SraAgentOperatorRole``'s
``SraAgentOperatorCustomContextUpload`` policy carries. ``SraAgentOperatorRole``'s other inline
policies grant eight of ``NO_CUSTOMER_GRANT``'s nine entries: ``cloudformation:ListStackInstances``
and ``cloudformation:DescribeStackSet`` always; ``controltower:ListLandingZones``,
``controltower:GetLandingZone`` and ``ce:GetCostAndUsage`` when it is deployed in the management
account, ``bedrock:Retrieve`` when the knowledge base is configured, ``bedrock:ApplyGuardrail`` when
the guardrail is, and ``ssm:GetParameter`` when the provenance parameter is. The ninth,
``sts:GetCallerIdentity``, needs no permission.

Not every declared name is an API operation. ``client.upload_fileobj`` is an s3transfer
customization, absent from botocore's models, and authorizes under two actions, which
``_COMPOSITE_METHODS`` maps.

One asymmetry to know about: an IAM action is usually ``<service>:<Operation>`` for the boto3
operation being called, but not always, and ``_IAM_ACTION`` carries the exceptions. Getting one
wrong is worse than omitting it -- IAM accepts a policy naming an action that does not exist for a
service it recognizes, so the grant is silently inert and the call it was meant to allow still
comes back AccessDenied. The backstop is that the CDK deployment rejects an action whose service
prefix is unknown, which catches a mistyped prefix but not a mistyped operation.
"""

from typing import Dict, FrozenSet, Iterable, List, Tuple

from botocore import xform_name

# boto3 service name -> the operations the tools call on it, as botocore's PascalCase names.
#
# Keyed on the boto3 service and operation rather than on the IAM action, because that pair is what
# the code passes to safe_call, and the test that reads this backwards can only match what the code
# says. _IAM_ACTION translates to what a policy has to contain.
_SERVICE_ACTIONS: Dict[str, FrozenSet[str]] = {
    # --- Config -------------------------------------------------------------------------
    # Recorders and delivery channels ground SRA-CONFIG-01/02/03/06; the aggregator reads ground
    # -04/-05, and the aggregator's per-source sync status grounds -09. The four rule and
    # conformance-pack reads ground no check at all, they are the tools declared in
    # coverage.EVIDENCE_ONLY_TOOLS, which report what compliance rules a customer has deployed
    # rather than deciding a verdict. They still need the grant.
    "config": frozenset(
        {
            "DescribeConfigRules",
            "DescribeConfigurationAggregatorSourcesStatus",
            "DescribeConfigurationAggregators",
            "DescribeConfigurationRecorderStatus",
            "DescribeConfigurationRecorders",
            "DescribeConformancePacks",
            "DescribeDeliveryChannelStatus",
            "DescribeDeliveryChannels",
            "DescribeOrganizationConfigRules",
            "DescribeOrganizationConformancePacks",
            "GetComplianceSummaryByConfigRule",
        }
    ),
    # --- CloudTrail ---------------------------------------------------------------------
    # DescribeTrails plus GetTrailStatus cover SRA-CLOUDTRAIL-01..11. The two selector reads are
    # evidence-only: the registry prescribes no particular selector.
    "cloudtrail": frozenset(
        {
            "DescribeTrails",
            "GetEventSelectors",
            "GetInsightSelectors",
            "GetTrailStatus",
        }
    ),
    # --- GuardDuty ----------------------------------------------------------------------
    # DescribeOrganizationConfiguration and ListOrganizationAdminAccounts are the org-level reads
    # the delegated-admin checks depend on. ListMembers and GetMemberDetectors are the pair that
    # answers the twenty application-typed feature checks from the delegated administrator instead
    # of from inside each member account: the first reports which accounts have a detector the
    # administrator manages, the second what each of them has enabled. Granted in the account the
    # administrator lives in, which is the point -- neither needs a role in any member account.
    "guardduty": frozenset(
        {
            "DescribeOrganizationConfiguration",
            "DescribePublishingDestination",
            "GetDetector",
            "GetFindings",
            "GetFindingsStatistics",
            "GetMemberDetectors",
            "ListDetectors",
            "ListFindings",
            "ListMembers",
            "ListOrganizationAdminAccounts",
            "ListPublishingDestinations",
        }
    ),
    # --- Organizations ------------------------------------------------------------------
    # Read with the agent's own credentials, from the management account or from a delegated
    # administrator such as the audit account. ListAccounts is called from two
    # places -- the org tools and findings identity resolution -- which the table does not record,
    # since a grant is per action and not per caller.
    "organizations": frozenset(
        {
            "DescribeEffectivePolicy",
            "DescribeOrganization",
            "ListAWSServiceAccessForOrganization",
            "ListAccounts",
            "ListAccountsForParent",
            "ListDelegatedAdministrators",
            "ListOrganizationalUnitsForParent",
            "ListPolicies",
            "ListRoots",
        }
    ),
    # --- Security Hub -------------------------------------------------------------------
    # ListConfigurationPolicyAssociations and GetConfigurationPolicy are central configuration's
    # org-level read, and the same shape as GuardDuty's member pair: the associations say which
    # accounts a policy covers, the policy says what those accounts have enabled, and both are read
    # in the delegated administrator's account rather than in each member's.
    "securityhub": frozenset(
        {
            "DescribeHub",
            "DescribeOrganizationConfiguration",
            "DescribeSecurityHubV2",
            "GetConfigurationPolicy",
            "GetEnabledStandards",
            "GetFindings",
            "ListConfigurationPolicies",
            "ListConfigurationPolicyAssociations",
            "ListEnabledProductsForImport",
            "ListFindingAggregators",
            "ListMembers",
            "ListOrganizationAdminAccounts",
        }
    ),
    # --- S3 -----------------------------------------------------------------------------
    # ListBuckets is the one customer read here, made once per run in the log archive account to
    # learn which buckets it owns, which is what SRA-CONFIG-06 and SRA-CLOUDTRAIL-11 judge a
    # delivery bucket against (assess._buckets). It returns bucket names and nothing inside them.
    # ListObjectsV2 is the agent's own content bucket, and is in CUSTOM_CONTEXT_GRANTS; see below.
    "s3": frozenset({"ListBuckets", "ListObjectsV2"}),
    # --- STS ----------------------------------------------------------------------------
    # See NO_CUSTOMER_GRANT: called, and deliberately not required.
    "sts": frozenset({"GetCallerIdentity"}),
    # --- The agent's own resources ------------------------------------------------------
    # None of these reads the customer's account. bedrock:Retrieve is in NO_CUSTOMER_GRANT;
    # s3:ListBucket (ListObjectsV2) and bedrock:StartIngestionJob are in CUSTOM_CONTEXT_GRANTS.
    # They are still declared, because "the tools call this" is what this table answers, and an
    # action absent from it is absent from every comparison that reads it.
    #
    # StartIngestionJob is the one write in this table, and the only reason it can be here at all is
    # that it runs against our own knowledge base with the credentials the server was started with.
    # required_actions excludes it, so the read-only assertion over that set keeps it out of
    # SraAgentReadOnly. The conditional SraAgentOperatorCustomContextUpload policy grants it on the
    # operator role, scoped to one knowledge base ARN, and the deployed-role integration tests
    # compare it against that policy.
    "bedrock-agent": frozenset({"StartIngestionJob"}),
    "bedrock-agent-runtime": frozenset({"Retrieve"}),
    # retrieve_knowledge screens each returned passage with a direct ApplyGuardrail call before the
    # model reads it. That call is authorized as the caller, on the agent's own guardrail, so it is
    # in NO_CUSTOMER_GRANT.
    "bedrock-runtime": frozenset({"ApplyGuardrail"}),
    # One parameter in the deployment's own account, carrying the corpus provenance that whatever
    # loads the corpus writes. Read on the retrieval path so provenance is live rather than
    # frozen at deploy time -- see response.kb_provenance.
    "ssm": frozenset({"GetParameter"}),
    # The role deployment's own record, read once per assessment so that an account the rollout has
    # not reached is reported as needing a deployment rather than as needing a policy fix -- see
    # assess._role_rollout.
    #
    # Two actions, and the second one earned its place on the second attempt. ListStackInstances was
    # declared alone at first, on the argument that DescribeStackSet would only confirm the StackSet
    # exists and a successful list already proves that. True, and beside the point: what the
    # instance list cannot say is whether the StackSet was ever *aimed* at an account missing from
    # it. Aimed at two OUs out of five it says nothing about the other three, and absence is exactly
    # the case this feature reports on. DescribeStackSet answers that in one call, where joining
    # accounts to OUs would need organizations:ListParents and a tree walk per account.
    "cloudformation": frozenset({"DescribeStackSet", "ListStackInstances"}),
    # --- Approved-region and log archive sources ----------------------------------------
    # Read with the agent's own credentials in the management account, to propose the approved
    # regions and the log archive account; see tools._approved_regions and NO_CUSTOMER_GRANT.
    "controltower": frozenset({"GetLandingZone", "ListLandingZones"}),
    "ce": frozenset({"GetCostAndUsage"}),
}

# Where the IAM action is not "<boto3 service>:<boto3 operation>". Only the pairs that differ.
_IAM_ACTION: Dict[Tuple[str, str], str] = {
    # The Agents-for-Bedrock runtime is its own boto3 client, but its operations authorize under
    # the plain bedrock: prefix -- "bedrock-agent-runtime:Retrieve" is not an action that exists.
    ("bedrock-agent-runtime", "Retrieve"): "bedrock:Retrieve",
    # Same asymmetry for the control-plane client: the knowledge base ingestion job authorizes as
    # bedrock:StartIngestionJob, not under a "bedrock-agent:" prefix, which does not exist.
    ("bedrock-agent", "StartIngestionJob"): "bedrock:StartIngestionJob",
    # And for the model runtime client, which ApplyGuardrail belongs to.
    ("bedrock-runtime", "ApplyGuardrail"): "bedrock:ApplyGuardrail",
    # S3 authorizes both ListObjects and ListObjectsV2 under one action named after neither. This
    # is the entry that proves the general case is worth carrying: a policy naming
    # "s3:ListObjectsV2" is accepted by IAM, grants nothing, and denies the call it was written to
    # allow.
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    # ListBuckets authorizes under the older name for the same call.
    ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
}

# boto3 client methods with no botocore operation of that name, and the IAM actions each needs.
#
# Keyed on (service, what the code passes safe_call), like _SERVICE_ACTIONS, but the second element
# is a boto3 method name. _IAM_ACTION renames an operation botocore models; these have none.
_COMPOSITE_METHODS: Dict[Tuple[str, str], FrozenSet[str]] = {
    # s3transfer sends client.upload_fileobj as PutObject below _UPLOAD_TRANSFER_CONFIG's threshold
    # and as CreateMultipartUpload, UploadPart and CompleteMultipartUpload above it. All four
    # authorize under s3:PutObject. It also registers abort_multipart_upload as the cleanup for a
    # multipart upload it started, which authorizes under s3:AbortMultipartUpload.
    ("s3", "upload_fileobj"): frozenset({"s3:PutObject", "s3:AbortMultipartUpload"}),
}

# Actions the tools call that SraAgentCustomerRole is deliberately not expected to grant. Declared
# with a reason each, rather than quietly filtered, because "the role does not grant this" is
# indistinguishable from a missing grant unless the difference is written down somewhere.
NO_CUSTOMER_GRANT: FrozenSet[str] = frozenset(
    {
        # Documented by AWS as requiring no permissions: sts:GetCallerIdentity cannot be granted
        # into a policy usefully and cannot be denied by omission. Adding it to the role would
        # read as though the call depended on it, and removing it later would look like a
        # regression. findings._identity calls it to learn which account it is currently in.
        "sts:GetCallerIdentity",
        # The agent's own knowledge base, read with the agent's credentials before any customer
        # role is assumed. It is not a read of the customer's account and has no business in a
        # policy the customer deploys -- and granting bedrock:Retrieve there would give the agent
        # read access to whatever knowledge bases the customer happens to own.
        "bedrock:Retrieve",
        # The agent's own guardrail, applied to the passages its own knowledge base returned, with
        # the same credentials and for the same reason as bedrock:Retrieve above.
        "bedrock:ApplyGuardrail",
        # The corpus provenance parameter, written by whatever loads the corpus, in the deployment's
        # account, and named by SRA_KB_PROVENANCE_PARAMETER. It answers "which corpus, and how old"
        # about our knowledge base; the customer's account has no such parameter and granting
        # ssm:GetParameter there would let the agent read whatever parameters they keep, which is
        # both useless here and a meaningful read of their configuration. kb_provenance calls it.
        "ssm:GetParameter",
        # The StackSet that deploys the customer role, which lives in the customer's *management*
        # account and is read with the agent's own credentials before any role is assumed. It must
        # not be in the customer role for a reason sharper than "wrong account": the role is what
        # this StackSet deploys, so granting the role permission to read it would make the answer to
        # "was this role deployed here?" depend on the role being deployed there. An account with no
        # role would refuse the read that was going to explain why it refused everything else.
        # assess._role_rollout calls it.
        "cloudformation:ListStackInstances",
        # Same StackSet, same account, same reasoning: read to learn whether the StackSet targets
        # the organization root, which is what decides whether an account's absence from its
        # instance list means anything. assess._role_rollout calls it.
        "cloudformation:DescribeStackSet",
        # The landing zone's manifest and the organization's spend by region, read with the agent's
        # own credentials to propose the approved regions and the log archive account. Both
        # describe the organization only from the management account, and the agent calls neither
        # anywhere else, so a grant in a member account's role would go unused, and the spend read
        # must not be in a role every member account carries: it is the organization's billing.
        # tools._approved_regions calls them, for itself and for tools._designated_accounts.
        "controltower:ListLandingZones",
        "controltower:GetLandingZone",
        "ce:GetCostAndUsage",
    }
)

# Actions the tools call that SraAgentOperatorRole grants in SraAgentOperatorCustomContextUpload
# (the policy of that name in template-operator.yaml), its conditional inline policy, scoped there
# to one bucket prefix, one KMS key and one knowledge base ARN. That policy, not the resource an
# action targets, is what puts an action here: bedrock:Retrieve and ssm:GetParameter also act on the
# deployment's own knowledge base resources and are operator-role grants, but in other inline
# policies, so they are in NO_CUSTOMER_GRANT. A set apart from NO_CUSTOMER_GRANT because the
# deployed-role integration tests' custom-context trace compares exactly this set against that
# policy, in both directions.
#
# Listed rather than computed from looks_like_write: s3:AbortMultipartUpload is a write whose
# operation matches no _WRITE_PREFIXES entry, and s3:ListBucket is a read, so a computed split
# would leave both in required_actions.
#
# kms:GenerateDataKey and kms:Decrypt reach the same policy and cannot appear here. S3 requires
# them of the uploading principal, no code calls them, and _SERVICE_ACTIONS declares only calls.
CUSTOM_CONTEXT_GRANTS: FrozenSet[str] = frozenset(
    {
        # Uploads a staged context document under content/custom/, via client.upload_fileobj, so the
        # pair is in _COMPOSITE_METHODS rather than under an operation name.
        "s3:PutObject",
        "s3:AbortMultipartUpload",
        # list_ingested_context pages list_objects_v2 over the same prefix the upload writes to.
        # The grant carries an s3:prefix condition confining it there, so it does not enumerate the
        # rest of the bucket. That condition lives only in the policy; nothing in this package
        # checks it. (The assessment role's s3:ListAllMyBuckets lists only bucket names, for the
        # log archive ownership check.)
        "s3:ListBucket",
        # Reindexes the agent's own knowledge base once a batch has uploaded. A write, so a policy
        # scoped to `*` would let the agent start ingestion jobs against knowledge bases the
        # customer owns.
        "bedrock:StartIngestionJob",
    }
)


# The leading verbs that read as a mutation. Not exhaustive, and cannot be -- see looks_like_write.
_WRITE_PREFIXES: Tuple[str, ...] = (
    "Attach",
    "Create",
    "Delete",
    "Detach",
    "Disable",
    "Enable",
    "Modify",
    "Put",
    "Remove",
    "Start",
    "Stop",
    "Update",
)


def looks_like_write(action: str) -> bool:
    """Whether an IAM action's operation name reads as a mutation.

    A heuristic on the leading verb, and not one botocore can answer -- nothing in the service
    models marks an operation as read-only. So it under-reports by construction:
    ``s3:AbortMultipartUpload`` is a write and matches no prefix here. What it does catch is the
    mistake that actually happens, which is a write action named like one.

    Two suites ask this of two different sets: this package's tests ask it of ``required_actions``,
    so a write is rejected where it is declared, and the deployed-role integration tests ask it of
    the policy SraAgentCustomerRole deploys, so one is rejected where it would reach a customer.
    Shared rather than spelled out twice, because the pair is only worth anything if both agree on
    what a write is, and a prefix list in each is a claim nothing checks.

    Args:
        action: An IAM action string, e.g. "config:DescribeConfigRules". A bare operation name is
            accepted and treated as the operation.

    Returns:
        True if the operation begins with one of ``_WRITE_PREFIXES``.
    """
    operation = action.split(":", 1)[1] if ":" in action else action
    return operation.startswith(_WRITE_PREFIXES)


def iam_action(service: str, operation: str) -> str:
    """Translate a boto3 (service, operation) pair into the IAM action that authorizes it.

    Args:
        service: A boto3 service name, e.g. "guardduty".
        operation: A botocore operation name, e.g. "GetDetector".

    Returns:
        The IAM action string. ``<service>:<operation>`` unless ``_IAM_ACTION`` says otherwise,
        which is the common case rather than the safe one -- the exceptions are the entries that
        cannot be derived.
    """
    return _IAM_ACTION.get((service, operation), f"{service}:{operation}")


def actions_for(service: str, operation: str) -> FrozenSet[str]:
    """Every IAM action one call site needs, given what the code passes ``safe_call``.

    Args:
        service: A boto3 service name, e.g. "s3".
        operation: A botocore operation name, e.g. "ListObjectsV2", or a boto3 method name that
            ``_COMPOSITE_METHODS`` declares, e.g. "upload_fileobj".

    Returns:
        The actions: the ``_COMPOSITE_METHODS`` entry for the pair, or ``iam_action``'s single
        answer wrapped in a set.
    """
    composite = _COMPOSITE_METHODS.get((service, operation))
    return composite if composite is not None else frozenset({iam_action(service, operation)})


def declared_pairs() -> FrozenSet[Tuple[str, str]]:
    """Every (service, operation-or-method) pair the tools are declared to call.

    Returns:
        The ``_SERVICE_ACTIONS`` pairs together with the ``_COMPOSITE_METHODS`` keys. A pair's
        second element is a botocore operation name from the first table and a boto3 method name
        from the second.
    """
    return frozenset(
        (service, operation)
        for service, operations in _SERVICE_ACTIONS.items()
        for operation in operations
    ) | frozenset(_COMPOSITE_METHODS)


def declared_actions() -> FrozenSet[str]:
    """Every IAM action the tools call, whether or not the customer role grants it.

    Returns:
        The actions as IAM strings, e.g. "guardduty:GetDetector". Includes the
        ``NO_CUSTOMER_GRANT`` and ``CUSTOM_CONTEXT_GRANTS`` entries: this is what the code calls,
        not what any one policy needs.
    """
    return frozenset(
        action
        for service, operation in declared_pairs()
        for action in actions_for(service, operation)
    )


def required_actions() -> FrozenSet[str]:
    """The IAM actions SraAgentReadOnly must allow for a complete assessment.

    Returns:
        ``declared_actions`` less ``NO_CUSTOMER_GRANT`` and ``CUSTOM_CONTEXT_GRANTS``. An action
        missing from the deployed role does not fail a run -- it produces a SKIP that reads like an
        unenabled service -- so this set existing is the only thing standing between a forgotten
        grant and a silently incomplete report.
    """
    return declared_actions() - NO_CUSTOMER_GRANT - CUSTOM_CONTEXT_GRANTS


def undeclared_actions(discovered: Iterable[str]) -> List[str]:
    """Find IAM actions the code calls that this module does not declare.

    The table read backwards, and the mistake adding a tool makes: a new ``safe_call`` whose
    action never reaches the customer role's policy, which costs a verdict rather than raising
    anything. Nothing on the policy side can see it, because a grant nobody asked for looks
    exactly like a grant nobody needs.

    Args:
        discovered: The actions found in the code, as IAM strings. Normally discovered by walking
            the package so the answer cannot go stale, which this module deliberately does not do
            -- a manifest that reads its own callers could only ever agree with them.

    Returns:
        The actions in neither table and so, by construction, in no policy, sorted. Each belongs in
        SraAgentReadOnly, in ``CUSTOM_CONTEXT_GRANTS``, or in ``NO_CUSTOMER_GRANT``; this names them
        rather than guessing which.
    """
    return sorted(set(discovered) - declared_actions())


def action_names_method(action: str, service: str, method: str) -> bool:
    """Whether an IAM action is named after the boto3 call: ``<service>:<Operation>`` for it.

    True for ``cloudformation:ListStackInstances`` and ``list_stack_instances``. False for an action
    the call authorizes under another name, such as ``s3:ListBucket`` for ``list_objects_v2`` or
    ``bedrock:Retrieve`` for the ``bedrock-agent-runtime`` client's ``retrieve``.

    Args:
        action: An IAM action, ``service:Action``.
        service: The boto3 service the call was made against, e.g. "cloudformation".
        method: The boto3 method name passed to ``safe_call``, e.g. "list_stack_instances".

    Returns:
        True when the action's prefix is the service and its name is the method's operation.
    """
    prefix, _, name = action.partition(":")
    return prefix == service and xform_name(name) == method


def actions_for_method(service: str, method: str) -> FrozenSet[str]:
    """Every IAM action that authorizes a boto3 call, given the method name the call used.

    Unlike ``required_action_for_method``, not limited to ``required_actions``: a
    ``NO_CUSTOMER_GRANT`` call still authorizes under its own action.

    Args:
        service: The boto3 service the call was made against, e.g. "cloudformation".
        method: The boto3 method name passed to ``safe_call``, e.g. "list_stack_instances".

    Returns:
        The ``_COMPOSITE_METHODS`` entry for a composite method, the declared operation's action
        otherwise, or an empty set for an operation this module does not declare.
    """
    composite = _COMPOSITE_METHODS.get((service, method))
    if composite is not None:
        return composite
    for operation in _SERVICE_ACTIONS.get(service, frozenset()):
        if xform_name(operation) == method:
            return frozenset({iam_action(service, operation)})
    return frozenset()


def required_action_for_method(service: str, method: str) -> str:
    """Name the grant a refused boto3 call needs, given the method name the call used.

    The table is keyed on botocore's PascalCase operation names, but what the code passes
    ``safe_call`` is the boto3 *method* name, ``describe_hub``, not ``DescribeHub``, so a lookup
    from a real call site has to cross that gap. ``botocore.xform_name`` is the same transform boto3
    itself applies to name its methods, and it is a pure string function, so the crossing is exact
    rather than a guess and costs no service model load on an error path.

    Args:
        service: The boto3 service the call was made against, e.g. "securityhub".
        method: The boto3 method name passed to ``safe_call``, e.g. "describe_hub".

    Returns:
        The IAM action SraAgentReadOnly must allow for that call, or "" for anything outside
        ``required_actions``: an operation this module does not declare, a ``NO_CUSTOMER_GRANT``
        action, a ``CUSTOM_CONTEXT_GRANTS`` action, or a ``_COMPOSITE_METHODS`` method, which
        authorizes under more than one action and so has no single name to return. Returning ""
        rather than a best guess is what keeps a wrong action name out of a message a human is
        going to act on.
    """
    for operation in _SERVICE_ACTIONS.get(service, frozenset()):
        if xform_name(operation) != method:
            continue
        action = iam_action(service, operation)
        return action if action in required_actions() else ""
    return ""
