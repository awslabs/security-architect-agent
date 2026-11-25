# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Shared AWS service identifiers for the agent's tools.

NOT exposed as @tool functions. Central home for the AWS service names (boto3 client names)
passed to get_client()/safe_call()/paginate_all(), and for the Organizations service
principals, so the same literal is not redefined per module. Scope this module to service
identifiers; a boto3 response key parsed in a single from_boto3 stays local to that model rather
than being hoisted here.
"""

# AWS service identifiers (boto3 client names) used by the service tool modules.
SERVICE_CONFIG = "config"
SERVICE_GUARDDUTY = "guardduty"
SERVICE_CLOUDTRAIL = "cloudtrail"
SERVICE_SECURITYHUB = "securityhub"
SERVICE_ORGANIZATIONS = "organizations"
SERVICE_STS = "sts"
SERVICE_S3 = "s3"
SERVICE_CONTROLTOWER = "controltower"
SERVICE_COST_EXPLORER = "ce"

# The Organizations service principals each service's delegated administrator is registered under.
CLOUDTRAIL_PRINCIPAL = "cloudtrail.amazonaws.com"
GUARDDUTY_PRINCIPAL = "guardduty.amazonaws.com"
SECURITYHUB_PRINCIPAL = "securityhub.amazonaws.com"
# Config delegates under two: the service itself (aggregators) and the multi-account setup APIs
# (organization rules, conformance packs).
CONFIG_PRINCIPAL = "config.amazonaws.com"
CONFIG_MULTIACCOUNT_PRINCIPAL = "config-multiaccountsetup.amazonaws.com"
