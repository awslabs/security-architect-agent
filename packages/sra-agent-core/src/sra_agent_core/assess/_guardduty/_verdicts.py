# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""What a GuardDuty detector verdict says, independent of whose detector it is.

NOT exposed as @tool functions. What a detector's state *means in words*, separated from which
accounts to say it about. ``_members`` decides who gets a verdict and guards what may be read;
everything about turning one account's feature state into a sentence, a remediation and a variant
lives here.

The builders are parameterized on a ``DetectorSubject`` rather than on an evidence bundle, because a
bundle carries the assessed account's own detector and these have to describe somebody else's. That
is what makes one function able to answer for a hundred accounts.

The feature vocabulary below the builders, ``FEATURE_LABELS``, ``label``, ``observed``, is the
part with two consumers: ``_members`` names features when reporting a member's observed state, and
``_checks`` names the same features when reporting the organization's auto-enablement intent. One
copy means a feature cannot be called two things in one report.

What is deliberately *not* here is the guard. Whether a detector may be read at all is a question
about the evidence, a failed ``list_detectors`` is ignorance, a successful one reporting nothing
is a gap, so it stays with the module that knows which accounts it is reading for.
"""

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from sra_agent_core.assess._guardduty._evidence import (
    AI_PROTECTION,
    CLOUD_TRAIL,
    DNS_LOGS,
    EBS_MALWARE_PROTECTION,
    EC2_AGENT_MANAGEMENT,
    ECS_FARGATE_AGENT_MANAGEMENT,
    EKS_ADDON_MANAGEMENT,
    EKS_AUDIT_LOGS,
    EKS_RUNTIME_MONITORING,
    FEATURE_ABSENT,
    FLOW_LOGS,
    LAMBDA_NETWORK_LOGS,
    RDS_LOGIN_EVENTS,
    RUNTIME_MONITORING,
    S3_DATA_EVENTS,
    FeatureStates,
)
from sra_agent_core.assess._verdict import Verdict, failed, passed

# How a feature name is written in evidence a human reads. Kept beside the verdict text it appears
# in rather than beside the API constants, because it is presentation.
FEATURE_LABELS: Mapping[str, str] = MappingProxyType(
    {
        CLOUD_TRAIL: "CloudTrail management event monitoring",
        DNS_LOGS: "DNS log monitoring",
        FLOW_LOGS: "VPC flow log monitoring",
        S3_DATA_EVENTS: "S3 data event monitoring",
        EKS_AUDIT_LOGS: "EKS audit log monitoring",
        EBS_MALWARE_PROTECTION: "EBS malware protection",
        RDS_LOGIN_EVENTS: "RDS login event monitoring",
        RUNTIME_MONITORING: "Runtime Monitoring",
        EKS_RUNTIME_MONITORING: "EKS Runtime Monitoring",
        LAMBDA_NETWORK_LOGS: "Lambda network log monitoring",
        AI_PROTECTION: "AI Protection",
        EKS_ADDON_MANAGEMENT: "EKS add-on management",
        ECS_FARGATE_AGENT_MANAGEMENT: "ECS Fargate agent management",
        EC2_AGENT_MANAGEMENT: "EC2 agent management",
    }
)


@dataclass(frozen=True)
class DetectorSubject:
    """Whose detector a verdict is about, and how to name it.

    The whole of what the shared verdict builders need, so that neither of them takes an evidence
    bundle: a bundle would carry the assessed account's detector and there would be no way to build
    a verdict about anybody else's.
    """

    # The detector being described, or "" when AWS named none for the account.
    detector_id: str
    features: FeatureStates
    # The remediation placeholder values, already resolved for this detector. For a member that
    # means the *member's* detector id: the remediation is a command someone runs against the
    # account with the gap, and naming the administrator's detector would send them to the wrong
    # one.
    context: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    # The member account this subject belongs to, or "" for the account the pass is about. The one
    # thing the builders do with it is call ``Verdict.about``, so a member's verdict is filed
    # against the member.
    account_id: str = ""

    def attribute(self, verdict: Verdict) -> Verdict:
        """Name the account this verdict is about, when it is not the pass's own.

        Args:
            verdict: The verdict just built.

        Returns:
            The verdict, named for a member account or left as it is.
        """
        return verdict.about(self.account_id) if self.account_id else verdict


def label(feature: str) -> str:
    """Name a feature the way a verdict's evidence text should name it.

    Args:
        feature: The feature name as GuardDuty spells it.

    Returns:
        The human-facing label, falling back to the raw name for a feature GuardDuty added since
        this table was written.
    """
    return FEATURE_LABELS.get(feature, feature)


def observed(state: str) -> str:
    """Describe a feature state for evidence text.

    Args:
        state: The state read from the detector or the organization configuration.

    Returns:
        Wording that distinguishes a status AWS reported from one it never sent.
    """
    if state == FEATURE_ABSENT:
        return "is not present in the detector's feature list"
    return f"is {state}"


def feature_verdict(
    check_id: str, region: str, subject: DetectorSubject, feature: str, buys: str
) -> Verdict:
    """Decide one "this data source is enabled on the detector" check.

    Args:
        check_id: The check being decided.
        region: The region assessed.
        subject: Whose detector to read.
        feature: The GuardDuty feature name.
        buys: What enabling it detects, phrased to follow "is not", for the gap text.

    Returns:
        The verdict, named for the subject's account when it is a member's.
    """
    name = label(feature)
    if subject.features.is_enabled(feature):
        return subject.attribute(
            passed(
                check_id,
                region,
                f"GuardDuty detector {subject.detector_id} has {name} enabled "
                f"({subject.features.state(feature)})",
            )
        )
    return subject.attribute(
        failed(
            check_id,
            region,
            f"GuardDuty detector {subject.detector_id}: {name} "
            f"{observed(subject.features.state(feature))}",
            f"GuardDuty is running in this region but is not {buys}, so that activity produces no "
            f"findings even though threat detection appears to be on",
            variant=1,
            remediation_context=subject.context,
        )
    )


def runtime_component_verdict(
    check_id: str, region: str, subject: DetectorSubject, component: str, buys: str
) -> Verdict:
    """Decide one "this Runtime Monitoring agent-management component is enabled" check.

    Runtime Monitoring itself being off is reported here as the reason rather than skipped, because
    the component genuinely is not enabled; -11 carries the parent gap.

    Args:
        check_id: The check being decided.
        region: The region assessed.
        subject: Whose detector to read.
        component: The component name.
        buys: What the component does, phrased to follow "does not", for the gap text.

    Returns:
        The verdict, named for the subject's account when it is a member's.
    """
    name = label(component)
    if subject.features.is_component_enabled(RUNTIME_MONITORING, component):
        return subject.attribute(
            passed(
                check_id,
                region,
                f"GuardDuty detector {subject.detector_id} has {name} enabled in its Runtime "
                f"Monitoring configuration "
                f"({subject.features.component_state(RUNTIME_MONITORING, component)})",
            )
        )

    if not subject.features.is_enabled(RUNTIME_MONITORING):
        seen = (
            f"Runtime Monitoring {observed(subject.features.state(RUNTIME_MONITORING))} on "
            f"GuardDuty detector {subject.detector_id}, so {name} is not enabled either"
        )
    else:
        seen = (
            f"GuardDuty detector {subject.detector_id} has Runtime Monitoring enabled but {name} "
            f"{observed(subject.features.component_state(RUNTIME_MONITORING, component))}"
        )
    return subject.attribute(
        failed(
            check_id,
            region,
            seen,
            f"Without {name}, GuardDuty does not {buys}, so those workloads run without the "
            f"runtime agent and report no runtime findings",
            variant=1,
            remediation_context=subject.context,
        )
    )


def runtime_monitoring_verdict(check_id: str, region: str, subject: DetectorSubject) -> Verdict:
    """Decide SRA-GUARDDUTY-11, the one feature check that accepts two names.

    ``EKS_RUNTIME_MONITORING`` is the predecessor of the unified ``RUNTIME_MONITORING`` feature, and
    a detector that enabled it before the unified one existed still reports it, which is why the
    registry's check logic names both. Either one means runtime events are being collected, so
    either one passes.

    Args:
        check_id: The check being decided.
        region: The region assessed.
        subject: Whose detector to read.

    Returns:
        The verdict, named for the subject's account when it is a member's.
    """
    for feature in (RUNTIME_MONITORING, EKS_RUNTIME_MONITORING):
        if subject.features.is_enabled(feature):
            return subject.attribute(
                passed(
                    check_id,
                    region,
                    f"GuardDuty detector {subject.detector_id} has {label(feature)} enabled "
                    f"({subject.features.state(feature)})",
                )
            )
    return subject.attribute(
        failed(
            check_id,
            region,
            f"GuardDuty detector {subject.detector_id}: Runtime Monitoring "
            f"{observed(subject.features.state(RUNTIME_MONITORING))}, and the earlier "
            f"{EKS_RUNTIME_MONITORING} feature "
            f"{observed(subject.features.state(EKS_RUNTIME_MONITORING))}",
            "GuardDuty sees only what AWS logs about these workloads, not what happens inside "
            "them, so process execution, file changes and network activity within running "
            "containers and instances produce no findings",
            variant=1,
            remediation_context=subject.context,
        )
    )
