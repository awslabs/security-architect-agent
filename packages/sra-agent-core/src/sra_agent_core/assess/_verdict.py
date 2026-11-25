# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The result of evaluating one SRA check against one account and region.

NOT exposed as @tool functions. This is the vocabulary every predicate returns and the runner
consumes, and it exists so that "does this account pass SRA-CONFIG-01" has exactly one answer
shape no matter which of the five services asked.

Three verdicts, and the distinction between the last two is the whole point of this module:

* ``VERDICT_PASS`` -- the check was evaluated and the environment satisfies it. Writes nothing.
* ``VERDICT_FAIL`` -- the check was evaluated and the environment does not satisfy it. Becomes
  a finding.
* ``VERDICT_SKIP`` -- the check was *not* evaluated: the caller is in the wrong account for it,
  the evidence call failed, or no tool retrieves its evidence yet.

A SKIP is never allowed to look like a PASS. Both write no finding, but a PASS means "looked,
found nothing" and a SKIP means "did not look", and the runner has to tell them apart to keep
merge_findings from marking a previously recorded gap resolved because this run never assessed
it. That is why ``reason`` is mandatory on a SKIP.

A predicate that discovers mid-evaluation that it has no evidence raises ``Unassessable`` rather
than returning a verdict, because at that point there is no verdict to return.

``variant`` and ``remediation_context`` are the other half of the design: the predicate that
decided a check failed is the only thing that knows *which* failure branch it hit and what the
real recorder, trail or region names were. It reports those as facts; the registry still owns
the remediation prose, and record_findings does the substitution.

``evidence_source`` is the one field a predicate does *not* fill in. Where a verdict was read
from decides how far it reaches, one delegated read answering for the whole organization, or a
read inside the single account it names and that is a property of the registry row and the
routing table rather than of the observation, so ``_engine._grounded_in`` stamps it and the
factories below do not take it.

``subject_account`` is the account a verdict is *about*, and it is empty for almost every verdict:
a read made inside an account is about that account, so the runner's attribution is already right
and the field defers to it. It exists for the one case that broke that assumption -- a delegated
administrator answering for a hundred members, where filing every answer under the administrator
would record a member's gap as the audit account's. This module used to refuse the field outright,
on the grounds that a predicate able to name an account could name the wrong one; what replaced the
refusal is not trust but two narrower guards. ``Verdict.about`` is the only way to set it and the id
is validated on construction, and ``_engine`` rejects a subject account from a predicate that is not
registered to answer for other accounts, exactly as it rejects a verdict naming the wrong region.
"""

from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple, Union

from sra_agent_core.checks import VALID_EVIDENCE_SOURCES, known_check_ids
from sra_agent_core.helpers import ErrorType, is_account_id

# The three verdicts a predicate may return. Strings rather than an Enum to match the rest of
# the package, where every value that crosses into a ToolResponse or onto disk is already a
# plain JSON scalar.
VERDICT_PASS = "PASS"
VERDICT_FAIL = "FAIL"
VERDICT_SKIP = "SKIP"

VALID_VERDICTS = frozenset({VERDICT_PASS, VERDICT_FAIL, VERDICT_SKIP})

# Empty, shared, and immutable: the default for a verdict that carries no remediation facts.
# A frozen dataclass whose default were a fresh dict would still hand every caller something
# it could mutate, which would let one predicate's context leak into another's finding.
_NO_CONTEXT: Mapping[str, str] = MappingProxyType({})

# Why a check went unevaluated, as a value something other than a human can read. Every kind of
# absence AWS reports is already named by ``ErrorType``, a refusal, a service not enabled, a
# throttle, so those are reused rather than renamed here: one vocabulary means a caller comparing
# a skip against a tool's own error_type is comparing the same strings. ``ROLE_NOT_DEPLOYED`` rides
# in on the same vocabulary without AWS reporting it -- ``safe_call`` establishes it from the role
# deployment's own record, which is the whole reason it is an ErrorType rather than a constant here.
#
# Two kinds of absence are not AWS errors and have no ErrorType, and both matter to a reader:
SKIP_INCOMPLETE = "incomplete"
SKIP_NOT_LOOKED_UP = "not_looked_up"

# The whole vocabulary, validated on construction like everything else a verdict carries. "" is
# allowed and means unclassified: an engine-authored skip, a predicate that raised, a verdict
# naming the wrong region, is a defect in this package rather than a fact about the environment,
# and giving it one of these values would file a bug under a customer's AWS posture.
VALID_SKIP_TYPES = frozenset(
    {member.value for member in ErrorType} | {SKIP_INCOMPLETE, SKIP_NOT_LOOKED_UP}
)


def checked_skip_type(skip_type: Any, subject: str) -> str:
    """Reduce a skip classification to its wire value, and refuse one the vocabulary rejects.

    Applied where a classification enters -- ``Unassessable`` and ``skipped`` -- rather than only
    where the verdict is built, because of where the two failures land. A bad value reaching
    ``Verdict`` raises inside the engine's ``except Unassessable`` handler, and a raise there is not
    caught by the sibling ``except Exception`` of the same ``try``: it escapes ``run_service`` and
    costs the service's whole pass for that account rather than the one check that was refused.
    Raised from the constructor instead, the ValueError leaves the predicate body before the
    ``raise`` statement completes, so the engine's ``except Exception`` catches it and the cost is
    one unclassified check, in the raiser's own test, with the offending value in the message.

    The normalization is not cosmetic. ``ErrorType`` is a ``(str, Enum)``, so a member hashes and
    compares as its own value and ``member in VALID_SKIP_TYPES`` is true -- a raiser passing
    ``ErrorType.ACCESS_DENIED`` rather than ``ErrorType.ACCESS_DENIED.value`` therefore passes every
    check and stores an enum member in a field declared ``str``. It survives comparison, grouping
    and JSON, and then ``str()`` of it yields "ErrorType.ACCESS_DENIED". That confusion is not
    hypothetical here: reading this classification with ``str()`` instead of the wire value is what
    made the throttle marker dead in production while its tests passed on hand-built strings.

    Args:
        skip_type: The classification offered, as a wire string, an ``ErrorType`` member, or "".
        subject: What to name in the error -- a check id where there is one, else the raiser.

    Returns:
        The wire value, or "" for unclassified.

    Raises:
        ValueError: If the value is neither empty nor in ``VALID_SKIP_TYPES``.
    """
    value = str(getattr(skip_type, "value", skip_type))
    if value and value not in VALID_SKIP_TYPES:
        # Rejected rather than passed through, for the same reason the verdict string is: a value
        # nothing recognises groups as its own row in the report and reads as a kind of absence the
        # reader has never seen, which is worse than the "" that means unclassified.
        raise ValueError(
            f"{subject}: skip_type must be one of {sorted(VALID_SKIP_TYPES)} or empty, "
            f"got {skip_type!r}"
        )
    return value


class Unassessable(Exception):
    """Raised by a predicate that cannot reach a verdict because its evidence is missing.

    A predicate usually learns this before it starts, the recorder lookup returned
    AccessDenied, no audit account is recorded, and the message says which thing is missing.
    Raised rather than returned because a check that could not be evaluated genuinely has no
    verdict, and the alternative shapes are both worse: returning a PASS or FAIL invents one,
    and returning an Optional makes every predicate's caller re-derive the check id and region
    the predicate already knows.

    The engine turns it into a SKIP carrying this message, so the report says which check went
    unevaluated and why.

    It carries ``skip_type`` because the engine cannot recover it otherwise. The classification
    exists at the lookup, ``Lookup.error_type`` holds what ``safe_call`` decided, and the engine
    sees only the exception: it has no way to know which of a bundle's dozen lookups the predicate
    happened to require. So the kind of absence rides on the exception or it is lost, and losing it
    means a report that can only say "could not be read" in prose a machine cannot group.
    """

    def __init__(self, message: str, *, skip_type: str = "") -> None:
        """Say what could not be assessed, and what kind of absence stopped it.

        Args:
            message: What is missing, named as the human reading the SKIP would name it. Becomes
                the verdict's reason verbatim.
            skip_type: One of ``VALID_SKIP_TYPES``, or "" when the raiser has no classification to
                offer. Keyword-only so that the ninety-odd existing raise sites keep their meaning
                and read unchanged. An ``ErrorType`` member is accepted and stored as its value.

        Raises:
            ValueError: If skip_type is neither empty nor a recognized classification. Checked here
                and not left to the verdict: see ``checked_skip_type`` for what the difference in
                where it is raised costs.
        """
        super().__init__(message)
        self.skip_type = checked_skip_type(skip_type, type(self).__name__)


@dataclass(frozen=True)
class Verdict:
    """One check's outcome in one account and region.

    Frozen for the same reason CheckDefinition and Finding are: the runner collects these,
    groups them and hands them to the writer, and no stage downstream of the predicate that
    produced one may edit it.
    """

    check_id: str
    verdict: str
    # A real region code, or REGION_GLOBAL for a check the registry marks global. The runner
    # does not correct this: a predicate for a global check reporting a concrete region is a
    # bug in the predicate, and record_findings rejects it with that wording.
    region: str
    # What was actually observed. Becomes the finding's existing_value, so it has to read as
    # evidence a human can act on rather than a boolean restated.
    evidence: str
    # Why the observation is a gap. Required on a FAIL, and meaningless otherwise.
    gap: str = ""
    # Which remediation branch applies, 0-based into the check's remediation_variants. None
    # for a single-variant check, where the writer fills it in. Chosen by code that saw the
    # evidence and never by a model.
    variant: Optional[int] = None
    # Why the check was not evaluated. Required on a SKIP, and the text a human reads when
    # asking why a check is missing from the report, so it names the missing thing.
    reason: str = ""
    # What kind of absence stopped it, from ``VALID_SKIP_TYPES``, or "" for a skip nothing
    # classified. The reason above is for a person and this is for everything else: it is what lets
    # a report group one fact about fifty accounts instead of fifty facts, which the reason cannot
    # do because a refusal names the account inside its own text. It is also the
    # difference this classification exists for: "we were refused here" and "the service is off
    # here" are the same missing verdict and opposite next steps, and reading that out of an AWS
    # sentence means knowing AWS's error codes.
    skip_type: str = ""
    # Real values for the registry's remediation placeholders: {region}, {recorder_name},
    # {trail_name} and the rest. Facts, not prose.
    remediation_context: Mapping[str, str] = field(default_factory=lambda: _NO_CONTEXT)
    # The account this verdict is *about*, when that is not the account whose credentials produced
    # it. "" means "the account this pass is about", which is every verdict read from inside the
    # account it describes, the overwhelming majority, and the reason the default is not the
    # caller's id: a blank here is a deliberate deferral to the runner, not a missing value.
    #
    # Only an organization-level read needs it. One call to a delegated administrator answers for a
    # hundred member accounts, and the answer has to be filed against each of them rather than
    # against the administrator, or a member's gap is recorded as the audit account's.
    #
    # This is the field the original design refused, and the refusal was right at the time: a
    # predicate that can name a subject account can name the wrong one, and a finding attributed to
    # whoever ran the tool points a customer at the wrong console. What makes it safe now is that
    # nothing loosened, ``Verdict.about`` is the only way to set it, it validates the id, and
    # ``_engine`` rejects a verdict naming a subject from a predicate not registered to answer for
    # other accounts, the same way it rejects a verdict naming the wrong region.
    subject_account: str = ""
    # Which of ``VALID_EVIDENCE_SOURCES`` this verdict was read through, or "" on a verdict the
    # engine did not stamp. Deliberately not a parameter of the three factories: a predicate that
    # could set its own provenance could also set the wrong one, or leave it blank, and a verdict
    # claiming to be an organization-level read when it was a per-account one is exactly the
    # confusion this field exists to remove. Same reasoning as the account id, which a verdict
    # also does not carry, the engine knows the registry row, so the engine says where the
    # evidence came from and nothing downstream of the predicate can disagree with the router.
    #
    # It records the source the run *routed* the check to, which is what the plan read: it is the
    # same ``select_source`` answer the scope used to decide whether to fan out for this check, so
    # provenance and routing cannot drift apart. It is not a claim that some particular API was
    # called, a predicate reading something other than its routed source is a bug in the
    # predicate, and one this field would report rather than catch.
    evidence_source: str = ""

    def __post_init__(self) -> None:
        """Reject a verdict that could not be recorded, at the point it is constructed.

        Every rule here is one record_findings would otherwise catch per item, several tool
        calls later, as a rejection naming a check nobody can trace back to a predicate.
        Raising here instead means a bad predicate fails its own unit test, and the runner
        turns a raise into a SKIP rather than losing the whole service.

        The region rules are the exception, and stay with the engine: whether a region is right
        depends on the registry's scope and on which region the predicate was handed, and the
        verdict knows neither.

        Raises:
            ValueError: If the check id is not in the registry, if the verdict is not one of the
                three, if a FAIL carries no gap or no evidence, if a SKIP carries no reason, or if
                a set ``evidence_source`` or ``subject_account`` is not a well-formed one.
        """
        if self.check_id not in known_check_ids():
            # A typo or a renumbered upstream row. Caught here because a verdict against an id
            # the registry does not carry has nowhere to draw a title, a severity or remediation
            # from, so the writer would reject it, and the engine's id-match check compares the
            # verdict to what was registered, which does not catch both being wrong together.
            raise ValueError(
                f"{self.check_id!r} is not a check id in the registry, so no verdict can be "
                f"recorded against it; check the id against list_sra_checks"
            )
        if self.verdict not in VALID_VERDICTS:
            raise ValueError(
                f"{self.check_id}: verdict must be one of {sorted(VALID_VERDICTS)}, "
                f"got {self.verdict!r}"
            )
        if self.verdict == VERDICT_FAIL:
            if not self.evidence.strip():
                raise ValueError(f"{self.check_id}: a FAIL must carry the evidence it observed")
            if not self.gap.strip():
                raise ValueError(
                    f"{self.check_id}: a FAIL must say why the observation is a gap; "
                    f"gap_description is required on a recorded finding"
                )
        if self.verdict == VERDICT_SKIP and not self.reason.strip():
            raise ValueError(
                f"{self.check_id}: a SKIP must say why the check was not evaluated, so it is "
                f"not mistaken for a pass"
            )
        if self.evidence_source and self.evidence_source not in VALID_EVIDENCE_SOURCES:
            # Unreachable through the engine, which stamps only what select_source returned, so
            # what this catches is a dataclasses.replace written by hand. Guarded anyway because
            # replace re-runs this method, and because the value is reported rather than recorded:
            # a typo would not be rejected by the writer the way a bad check id is, it would reach
            # a reader as the provenance of a verdict and be believed.
            raise ValueError(
                f"{self.check_id}: evidence_source must be one of "
                f"{sorted(VALID_EVIDENCE_SOURCES)}, got {self.evidence_source!r}; leave it unset "
                f"on a verdict the engine has not stamped"
            )
        # The invariant stays here, where every Verdict passes regardless of how it was built. What
        # the entry points add is raising *earlier*, where the blast radius is one check rather than
        # a service; this is the floor under a Verdict constructed directly. Validated and not
        # normalized, because a frozen dataclass cannot rewrite its own field without reaching
        # around its own immutability, and the two factories normalize before it gets here.
        checked_skip_type(self.skip_type, self.check_id)
        if self.subject_account and not is_account_id(self.subject_account):
            # A malformed one is worse than none: record_findings would reject the item several
            # calls later, and until then the verdict reads as an answer about a real account.
            raise ValueError(
                f"{self.check_id}: subject_account must be a 12-digit AWS account id, got "
                f"{self.subject_account!r}; leave it unset to report against the account this "
                f"pass is about"
            )

    @property
    def is_fail(self) -> bool:
        """Whether this verdict should become a recorded finding.

        Returns:
            True for a FAIL.
        """
        return self.verdict == VERDICT_FAIL

    @property
    def is_skip(self) -> bool:
        """Whether this check went unevaluated and must be exempted from resolution.

        Returns:
            True for a SKIP.
        """
        return self.verdict == VERDICT_SKIP

    def about(self, account_id: str) -> "Verdict":
        """Name the account this verdict is about, when it is not the one that produced it.

        The only way to set ``subject_account``, and a method rather than a factory parameter so
        that answering for another account is a visible act at the call site instead of an argument
        every predicate could pass by accident. ``_engine`` allows it only from a predicate
        registered to answer for other accounts.

        Args:
            account_id: The member account this verdict describes.

        Returns:
            A copy naming that account. ``Verdict`` is frozen, so the original is untouched and a
            predicate can build one verdict and hand out one copy per member.

        Raises:
            ValueError: If the account id is not 12 digits, from ``__post_init__``.
        """
        return replace(self, subject_account=account_id)

    def account(self, pass_account: str) -> str:
        """Give the account this verdict should be recorded against.

        The one place the precedence lives, so the writer, the report and the exemption list cannot
        disagree about whose gap this is.

        Args:
            pass_account: The account the pass that produced this verdict was about.

        Returns:
            ``subject_account`` when the verdict names one, otherwise the pass's account.
        """
        return self.subject_account or pass_account

    def as_finding(self, account_id: str) -> Dict[str, Any]:
        """Render this FAIL as one entry of record_findings' ``findings`` argument.

        Only the caller-owned keys are emitted. Nothing here supplies a title, a severity or
        remediation text: those come from the registry inside the writer, which is what makes
        a hollow finding impossible rather than merely unlikely.

        Args:
            account_id: The account the pass that produced this verdict was about. Overridden by
                ``subject_account`` when the verdict names one, so an organization-level read files
                each member's gap against that member.

        Returns:
            The finding dict.

        Raises:
            ValueError: If called on a verdict that is not a FAIL, which would record a gap
                that was never observed.
        """
        if not self.is_fail:
            raise ValueError(f"{self.check_id}: only a FAIL becomes a finding, not {self.verdict}")
        item: Dict[str, Any] = {
            "check_id": self.check_id,
            "account_id": self.account(account_id),
            "region": self.region,
            "existing_value": self.evidence,
            "gap_description": self.gap,
        }
        if self.variant is not None:
            item["remediation_variant"] = self.variant
        if self.remediation_context:
            item["remediation_context"] = dict(self.remediation_context)
        return item

    def as_unassessed(self, account_id: str) -> Dict[str, str]:
        """Render this SKIP as one entry of record_findings' ``unassessed`` argument.

        The identity triple only; the reason travels in the runner's response rather than into
        findings.json, because a check that was not looked at has nothing to record about the
        account.

        Args:
            account_id: The account the pass that produced this verdict was about. Overridden by
                ``subject_account``, so a member account an organization-level read could not answer
                for is exempted against that member rather than against the administrator.

        Returns:
            The unassessed dict.

        Raises:
            ValueError: If called on a verdict that is not a SKIP.
        """
        if not self.is_skip:
            raise ValueError(f"{self.check_id}: only a SKIP is unassessed, not {self.verdict}")
        return {
            "check_id": self.check_id,
            "account_id": self.account(account_id),
            "region": self.region,
        }


def passed(check_id: str, region: str, evidence: str) -> Verdict:
    """Build a PASS: the check was evaluated and the environment satisfies it.

    Args:
        check_id: The registry check evaluated.
        region: The region assessed, or REGION_GLOBAL.
        evidence: What was observed. Recorded in the run's summary but written to no file,
            since a satisfied check produces no finding.

    Returns:
        The verdict.
    """
    return Verdict(check_id=check_id, verdict=VERDICT_PASS, region=region, evidence=evidence)


def failed(
    check_id: str,
    region: str,
    evidence: str,
    gap: str,
    variant: Optional[int] = None,
    remediation_context: Optional[Mapping[str, str]] = None,
) -> Verdict:
    """Build a FAIL: the check was evaluated and the environment does not satisfy it.

    Args:
        check_id: The registry check evaluated.
        region: The region assessed, or REGION_GLOBAL.
        evidence: What was observed, which becomes the finding's existing_value.
        gap: Why that differs from the SRA recommendation.
        variant: 0-based index of the remediation branch this failure hit. Omit for a check
            with a single variant.
        remediation_context: Real values for the placeholders in that variant's text.

    Returns:
        The verdict.
    """
    return Verdict(
        check_id=check_id,
        verdict=VERDICT_FAIL,
        region=region,
        evidence=evidence,
        gap=gap,
        variant=variant,
        # Copied and frozen: a predicate that builds its context incrementally and reuses the
        # dict must not be able to change a verdict it already returned.
        remediation_context=(
            MappingProxyType(dict(remediation_context)) if remediation_context else _NO_CONTEXT
        ),
    )


def skipped(check_id: str, region: str, reason: str, skip_type: str = "") -> Verdict:
    """Build a SKIP: the check was not evaluated, and this is why.

    Args:
        check_id: The registry check that went unevaluated.
        region: The region it would have been evaluated in, or REGION_GLOBAL.
        reason: Why it was not evaluated, the wrong account for its account_type, a failed
            evidence call, or no tool to retrieve its evidence. Read by a human asking why a
            check is absent from the report, so it names the missing thing.
        skip_type: What kind of absence it was, from ``VALID_SKIP_TYPES``. Defaulted rather than
            required because the engine authors skips of its own, a predicate that raised, a
            verdict against the wrong region, and those are defects here rather than facts about
            an environment, so they classify as nothing. An ``ErrorType`` member is accepted and
            stored as its value.

    Returns:
        The verdict.

    Raises:
        ValueError: If skip_type is neither empty nor a recognized classification.
    """
    return Verdict(
        check_id=check_id,
        verdict=VERDICT_SKIP,
        region=region,
        # A skipped check observed nothing, so evidence would be an invention. The reason
        # carries everything there is to say.
        evidence="",
        reason=reason,
        # Normalized here rather than only validated in the verdict, so the field is the ``str`` it
        # is declared as on every path into it. The verdict keeps its own check, which is what holds
        # for a Verdict built directly rather than through this factory.
        skip_type=checked_skip_type(skip_type, check_id),
    )


# What every predicate is: one evidence bundle in, one Verdict out. The bundle type differs
# per service, so the argument is deliberately loose here, what the registration tables
# share is the arity and the return type, and each service module narrows the argument in its
# own annotations.
Predicate = Callable[[Any], Verdict]

# What a predicate answering for other accounts is: one bundle in, one Verdict per member account
# out, each naming its account through ``Verdict.about``. Only an organization-level read needs this
# shape, one call to a delegated administrator describes every member, and the answers have to be
# separable to be filed against the right accounts.
#
# A distinct type rather than widening ``Predicate`` to return either: the fifty-odd checks that
# answer for one account keep a return type the engine can check exactly, so a predicate that
# accidentally returns a list is still caught as the bug it is instead of being iterated.
MemberPredicate = Callable[[Any], Sequence[Verdict]]


@dataclass(frozen=True)
class PredicateEntry:
    """One check's registration: which check, and what evaluates it.

    A check with no entry in its service's table is simply absent from the assessment. It is
    never defaulted to a pass, which is the reason registration is explicit data rather than
    a naming convention over the module's functions.

    How often a check is evaluated is not registered here: it follows from the registry's scope,
    which the engine reads. A check that reports once per account is a *global* check, and the
    fix for a row the extractor mis-scoped belongs in ``checks._registry._SCOPE_OVERRIDES``,
    correcting the row keeps the engine, the writer and the finding's identity in agreement,
    where a flag here would only have changed the first of the three.
    """

    check_id: str
    evaluate: Predicate


@dataclass(frozen=True)
class MemberPredicateEntry:
    """One check's registration when its evidence describes accounts other than the caller's.

    Registered separately from ``PredicateEntry``, and the separation is the guard: it is what lets
    the engine allow a subject account from this predicate and reject one from any other, so a
    verdict can only claim to speak for a member account if the table says that is what it does.
    Naming it in the table is also the readable answer to "which checks stopped needing a role in
    every account", visible beside the checks that still do.

    The registry row is unchanged and so is the region fanout: this is evaluated once per region
    like anything else, and returns one verdict per member account it could answer for.
    """

    check_id: str
    evaluate: MemberPredicate


# One service's predicates. A tuple rather than a dict so the declaration order is the
# evaluation order and a duplicated check id is visible to a test rather than being silently
# overwritten by the later entry. Both kinds live in the one table so that "every check this
# service grades" stays a single list, and the engine reads the kind off the entry.
AnyPredicateEntry = Union[PredicateEntry, MemberPredicateEntry]
PredicateTable = Tuple[AnyPredicateEntry, ...]
