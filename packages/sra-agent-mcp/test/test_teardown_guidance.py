# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Pins the teardown facts in the README's "Removing it" section and checks its CLI commands."""

import re
from typing import Dict, List, NamedTuple

import botocore.session
import pytest
from botocore import xform_name
from conftest import flat, published_readme

# CLI options that are not operation parameters.
_GLOBAL_FLAGS = {"region", "query", "output"}
# The s3 transfer commands, which have no botocore operation of their own.
_TRANSFER_COMMANDS = {("s3", "rm")}


class _Command(NamedTuple):
    service: str
    operation: str
    waiter: str  # for a `wait` command, the waiter it names, else ""
    flags: Dict[str, str]  # flag name, without "--", to its value ("" for a switch)
    runnable: bool  # a code-block command, rather than one named inline in prose


def _section() -> str:
    """The README's teardown section, up to the next top-level heading."""
    text = published_readme()
    start = text.index("\n## Removing it\n")
    return text[start : text.index("\n## ", start + 1)]


def _step(number: int) -> str:
    """One numbered step of the section, flattened."""
    match = re.search(rf"^{number}\. (.*?)(?=^\d+\. |^\*\*Confirm\*\*)", _section(), re.M | re.S)
    assert match, f"Removing it has no step {number}"
    return flat(match.group(1))


def _checklist() -> str:
    section = _section()
    return flat(section[section.index("**Confirm**") :])


def _parse(line: str, runnable: bool) -> _Command:
    words = line.split()
    flags: Dict[str, str] = {}
    flag = None
    for word in words[3:]:
        if word.startswith("--"):
            flag = word[2:]
            flags[flag] = ""
        elif flag is not None:
            # A value runs to the next flag, since placeholders like <target ids> hold spaces.
            flags[flag] = f"{flags[flag]} {word}".strip()
    return _Command(words[1], words[2], words[3] if words[2] == "wait" else "", flags, runnable)


def _commands() -> List[_Command]:
    """Every aws invocation in the section, in code blocks or named inline."""
    section = _section().replace("\\\n", " ")
    blocks = [
        line.strip()
        for block in re.findall(r"```bash\n(.*?)```", section, re.S)
        for line in block.splitlines()
    ]
    inline = [" ".join(span.split()) for span in re.findall(r"`(aws [^`]+)`", section)]
    # An inline span with flags is a command a reader runs; one without only names a command.
    return [
        _parse(line, runnable or " --" in line)
        for lines, runnable in ((blocks, True), (inline, False))
        for line in lines
        if len(line.split()) >= 3 and line.startswith("aws ")
    ]


def _setup_stack_names() -> set:
    """The stack names the setup steps deploy with, outside the teardown section."""
    setup = published_readme()[: published_readme().index("\n## Removing it\n")]
    return set(re.findall(r"--stack-name (\w+)", setup))


_SECTION = flat(_section())


@pytest.mark.parametrize(
    "fact",
    [
        "your own administrator credentials for the account its stack is in, "
        "not the sra-agent profile",
        "Pass each command its stack's region",
        "A Tier 1 install has no knowledge base, so it skips step 4",
        "in the recommended setup C, the knowledge base and the operator role are in the "
        "audit account",
        "Before you start, note these",
        "organization.security_tooling_account_id",
        "~/.kiro/settings/mcp.json",
        "template.yaml",
        "If the delete fails because instances remain",
        "wait for that operation to finish",
        "repeat it until that is SUCCEEDED. If it is FAILED or STOPPED, run delete-stack-instances "
        "again",
        "The wait gives up after an hour",
        "content bucket, its access-log bucket, and three KMS keys",
        "That retention is deliberate",
        "every object version and delete marker",
        "aws s3 rm --recursive leaves the versions behind",
        "empty it again and retry",
        "is written by the corpus upload, not by the stack",
        "ParameterNotFound in <kb region> means there is nothing to remove",
        "Keep both if anything else in your organization manages StackSets from the audit "
        "account",
        "keep them with the policy's Condition removed, so it denies StackSet writes outright",
        "Detach only that one, never FullAWSAccess",
        "deletes none of it except through a reset you confirm",
        "Delete the [profile sra-agent] block",
        "removes nothing in AWS",
    ],
)
def test_the_section_states(fact):
    assert fact in _SECTION


def test_the_defaults_are_the_names_setup_deploys_with():
    names = _setup_stack_names()
    assert {"SraAgentCustomerRoleOrg", "SraAgentOperatorRole"} <= names
    for name in names:
        assert f"({name} unless you named it otherwise)" in _step(0), name


def test_the_stacks_go_in_order_with_the_operator_role_last():
    # By position too, since Markdown renumbers a list in the order its items appear.
    section = _section()
    starts = [section.index(f"\n{number}. **") for number in range(7)]
    assert starts == sorted(starts)
    assert "template-org.yaml" in _step(3)
    assert "customer-knowledge-base.yaml" in _step(4)
    assert _step(5).startswith("The operator role, the stack you deployed from template-operator")
    assert "last" in _step(5).split(":")[0]


def test_the_content_bucket_goes_before_the_access_log_bucket():
    assert _SECTION.index("content bucket first") < _SECTION.index("access-log bucket last")


def test_there_is_no_cdk_and_no_stack_set_delete():
    # The StackSet is a resource of the assessment role stack, so deleting that stack removes it.
    assert not re.search(r"\bcdk\b", _SECTION, re.IGNORECASE)
    assert not re.search(r"\bdelete-stack-set\b", _SECTION)


def test_only_the_one_unreachable_account_is_retained():
    # --retain-stacks against the OU targets alone would keep the role in every member account.
    retained = [c for c in _commands() if "retain-stacks" in c.flags]
    assert retained
    for command in retained:
        assert command.flags["deployment-targets"].endswith(
            ",Accounts=<unreachable account id>,AccountFilterType=INTERSECTION"
        )


def test_call_as_is_added_only_to_commands_that_take_it():
    # The prose names which commands take it from the audit account, so check each name.
    sentence = re.search(r"add --call-as DELEGATED_ADMIN to the (.*?) commands", _SECTION)
    assert sentence
    named = re.findall(r"[a-z]+(?:-[a-z]+)+", sentence.group(1))
    assert named
    model = botocore.session.get_session().get_service_model("cloudformation")
    for name in named:
        operation = model.operation_model("".join(p.capitalize() for p in name.split("-")))
        assert "CallAs" in operation.input_shape.members, name


def test_the_registration_goes_before_its_policy():
    # Detaching the policy first would leave the registration's StackSet writes unrestricted.
    assert _SECTION.index("deregister-delegated-administrator") < _SECTION.index("detach-policy")


def test_the_move_to_audit_notes_the_old_knowledge_base_before_replacing_it():
    text = published_readme()
    moving = text[text.index("### Moving to the audit account") :]
    step_4 = flat(
        moving[moving.index("4. **In the client registration,**") : moving.index("5. **")]
    )
    assert step_4.index("first note its SRA_KB_PROVENANCE_PARAMETER") < step_4.index(
        "change the knowledge base variables"
    )


def test_the_stack_set_operation_is_awaited_before_the_retry():
    step = _step(3)
    assert step.index("aws cloudformation delete-stack-instances") < step.index(
        "aws cloudformation describe-stack-set-operation"
    )


def test_the_checklist_reads_the_stack_set_from_the_management_account():
    assert "From the management account, without --call-as" in _checklist()
    assert all("call-as" not in c.flags for c in _commands() if c.operation == "describe-stack-set")


def test_every_aws_command_is_checked():
    # A command the parser misses, in another fence or form, would drop out of the botocore check.
    mentions = re.findall(r"\baws [a-z0-9]+ [a-z]", " ".join(_section().split()))
    assert len(_commands()) == len(mentions)


def test_the_checklist_proves_every_orphan_is_gone():
    # Literal role names, also checked against the templates where those are checked out.
    checklist = _checklist()
    assert re.search(r"get-role --role-name SraAgentOperatorRole\b", checklist)
    assert re.search(r"get-role --role-name SraAgentCustomerRole\b", checklist)
    for check in (
        "describe-stacks",
        "describe-stack-set",
        "list-delegated-administrators",
        "list-policies-for-target",
        "If you deployed a knowledge base:",
        "aws ssm get-parameter",
        "head-bucket",
        "PendingDeletion",
        "it is deleted with the stack, and this confirms it",
    ):
        assert check in checklist, check


@pytest.mark.parametrize("command", _commands(), ids=lambda c: f"{c.service} {c.operation}")
def test_each_command_exists_with_its_required_and_valid_flags(command):
    if (command.service, command.operation) in _TRANSFER_COMMANDS:
        pytest.skip("an s3 transfer command has no botocore operation")
    session = botocore.session.get_session()
    service = "s3" if command.service == "s3api" else command.service
    model = session.get_service_model(service)
    flags = command.flags
    if command.waiter:
        waiter_name = "".join(p.capitalize() for p in command.waiter.split("-"))
        waiter = session.get_waiter_model(service).get_waiter(waiter_name)
        assert waiter.delay * waiter.max_attempts == 3600, "the README says an hour"
        operation = model.operation_model(waiter.operation)
    else:
        operation = model.operation_model(
            "".join(p.capitalize() for p in command.operation.split("-"))
        )
    members = operation.input_shape.members
    by_flag = {xform_name(name, "-"): name for name in members}
    for flag, value in flags.items():
        bare = flag.removeprefix("no-")
        if bare in _GLOBAL_FLAGS:
            continue
        assert bare in by_flag, f"aws {command.service} {command.operation} has no --{flag}"
        shape = members[by_flag[bare]]
        assert (
            not flag.startswith("no-") or shape.type_name == "boolean"
        ), f"--{flag} is not a boolean"
        if getattr(shape, "enum", None) and not value.startswith("<"):
            assert value in shape.enum, f"--{flag} {value} is not one of {shape.enum}"
        if shape.type_name == "list" and getattr(shape.member, "enum", None):
            for element in value.split():
                if not element.startswith("<"):
                    assert element in shape.member.enum, f"--{flag} {element} is not valid"
        if shape.type_name == "structure" and "=" in value:
            for pair in value.split(","):
                if "=" in pair:
                    assert pair.split("=")[0] in shape.members, f"--{flag} has no key {pair}"
    for required in operation.input_shape.required_members if command.runnable else []:
        flag = xform_name(required, "-")
        assert flag in flags or f"no-{flag}" in flags, f"{command.operation} needs --{flag}"
