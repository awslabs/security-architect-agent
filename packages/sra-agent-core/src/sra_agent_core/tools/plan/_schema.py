# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The shape of one persisted user story, declared once for the writer and the reader.

``.sra/user-stories.json`` had a reader and no writer. The only statement of what a story is
lived in the export's parser, and that parser is deliberately lenient: it coerces a persisted
null title to ``""`` and drops a malformed acceptance criterion, because refusing to export a
customer's whole plan over one bad field is worse than exporting it with a gap.

Lenient is right for a reader and wrong for a writer. With no writer of its own, the plan file
was produced by whatever filesystem access the client happened to give the agent, and a plan
saved with every story titled ``null`` read back as a perfectly valid document that said
nothing. So the shape is declared here as a table, and the two sides derive opposite behaviour
from the same rows: the reader coerces (``StoryField.coerce``), the writer refuses
(``_validate``). Neither restates the field list, which is what let them drift -- a field the
writer wrote and the reader ignored was invisible from both ends.

The table also generates what the writer echoes back when it refuses: the field summary and a
worked example that is itself a valid story (``test_the_generated_example_validates``). A
hand-written paraphrase of the schema in an error message is a third copy of this list, and it
goes stale silently, because nothing reads it.

Row order is the export's CSV column order -- ``_CSV_COLUMNS`` derives from this table -- so a
field added here reaches the customer's file instead of being quietly dropped from it.
"""

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Tuple

# Envelope version of user-stories.json. Independent of context.json's version, for the reason
# findings.json spells out: the two files evolve separately, and a consumer must not infer one
# from the other. Reusing the context constant here -- as the export used to -- meant a bump to
# context.json's shape would have silently condemned every plan file on disk as unreadable.
PLAN_SCHEMA_VERSION = "1.0"

# The envelope key holding the flat story list. Here with the version rather than with the writer
# because it describes the file, not the tool: the writer, the export and load_sra_context all
# have to agree on it, and the two readers can then take the whole envelope contract from this
# module without importing the tool that writes it.
STORIES_KEY = "user_stories"

# The three shapes a story field can take, spelled as the type name the error messages use. A
# field's kind decides both how the reader coerces it and how the writer describes what it
# wanted, so the string a customer reads and the behaviour they hit come from one place.
KIND_SCALAR = "str"
KIND_STR_LIST = "list[str]"
KIND_CRITERIA = "list[{given, when, then}]"

# The one field the writer fills in rather than accepts. Named here so the writer that resolves it
# and the validator that refuses it agree without either holding a string literal.
PRESCRIBED_REMEDIATION = "prescribed_remediation"

# The field that says which retrieved passages a story was written from, for the same reason: the
# rule stated on the guidance payload and the refusal that enforces it against the activity log are
# in different modules, and a third copy of the name is how one comes to ask for a field the other
# does not read.
GROUNDED_IN = "grounded_in"

# The nine AWS CAF Security Perspective capabilities, in canonical spelling. security_capability
# accepts only these; the field description, example, refusals and the save_user_stories
# description are generated from this tuple.
SECURITY_CAPABILITIES: Tuple[str, ...] = (
    "Security governance",
    "Security assurance",
    "Identity and access management",
    "Threat detection",
    "Vulnerability management",
    "Infrastructure protection",
    "Data protection",
    "Application security",
    "Incident response",
)

# The control types a story can implement, in canonical spelling. control_type accepts one or more
# of these; the field description, example, refusals and the save_user_stories description are
# generated from this tuple.
CONTROL_TYPES: Tuple[str, ...] = ("detective", "preventive", "corrective")


def quoted_choices(choices: Iterable[str]) -> str:
    """Render a fixed list of values as the comma-separated, quoted list a message names.

    Args:
        choices: The allowed values, in their canonical spelling.

    Returns:
        The values, each in double quotes, separated by ", ".
    """
    return ", ".join(f'"{choice}"' for choice in choices)


def str_scalar(value: Any) -> str:
    """Coerce a persisted scalar field to a string, tolerant of null or wrong-typed input.

    Returns the value only when it is genuinely a string; anything else (a persisted null, or a
    wrong type such as ``42`` or ``["P0"]``) becomes an empty string. Guarding the type -- not
    just ``None`` -- is what keeps a non-string from reaching a downstream ``str`` op such as the
    CSV formula-injection guard's ``.startswith`` and raising AttributeError.

    Args:
        value: The raw field value from the persisted story.

    Returns:
        The value if it is a string, otherwise an empty string.
    """
    return value if isinstance(value, str) else ""


def str_list(value: Any) -> List[str]:
    """Coerce a persisted list field to a list of strings, tolerant of null or malformed input.

    A persisted null (key present, value None) or a non-list yields an empty list rather than
    raising; non-string elements are dropped so a malformed entry never propagates a wrong type
    into the export.

    Args:
        value: The raw field value from the persisted story.

    Returns:
        A list of the string elements, or an empty list.
    """
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


@dataclass(frozen=True)
class AcceptanceCriterion:
    """One GIVEN/WHEN/THEN acceptance criterion.

    Lives with the schema rather than with the export because it *is* part of the persisted
    shape: the writer validates these three keys and the reader parses them, so one definition
    keeps the two from disagreeing about what a criterion is.
    """

    given: str
    when: str
    then: str

    @classmethod
    def from_persisted(cls, criterion: Dict[str, Any]) -> "AcceptanceCriterion":
        """Build an AcceptanceCriterion from a persisted acceptance-criteria entry.

        Args:
            criterion: A raw acceptance-criteria object with given/when/then keys.

        Returns:
            An AcceptanceCriterion.
        """
        # str_scalar (not ``or ""``) so a null OR a wrong-typed value renders as empty rather
        # than "None"/a raw non-string, matching how every other scalar field is read.
        return cls(
            given=str_scalar(criterion.get("given")),
            when=str_scalar(criterion.get("when")),
            then=str_scalar(criterion.get("then")),
        )

    def as_text(self) -> str:
        """Render as a single 'GIVEN ... WHEN ... THEN ...' line for CSV output.

        Known limitation: this is a one-way, human-readable rendering for the CSV export. If a
        given/when/then value itself contains the CSV list separator ('; '), the cell cannot be
        unambiguously parsed back into structured criteria. Consumers needing round-trippable
        structure should use the JSON export, which preserves the fields discretely.

        Returns:
            The criterion as one human-readable line.
        """
        return f"GIVEN {self.given} WHEN {self.when} THEN {self.then}"


def criteria_list(value: Any) -> List[AcceptanceCriterion]:
    """Coerce a persisted acceptance_criteria field to criteria, dropping malformed entries.

    Args:
        value: The raw field value from the persisted story.

    Returns:
        One AcceptanceCriterion per object in the list; empty when the field is absent, null or
        not a list. A non-dict entry is dropped rather than raising, for the same reason the
        scalar coercions do not raise: one bad criterion must not cost the customer the export.
    """
    if not isinstance(value, list):
        return []
    return [AcceptanceCriterion.from_persisted(item) for item in value if isinstance(item, dict)]


_COERCERS: Dict[str, Callable[[Any], Any]] = {
    KIND_SCALAR: str_scalar,
    KIND_STR_LIST: str_list,
    KIND_CRITERIA: criteria_list,
}


@dataclass(frozen=True)
class StoryField:
    """One field of a persisted user story, and everything both sides of the file need about it.

    Attributes:
        name: The key as it appears in the persisted story and as the StoryExport field name.
            ``test_the_table_matches_the_export_model`` asserts the two agree, since
            ``StoryExport`` is built from this table by keyword.
        kind: One of the KIND_ constants. Decides the coercion and names the type in errors.
        required: Whether the writer refuses a story that omits it or leaves it empty. Two
            reasons make a field required. A plan is unusable without ``epic_id``,
            ``epic_title`` and ``story_id`` (nothing can be grouped or referenced), ``title``
            (nothing can be read), ``acceptance_criteria`` (nothing can be verified) and
            ``source`` (the story cannot be traced to the assessment that justified it). Every story
            also requires ``technical_requirements`` and ``control_type``.
            ``security_capability`` is not required here: it is enforced once per epic, not per
            story.
        description: What the field holds, in the words the writer's refusal uses.
        example: A valid value, used to generate the worked example the refusal quotes. Every
            field's example together forms a story that must pass validation.
        epic_level: Whether the field describes the parent epic rather than the story. Epic
            fields are denormalized onto every story on disk and in the CSV, and hoisted into
            the epic object in the JSON export.
        json_key: The key an epic-level field takes once hoisted, where it differs from ``name``
            (``epic_title`` becomes ``title`` under its epic). Read through ``export_key``.
        resolved: Whether the writer fills this field in rather than accepting it. A resolved
            field is refused when a caller sends one, and it is left out of ``expected_shape``
            and ``example_story`` -- both of those describe what to *send*, and a field an agent
            is shown but not allowed to send is an instruction that fails.
        conditional: Whether the field is required by the project's record rather than by the
            story's shape. ``required`` cannot express that -- it is the shape check, applied to
            the payload alone -- so the obligation is carried here for the one thing that reads
            it, which is the shape quoted back at a refused agent. Labelling such a field
            "optional" there is worse than saying nothing: it is the one place the agent looks
            after being refused for omitting it.
        choices: The only values the writer accepts, in their canonical spelling, or empty for a
            free-form field. A value is matched ignoring case and surrounding whitespace and stored
            as the canonical entry, so the export groups on one spelling. Applies to each element
            of a list field.
        epic_required: Whether every epic must state this field on at least one of its stories.
            Epic-level fields only. The field stays optional per story and is checked per epic,
            after the reconciler has filled it in.
    """

    name: str
    kind: str
    required: bool
    description: str
    example: Any
    epic_level: bool = False
    json_key: str = ""
    resolved: bool = False
    conditional: bool = False
    choices: Tuple[str, ...] = ()
    epic_required: bool = False

    @property
    def obligation(self) -> str:
        """How the writer treats this field's absence, in the words a refusal uses.

        Returns:
            "required", "optional", or the condition under which it is required.
        """
        if self.conditional:
            return "required when guidance was retrieved for the check the story cites"
        if self.epic_required:
            return "required once per epic: state it on at least one of the epic's stories"
        return "required" if self.required else "optional"

    def canonical(self, value: str) -> str:
        """The canonical spelling of a value this field accepts, or "" if it accepts no such value.

        Args:
            value: A value as sent, already known to be a non-blank string.

        Returns:
            The matching entry of ``choices``, matched ignoring case and surrounding whitespace;
            the value unchanged when the field has no choices; "" when it matches none of them.
        """
        if not self.choices:
            return value
        wanted = value.strip().casefold()
        return next((choice for choice in self.choices if choice.casefold() == wanted), "")

    @property
    def export_key(self) -> str:
        """The key this field takes in the JSON export.

        Returns:
            ``json_key`` when the field is renamed on hoisting, otherwise ``name``.
        """
        return self.json_key or self.name

    def coerce(self, value: Any) -> Any:
        """Read a raw persisted value into the type this field declares.

        The lenient half of the table: never raises, and returns the empty value for its kind
        when the input is absent, null or the wrong type.

        Args:
            value: The raw value from the persisted story, or None when the key is absent.

        Returns:
            A str, a list of str, or a list of AcceptanceCriterion, per ``kind``.
        """
        return _COERCERS[self.kind](value)


# The persisted story, in the export's CSV column order. Which fields are required is each entry's
# ``required`` flag; ``StoryField.required`` says why each one is.
STORY_FIELDS: Tuple[StoryField, ...] = (
    StoryField(
        name="epic_id",
        kind=KIND_SCALAR,
        required=True,
        description="identifier of the epic this story belongs to; shared by every story in it",
        example="EPIC-01",
        epic_level=True,
    ),
    StoryField(
        name="epic_title",
        kind=KIND_SCALAR,
        required=True,
        description="short name of the epic, repeated on every story under it",
        example="Organization-wide threat detection",
        epic_level=True,
        json_key="title",
    ),
    StoryField(
        name="security_capability",
        kind=KIND_SCALAR,
        # Optional per story and required per epic: see StoryField.epic_required.
        required=False,
        description=(
            "the AWS CAF Security Perspective capability the epic delivers, one of "
            + quoted_choices(SECURITY_CAPABILITIES)
        ),
        example=SECURITY_CAPABILITIES[3],
        epic_level=True,
        choices=SECURITY_CAPABILITIES,
        epic_required=True,
    ),
    StoryField(
        name="epic_priority",
        kind=KIND_SCALAR,
        required=False,
        description="the epic's priority, in whatever scheme the customer already uses",
        example="P0",
        epic_level=True,
        json_key="priority",
    ),
    StoryField(
        name="epic_business_value",
        kind=KIND_SCALAR,
        required=False,
        description="what the customer gets from the epic, in their terms",
        example="Malicious activity is detected in every account, not only in production.",
        epic_level=True,
        json_key="business_value",
    ),
    StoryField(
        name="story_id",
        kind=KIND_SCALAR,
        required=True,
        description="identifier of this story, unique across the plan",
        example="US-001",
    ),
    StoryField(
        name="title",
        kind=KIND_SCALAR,
        required=True,
        description="what this story delivers, as one line",
        example="Enable GuardDuty across the organization with auto-enrollment",
    ),
    StoryField(
        name="priority",
        kind=KIND_SCALAR,
        required=False,
        description="this story's priority, in whatever scheme the customer already uses",
        example="P0",
    ),
    StoryField(
        name="business_value",
        kind=KIND_SCALAR,
        required=False,
        description="why this story is worth doing, in the customer's terms",
        example="New accounts are protected when they are created rather than at the next audit.",
    ),
    StoryField(
        name="acceptance_criteria",
        kind=KIND_CRITERIA,
        required=True,
        description="how the story is verified, as objects with given, when and then",
        example=[
            {
                "given": "a new account joins the organization",
                "when": "it finishes provisioning",
                "then": "GuardDuty is enabled in it with no manual step",
            }
        ],
    ),
    StoryField(
        name="success_criteria",
        kind=KIND_STR_LIST,
        required=False,
        description="how success is measured once the story ships",
        example=["GuardDuty reports enabled in every member account"],
    ),
    StoryField(
        name="technical_requirements",
        kind=KIND_STR_LIST,
        required=True,
        description="what has to be true of the environment for the story to be implementable",
        example=["A delegated GuardDuty administrator in the security tooling account"],
    ),
    StoryField(
        name="control_type",
        kind=KIND_STR_LIST,
        required=True,
        description=(
            "the kind of control the story implements, one or more of "
            + quoted_choices(CONTROL_TYPES)
        ),
        example=[CONTROL_TYPES[0]],
        choices=CONTROL_TYPES,
    ),
    StoryField(
        name="definition_of_done",
        kind=KIND_STR_LIST,
        required=False,
        description="what the team checks off before calling the story finished",
        example=["Auto-enable confirmed on a newly created account"],
    ),
    StoryField(
        name="dependencies",
        kind=KIND_STR_LIST,
        required=False,
        description="what must be in place first, as prose rather than story identifiers",
        example=["The security tooling account is delegated administrator for GuardDuty"],
    ),
    StoryField(
        name=PRESCRIBED_REMEDIATION,
        kind=KIND_STR_LIST,
        required=False,
        description="how the cited check's gap is closed, as the assessment prescribed it",
        # No example to show, because sending one is the mistake this field exists to prevent. The
        # examples are quoted at an agent to say what to send, and nothing quotes a resolved field.
        example=[],
        resolved=True,
    ),
    StoryField(
        name="source",
        kind=KIND_STR_LIST,
        required=True,
        description=(
            "what this story was derived from: SRA check ids for a story that closes "
            "an assessed gap, or knowledge base source URIs for one drawn from guidance"
        ),
        example=["SRA-GUARDDUTY-01"],
    ),
    StoryField(
        name=GROUNDED_IN,
        kind=KIND_STR_LIST,
        required=False,
        description=(
            "the retrieved SRA guidance this story was written from, as the source values the "
            "retrieval returned for the gap it closes -- a story citing a check that guidance was "
            "retrieved for is refused without it, and one whose check had none leaves it empty"
        ),
        # Empty, unlike every other field's example, and for the reason the whole citation check
        # exists: a URI written here is a URI a model copies, and an invented one reads as
        # provenance. ``source`` can show a real check id because the registry's ids are stable and
        # quotable; no source URI is, so the example says "empty is a valid answer" -- which it is,
        # for a gap the retrieval came back empty on -- and the refusal names this project's real
        # ones when the story needs them.
        example=[],
        conditional=True,
    ),
)

STORY_FIELD_NAMES: Tuple[str, ...] = tuple(entry.name for entry in STORY_FIELDS)

# Epic identity, in table order. The export hoists these out of each story into the epic object
# in its JSON, and keeps them as denormalized columns in its CSV.
EPIC_FIELD_NAMES: Tuple[str, ...] = tuple(e.name for e in STORY_FIELDS if e.epic_level)

# The fields the writer fills in rather than accepts. Derived here so the validator's refusal, the
# shape quoted at an agent and the writer's resolution step all read the same rows: a field marked
# resolved and forgotten in one of the three is either a value silently dropped or a value silently
# taken from the caller, and both defeat the point of resolving it.
RESOLVED_FIELDS: Tuple[StoryField, ...] = tuple(e for e in STORY_FIELDS if e.resolved)


def epic_index(stories: Iterable[Dict[str, Any]]) -> "OrderedDict[str, str]":
    """Map each epic to its title, in the order the stories first mention it.

    Takes raw persisted stories rather than parsed ones, so it serves the two callers that only
    have rows: the writer, whose confirmation summary names the epics being saved, and
    load_sra_context, which reports how many epics the plan holds without parsing it. The export
    needs the stories under each epic and not just their titles, so it groups its own parsed
    objects -- but both key on the coerced ``epic_id``, so the count a session is greeted with and
    the epics the export emits cannot disagree.

    Args:
        stories: Raw entries from a plan's user_stories list. Non-dict entries are skipped, as
            every reader of this file skips them.

    Returns:
        An ordered mapping of epic_id to the title of its first story's epic. A story with no
        epic_id forms an epic keyed "", which is deliberate: it is one epic's worth of work with
        a missing label, and dropping it would under-count the plan.
    """
    index: "OrderedDict[str, str]" = OrderedDict()
    for story in stories:
        if not isinstance(story, dict):
            continue
        epic_id = str_scalar(story.get("epic_id"))
        if epic_id not in index:
            index[epic_id] = str_scalar(story.get("epic_title"))
    return index


def example_story() -> Dict[str, Any]:
    """Build a complete, valid story from the table's per-field examples.

    Generated rather than written out so it cannot describe a schema the writer no longer
    accepts. ``test_the_generated_example_validates`` runs it through the validator, which is
    what makes it safe to quote back to an agent as the shape to send.

    Returns:
        One story object with every field an agent may send populated by its declared example.
        Resolved fields are left out: the example is quoted as the thing to copy, so a resolved
        field shown here would be sent straight back and refused.
    """
    return {entry.name: entry.example for entry in STORY_FIELDS if not entry.resolved}


def expected_shape() -> str:
    """Render the story schema as the lines a rejection message quotes.

    One line per field, in the order the export writes them, marking which are required. The
    caller pairs this with ``example_story`` -- the summary says what the fields are, the
    example shows what a filled-in one looks like, and an agent retrying needs both.

    Resolved fields are described after the ones to send, and stated as filled in rather than
    listed as fields. Saying nothing about them would be worse than either: a story arrives on
    disk carrying a field the schema never mentioned, and an agent that notices it there has been
    shown the field without being told it may not write it.

    Returns:
        A newline-separated block, one indented line per field, with no trailing newline.
    """
    lines = []
    for entry in STORY_FIELDS:
        if entry.resolved:
            continue
        lines.append(f"  {entry.name} ({entry.kind}, {entry.obligation}): {entry.description}")
    for entry in RESOLVED_FIELDS:
        lines.append(
            f"  {entry.name} ({entry.kind}) is filled in for you -- {entry.description}. "
            f"Do not send it; cite the check and the steps are added."
        )
    return "\n".join(lines)
