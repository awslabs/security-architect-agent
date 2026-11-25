# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""The advisory disclaimer, asserted on every durable artifact that ships.

Four artifacts carry the notice: the diagram document, the findings exports, the user-story
exports and the saved plan. A renderer writes it into each; a prompt telling the model to prepend
it would reach the model only if the prompt were composed, and a model may still drop it.

So these read the written bytes rather than the code. A test that asserted the renderer imports
the constant would pass on a renderer that imported it and forgot to emit it.

Two halves, and the second is the point. The table asserts the notice in each artifact that
exists today. The guard under it derives the set of durable writers from the tool signatures and
fails when one is neither in the table nor explicitly recorded as producing no durable artifact --
so the next export cannot ship without a decision, the way the gated-write classification works
in sra-agent-mcp's test_prompt_delivery.py.
"""

import codecs
import csv
import inspect
import json
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple

import pytest
from conftest import confirmed

import sra_agent_core.tools as tools_package
from sra_agent_core.helpers import (
    CSV_DISCLAIMER_COMMENT,
    DISCLAIMER_KEY,
    EXPORT_DISCLAIMER,
    MARKDOWN_DISCLAIMER_BLOCK,
    UTF8_BOM,
)
from sra_agent_core.prompts import FULL_SYSTEM_PROMPT
from sra_agent_core.tools._context_io import KB_GUIDANCE_EVENT, KB_GUIDANCE_SOURCES_KEY
from sra_agent_core.tools.export import export_architecture_diagram, export_user_stories
from sra_agent_core.tools.export._user_stories import _VALID_FORMATS as _STORY_FORMATS
from sra_agent_core.tools.findings import export_findings
from sra_agent_core.tools.findings._tools import _VALID_FORMATS as _FINDINGS_FORMATS
from sra_agent_core.tools.plan import example_story, save_user_stories

_STAMP = "2026-08-01T10:00:00+00:00"
_MARKUP = "graph LR\n  GuardDuty ==> SecurityHub"

# The UTF-8 BOM both CSV exports lead with, so the position assertions can look past it. Imported
# from the renderers' own constant rather than retyped: a test hardcoding it would disagree with
# the file the day the BOM was dropped, and report the disclaimer as misplaced instead.
_BOM = UTF8_BOM

export_findings_confirmed = confirmed(export_findings)
export_user_stories_confirmed = confirmed(export_user_stories)
export_diagram_confirmed = confirmed(export_architecture_diagram)
save_user_stories_confirmed = confirmed(save_user_stories)


def _seed_findings(working_dir: Path) -> None:
    """Write a findings.json holding one open gap, so an export has a row to render."""
    sra_dir = working_dir / ".sra"
    sra_dir.mkdir(exist_ok=True)
    (sra_dir / "findings.json").write_text(
        json.dumps(
            {
                "schema_version": "1.0",
                "created_at": _STAMP,
                "updated_at": _STAMP,
                "findings": [
                    {
                        "check_id": "SRA-GUARDDUTY-01",
                        "account_id": "111111111111",
                        "region": "us-east-1",
                        "service": "Amazon GuardDuty",
                        "severity": "HIGH",
                        "title": "GuardDuty is not enabled",
                    }
                ],
            }
        )
    )


def _seed_plan(working_dir: Path) -> None:
    """Save one story through the plan writer, so the export has a plan to read.

    Records the guidance retrieval as a silence first: the writer refuses a story citing a gap
    nothing was retrieved for, which is a rule about grounding rather than about the notice under
    test here.
    """
    sra_dir = working_dir / ".sra"
    sra_dir.mkdir(exist_ok=True)
    with (sra_dir / "activity-log.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(
            json.dumps(
                {
                    "timestamp": _STAMP,
                    "event_type": KB_GUIDANCE_EVENT,
                    "tool_name": "retrieve_plan_guidance",
                    KB_GUIDANCE_SOURCES_KEY: {example_story()["source"][0]: []},
                }
            )
            + "\n"
        )
    result = save_user_stories_confirmed([example_story()], working_directory=str(working_dir))
    assert result["status"] == "success", result


def _absolute(result: Dict[str, Any], working_dir: Path) -> Path:
    """The written file, from a response that may report its path absolute or relative.

    The three exports do not agree on which: the findings and diagram exports report an absolute
    path, the user-story export reports one relative to the working directory. Resolving both
    here keeps that inconsistency out of the table.
    """
    assert result["status"] == "success", result
    reported = Path(result["data"]["file_path"])
    path = reported if reported.is_absolute() else working_dir / reported
    assert path.is_file(), path
    return path


def _write_findings_export(working_dir: Path, fmt: str) -> Path:
    _seed_findings(working_dir)
    result = export_findings_confirmed(export_format=fmt, working_directory=str(working_dir))
    return _absolute(result, working_dir)


def _write_story_export(working_dir: Path, fmt: str) -> Path:
    _seed_plan(working_dir)
    result = export_user_stories_confirmed(export_format=fmt, working_directory=str(working_dir))
    return _absolute(result, working_dir)


def _write_diagram_export(working_dir: Path, _fmt: str) -> Path:
    result = export_diagram_confirmed(
        target_state_diagram=_MARKUP, working_directory=str(working_dir)
    )
    return _absolute(result, working_dir)


def _write_saved_plan(working_dir: Path, _fmt: str) -> Path:
    _seed_plan(working_dir)
    path = working_dir / ".sra" / "user-stories.json"
    assert path.is_file(), path
    return path


class Durable(NamedTuple):
    """One durable artifact, and how to make the product actually write it.

    Attributes:
        name: Test id.
        tool: The writing tool's Python name. Read by the completeness guard, so the table and
            the signature scan are keyed on the same thing.
        fmt: The artifact's format -- ``json``, ``csv`` or ``md``. Decides which position
            assertion applies, since "a reader encounters it" means something different in a
            markdown header, a JSON object and a spreadsheet import.
        write: Seeds whatever the write needs and performs it, returning the file written.
    """

    name: str
    tool: str
    fmt: str
    write: Callable[[Path, str], Path]


DURABLE: List[Durable] = [
    Durable("findings-json", "export_findings", "json", _write_findings_export),
    Durable("findings-csv", "export_findings", "csv", _write_findings_export),
    Durable("user-stories-json", "export_user_stories", "json", _write_story_export),
    Durable("user-stories-csv", "export_user_stories", "csv", _write_story_export),
    Durable("architecture-md", "export_architecture_diagram", "md", _write_diagram_export),
    # Not an export, and the only durable artifact written into the customer's own .sra/. It is
    # still a file they open and act on, and the export is taken from it, so it carries the notice.
    Durable("saved-plan", "save_user_stories", "json", _write_saved_plan),
]
DURABLE_IDS = [case.name for case in DURABLE]

# The CSV artifacts, for the reader-level assertions. Filtered off DURABLE rather than listed, so a
# third CSV export is read by a real parser without anyone remembering to add it here.
_CSV_DURABLE = [case for case in DURABLE if case.fmt == "csv"]
_CSV_DURABLE_IDS = [case.name for case in _CSV_DURABLE]

# Gated writes that produce no durable artifact, each with the reason. An entry here is a reviewed
# decision, the way _EXEMPT_WRITE_TOOLS is in sra-agent-mcp: the completeness guard below requires
# every gated write to be in this map or in DURABLE, so a new one cannot be silently neither.
_NO_DURABLE_ARTIFACT = {
    "save_sra_context": (
        "writes the interview answers to .sra/context.json -- session state the agent reads back, "
        "not an artifact anyone acts on, and a notice there would be quoted back to the customer "
        "as one of their own answers"
    ),
    "reset_sra_state": (
        "clears .sra/ and writes backups of what was there; it produces no new content, and "
        "stamping a notice into a copy of the customer's own file would alter what it backs up"
    ),
    "record_findings": (
        "records assessment results to .sra/findings.json, session state the agent reads back, "
        "and the findings export is the durable artifact that carries the notice"
    ),
    "ingest_custom_context": (
        "uploads the customer's own documents unmodified; the notice describes what this agent "
        "generated, and adding it to their compliance policy would misattribute their document"
    ),
}


def _gated_write_tools() -> set:
    """Every exported tool whose signature takes customer_confirmed.

    The durable-artifact candidates, read off the signature. A tool that writes something a
    customer keeps is gated -- that is what the gate is for -- so the gated set is the population
    this notice has to be decided for, and deriving it means a new export joins the population
    without anyone remembering to add it here.
    """
    gated = set()
    for name in tools_package.__all__:
        attribute = getattr(tools_package, name)
        if not name.islower() or not callable(attribute):
            continue
        if "customer_confirmed" in inspect.signature(attribute).parameters:
            gated.add(name)
    return gated


class TestTheDisclaimerReachesEveryDurableArtifact:
    """Asserted on the written file, because the file is what travels.

    A findings CSV in a ticket or a user-story export in a planning tool reaches people who never
    installed this agent, carrying findings and remediation someone may act on in production. The
    README they never read does not travel with it.
    """

    @pytest.mark.parametrize("case", DURABLE, ids=DURABLE_IDS)
    def test_the_artifact_carries_the_disclaimer(self, tmp_path, case):
        written = case.write(tmp_path, case.fmt).read_text(encoding="utf-8-sig")

        assert EXPORT_DISCLAIMER in written, f"{case.name} carries no advisory disclaimer"

    @pytest.mark.parametrize("case", DURABLE, ids=DURABLE_IDS)
    def test_the_disclaimer_is_where_the_format_puts_it(self, tmp_path, case):
        """One string, one position per format -- and the position has to suit the format.

        Markdown gets a blockquote in the header, ahead of the first section. JSON gets the first
        key, so it is the first thing in the object rather than something a reader scrolls past
        the data to find. CSV gets a comment line ahead of the header row, which is the only
        position that does not either corrupt the columns or repeat itself on every row.
        """
        path = case.write(tmp_path, case.fmt)
        raw = path.read_text(encoding="utf-8")

        if case.fmt == "md":
            assert MARKDOWN_DISCLAIMER_BLOCK in raw
            # Ahead of the first section heading: a notice below the diagrams is one a reader
            # meets after they have already read the thing it qualifies.
            assert raw.index(EXPORT_DISCLAIMER) < raw.index("\n## ")
        elif case.fmt == "json":
            document = json.loads(raw.lstrip(_BOM))
            assert next(iter(document)) == DISCLAIMER_KEY, list(document)
            assert document[DISCLAIMER_KEY] == EXPORT_DISCLAIMER
        else:
            # lstrip only the BOM, which both CSVs lead with: stripping whitespace as well would
            # hide a blank first line. This asserts the string; the position the BOM has to be in
            # for a reader is pinned by TestTheCsvDisclaimerSurvivesARealReader below.
            assert raw.startswith(_BOM), "exported CSV does not lead with the UTF-8 BOM"
            assert raw.lstrip(_BOM).startswith(CSV_DISCLAIMER_COMMENT)

    @pytest.mark.parametrize("case", DURABLE, ids=DURABLE_IDS)
    def test_the_artifact_carries_it_once(self, tmp_path, case):
        """Once, not per row. A notice repeated on every line of a CSV is the verbosity the
        scoping decision exists to avoid, and in a JSON document it would say the plan disclaims
        itself per story."""
        written = case.write(tmp_path, case.fmt).read_text(encoding="utf-8-sig")

        assert written.count(EXPORT_DISCLAIMER) == 1, f"{case.name} repeats the disclaimer"

    def test_the_csv_disclaimer_does_not_split_into_columns(self, tmp_path):
        """The comment line is read as a comment by anything that honours '#', and as a single
        field by anything that does not. A comma in the notice would turn it into a row of
        fragments in the second case, which is the failure mode the wording avoids."""
        assert "," not in EXPORT_DISCLAIMER

    def test_the_csv_notice_is_exactly_one_line(self):
        """What every documented import recipe rests on, so it is pinned rather than assumed.

        The README tells a customer to skip one line -- ``skiprows=1`` for pandas, ``--skip-lines
        1`` for csvkit, one ``next(handle)`` for ``csv.DictReader``, delete row 1 for Excel and
        Jira. A notice that wrapped onto a second line would leave every one of those reading the
        remainder of the notice as the header, and it would do so silently.

        Pinned here rather than trusted to the constant's shape because the alternative recipe is
        worse than the assumption. pandas' ``comment="#"`` adapts to any number of notice lines and
        also treats ``#`` as starting a comment anywhere in a *data* cell, truncating it there and
        turning the rest of that row into NaN with no error -- so "skip one line" is the right
        advice and this is what keeps it true.
        """
        assert CSV_DISCLAIMER_COMMENT.count("\n") == 1, CSV_DISCLAIMER_COMMENT
        assert CSV_DISCLAIMER_COMMENT.endswith("\n")
        assert "\n" not in EXPORT_DISCLAIMER

    def test_every_format_the_exports_accept_is_in_the_table(self):
        """Derived from each export's own _VALID_FORMATS, so adding a third output format to an
        export -- the change most likely to introduce an unnoticed fourth path -- fails here
        rather than shipping a file with no notice in it."""
        covered = {(case.tool, case.fmt) for case in DURABLE}
        expected = {("export_findings", fmt) for fmt in _FINDINGS_FORMATS} | {
            ("export_user_stories", fmt) for fmt in _STORY_FORMATS
        }
        assert expected <= covered, f"export formats with no disclaimer case: {expected - covered}"

    def test_every_gated_write_is_durable_or_recorded_as_not(self):
        """Fail-closed: a gated write that is neither in DURABLE nor in _NO_DURABLE_ARTIFACT
        fails the build. A tool that writes something the customer keeps carries the gate, so the
        gated set is where a new durable artifact will appear, and this is what makes it a
        decision rather than an omission.
        """
        classified = {case.tool for case in DURABLE} | set(_NO_DURABLE_ARTIFACT)
        unclassified = _gated_write_tools() - classified
        assert not unclassified, (
            f"gated writes with no disclaimer decision (add a DURABLE row, or add it to "
            f"_NO_DURABLE_ARTIFACT with the reason it produces no durable artifact): "
            f"{sorted(unclassified)}"
        )

    def test_the_not_durable_tools_are_real_tools(self):
        """Anti-staleness floor for the guard above: a renamed or deleted tool left in the
        exemption map would silently widen the classified set and let a real omission through.

        Checked against the exported tools rather than against the gated set, deliberately. Each
        entry records a judgment about what the tool writes -- the customer's own documents, the
        interview answers, a backup of a file it did not author -- and that judgment holds whether
        or not the tool currently carries the confirmation gate. Keying it to the gate would make
        this red the day a tool gains one, which is a change that has nothing to do with the notice.
        """
        phantom = set(_NO_DURABLE_ARTIFACT) - set(tools_package.__all__)
        assert not phantom, f"_NO_DURABLE_ARTIFACT names tools that do not exist: {phantom}"


class TestTheCsvDisclaimerSurvivesARealReader:
    """Asserted through ``csv`` rather than through ``str``, because the BOM's position is the
    thing at risk and a string assertion cannot see it.

    Both CSV exports open with a UTF-8 BOM and then the ``#`` comment line. That order is load
    bearing in two directions, and the obvious "fix" breaks the second: a mark ahead of the
    comment is read as a byte-order mark by Excel and rides on the line every comment-aware reader
    discards, while a mark moved to just before the header row makes the first column
    ``\\ufeffcheck_id`` for *every* reader, honouring ``#`` or not. The position assertions above
    ``lstrip`` the BOM off and so would pass either way -- these go through a reader instead, which
    is what makes the move fail here rather than in a customer's import.
    """

    @pytest.mark.parametrize("case", _CSV_DURABLE, ids=_CSV_DURABLE_IDS)
    def test_the_file_opens_with_the_byte_order_mark(self, tmp_path, case):
        """At offset zero, asserted on bytes. Excel on Windows reads this as a byte-order mark
        only at the very start of the file; one byte earlier and it is a stray character and the
        non-ASCII handling it exists for is gone."""
        raw = case.write(tmp_path, case.fmt).read_bytes()

        assert raw.startswith(codecs.BOM_UTF8), f"{case.name} does not open with a UTF-8 BOM"

    @pytest.mark.parametrize("case", _CSV_DURABLE, ids=_CSV_DURABLE_IDS)
    def test_the_documented_recipe_yields_clean_column_names(self, tmp_path, case):
        """The README's instruction, executed: decode as UTF-8, drop the first line, parse.

        The stdlib has no comment support, so dropping line 1 is the whole workaround -- and
        because the BOM sits *on* line 1, a plain UTF-8 decode of the rest is clean without the
        caller knowing the BOM was ever there. A column named with a leading mark is the failure
        this pins: it is what the file would produce if the BOM were moved down to the header.
        """
        path = case.write(tmp_path, case.fmt)

        with path.open(encoding="utf-8", newline="") as handle:
            assert next(handle).lstrip(_BOM).startswith("#"), "first line is not the comment"
            columns = csv.DictReader(handle).fieldnames

        assert columns, f"{case.name} has no header row"
        assert not any(_BOM in column for column in columns), columns
        assert not any(column.startswith("#") for column in columns), columns


class TestTheDisclaimerIsNotConversational:
    """The scoping decision, asserted rather than commented.

    The notice is on durable artifacts because they travel. Repeating it every turn is noise, and
    in a tool whose value is time saved it is a direct cost. The way that goes wrong is the
    string reaching the model, so this asserts it does not.

    The class above asserts a requirement -- the notice reaches the artifacts -- while this one
    asserts an *interpretation* of that requirement's scope: read it as "what this product
    currently promises", not as "what the requirement permits". If the notice is owed on every
    output, these two tests and the conversational paragraph in prompts/data_boundaries.txt go
    first, and the chat path would need its own mechanism rather than a wider blast radius for the
    renderers.
    """

    def test_the_agent_is_never_handed_the_disclaimer_to_repeat(self):
        """It is not in the composed steering, so there is no instruction to prepend it and no
        text for a model to paraphrase into a chat turn. The renderers write it; the agent is not
        told to."""
        assert EXPORT_DISCLAIMER not in FULL_SYSTEM_PROMPT

    def test_the_steering_scopes_the_notice_to_durable_artifacts(self):
        """The composed steering leaves the notice to the tools and keeps it out of chat."""
        assert "Do not add a disclaimer to conversational output" in FULL_SYSTEM_PROMPT
        assert "the tools write it" in FULL_SYSTEM_PROMPT
        assert "Prepend the assessment disclaimer" not in FULL_SYSTEM_PROMPT
