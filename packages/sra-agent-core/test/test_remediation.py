# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for sra_agent_core.tools.findings._remediation filling the registry's placeholders.

The reason this module exists rather than a call to ``str.format`` is the extraction: the upstream
checks build their remediation as f-strings and the capture took the source text, so the registry
holds four fragments that are Python expressions and not placeholder names. ``.format()`` raises on
every one of them, and one unrecognised fragment would take out the whole remediation string. So
the tests that matter most are the ones proving each fragment survives contact with the
substitution: three resolve by alias, the fourth stays literal, and none of them raises.

The other half is the leave-it-literal rule. An unknown placeholder is left exactly as it was,
because ``{trail_name}`` tells a human which value to supply where an empty string produces a
command that looks complete and is not. The ``{*admin_id}`` names are tested against that rule
specifically: they look like synonyms for a designated account and are not, and filling them in
from one produced remediation that told the customer to deregister the wrong account.
"""

import pytest

from sra_agent_core.checks import all_checks
from sra_agent_core.tools.findings._remediation import (
    MAX_PLACEHOLDER_COUNT,
    MAX_PLACEHOLDER_VALUE_LENGTH,
    for_display,
    substitute,
    unresolved_placeholders,
    validate_context,
)

ACCOUNT = "111111111111"
AUDIT = "222222222222"
REGION = "us-east-1"

# The four leaked upstream f-string fragments, verbatim as the registry carries them.
HOME_REGION_FRAGMENT = "{self.regions[0] if self.regions else 'us-east-1'}"
AUDIT_FRAGMENT = "{self._audit_accounts[0]}"
AUDIT_FRAGMENT_BARE = "{audit_accounts[0]}"
MISSING_ACCOUNTS_FRAGMENT = "{missing_accounts_list.replace(', ', ',AccountId=')}"


class TestValidateContext:
    """What a caller may put in remediation_context."""

    def test_none_is_accepted_as_no_context(self):
        assert validate_context(None) == ({}, None)

    def test_an_empty_object_is_accepted(self):
        assert validate_context({}) == ({}, None)

    def test_a_plain_mapping_of_strings_is_accepted(self):
        values, rejection = validate_context({"recorder_name": "default"})
        assert rejection is None
        assert values == {"recorder_name": "default"}

    @pytest.mark.parametrize("context", ["region=us-east-1", ["region"], 3], ids=str)
    def test_a_non_object_is_rejected(self, context):
        values, rejection = validate_context(context)
        assert values == {}
        assert "must be an object" in rejection

    def test_a_non_string_key_is_rejected(self):
        assert "placeholder name" in validate_context({3: "x"})[1]

    def test_a_blank_key_is_rejected(self):
        assert "placeholder name" in validate_context({"  ": "x"})[1]

    @pytest.mark.parametrize("value", [{"a": "b"}, ["a"], ("a",), {"a"}], ids=str)
    def test_a_container_value_is_rejected(self, value):
        # The text can only carry a scalar; a dict rendered into a CLI command is not remediation.
        assert "scalar" in validate_context({"region": value})[1]

    def test_a_number_is_accepted_and_stringified(self):
        assert validate_context({"retention": 90})[0]["retention"] == "90"

    def test_a_boolean_is_accepted_and_stringified(self):
        assert validate_context({"enabled": True})[0]["enabled"] == "True"

    def test_a_none_value_is_dropped_so_the_placeholder_stays_literal(self):
        assert validate_context({"trail_name": None})[0] == {}

    def test_an_empty_value_is_dropped_rather_than_substituted(self):
        # An empty string in the middle of an `aws configservice` command produces a command that
        # looks complete and is not; the surviving {recorder_name} at least shows what to fill in.
        assert validate_context({"recorder_name": "   "})[0] == {}

    def test_keys_and_values_are_stripped(self):
        assert validate_context({" region ": " us-east-1 "})[0] == {"region": "us-east-1"}

    def test_an_over_long_value_is_rejected(self):
        long = "a" * (MAX_PLACEHOLDER_VALUE_LENGTH + 1)
        values, rejection = validate_context({"recorder_name": long})
        assert values == {}
        assert str(MAX_PLACEHOLDER_VALUE_LENGTH) in rejection

    def test_a_value_at_the_cap_is_accepted(self):
        at_cap = "a" * MAX_PLACEHOLDER_VALUE_LENGTH
        assert validate_context({"recorder_name": at_cap})[1] is None

    def test_too_many_values_are_rejected(self):
        too_many = {f"key{n}": "v" for n in range(MAX_PLACEHOLDER_COUNT + 1)}
        values, rejection = validate_context(too_many)
        assert values == {}
        assert str(MAX_PLACEHOLDER_COUNT) in rejection

    def test_a_count_at_the_cap_is_accepted(self):
        at_cap = {f"key{n}": "v" for n in range(MAX_PLACEHOLDER_COUNT)}
        assert validate_context(at_cap)[1] is None


class TestSubstitute:
    """Filling a remediation string."""

    def test_a_known_placeholder_is_replaced(self):
        assert substitute("aws configservice --region {region}", {"region": REGION}) == (
            f"aws configservice --region {REGION}"
        )

    def test_every_occurrence_of_one_placeholder_is_replaced(self):
        filled = substitute("{region} then {region}", {"region": REGION})
        assert filled == f"{REGION} then {REGION}"

    def test_two_different_placeholders_are_both_replaced(self):
        filled = substitute(
            "--recorder {recorder_name} --region {region}",
            {"recorder_name": "default", "region": REGION},
        )
        assert filled == f"--recorder default --region {REGION}"

    def test_an_unknown_placeholder_is_left_exactly_as_it_was(self):
        # Not an error: a string that still says {trail_name} tells a human which value to supply,
        # where one that says nothing hides that a step is incomplete.
        assert substitute("--trail {trail_name}", {"region": REGION}) == "--trail {trail_name}"

    def test_a_dotted_placeholder_is_replaced(self):
        assert substitute("{self.account_id}", {"self.account_id": ACCOUNT}) == ACCOUNT

    def test_empty_text_is_returned_unchanged(self):
        assert substitute("", {"region": REGION}) == ""

    def test_text_with_no_placeholder_is_returned_unchanged(self):
        assert substitute("Enable AWS Config.", {"region": REGION}) == "Enable AWS Config."

    def test_an_empty_context_leaves_every_placeholder_literal(self):
        assert substitute("{region} {trail_name}", {}) == "{region} {trail_name}"

    def test_the_substituted_value_is_not_itself_rescanned(self):
        # A value containing a placeholder-shaped string is inserted verbatim, so nothing the
        # environment names can trigger a second round of substitution.
        filled = substitute("{recorder_name}", {"recorder_name": "{region}", "region": REGION})
        assert filled == "{region}"


class TestAccountIdAlias:
    """{self.account_id} is the most common leak: 27 registry rows carry it."""

    def test_the_findings_account_resolves_the_leaked_self_reference(self):
        assert substitute("account {self.account_id}", {}, ACCOUNT) == f"account {ACCOUNT}"

    def test_the_bare_spelling_resolves_too(self):
        assert substitute("account {account_id}", {}, ACCOUNT) == f"account {ACCOUNT}"

    def test_an_explicit_context_value_wins_over_the_alias(self):
        # The predicate may be talking about a different account than the finding's, i.e. the
        # delegated administrator's.
        filled = substitute("{account_id}", {"account_id": AUDIT}, ACCOUNT)
        assert filled == AUDIT

    def test_no_account_leaves_the_placeholder_literal(self):
        assert substitute("{self.account_id}", {}) == "{self.account_id}"


class TestLeakedFragments:
    """The four f-string fragments the extraction captured as source text."""

    def test_the_home_region_fragment_resolves_from_the_home_region(self):
        filled = substitute(f"--region {HOME_REGION_FRAGMENT}", {"home_region": REGION})
        assert filled == f"--region {REGION}"

    def test_the_audit_account_fragment_resolves_from_the_audit_account(self):
        filled = substitute(f"--account {AUDIT_FRAGMENT}", {"audit_account_id": AUDIT})
        assert filled == f"--account {AUDIT}"

    def test_the_bare_audit_account_fragment_resolves_too(self):
        filled = substitute(f"--account {AUDIT_FRAGMENT_BARE}", {"audit_account_id": AUDIT})
        assert filled == f"--account {AUDIT}"

    def test_the_missing_accounts_fragment_stays_literal(self):
        # The one of the four with no alias, asserted against a context carrying every fact the
        # others resolve from: it interpolates a list this assessment does not compute, so there is
        # nothing to put there and it is left as it is rather than blanked out.
        text = f"AccountId={MISSING_ACCOUNTS_FRAGMENT}"
        context = {"region": REGION, "home_region": REGION, "audit_account_id": AUDIT}
        assert substitute(text, context, ACCOUNT) == text

    @pytest.mark.parametrize(
        "fragment",
        [HOME_REGION_FRAGMENT, AUDIT_FRAGMENT, AUDIT_FRAGMENT_BARE, MISSING_ACCOUNTS_FRAGMENT],
    )
    @pytest.mark.parametrize(
        "context", [{}, {"region": REGION}], ids=["nothing-supplied", "unrelated-facts-supplied"]
    )
    def test_an_unresolved_fragment_survives_untouched(self, fragment, context):
        # Two claims in one equality. Left whole rather than half-substituted, because the bounded
        # pattern does not match a subscript, a call or a conditional expression and so picks no
        # inner name out of one -- and not raising, where .format() raises KeyError, IndexError or
        # AttributeError on all four and one fragment would take out the whole string.
        assert substitute(fragment, context, ACCOUNT) == fragment

    def test_an_unrecorded_audit_account_leaves_the_fragment_rather_than_emptying_it(self):
        # A fragment resolves only when the underlying fact was resolved, which reads as "we did
        # not know this" instead of as an empty string inside a CLI command.
        assert substitute(AUDIT_FRAGMENT, {"audit_account_id": ""}) == AUDIT_FRAGMENT

    def test_a_fragment_and_a_placeholder_in_one_string_both_resolve(self):
        filled = substitute(
            f"--account {AUDIT_FRAGMENT} --region {{region}}",
            {"audit_account_id": AUDIT, "region": REGION},
        )
        assert filled == f"--account {AUDIT} --region {REGION}"


class TestSynonyms:
    """One fact, several spellings across the registry."""

    def test_the_log_archive_account_fills_every_spelling_from_one_value(self):
        # The caller supplies the canonical name; the alternates are enumerated once here rather
        # than once per service module, so a spelling nobody thought of is one bug in one table.
        text = "{log_archive_account} {log_archive_account_id} {LOG_ARCHIVE_ACCOUNT_ID}"
        filled = substitute(text, {"log_archive_account_id": AUDIT})
        assert filled == f"{AUDIT} {AUDIT} {AUDIT}"

    def test_the_region_fills_the_uppercase_spelling_one_securityhub_row_uses(self):
        assert substitute("{REGION}", {"region": REGION}) == REGION

    def test_a_caller_supplied_spelling_wins_over_the_synonym(self):
        filled = substitute(
            "{log_archive_account}",
            {"log_archive_account_id": AUDIT, "log_archive_account": ACCOUNT},
        )
        assert filled == ACCOUNT

    def test_an_absent_canonical_value_leaves_every_spelling_literal(self):
        assert substitute("{LOG_ARCHIVE_ACCOUNT_ID}", {}) == "{LOG_ARCHIVE_ACCOUNT_ID}"

    @pytest.mark.parametrize(
        "name", ["admin_id", "org_admin_id", "sh_admin_id", "delegated_admin_id"]
    )
    def test_no_admin_placeholder_is_treated_as_a_synonym_for_a_designated_account(self, name):
        # These name the administrator a deregister-then-register command must *remove* whichever
        # account is wrongly registered right now. Only the predicate that read the delegated
        # administrator list knows it, so nothing here may fill them in: SRA-CLOUDTRAIL-13 rendered
        # as "deregister the audit account && register the audit account" when something did.
        context = {
            "audit_account_id": AUDIT,
            "log_archive_account_id": AUDIT,
            "region": REGION,
            "home_region": REGION,
        }
        assert substitute(f"{{{name}}}", context, ACCOUNT) == f"{{{name}}}"


class TestUnresolvedPlaceholders:
    """What is left after substitution."""

    def test_a_fully_substituted_string_reports_nothing(self):
        assert unresolved_placeholders(f"--region {REGION}") == ()

    def test_a_remaining_placeholder_is_reported(self):
        assert unresolved_placeholders("--trail {trail_name}") == ("trail_name",)

    def test_a_repeated_placeholder_is_reported_once(self):
        assert unresolved_placeholders("{region} {region}") == ("region",)

    def test_names_are_reported_in_first_seen_order(self):
        assert unresolved_placeholders("{b} {a}") == ("b", "a")

    @pytest.mark.parametrize(
        "fragment", [HOME_REGION_FRAGMENT, AUDIT_FRAGMENT, MISSING_ACCOUNTS_FRAGMENT]
    )
    def test_a_leaked_fragment_is_not_reported_as_a_placeholder(self, fragment):
        # It is not a name and nothing can supply it, so counting it would make the signal
        # permanently noisy where a newly unresolved *name* means a predicate stopped
        # reporting a fact it used to.
        assert unresolved_placeholders(fragment) == ()

    def test_empty_text_reports_nothing(self):
        assert unresolved_placeholders("") == ()

    def test_none_reports_nothing(self):
        assert unresolved_placeholders(None) == ()


class TestOperatorChoicePlaceholders:
    """Angle-bracket markers upstream wrote for a human to fill in."""

    @pytest.mark.parametrize("marker", ["<region>", "<AUDIT_ACCOUNT_ID>", "<bucket-name>"])
    def test_an_angle_bracket_marker_is_left_alone(self, marker):
        # Upstream's own operator-choice markers, not leaked f-string fragments: they are meant to
        # stay literal so a human chooses the value, and they do not match the pattern.
        text = f"aws configservice --region {marker}"
        assert substitute(text, {"region": REGION}, ACCOUNT) == text

    def test_an_angle_bracket_marker_is_not_reported_as_unresolved(self):
        assert unresolved_placeholders("--region <region>") == ()


class TestForDisplay:
    """Showing a registry template where there is no finding whose facts could fill it.

    The counterpart to substitute, and the two are deliberately opposite about an unresolved slot.
    substitute leaves one exactly as it found it, because a surviving {trail_name} on a real finding
    tells a human which value to supply. A bare template has no observations at all, so every slot
    is unresolved by construction and leaving the extraction's Python source in place just hands a
    reader {self._audit_accounts[0]} where an account id belongs.
    """

    def test_the_audit_account_fragment_becomes_its_placeholder_name(self):
        assert for_display(f"--account {AUDIT_FRAGMENT}") == "--account {audit_account_id}"

    def test_the_bare_audit_account_fragment_becomes_the_same_name(self):
        assert for_display(f"--account {AUDIT_FRAGMENT_BARE}") == "--account {audit_account_id}"

    def test_the_home_region_fragment_becomes_its_placeholder_name(self):
        assert for_display(f"--region {HOME_REGION_FRAGMENT}") == "--region {home_region}"

    def test_the_missing_accounts_fragment_gets_a_name_here_though_it_has_no_value(self):
        # The one fragment substitute leaves literal forever, because no assessment computes the
        # list. That is a reason never to substitute it, not a reason to show a method call.
        assert for_display(f"AccountId={MISSING_ACCOUNTS_FRAGMENT}") == (
            "AccountId={member_account_ids}"
        )

    def test_the_internal_prefix_is_dropped_from_a_name_that_is_otherwise_fine(self):
        # {self.account_id} is the same fact as {account_id} and reads as an implementation detail
        # only because of where the text came from. 27 registry rows carry it.
        assert for_display("--account {self.account_id}") == "--account {account_id}"

    @pytest.mark.parametrize("text", ["--region {region}", "--account {audit_account_id}"])
    def test_a_clean_placeholder_is_left_exactly_as_it_is(self, text):
        assert for_display(text) == text

    def test_an_angle_bracket_marker_is_left_alone(self):
        # Upstream's own operator-choice marker, meant for a human to fill in. Not a leak, and not
        # this function's business.
        assert for_display("--region <region>") == "--region <region>"

    @pytest.mark.parametrize("text", ["", None])
    def test_empty_text_is_returned_unchanged(self, text):
        assert for_display(text) == text

    def test_it_substitutes_nothing_even_when_a_value_would_be_available(self):
        # The whole distinction from substitute: this renames slots and fills none. A caller showing
        # a catalog listing has no account or region to fill them from anyway.
        assert AUDIT not in for_display(f"--account {AUDIT_FRAGMENT}")

    def test_no_registry_variant_shows_a_python_expression_once_displayed(self):
        # The end-to-end claim, over the real registry rather than over examples: whatever the next
        # extraction leaves in checks.json, nothing reaches a reader carrying "self." or a
        # subscript or a method call.
        leaked = [
            (check.check_id, shown)
            for check in all_checks()
            for shown in (for_display(v) for v in check.remediation_variants)
            if "self." in shown or "[0]" in shown or ".replace(" in shown
        ]
        assert leaked == []
