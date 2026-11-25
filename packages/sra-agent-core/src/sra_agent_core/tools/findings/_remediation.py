# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Filling the registry's remediation placeholders with what the assessment observed.

NOT exposed as @tool functions. The registry owns the remediation text; a predicate owns the
facts. So a predicate reports ``{"recorder_name": "default"}`` and this module puts that into
the text the registry already carries. Neither the prose nor the values come from a model.

**Why not ``str.format``.** The upstream checks build their remediation strings as f-strings,
and the extraction captured the source text rather than the evaluated result. So the registry
holds four fragments that are Python expressions, not placeholder names:

* ``{self.regions[0] if self.regions else 'us-east-1'}`` -- 14 rows
* ``{self.audit_accounts[0]}`` (``{self._audit_accounts[0]}`` before upstream renamed it)
* ``{audit_accounts[0]}``
* ``{missing_accounts_list.replace(', ', ',AccountId=')}``

``"...".format(**context)`` raises on every one of them: ``KeyError`` on the bare names,
``IndexError`` on the subscripts, ``AttributeError`` on the method call. A single unrecognised
fragment would take out the whole remediation string, so substitution is a bounded regex over
placeholder-shaped names and anything else is left exactly as it is today.

Three of those four fragments do have a known value, though -- they name the audit account and
the home region -- so they are aliased by their exact text rather than left literal. The
SecurityHub one interpolates a list this assessment does not compute, and stays literal.

**Why the synonyms live here.** The same extraction left one fact spelled several ways across the
registry: the log archive account is ``{log_archive_account}``, ``{log_archive_account_id}`` and
``{LOG_ARCHIVE_ACCOUNT_ID}``. A caller supplies the fact once under its canonical name and
``_SYNONYMS`` fills the rest, so a spelling nobody thought to enumerate is a bug in one table here
rather than a placeholder silently left literal in whichever service module forgot it.
"""

import logging
import re
from typing import Any, Dict, Mapping, Optional, Tuple

from sra_agent_core.helpers.untrusted import quote_untrusted

logger = logging.getLogger(__name__)

# A placeholder this module will substitute: a Python identifier, optionally dotted. Deliberately
# narrow. It matches {region} and {self.account_id} and does not match a subscript, a call or a
# conditional expression, which is what keeps a leaked f-string fragment from being mistaken for
# a name that happens to be missing from the context.
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.]*)\}")

# Leaked upstream f-string fragments whose value the assessment does know, keyed by the exact
# text as it appears in the registry. Substituted by literal replacement rather than by name,
# because none of them is a name.
#
# The context key each maps to is one the predicate or the scope already supplies, so a fragment
# resolves only when the underlying fact was resolved -- an absent audit account leaves
# {self._audit_accounts[0]} in the text, which reads as "we did not know this" rather than as an
# empty string in the middle of a CLI command.
_FRAGMENT_ALIASES: Mapping[str, str] = {
    "{self.regions[0] if self.regions else 'us-east-1'}": "home_region",
    "{self._audit_accounts[0]}": "audit_account_id",
    "{self.audit_accounts[0]}": "audit_account_id",
    "{audit_accounts[0]}": "audit_account_id",
}

# The fourth leaked fragment, which ``substitute`` deliberately leaves alone: it interpolates a
# member-account list no assessment computes, so there is never a value to put there. It still
# needs a readable name when a *template* is shown, which is what ``for_display`` is for -- the
# reason it is kept apart from the table above rather than added to it. Anything listed here must
# never gain a context key, or a finding would start substituting a fact nothing resolves.
_DISPLAY_ONLY_ALIASES: Mapping[str, str] = {
    "{missing_accounts_list.replace(', ', ',AccountId=')}": "member_account_ids",
}

# The prefix the extraction left on names that are otherwise perfectly good placeholders:
# ``{self.account_id}`` is the same fact as ``{account_id}`` and reads as an implementation detail
# only because of where the text came from. Stripped for display, not in ``substitute``, which
# resolves both spellings and has no reason to rewrite either.
_INTERNAL_NAME_PREFIX = "self."

# One fact, several spellings in the registry: the canonical name a caller supplies, mapped to the
# other names that mean the same thing. Filled with setdefault, so a caller that supplies a
# spelling directly keeps its own value.
#
# What is *not* here is the point of the table. {admin_id}, {org_admin_id}, {sh_admin_id} and
# {delegated_admin_id} look like synonyms for a designated account and are not: each names the
# administrator a deregister-then-register command must *remove*, which is whatever account is
# wrongly registered right now. Only the predicate that read the delegated-administrator list
# knows that, so it supplies them per finding. Aliasing them run-wide made SRA-CLOUDTRAIL-13
# render as "deregister the audit account && register the audit account" -- a no-op -- and
# SRA-SECURITYHUB-06 tell the customer to deregister the management account.
_SYNONYMS: Mapping[str, Tuple[str, ...]] = {
    "log_archive_account_id": ("log_archive_account", "LOG_ARCHIVE_ACCOUNT_ID"),
    "region": ("REGION",),
}

# Cap on one placeholder's value. Remediation text is read by a human and may be copied into a
# terminal; a value longer than this is a bug in the caller rather than a real resource name, and
# it would push the actual command off the end of whatever renders the finding.
MAX_PLACEHOLDER_VALUE_LENGTH = 256

# Cap on the number of placeholder values one finding may carry. The registry's most
# placeholder-heavy variant names three.
MAX_PLACEHOLDER_COUNT = 32


def validate_context(context: Any) -> Tuple[Dict[str, str], Optional[str]]:
    """Validate a caller-supplied remediation_context.

    Args:
        context: The tool's ``remediation_context`` value, of unverified shape.

    Returns:
        A ``(values, rejection)`` pair; exactly one is meaningful. Values are stringified, and
        an empty one is dropped rather than substituted: an empty string in the middle of an
        ``aws configservice`` command produces a command that looks complete and is not, where
        the surviving ``{recorder_name}`` at least shows a human what to fill in.
    """
    if context is None:
        return {}, None
    if not isinstance(context, dict):
        return {}, (
            f"remediation_context must be an object mapping placeholder names to values, got "
            f"{type(context).__name__}"
        )
    if len(context) > MAX_PLACEHOLDER_COUNT:
        return {}, (
            f"remediation_context carries {len(context)} values; at most "
            f"{MAX_PLACEHOLDER_COUNT} are accepted"
        )

    values: Dict[str, str] = {}
    for key, value in context.items():
        if not isinstance(key, str) or not key.strip():
            return {}, "each remediation_context key must be a non-empty placeholder name"
        if isinstance(value, (dict, list, tuple, set)):
            return {}, (
                f"remediation_context[{quote_untrusted(repr(key))}] must be a scalar the text can "
                f"carry, got {type(value).__name__}"
            )
        if value is None:
            continue
        text = str(value).strip()
        if not text:
            continue
        if len(text) > MAX_PLACEHOLDER_VALUE_LENGTH:
            return {}, (
                f"remediation_context[{quote_untrusted(repr(key))}] is {len(text)} characters; "
                f"at most {MAX_PLACEHOLDER_VALUE_LENGTH} are accepted"
            )
        values[key.strip()] = text
    return values, None


def substitute(text: str, context: Mapping[str, str], account_id: str = "") -> str:
    """Fill a remediation string's placeholders from what the assessment observed.

    Args:
        text: The registry's remediation text for the selected variant.
        context: Placeholder name to observed value.
        account_id: The finding's account, aliased onto ``{self.account_id}`` -- the most common
            leak, present in 27 rows -- so the caller need not restate it.

    Returns:
        The text with every known placeholder replaced. An unknown one is left exactly as it
        appeared, because a remediation string that still says ``{trail_name}`` tells a human
        which value to supply, where one that says nothing hides that a step is incomplete.
    """
    if not text:
        return text

    values = dict(context)
    if account_id:
        values.setdefault("self.account_id", account_id)
        values.setdefault("account_id", account_id)
    for canonical, spellings in _SYNONYMS.items():
        value = values.get(canonical)
        if not value:
            continue
        for spelling in spellings:
            values.setdefault(spelling, value)

    filled = text
    for fragment, key in _FRAGMENT_ALIASES.items():
        value = values.get(key)
        if value and fragment in filled:
            filled = filled.replace(fragment, value)

    def _replace(match: "re.Match[str]") -> str:
        """Substitute one placeholder, or leave it untouched.

        Args:
            match: The placeholder match.

        Returns:
            The observed value, or the placeholder verbatim when nothing is known for it.
        """
        return values.get(match.group(1), match.group(0))

    return _PLACEHOLDER.sub(_replace, filled)


def unresolved_placeholders(text: str) -> Tuple[str, ...]:
    """List the placeholder names still present after substitution.

    For the runner's log line and for the test that guards the substitution: a placeholder left
    behind is not an error -- some genuinely cannot be resolved from an assessment -- but a
    *newly* unresolved one means a predicate stopped reporting a fact it used to.

    Args:
        text: The substituted remediation text.

    Returns:
        The remaining placeholder names, deduplicated, in first-seen order. Leaked f-string
        fragments are not included: they are not names, and nothing can supply them.
    """
    names: Tuple[str, ...] = ()
    for match in _PLACEHOLDER.finditer(text or ""):
        name = match.group(1)
        if name not in names:
            names += (name,)
    return names


def for_display(text: str) -> str:
    """Rewrite a registry template for a reader, where no finding's facts exist to fill it.

    The counterpart to ``substitute``, and needed because the two are shown in opposite
    situations. ``substitute`` fills a *finding's* text from what the assessment observed, and
    deliberately leaves anything it cannot resolve exactly as it found it -- a surviving
    ``{trail_name}`` tells a human which value to supply, where silence would hide that a step is
    incomplete. That rule is right there and wrong here: a bare template has no observations by
    construction, so every placeholder in it is unresolved, and leaving the extraction's Python
    source text in place shows a reader ``{self._audit_accounts[0]}`` rather than telling them an
    audit account id belongs there.

    So this substitutes nothing and invents nothing. It renames: each leaked fragment becomes the
    placeholder name the fact is already known by, keyed off ``_FRAGMENT_ALIASES`` so the two paths
    cannot drift about which fragment means which fact, and a name the extraction prefixed with
    ``self.`` loses the prefix. What comes out is the same template with every slot named the way a
    caller would name it.

    Use this at the boundaries that show ``remediation_variants`` with no finding behind them --
    ``list_sra_checks``, and the registry fallback in the plan's guidance retrieval. Do not use it
    on a recorded finding's remediation: that text has been through ``substitute`` already, and
    rewriting a placeholder it deliberately left behind would erase the signal that a predicate
    stopped reporting a fact.

    Args:
        text: A registry remediation variant, as ``checks.json`` carries it.

    Returns:
        The same text with leaked fragments and internal name prefixes rewritten to placeholder
        names. Unchanged for a variant that carries neither, which is most of them.
    """
    if not text:
        return text

    shown = text
    for fragment, name in {**_FRAGMENT_ALIASES, **_DISPLAY_ONLY_ALIASES}.items():
        if fragment in shown:
            shown = shown.replace(fragment, "{" + name + "}")

    def _rename(match: "re.Match[str]") -> str:
        """Strip the extraction's internal prefix from one placeholder name.

        Args:
            match: The placeholder match.

        Returns:
            The placeholder with ``self.`` removed, or unchanged when it has no such prefix.
        """
        name = match.group(1)
        if name.startswith(_INTERNAL_NAME_PREFIX):
            return "{" + name[len(_INTERNAL_NAME_PREFIX) :] + "}"
        return match.group(0)

    return _PLACEHOLDER.sub(_rename, shown)
