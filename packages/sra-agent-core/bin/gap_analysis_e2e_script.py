#!/usr/bin/env python3
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""End-to-end script for the gap analysis.

Runs the gap analysis against a live AWS account and prints the report: the gaps with the
check id and severity the registry gave each one, the checks that could not be evaluated and
why, and what was written to .sra/findings.json.

No model and no Knowledge Base are involved -- every verdict is code over an AWS response --
so the only prerequisite is credentials.

Prerequisites:
    - AWS credentials with read access to the services being assessed
    - AWS_REGION set, or pass --region. With approved Regions in .sra/context.json, --region must
      be one of them and the first is assessed when it is left out; one Region per run.

Usage:
    cd packages/sra-agent-core
    uv run --python 3.12 python bin/gap_analysis_e2e_script.py
    uv run --python 3.12 python bin/gap_analysis_e2e_script.py --region us-west-2 --services config,organizations
    uv run --python 3.12 python bin/gap_analysis_e2e_script.py --verbose
"""

import argparse
import json
import logging
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from sra_agent_core.agents.gap_analysis import run_gap_analysis  # noqa: E402

RULE = "-" * 60


def parse_args(argv=None):
    """Read the region and service filter off the command line.

    Args:
        argv: Argument list, or None to read sys.argv.

    Returns:
        The parsed namespace, with ``services`` already split into a list or None.
    """
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--region",
        default="",
        help=(
            "The one Region to assess and to make the identity lookups in. Defaults to the first "
            "approved Region in .sra/context.json, or AWS_REGION when none is approved."
        ),
    )
    parser.add_argument(
        "--services",
        default="",
        help="Comma-separated services to restrict the run to, e.g. config,organizations.",
    )
    parser.add_argument("--json", action="store_true", help="Print the full JSON result too.")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help=(
            "Turn on the assessment's own INFO logging: which services and regions were "
            "selected, every tool call the evidence gathering makes, and each check as it is "
            "skipped rather than only in the summary."
        ),
    )
    args = parser.parse_args(argv)
    args.services = [s.strip() for s in args.services.split(",") if s.strip()] or None
    return args


def print_findings(findings):
    """Print each gap with the check id and grade the registry gave it.

    Args:
        findings: The result's findings list.
    """
    if not findings:
        print("\nNo gaps found in what was assessed.")
        return
    print(f"\n{RULE}\nFINDINGS\n{RULE}")
    for finding in findings:
        print(f"\n[{finding['severity']}] {finding['check_id']} ({finding['region']})")
        print(f"  {finding['title']}")
        print(f"  Current state: {finding['current_state']}")
        print(f"  Gap: {finding['gap_description']}")


def print_unassessed(unassessed):
    """Print the checks that were not evaluated, and why.

    Printed even when empty is not worth the line, but printed prominently when not: an
    unassessed check is not a passing one, and this is the only place the run says so.

    Args:
        unassessed: The result's unassessed list, one entry per (check_id, reason).
    """
    if not unassessed:
        return
    print(f"\n{RULE}\nNOT EVALUATED -- these are not passes\n{RULE}")
    for entry in unassessed:
        regions = ", ".join(entry["regions"])
        print(f"  {entry['check_id']} [{regions}]: {entry['reason']}")


def main(argv=None):
    """Run the gap analysis and print its report.

    Args:
        argv: Argument list, or None to read sys.argv.
    """
    args = parse_args(argv)
    if args.verbose:
        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s %(name)s [%(levelname)s] %(message)s",
            datefmt="%H:%M:%S",
        )
    print(f"Assessing in region: {args.region or 'the default (first approved, or AWS_REGION)'}")
    print(f"Services: {', '.join(args.services) if args.services else 'all'}")
    print(RULE)

    result = run_gap_analysis(region=args.region, services=args.services)

    print(f"\n{'=' * 60}\nGAP ANALYSIS REPORT\n{'=' * 60}")
    summary = result["summary"]
    print(f"\nAccount: {summary['account_id']}")
    print(f"Regions assessed: {', '.join(summary['regions_assessed'])}")
    if summary["regions_remaining"]:
        # One Region per run, so each approved Region after this one is a run each.
        print(f"Regions remaining: {', '.join(summary['regions_remaining'])} (run once for each)")
    print(f"Services checked: {', '.join(summary['services_checked'])}")
    print(f"\nTotal gaps: {summary['total_gaps']}")
    print(f"  HIGH:   {summary['high']}")
    print(f"  MEDIUM: {summary['medium']}")
    print(f"  LOW:    {summary['low']}")
    print(f"Passed: {summary['passed']}")
    print(f"Not evaluated: {summary['unassessed']}")

    print_findings(result["findings"])
    print_unassessed(result["unassessed"])

    recorded = result["recorded"]
    print(f"\n{RULE}\nRECORDED\n{RULE}")
    print(f"  {recorded['path'] or '(nothing written)'}")
    print(
        f"  recorded={recorded['recorded']} updated={recorded['updated']} "
        f"resolved={recorded['resolved']} left open as unassessed={recorded['unassessed']}"
    )
    if recorded["rejected"]:
        # A rejection is a bug in a predicate rather than a fact about the environment.
        print(f"  REJECTED: {recorded['rejected']}")

    if result["errors"]:
        print(f"\n{RULE}\nERRORS\n{RULE}")
        for error in result["errors"]:
            print(f"  - {error}")

    if args.json:
        print(f"\n{RULE}\nFULL JSON OUTPUT\n{RULE}")
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
