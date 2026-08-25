#!/usr/bin/env python3
"""
sigma_validator.py — A lightweight Sigma detection rule evaluator.

Parses Sigma-format YAML detection rules (https://github.com/SigmaHQ/sigma)
and tests them against sample process-creation log events, reporting which
log entries each rule fires on.

This implements a practical subset of the Sigma specification by hand:
  - field equality matching (case-insensitive, Sigma convention)
  - |contains / |startswith / |endswith modifiers
  - a list of values under one field = logical OR
  - multiple fields inside one selection block = logical AND
  - `condition` field supports: selection names combined with
    and / or / not / parentheses

It does NOT replace the official pySigma / Sigma CLI toolchain (used in
production to convert rules into SIEM-specific query languages like SPL
or KQL) — this is a self-built engine for validating detection logic
locally against sample data before that conversion step, and for
demonstrating how Sigma's matching logic actually works under the hood.

Author: Siddh Patel
"""

import argparse
import json
import re
import sys
from pathlib import Path

import yaml


def load_rule(path):
    with open(path) as f:
        return yaml.safe_load(f)


def load_logs(path):
    with open(path) as f:
        return json.load(f)


def field_matches(log_value, modifier, expected):
    """Compare one log field's value against one expected value/list, given a Sigma modifier."""
    if log_value is None:
        return False
    log_value = str(log_value).lower()

    def one_match(exp):
        exp = str(exp).lower()
        if modifier == "contains":
            return exp in log_value
        elif modifier == "startswith":
            return log_value.startswith(exp)
        elif modifier == "endswith":
            return log_value.endswith(exp)
        else:  # plain equality
            return log_value == exp

    if isinstance(expected, list):
        return any(one_match(e) for e in expected)  # list = OR
    return one_match(expected)


def selection_matches(selection_block, log_entry):
    """A selection block's fields are AND-ed together (Sigma default)."""
    for raw_field, expected in selection_block.items():
        if "|" in raw_field:
            field, modifier = raw_field.split("|", 1)
        else:
            field, modifier = raw_field, "equals"
        if not field_matches(log_entry.get(field), modifier, expected):
            return False
    return True


def evaluate_condition(condition_str, selection_results):
    """
    Evaluate a Sigma `condition` string like "selection_a and selection_b"
    or "selection_a and not selection_b" against computed selection results.
    Restricted to word characters, parentheses, and and/or/not — no other
    Python syntax is reachable, so this is safe to evaluate.
    """
    safe_pattern = re.compile(r"^[\w\s()]+$")
    if not safe_pattern.match(condition_str):
        raise ValueError(f"Unsupported condition syntax: {condition_str}")

    expr = condition_str
    for name in sorted(selection_results, key=len, reverse=True):
        expr = re.sub(rf"\b{name}\b", str(selection_results[name]), expr)
    expr = re.sub(r"\band\b", "and", expr)
    expr = re.sub(r"\bor\b", "or", expr)
    expr = re.sub(r"\bnot\b", "not", expr)

    return eval(expr, {"__builtins__": {}}, {})


def evaluate_rule(rule, log_entry):
    detection = rule["detection"]
    condition_str = detection["condition"]
    selection_results = {
        name: selection_matches(block, log_entry)
        for name, block in detection.items()
        if name != "condition"
    }
    return evaluate_condition(condition_str, selection_results)


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate Sigma detection rules against sample log events."
    )
    parser.add_argument("--rules", default="rules", help="Folder of .yml Sigma rules")
    parser.add_argument("--logs", default="sample_logs/process_creation_events.json",
                         help="JSON file of sample log events")
    args = parser.parse_args()

    rule_files = sorted(Path(args.rules).glob("*.yml"))
    logs = load_logs(args.logs)

    if not rule_files:
        print(f"No .yml rules found in {args.rules}")
        sys.exit(1)

    total_fires = 0
    for rule_path in rule_files:
        rule = load_rule(rule_path)
        print(f"\n=== {rule['title']}  ({', '.join(rule.get('tags', []))}) ===")
        fires = 0
        for log in logs:
            if evaluate_rule(rule, log):
                fires += 1
                total_fires += 1
                tag = "[EXPECTED]" if "MALICIOUS" in log["note"] else "[!! CHECK — fired on non-malicious sample]"
                print(f"  FIRED {tag} — {log['note']}")
        if fires == 0:
            print("  (no matches in this sample set)")

    print(f"\n{'=' * 60}")
    print(f"{len(rule_files)} rules evaluated against {len(logs)} sample log events "
          f"— {total_fires} total detections")


if __name__ == "__main__":
    main()
