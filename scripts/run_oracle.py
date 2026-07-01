#!/usr/bin/env python
"""CLI entrypoint for the oracle.

Usage:
    python scripts/run_oracle.py --file examples/python/01_missing_auth_check/vulnerable.py
    python scripts/run_oracle.py --file <path> --rule missing-authorization-check
    python scripts/run_oracle.py --all                 # fast: matched rule per example only
    python scripts/run_oracle.py --all --full-matrix    # every rule x every file (slow)

Results are written to reports/oracle_results.json for reports/generate_report.py
to consume, and a summary is printed to stdout.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from analyzer.parser import extract_file_ir  # noqa: E402
from eval.ground_truth import EXAMPLE_GROUPS  # noqa: E402
from oracle.detect import detect, load_rules  # noqa: E402
from oracle.repair import save_patch, suggest_patch  # noqa: E402

RESULTS_PATH = REPO_ROOT / "reports" / "oracle_results.json"
PATCHES_DIR = REPO_ROOT / "reports" / "patches"


def run_file_against_rules(file_path: str, rules: list[dict]) -> list[dict]:
    ir = extract_file_ir(file_path)
    rules_by_id = {r["id"]: r for r in rules}
    results = []

    for route in ir["routes"]:
        for rule in rules:
            verdict = detect(route, rule)
            entry = verdict.to_dict()

            if verdict.verdict == "VULNERABLE":
                patch = suggest_patch(route, rules_by_id[verdict.rule_id], verdict)
                patch_name = f"{Path(file_path).stem}_{route['function_name']}_{rule['id']}"
                patch_path = save_patch(patch, PATCHES_DIR, patch_name)
                entry["suggested_patch_file"] = str(patch_path.relative_to(REPO_ROOT))

            results.append(entry)
            print(f"[{verdict.verdict:10s}] {file_path} :: {route['function_name']} "
                  f"vs {rule['id']} (confidence={verdict.confidence:.2f})")

    return results


def run_fast_default(rules_by_id: dict) -> list[dict]:
    """One rule per file -- the rule the example was designed to test."""
    results = []
    for group in EXAMPLE_GROUPS:
        rule = rules_by_id[group["rule_id"]]
        for key in ("vulnerable", "fixed"):
            file_path = group.get(key)
            if not file_path:
                continue
            results.extend(run_file_against_rules(file_path, [rule]))
    return results


def run_full_matrix(rules: list[dict]) -> list[dict]:
    results = []
    for group in EXAMPLE_GROUPS:
        for key in ("vulnerable", "fixed"):
            file_path = group.get(key)
            if not file_path:
                continue
            results.extend(run_file_against_rules(file_path, rules))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", help="Analyze a single file")
    parser.add_argument("--rule", help="Only test against this rule id (with --file)")
    parser.add_argument("--all", action="store_true", help="Analyze the whole example benchmark")
    parser.add_argument("--full-matrix", action="store_true",
                         help="With --all, test every rule against every file (slow)")
    args = parser.parse_args()

    rules = load_rules()
    rules_by_id = {r["id"]: r for r in rules}

    if args.file:
        target_rules = [rules_by_id[args.rule]] if args.rule else rules
        results = run_file_against_rules(args.file, target_rules)
    elif args.all:
        results = run_full_matrix(rules) if args.full_matrix else run_fast_default(rules_by_id)
    else:
        parser.error("Provide --file <path> or --all")
        return

    RESULTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    RESULTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nWrote {len(results)} verdicts to {RESULTS_PATH.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
