#!/usr/bin/env python
"""Runs conventional static analyzers (bandit, semgrep) over examples/ so we
can honestly show what they do and don't catch, compared to the oracle.

Bandit runs fully offline. Semgrep's `--config=auto` needs network access to
fetch rulesets from its registry; if that's unavailable this script reports
that clearly instead of failing the whole run -- bandit's results alone are
enough to make the comparison.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES_DIR = REPO_ROOT / "examples"
OUT_PATH = REPO_ROOT / "reports" / "baseline_results.json"


def run_bandit() -> dict:
    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-r", str(EXAMPLES_DIR), "-f", "json", "-q"],
        capture_output=True, text=True,
    )
    if not proc.stdout.strip():
        return {"available": False, "error": proc.stderr.strip() or "no output"}

    data = json.loads(proc.stdout)
    findings = [
        {
            "file": str(Path(r["filename"]).relative_to(REPO_ROOT)) if Path(r["filename"]).is_absolute() else r["filename"],
            "test_id": r["test_id"],
            "test_name": r["test_name"],
            "issue_text": r["issue_text"],
            "line": r["line_number"],
        }
        for r in data.get("results", [])
    ]
    return {"available": True, "findings": findings}


def run_semgrep(timeout_seconds: int = 60) -> dict:
    try:
        proc = subprocess.run(
            ["semgrep", "--config=auto", str(EXAMPLES_DIR), "--json", "--quiet"],
            capture_output=True, text=True, timeout=timeout_seconds,
        )
    except FileNotFoundError:
        return {"available": False, "error": "semgrep not installed"}
    except subprocess.TimeoutExpired:
        return {"available": False, "error": f"timed out after {timeout_seconds}s (likely no network access to fetch --config=auto rulesets)"}

    if not proc.stdout.strip():
        return {"available": False, "error": proc.stderr.strip() or "no output"}

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"available": False, "error": proc.stderr.strip() or "could not parse semgrep output"}

    findings = [
        {"file": r["path"], "check_id": r["check_id"], "message": r["extra"].get("message", "")}
        for r in data.get("results", [])
    ]
    return {"available": True, "findings": findings}


def main() -> None:
    results = {"bandit": run_bandit(), "semgrep": run_semgrep()}

    for tool, result in results.items():
        if not result["available"]:
            print(f"[{tool}] unavailable: {result['error']}")
            continue
        print(f"[{tool}] {len(result['findings'])} finding(s):")
        for f in result["findings"]:
            label = f.get("test_id") or f.get("check_id")
            print(f"    {f['file']} :: {label} :: {f.get('issue_text') or f.get('message')}")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nWrote baseline results to {OUT_PATH.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
