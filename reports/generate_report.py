#!/usr/bin/env python
"""Aggregates oracle verdicts, repair patches, baseline comparison, and
precision/recall scoring into a single self-contained markdown report:
reports/sample_report.md.

Run order:
    python scripts/run_oracle.py --all
    python eval/run_baseline.py
    python eval/score.py
    python reports/generate_report.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

ORACLE_RESULTS = REPO_ROOT / "reports" / "oracle_results.json"
BASELINE_RESULTS = REPO_ROOT / "reports" / "baseline_results.json"
SCORE_RESULTS = REPO_ROOT / "reports" / "score.json"
OUT_PATH = REPO_ROOT / "reports" / "sample_report.md"


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def render_verdicts_table(verdicts: list[dict]) -> str:
    lines = [
        "| File | Function | Rule | Verdict | Confidence | CWE |",
        "|---|---|---|---|---|---|",
    ]
    for v in verdicts:
        lines.append(
            f"| `{v['file']}` | `{v['function_name']}` | `{v['rule_id']}` | "
            f"**{v['verdict']}** | {v['confidence']:.2f} | {v.get('cwe') or '-'} |"
        )
    return "\n".join(lines)


def render_evidence_and_patches(verdicts: list[dict]) -> str:
    sections = []
    for v in verdicts:
        if v["verdict"] != "VULNERABLE":
            continue
        patch_note = ""
        if v.get("suggested_patch_file"):
            patch_text = (REPO_ROOT / v["suggested_patch_file"]).read_text(encoding="utf-8")
            patch_note = f"\n\n**Suggested patch** (`{v['suggested_patch_file']}`):\n```diff\n{patch_text}\n```"
        sections.append(
            f"### {v['file']} :: {v['function_name']} (`{v['rule_id']}`, {v.get('cwe') or 'n/a'})\n\n"
            f"- **Evidence:** `{v['evidence_quote']}`\n"
            f"- **Reasoning:** {v['reasoning']}\n"
            f"- **Confidence:** {v['confidence']:.2f}"
            f"{patch_note}"
        )
    return "\n\n".join(sections) if sections else "_No vulnerabilities found in this run._"


def render_baseline(baseline: dict | None) -> str:
    if baseline is None:
        return "_Baseline comparison not run. Run `python eval/run_baseline.py` first._"

    parts = []
    for tool, result in baseline.items():
        if not result["available"]:
            parts.append(f"**{tool}**: unavailable ({result['error']})")
            continue
        findings = result["findings"]
        if not findings:
            parts.append(f"**{tool}**: 0 findings in `examples/`")
            continue
        rows = [f"- `{f['file']}` — `{f.get('test_id') or f.get('check_id')}`: {f.get('issue_text') or f.get('message')}"
                for f in findings]
        parts.append(f"**{tool}**: {len(findings)} finding(s)\n" + "\n".join(rows))

    parts.append(
        "\nNote: bandit's findings above (weak MD5 hash, hardcoded password string) are "
        "generic pattern matches on `examples/python/03_insecure_password_reset/`. They flag "
        "*that MD5 is used*, not the actual logic flaw the oracle targets: the reset token is "
        "**deterministic, never expires, and isn't single-use**. Neither bandit nor semgrep's "
        "default rulesets reason about authorization, IDOR, or business-logic workflow at all — "
        "which is exactly the gap this project targets."
    )
    return "\n\n".join(parts)


def render_score(score: dict | None) -> str:
    if score is None:
        return "_Scoring not run. Run `python eval/score.py` first._"
    return (
        f"| Metric | Value |\n|---|---|\n"
        f"| True Positives | {score['true_positives']} |\n"
        f"| False Positives | {score['false_positives']} |\n"
        f"| True Negatives | {score['true_negatives']} |\n"
        f"| False Negatives | {score['false_negatives']} |\n"
        f"| Precision | {score['precision']} |\n"
        f"| Recall | {score['recall']} |\n"
        f"| F1 | {score['f1']} |\n"
    )


def main() -> None:
    verdicts = _load(ORACLE_RESULTS) or []
    baseline = _load(BASELINE_RESULTS)
    score = _load(SCORE_RESULTS)

    report = f"""# semantic-vuln-oracle — sample vulnerability report

Generated from `reports/oracle_results.json`, `reports/baseline_results.json`,
and `reports/score.json`. Regenerate with:
```
python scripts/run_oracle.py --all
python eval/run_baseline.py
python eval/score.py
python reports/generate_report.py
```

## 1. Oracle verdicts

{render_verdicts_table(verdicts) if verdicts else '_No results yet. Run `python scripts/run_oracle.py --all` first._'}

## 2. Evidence and suggested patches

{render_evidence_and_patches(verdicts)}

## 3. Comparison against conventional static analysis (bandit / semgrep)

{render_baseline(baseline)}

## 4. Precision / recall / F1 (oracle vs. ground truth)

{render_score(score)}
"""

    OUT_PATH.write_text(report, encoding="utf-8")
    print(f"Wrote {OUT_PATH.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
