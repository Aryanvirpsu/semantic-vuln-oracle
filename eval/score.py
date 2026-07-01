#!/usr/bin/env python
"""Computes precision/recall/F1 for the oracle from reports/oracle_results.json,
using eval/ground_truth.py as the answer key: every route extracted from a
`vulnerable.py` should be flagged VULNERABLE by its matched rule, and every
route extracted from the corresponding `fixed.py` should be SAFE.

Run `python scripts/run_oracle.py --all` first to produce oracle_results.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from eval.ground_truth import EXAMPLE_GROUPS  # noqa: E402

RESULTS_PATH = REPO_ROOT / "reports" / "oracle_results.json"


def expected_label(file_key: str) -> str:
    return "VULNERABLE" if file_key == "vulnerable" else "SAFE"


def main() -> None:
    if not RESULTS_PATH.exists():
        sys.exit(f"{RESULTS_PATH} not found -- run `python scripts/run_oracle.py --all` first.")

    verdicts = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))

    # file (posix, forward-slash) -> expected label, for the fast/default run
    expected_by_file: dict[str, str] = {}
    for group in EXAMPLE_GROUPS:
        for key in ("vulnerable", "fixed"):
            path = group.get(key)
            if path:
                expected_by_file[str(Path(path).as_posix())] = expected_label(key)

    tp = fp = tn = fn = 0
    rows = []

    for v in verdicts:
        file_norm = str(Path(v["file"]).as_posix())
        expected = expected_by_file.get(file_norm)
        if expected is None:
            continue  # not part of the ground-truth set (e.g. a full-matrix cross combo)

        actual = v["verdict"]
        if expected == "VULNERABLE" and actual == "VULNERABLE":
            tp += 1
        elif expected == "SAFE" and actual == "VULNERABLE":
            fp += 1
        elif expected == "SAFE" and actual == "SAFE":
            tn += 1
        elif expected == "VULNERABLE" and actual == "SAFE":
            fn += 1

        rows.append({**v, "expected": expected, "correct": expected == actual})

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    summary = {
        "true_positives": tp, "false_positives": fp,
        "true_negatives": tn, "false_negatives": fn,
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
        "rows": rows,
    }

    out_path = REPO_ROOT / "reports" / "score.json"
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"Precision={precision:.3f} Recall={recall:.3f} F1={f1:.3f}")
    for r in rows:
        mark = "OK " if r["correct"] else "ERR"
        print(f"  [{mark}] {r['file']} :: {r['function_name']} expected={r['expected']} actual={r['verdict']}")
    print(f"\nWrote {out_path.relative_to(REPO_ROOT)}")


if __name__ == "__main__":
    main()
