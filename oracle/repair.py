"""The oracle's repair step: a confirmed vulnerable verdict -> a minimal patch."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from oracle import prompts
from oracle.detect import Verdict
from oracle.llm_client import generate


def suggest_patch(route: dict[str, Any], rule: dict[str, Any], verdict: Verdict) -> str:
    prompt = prompts.REPAIR_PROMPT_TEMPLATE.format(
        title=rule["title"],
        intended_behavior=rule["intended_behavior"].strip(),
        file=route["file"],
        function_name=route["function_name"],
        source=route["source"],
        reasoning=verdict.reasoning,
    )
    return generate(prompts.REPAIR_SYSTEM, prompt)


def save_patch(patch_text: str, out_dir: Path, name: str) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{name}.patch"
    out_path.write_text(patch_text, encoding="utf-8")
    return out_path
