"""The oracle's detection step: (security rule, extracted route) -> verdict.

This is where "intent vs implementation" reasoning happens -- the analyzer
already extracted the structure; here an LLM checks whether that structure
satisfies the rule's intended_behavior.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from analyzer.parser import extract_file_ir
from oracle import prompts
from oracle.llm_client import generate

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def load_rules() -> list[dict[str, Any]]:
    rules: list[dict[str, Any]] = []
    for yaml_file in sorted(RULES_DIR.glob("*.yaml")):
        rules.extend(yaml.safe_load(yaml_file.read_text(encoding="utf-8")) or [])
    return rules


def _extract_json(text: str) -> dict[str, Any]:
    """LLMs sometimes wrap JSON in prose or code fences; pull the first {...} block."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError(f"No JSON object found in LLM response: {text!r}")
    return json.loads(match.group(0))


@dataclass
class Verdict:
    rule_id: str
    file: str
    function_name: str
    route: str | None
    verdict: str
    confidence: float
    evidence_quote: str
    reasoning: str
    cwe: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def detect(route: dict[str, Any], rule: dict[str, Any]) -> Verdict:
    prompt = prompts.DETECTION_PROMPT_TEMPLATE.format(
        rule_id=rule["id"],
        category=rule["category"],
        cwe=rule["cwe"],
        title=rule["title"],
        intended_behavior=rule["intended_behavior"].strip(),
        violation_examples="\n".join(f"- {v}" for v in rule.get("violation_examples", [])),
        safe_examples="\n".join(f"- {v}" for v in rule.get("safe_examples", [])),
        file=route["file"],
        route=route.get("route"),
        methods=", ".join(route.get("methods", [])),
        function_name=route["function_name"],
        decorators=", ".join(d for d in (route.get("decorators") or []) if d),
        referenced_symbols=", ".join(route.get("referenced_symbols", [])),
        source=route["source"],
    )
    raw = generate(prompts.DETECTION_SYSTEM, prompt)
    parsed = _extract_json(raw)

    return Verdict(
        rule_id=rule["id"],
        file=route["file"],
        function_name=route["function_name"],
        route=route.get("route"),
        verdict=parsed.get("verdict", "UNKNOWN"),
        confidence=float(parsed.get("confidence", 0.0)),
        evidence_quote=parsed.get("evidence_quote", ""),
        reasoning=parsed.get("reasoning", ""),
        cwe=parsed.get("cwe"),
    )


def detect_file(file_path: str, rules: list[dict[str, Any]] | None = None) -> list[Verdict]:
    """Run every rule against every route extracted from file_path."""
    rules = rules if rules is not None else load_rules()
    ir = extract_file_ir(file_path)
    return [detect(route, rule) for route in ir["routes"] for rule in rules]
