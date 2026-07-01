"""Provider-agnostic LLM client for the oracle.

Every other module only ever calls `generate(system, prompt)`. Swapping the
backend (e.g. from a local Ollama model to Claude or OpenAI) means setting
ORACLE_PROVIDER and filling in one function below -- no caller changes.
"""
from __future__ import annotations

import os

import requests

PROVIDER = os.environ.get("ORACLE_PROVIDER", "ollama")
OLLAMA_HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:14b")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-flash-latest")


def _generate_ollama(system: str, prompt: str) -> str:
    resp = requests.post(
        f"{OLLAMA_HOST}/api/chat",
        json={
            "model": OLLAMA_MODEL,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {"temperature": 0},
        },
        timeout=300,
    )
    resp.raise_for_status()
    return resp.json()["message"]["content"]


def _generate_gemini(system: str, prompt: str) -> str:
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        raise RuntimeError("Set GEMINI_API_KEY to use ORACLE_PROVIDER=gemini")

    resp = requests.post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent",
        headers={"Content-Type": "application/json", "X-goog-api-key": api_key},
        json={
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0},
        },
        timeout=120,
    )
    resp.raise_for_status()
    data = resp.json()
    return data["candidates"][0]["content"]["parts"][0]["text"]


def _generate_anthropic(system: str, prompt: str) -> str:
    raise NotImplementedError(
        "To switch to Claude: pip install anthropic, set ANTHROPIC_API_KEY, "
        "and implement this using client.messages.create(model=..., system=system, "
        "messages=[{'role': 'user', 'content': prompt}])."
    )


def _generate_openai(system: str, prompt: str) -> str:
    raise NotImplementedError(
        "To switch to OpenAI: pip install openai, set OPENAI_API_KEY, and "
        "implement this using client.chat.completions.create(model=..., "
        "messages=[{'role': 'system', 'content': system}, {'role': 'user', 'content': prompt}])."
    )


_PROVIDERS = {
    "ollama": _generate_ollama,
    "gemini": _generate_gemini,
    "anthropic": _generate_anthropic,
    "openai": _generate_openai,
}


def generate(system: str, prompt: str) -> str:
    try:
        impl = _PROVIDERS[PROVIDER]
    except KeyError:
        raise ValueError(f"Unknown ORACLE_PROVIDER={PROVIDER!r}; choose one of {list(_PROVIDERS)}")
    return impl(system, prompt)
