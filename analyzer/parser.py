"""Static extraction half of the pipeline.

Walks a Python source file with the stdlib `ast` module and pulls every
Flask-style route into a structured intermediate representation (IR):
file, route path, HTTP methods, decorators, full function source (which
intentionally includes any comments in its line range -- comments are
not AST nodes but are still part of the sliced source text, which
matters for the prompt-injection test case), and which security-relevant
symbols (session, role, token, ...) are referenced in the body.

This module does NOT judge whether the code is correct -- that
reasoning is the oracle's job. It only extracts structure.
"""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

WATCHED_SYMBOLS = [
    "session", "request", "role", "is_admin", "admin", "token",
    "user_id", "owner", "current_user", "auth", "permission",
    "verify", "jwt", "decode", "whitelist", "allowed",
]

ROUTE_DECORATOR_NAMES = {"route", "get", "post", "put", "patch", "delete"}


def _is_route_decorator(dec: ast.expr) -> bool:
    func = dec.func if isinstance(dec, ast.Call) else dec
    return isinstance(func, ast.Attribute) and func.attr in ROUTE_DECORATOR_NAMES


def _extract_route_info(dec: ast.expr) -> tuple[str | None, list[str]]:
    """Best-effort extraction of (path, methods) from an @app.route(...)-style call."""
    path: str | None = None
    methods = ["GET"]

    if isinstance(dec, ast.Call):
        if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
            path = dec.args[0].value
        for kw in dec.keywords:
            if kw.arg == "methods" and isinstance(kw.value, ast.List):
                methods = [elt.value for elt in kw.value.elts if isinstance(elt, ast.Constant)]
        func = dec.func
        if isinstance(func, ast.Attribute) and func.attr != "route":
            methods = [func.attr.upper()]

    return path, methods


def _referenced_symbols(func_node: ast.AST, source: str) -> list[str]:
    body_src = ast.get_source_segment(source, func_node) or ""
    found = {sym for sym in WATCHED_SYMBOLS if re.search(rf"\b{re.escape(sym)}\b", body_src, re.IGNORECASE)}
    return sorted(found)


def extract_routes(file_path: str | Path) -> list[dict[str, Any]]:
    file_path = Path(file_path)
    source = file_path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(file_path))

    routes = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        route_decorators = [d for d in node.decorator_list if _is_route_decorator(d)]
        if not route_decorators:
            continue

        path, methods = _extract_route_info(route_decorators[0])
        decorator_strs = [ast.get_source_segment(source, d) for d in node.decorator_list]

        routes.append({
            "file": str(file_path),
            "function_name": node.name,
            "route": path,
            "methods": methods,
            "decorators": decorator_strs,
            "source": ast.get_source_segment(source, node),
            "referenced_symbols": _referenced_symbols(node, source),
        })

    return routes


def extract_file_ir(file_path: str | Path) -> dict[str, Any]:
    return {"file": str(file_path), "routes": extract_routes(file_path)}


if __name__ == "__main__":
    for fp in sys.argv[1:]:
        print(json.dumps(extract_file_ir(fp), indent=2))
