"""docs/egress-broker.md cites code by symbol, never by line number.

A line number goes stale on the next edit above it and nothing notices; a
symbol either resolves or this test fails."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "egress-broker.md"
TEXT = DOC.read_text(encoding="utf-8")

LINE_CITE = re.compile(r"`[\w/.-]+\.py:\d")
SYMBOL_CITE = re.compile(r"`(?P<path>[\w/.-]+\.py):(?P<name>[A-Za-z_][\w.]*)`")


def _definitions(tree: ast.Module) -> set[str]:
    """Qualified names of every def and class (nested ones too) and every
    assignment at module or class level."""
    out: set[str] = set()

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out.add(prefix + node.name)
                walk(node.body, prefix + node.name + ".")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                out.update(prefix + t.id for t in targets if isinstance(t, ast.Name))

    walk(tree.body, "")
    return out


_PARSED: dict[str, set[str]] = {}


def _resolves(path: str, name: str) -> bool:
    if path not in _PARSED:
        _PARSED[path] = _definitions(ast.parse((ROOT / path).read_text(encoding="utf-8")))
    return name in _PARSED[path]


def _citations() -> list[tuple[str, str]]:
    return sorted({(m["path"], m["name"]) for m in SYMBOL_CITE.finditer(TEXT)})


def test_the_doc_cites_no_line_numbers():
    assert [m.group(0) for m in LINE_CITE.finditer(TEXT)] == []


def test_the_doc_cites_code_by_symbol():
    assert len(_citations()) > 30


@pytest.mark.parametrize("path,name", _citations())
def test_every_symbol_citation_resolves(path, name):
    assert (ROOT / path).is_file(), path
    assert _resolves(path, name), f"{path}:{name}"


def test_the_resolver_sees_nested_and_class_level_names():
    """Guard the guard: a method and a class attribute resolve, a missing
    name does not."""
    defs = _definitions(ast.parse("class K:\n    A = 1\n    def m(self):\n        pass\nS = 2\n"))
    assert defs == {"K", "K.A", "K.m", "S"}
