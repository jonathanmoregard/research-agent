"""docs/egress-broker.md cites code by symbol, never by line number, and its
closed-vocabulary table names exactly what the code defines.

A line number goes stale on the next edit above it and nothing notices; a
symbol either resolves or this test fails. The vocabulary table is checked
token by token against the cited symbol's own source, so a token renamed in
the code (or in the doc) breaks the build instead of drifting."""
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
VOCAB_HEADING = "## Appendix: Closed vocabularies"


def _definitions(tree: ast.Module) -> dict[str, ast.AST]:
    """Qualified name -> node, for every def and class (nested ones too) and
    every assignment at module or class level (Enum members included)."""
    out: dict[str, ast.AST] = {}

    def walk(body: list[ast.stmt], prefix: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out[prefix + node.name] = node
                walk(node.body, prefix + node.name + ".")
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        out[prefix + target.id] = node

    walk(tree.body, "")
    return out


_PARSED: dict[str, dict[str, ast.AST]] = {}


def _resolve(path: str, name: str) -> ast.AST | None:
    if path not in _PARSED:
        source = (ROOT / path).read_text(encoding="utf-8")
        _PARSED[path] = _definitions(ast.parse(source))
    return _PARSED[path].get(name)


def _citations() -> list[tuple[str, str]]:
    return sorted({(m["path"], m["name"]) for m in SYMBOL_CITE.finditer(TEXT)})


def _vocabulary_rows() -> list[tuple[str, list[str], str, str]]:
    """(vocabulary, tokens, path, symbol) for each row of the appendix table."""
    section = TEXT.partition(VOCAB_HEADING)[2].split("\n## ", 1)[0]
    rows = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 4 or not cells[0].isdigit():
            continue
        cite = SYMBOL_CITE.fullmatch(cells[3])
        assert cite, f"row {cells[0]} cites no symbol: {cells[3]!r}"
        rows.append((cells[1], re.findall(r"`([^`]+)`", cells[2]), cite["path"], cite["name"]))
    return rows


def _collection(node: ast.AST) -> set[str] | None:
    """The str members of a constant collection (tuple, list, set, frozenset
    or an Enum class), or None when the node is not one."""
    if isinstance(node, ast.ClassDef):
        if not any(isinstance(b, ast.Attribute) and b.attr == "Enum"
                   or isinstance(b, ast.Name) and b.id == "Enum" for b in node.bases):
            return None
        return {s.value.value for s in node.body
                if isinstance(s, ast.Assign) and isinstance(s.value, ast.Constant)}
    if not isinstance(node, (ast.Assign, ast.AnnAssign)):
        return None
    value = node.value
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) \
            and value.func.id in ("frozenset", "set", "tuple") and len(value.args) == 1:
        value = value.args[0]
    if isinstance(value, (ast.Tuple, ast.List, ast.Set)):
        return {e.value for e in value.elts if isinstance(e, ast.Constant)}
    return None


def _strings(node: ast.AST) -> set[str]:
    """Every str constant inside the node, f-string literal parts included."""
    return {n.value for n in ast.walk(node)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)}


def test_the_doc_cites_no_line_numbers():
    stale = [m.group(0) for m in LINE_CITE.finditer(TEXT)]
    assert stale == []


def test_the_doc_cites_code_by_symbol():
    assert len(_citations()) > 50


@pytest.mark.parametrize("path,name", _citations())
def test_every_symbol_citation_resolves(path, name):
    assert (ROOT / path).is_file(), path
    assert _resolve(path, name) is not None, f"{path}:{name}"


def test_the_vocabulary_table_has_every_closed_set():
    assert len(_vocabulary_rows()) == 6


@pytest.mark.parametrize("vocabulary,tokens,path,name", _vocabulary_rows(),
                         ids=lambda v: v if isinstance(v, str) else None)
def test_a_vocabulary_row_names_exactly_what_the_code_defines(vocabulary, tokens, path, name):
    node = _resolve(path, name)
    assert node is not None, f"{path}:{name}"
    assert tokens, vocabulary
    members = _collection(node)
    if members is not None:
        assert set(tokens) == members
    else:
        assert set(tokens) <= _strings(node)


def test_the_collection_reader_sees_an_enum_and_a_frozenset():
    """Guard the guard: the exact-set branch must actually fire on the shapes
    the table cites, or every row would fall back to the looser check."""
    tree = ast.parse("import enum\n"
                     "class K(enum.Enum):\n    A = 'a'\n    B = 'b'\n"
                     "S = frozenset({'x', 'y'})\nT = ('p', 'q')\n")
    defs = _definitions(tree)
    assert _collection(defs["K"]) == {"a", "b"}
    assert _collection(defs["S"]) == {"x", "y"}
    assert _collection(defs["T"]) == {"p", "q"}
    assert set(defs) >= {"K", "K.A", "K.B", "S", "T"}
