#!/usr/bin/env python3
"""Python sources read top to bottom: classes first, then functions in call order.

The "stepdown rule" of klaffat's `crates/klaffat-app/tests/item_order_lint.rs`
(issue #218) and smarthome's `lighting-scripts/scripts/item-order.mjs`, for
this repository's Python. Each scope is judged on its own: a module, and each
class body in it.

1. Classes first, each with its own code. A class is followed by the free
   functions only its methods call (its helpers), before the next class
   starts; all of that precedes the remaining free functions.
2. A function called from the same scope sits below at least one caller.
3. A function with exactly one caller sits inside that caller's block:
   everything between the two is something the caller (transitively) calls.
4. Among the functions nothing in the scope calls, the public ones come first.
   Public is a name without a leading underscore, a dunder, or `main`.
5. A statement sits below every class of its scope it names.

A call is a reference from a function body to a function of the same scope,
resolved with `symtable`, so a local that shadows a function is not one; in a
class body, `self.m`, `cls.m` and `Class.m` from its methods. Same-name
definitions (a property and its setter) are twins: a call reaches both.

Statements never move, call nothing, and only rule 5 judges them. Code that
runs while the module loads needs what it uses defined above it, so a function
load-time code names is pinned: it becomes a statement too. Load-time code is a
decorator, a default value, a class body, or a statement with a class or
function below it, lambdas inside it included; a trailing
`if __name__ == "__main__": main()` pins nothing. A function load-time code
calls (decorators included) is pinned with everything it calls. One it only
names, or names inside a lambda, is pinned alone and stays the caller of what
it calls: a table of handlers keeps the handlers' helpers judged. A named
function that load-time code runs anyway (`sorted(key=f)`) can get this wrong,
and so can a class instantiated at load time (the `Known gap` in `_pin`).

`reading_order.ceilings.json` holds each file's count of misplaced items, and
`test_reading_order.py` fails when a count differs from its ceiling either way,
and when a file does not parse. A file with no entry has ceiling 0.

    python3 tests/enforced/reading_order.py              # the ratchet
    python3 tests/enforced/reading_order.py --lower      # lower ceilings to the counts
    python3 tests/enforced/reading_order.py --list FILE  # what is misplaced in FILE
"""

from __future__ import annotations

import argparse
import ast
import json
import subprocess
import symtable
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CEILINGS = Path(__file__).with_name("reading_order.ceilings.json")
LOWER = "python3 tests/enforced/reading_order.py --lower"

TYPE, FUNCTION, STATEMENT = "class", "function", "statement"
DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# Symbol tables of code that runs where it is written, not when called.
IMMEDIATE_TABLES = {"genexpr", "listcomp", "setcomp", "dictcomp"}


@dataclass
class Unit:
    kind: str
    name: str
    label: str
    line: int
    public: bool
    refs: set[str]
    load_calls: set[str]
    load_names: set[str]
    names: set[str] = field(default_factory=set)
    calls: set[int] = field(default_factory=set)
    pinned: bool = False


@dataclass(frozen=True)
class Breach:
    rule: int
    scope: str
    at: int
    line: int
    text: str

    def __str__(self) -> str:
        return f"line {self.line}: rule {self.rule}: {self.text}"


@dataclass
class Graph:
    units: list[Unit]
    callers: list[list[int]]
    reach: list[set[int]]
    helper_of: list[str | None]

    def group(self, at: int) -> str | None:
        unit = self.units[at]
        return unit.name if unit.kind == TYPE else self.helper_of[at]

    def is_root(self, at: int) -> bool:
        """A free function no other function reaches, except through a call cycle it is part of."""
        return (
            self.units[at].kind == FUNCTION
            and self.helper_of[at] is None
            and not any(
                (other.kind == FUNCTION or other.pinned) and at in self.reach[index] and index not in self.reach[at]
                for index, other in enumerate(self.units)
            )
        )

    def outer_callers(self, at: int) -> list[int]:
        """Callers of `at` that it does not itself (transitively) call."""
        return [caller for caller in self.callers[at] if caller != at and caller not in self.reach[at]]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--lower", action="store_true", help="lower each ceiling to its file's count")
    action.add_argument("--list", nargs="+", metavar="FILE", help="print what is misplaced in each FILE")
    args = parser.parse_args(argv)
    if args.list:
        for name in args.list:
            print(name)
            for line in _listing(Path(name)):
                print(f"  {line}")
        return 0
    if args.lower:
        lowered = lower(REPO_ROOT, CEILINGS)
        print(f"{len(lowered)} files hold {sum(lowered.values())} misplaced items")
        return 0
    problems = check(REPO_ROOT, CEILINGS)
    print("\n".join(problems) if problems else "OK: every count sits exactly at its ceiling")
    return 1 if problems else 0


def check(root: Path, ceilings_path: Path, paths: list[str] | None = None) -> list[str]:
    """Every file whose count differs from its ceiling, and every ceiling of a file that is gone."""
    found = counts(root, paths)
    ceilings = _read_ceilings(ceilings_path)
    problems = []
    for path in sorted(found.keys() | ceilings.keys()):
        count, ceiling = found.get(path), ceilings.get(path, 0)
        if path not in found:
            problems.append(f"{path}: has a ceiling but is not a tracked Python file; run `{LOWER}`")
        elif count is None:
            problems.append(f"{path}: {_listing(root / path)[0]}")
        elif count > ceiling:
            listing = "\n".join(f"    {line}" for line in _listing(root / path))
            problems.append(f"{path}: {count} misplaced, ceiling {ceiling}; put these in reading order:\n{listing}")
        elif count < ceiling:
            problems.append(f"{path}: {count} misplaced, ceiling {ceiling}; lower the ceiling with `{LOWER}`")
    return problems


def counts(root: Path, paths: list[str] | None = None) -> dict[str, int | None]:
    """Misplaced items per file (None: it does not parse): `paths` under `root`, or every Python file git tracks there."""
    return {path: _count_file(root / path) for path in (paths if paths is not None else _tracked_python(root))}


def _tracked_python(root: Path) -> list[str]:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.py"], cwd=root, check=True, capture_output=True, text=True
    ).stdout
    return [path for path in listed.split("\0") if path and (root / path).is_file() and not (root / path).is_symlink()]


def _count_file(path: Path) -> int | None:
    try:
        source = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return None
    return count(source)


def count(source: str) -> int | None:
    """Misplaced items in `source`, each once however many rules it breaks; None if it does not parse."""
    try:
        return len({(breach.scope, breach.at) for breach in breaches(source)})
    except (SyntaxError, ValueError):
        return None


def breaches(source: str) -> list[Breach]:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(source)
        table = symtable.symtable(source, "<source>", "exec")
    return [breach for scope, units in _scopes(tree, table) for breach in _judge(scope, units)]


def _scopes(tree: ast.Module, table: symtable.SymbolTable) -> list[tuple[str, list[Unit]]]:
    found = [("<module>", _module_units(tree.body, table))]
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            _class_scopes(node, node.name, found)
    return found


def _module_units(body: list[ast.stmt], table: symtable.SymbolTable) -> list[Unit]:
    children = table.get_children()
    units = []
    for node in body:
        load_calls, load_names = _split(_load_refs(node))
        if isinstance(node, DEFS):
            refs = _deferred_refs(_tables_of(children, node))
            public = _is_public(node.name) or node.name == "main"
            units.append(Unit(FUNCTION, node.name, f"function {node.name}", _first_line(node), public, refs, load_calls, load_names))
        elif isinstance(node, ast.ClassDef):
            refs = _deferred_refs(child for table in _tables_of(children, node) for child in _methods(table))
            units.append(Unit(TYPE, node.name, f"class {node.name}", _first_line(node), False, refs, load_calls, load_names))
        else:
            end = node.end_lineno or node.lineno
            inside = [child for child in children if node.lineno <= child.get_lineno() <= end]
            units.append(_statement(node, load_calls, load_names | _deferred_refs(inside)))
    return units


def _split(refs: list[tuple[str, bool]]) -> tuple[set[str], set[str]]:
    return {name for name, called in refs if called}, {name for name, called in refs if not called}


def _load_refs(node: ast.AST, bound: frozenset[str] = frozenset()) -> list[tuple[str, bool]]:
    """(name, whether it is called) for each name `node` reads while the module loads.

    Names in a lambda's body count as read, not called: the lambda may only be stored."""
    if isinstance(node, DEFS):
        defaults = node.args.defaults + [default for default in node.args.kw_defaults if default is not None]
        return _decorator_refs(node.decorator_list, bound) + [ref for default in defaults for ref in _load_refs(default, bound)]
    if isinstance(node, ast.Lambda):
        defaults = node.args.defaults + [default for default in node.args.kw_defaults if default is not None]
        parameters = {argument.arg for argument in ast.walk(node.args) if isinstance(argument, ast.arg)}
        body = [(name, False) for name, _ in _load_refs(node.body, bound | parameters)]
        return [ref for default in defaults for ref in _load_refs(default, bound)] + body
    if isinstance(node, ast.ClassDef):
        heads = node.bases + [keyword.value for keyword in node.keywords]
        inner = bound | _bound_in(node.body)
        return (
            _decorator_refs(node.decorator_list, bound)
            + [ref for head in heads for ref in _load_refs(head, bound)]
            + [ref for statement in node.body for ref in _load_refs(statement, inner)]
        )
    if isinstance(node, COMPREHENSIONS):
        targets = {name.id for generator in node.generators for name in ast.walk(generator.target) if isinstance(name, ast.Name)}
        return [ref for child in ast.iter_child_nodes(node) for ref in _load_refs(child, bound | targets)]
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        arguments = node.args + [keyword.value for keyword in node.keywords]
        called = [] if node.func.id in bound else [(node.func.id, True)]
        return called + [ref for argument in arguments for ref in _load_refs(argument, bound)]
    if isinstance(node, ast.Name):
        return [(node.id, False)] if isinstance(node.ctx, ast.Load) and node.id not in bound else []
    if isinstance(node, ast.AnnAssign):
        return _load_refs(node.value, bound) if node.value is not None else []
    return [ref for child in ast.iter_child_nodes(node) for ref in _load_refs(child, bound)]


def _decorator_refs(decorators: list[ast.expr], bound: frozenset[str]) -> list[tuple[str, bool]]:
    refs: list[tuple[str, bool]] = []
    for decorator in decorators:
        if isinstance(decorator, ast.Name):
            # Known gap: no test fails if this `True` (pin what `@_register` calls)
            # turns `False`. Test to add: `_note`, `_register(f)` calling it,
            # `@_register def handler`, `main` -> no breaches.
            refs += [] if decorator.id in bound else [(decorator.id, True)]
        else:
            refs += _load_refs(decorator, bound)
    return refs


def _bound_in(body: list[ast.stmt]) -> frozenset[str]:
    """Names a class body binds, which its own statements read instead of the module's."""
    names = set()
    for statement in body:
        if isinstance(statement, DEFS + (ast.ClassDef,)):
            names.add(statement.name)
        elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
            names.update(name.id for target in targets for name in ast.walk(target) if isinstance(name, ast.Name))
        elif isinstance(statement, (ast.Import, ast.ImportFrom)):
            names.update((alias.asname or alias.name).split(".")[0] for alias in statement.names)
    return frozenset(names)


def _deferred_refs(tables) -> set[str]:
    """Global names read by the code in `tables` that runs only when called."""
    names = set()
    for table in tables:
        kind = str(table.get_type())
        if kind == "class":
            names |= _deferred_refs(_methods(table))
        elif kind == "function" and table.get_name() not in IMMEDIATE_TABLES:
            names |= _global_refs(table)
    return names


def _methods(table: symtable.SymbolTable) -> list[symtable.SymbolTable]:
    """A class's child tables, less the lambdas of its body: load-time code may run those."""
    return [child for child in table.get_children() if child.get_name() != "lambda"]


def _global_refs(table: symtable.SymbolTable) -> set[str]:
    names = {symbol.get_name() for symbol in table.get_symbols() if symbol.is_referenced() and symbol.is_global()}
    for child in table.get_children():
        # Python 3.14 gives annotations scopes of their own; 3.12 does not.
        if "annotation" not in str(child.get_type()):
            names |= _global_refs(child)
    return names


def _tables_of(children: list[symtable.SymbolTable], node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
    return [child for child in children if child.get_name() == node.name and child.get_lineno() == node.lineno]


def _is_public(name: str) -> bool:
    return not name.startswith("_") or (name.startswith("__") and name.endswith("__"))


def _first_line(node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> int:
    return min([node.lineno] + [decorator.lineno for decorator in node.decorator_list])


def _statement(node: ast.stmt, load_calls: set[str], load_names: set[str]) -> Unit:
    names = {name.id for name in ast.walk(node) if isinstance(name, ast.Name)}
    return Unit(STATEMENT, "", f"the statement at line {node.lineno}", node.lineno, False, set(), load_calls, load_names, names)


def _class_scopes(node: ast.ClassDef, name: str, found: list[tuple[str, list[Unit]]]) -> None:
    found.append((name, _class_units(node)))
    for item in node.body:
        if isinstance(item, ast.ClassDef):
            _class_scopes(item, f"{name}.{item.name}", found)


def _class_units(node: ast.ClassDef) -> list[Unit]:
    units = []
    for item in node.body:
        load_calls, load_names = _split(_load_refs(item))
        if isinstance(item, DEFS):
            refs = _attribute_refs(item.body, {node.name} | _instance_name(item))
            units.append(Unit(FUNCTION, item.name, f"method {item.name}", _first_line(item), _is_public(item.name), refs, load_calls, load_names))
        elif isinstance(item, ast.ClassDef):
            refs = _attribute_refs(item.body, {node.name})
            units.append(Unit(TYPE, item.name, f"class {item.name}", _first_line(item), False, refs, load_calls, load_names))
        else:
            units.append(_statement(item, load_calls, load_names | _attribute_refs([item], {node.name})))
    return units


def _attribute_refs(statements: list[ast.stmt], owners: set[str]) -> set[str]:
    return {
        node.attr
        for statement in statements
        for node in ast.walk(statement)
        if isinstance(node, ast.Attribute)
        and isinstance(node.ctx, ast.Load)
        and isinstance(node.value, ast.Name)
        and node.value.id in owners
    }


def _instance_name(method: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """The name a method's body calls its own instance or class by: `self`, `cls`."""
    parameters = method.args.posonlyargs + method.args.args
    static = any(isinstance(decorator, ast.Name) and decorator.id == "staticmethod" for decorator in method.decorator_list)
    return set() if static or not parameters else {parameters[0].arg}


def _judge(scope: str, units: list[Unit]) -> list[Breach]:
    _resolve(units)
    _pin(units)
    graph = _graph(units)
    order = [at for at, unit in enumerate(units) if unit.kind != STATEMENT]
    return _rule_1(scope, graph, order) + _rules_2_and_3(scope, graph, order) + _rule_4(scope, graph, order) + _rule_5(scope, units)


def _resolve(units: list[Unit]) -> None:
    functions = _index(units, FUNCTION)
    for unit in units:
        unit.calls = {callee for name in unit.refs for callee in _targets(functions, units, name, unit)}


def _index(units: list[Unit], kind: str) -> dict[str, list[int]]:
    found: dict[str, list[int]] = {}
    for at, unit in enumerate(units):
        if unit.kind == kind:
            found.setdefault(unit.name, []).append(at)
    return found


def _targets(index: dict[str, list[int]], units: list[Unit], name: str, user: Unit) -> list[int]:
    """The functions `name` means to `user`: all twins of that name, but never `user` or its own twins."""
    return [at for at in index.get(name, []) if units[at].name != user.name]


def _pin(units: list[Unit]) -> None:
    functions = _index(units, FUNCTION)
    called, named = set(), set()
    for at, unit in enumerate(units):
        if unit.kind == STATEMENT and all(later.kind == STATEMENT for later in units[at + 1 :]):
            continue
        # Known gap: a load-time call to a class (`class Table: default = Config()`)
        # resolves to no function, so nothing `Config.__init__` calls is pinned, and
        # the only order that imports breaks rule 1. Fix: also seed `called` with
        # the calls of each class the name means (`_index(units, TYPE)`), with that
        # module as the regression test.
        called.update(callee for name in unit.load_calls for callee in _targets(functions, units, name, unit))
        named.update(callee for name in unit.load_names for callee in _targets(functions, units, name, unit))
    for at in named | called | _reachable(units, called):
        units[at].kind, units[at].pinned = STATEMENT, True


def _graph(units: list[Unit]) -> Graph:
    callers: list[list[int]] = [[] for _ in units]
    for caller, unit in enumerate(units):
        for callee in unit.calls:
            callers[callee].append(caller)
    reach = [_reachable(units, unit.calls) for unit in units]
    helper_of: list[str | None] = [None] * len(units)
    for at, unit in enumerate(units):
        if unit.kind != TYPE:
            continue
        helpers = {callee for callee in reach[at] if units[callee].kind == FUNCTION and helper_of[callee] is None}
        while outside := {helper for helper in helpers if any(caller != at and caller not in helpers for caller in callers[helper])}:
            helpers -= outside
        for helper in helpers:
            helper_of[helper] = unit.name
    return Graph(units, callers, reach, helper_of)


def _reachable(units: list[Unit], start: set[int]) -> set[int]:
    seen: set[int] = set()
    stack = list(start)
    while stack:
        at = stack.pop()
        if at not in seen:
            seen.add(at)
            stack.extend(units[at].calls)
    return seen


def _rule_1(scope: str, graph: Graph, order: list[int]) -> list[Breach]:
    units, found = graph.units, []
    first_free = next((at for at in order if graph.group(at) is None), None)
    closed, current, defined = set(), None, set()
    for at in order:
        group = graph.group(at)
        if group is None:
            continue
        unit = units[at]
        if first_free is not None and first_free < at:
            belongs = "" if unit.kind == TYPE else f" belongs with class {group} but"
            found.append(Breach(1, scope, at, unit.line, f"{unit.label}{belongs} comes after {units[first_free].label}"))
        if current != group:
            if current is not None:
                closed.add(current)
            if group in closed:
                found.append(Breach(1, scope, at, unit.line, f"{unit.label} is separated from the rest of class {group}"))
            current = group
        if unit.kind == TYPE:
            defined.add(group)
        elif group not in defined:
            found.append(Breach(1, scope, at, unit.line, f"{unit.label} comes before the definition of class {group}"))
    return found


def _rules_2_and_3(scope: str, graph: Graph, order: list[int]) -> list[Breach]:
    units, found = graph.units, []
    for at in order:
        unit = units[at]
        if unit.kind != FUNCTION:
            continue
        outer = graph.outer_callers(at)
        if outer and all(caller > at for caller in outer):
            names = ", ".join(units[caller].label for caller in outer)
            found.append(Breach(2, scope, at, unit.line, f"{unit.label} comes before every caller ({names})"))
        elif len(outer) == 1 and units[outer[0]].kind == FUNCTION:
            caller = outer[0]
            stray = next((other for other in order if caller < other < at and other not in graph.reach[caller]), None)
            if stray is not None:
                text = f"{unit.label} is called only by {units[caller].label}, but {units[stray].label} sits between them"
                found.append(Breach(3, scope, at, unit.line, text))
    return found


def _rule_4(scope: str, graph: Graph, order: list[int]) -> list[Breach]:
    units, found = graph.units, []
    first_private = None
    for at in order:
        if not graph.is_root(at):
            continue
        if not units[at].public:
            first_private = at if first_private is None else first_private
        elif first_private is not None:
            text = f"public {units[at].label} comes after {units[first_private].label}, which nothing here calls"
            found.append(Breach(4, scope, at, units[at].line, text))
    return found


def _rule_5(scope: str, units: list[Unit]) -> list[Breach]:
    classes = _index(units, TYPE)
    return [
        Breach(5, scope, at, unit.line, f"{unit.label} names class {name} before its definition")
        for at, unit in enumerate(units)
        for name in sorted(unit.names & classes.keys())
        if min(classes[name]) > at
    ]


def _read_ceilings(path: Path) -> dict[str, int]:
    ceilings = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(ceilings, dict) or not all(isinstance(n, int) and n > 0 for n in ceilings.values()):
        raise ValueError(f"{path}: expected {{path: positive count}}")
    return ceilings


def _listing(path: Path) -> list[str]:
    try:
        return [str(breach) for breach in breaches(path.read_text(encoding="utf-8"))]
    except (SyntaxError, ValueError) as error:
        return [f"does not parse: {error}"]


def lower(root: Path, ceilings_path: Path, paths: list[str] | None = None) -> dict[str, int]:
    """Lower each ceiling to its file's count, dropping those that reach 0; never add or raise one.

    A file that does not parse keeps its ceiling: its count is unknown, not 0."""
    found = counts(root, paths)
    lowered = {}
    for path, ceiling in _read_ceilings(ceilings_path).items():
        count = found.get(path, 0)
        kept = ceiling if count is None else min(ceiling, count)
        if kept > 0:
            lowered[path] = kept
    _write_ceilings(ceilings_path, lowered)
    return lowered


def _write_ceilings(path: Path, ceilings: dict[str, int]) -> None:
    path.write_text(json.dumps(dict(sorted(ceilings.items())), indent=2) + "\n")


if __name__ == "__main__":
    sys.exit(main())
