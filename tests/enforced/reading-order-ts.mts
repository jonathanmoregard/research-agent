// TypeScript sources read top to bottom: types first, then functions in call
// order. The rule of smarthome's `lighting-scripts/scripts/item-order.mjs`
// (the TypeScript twin of klaffat's `item_order_lint.rs`, the "stepdown
// rule"), ported with its tests and held by a ratchet.
//
// Each scope is judged on its own: a file, and each class body.
//
// 1. Types first, each with its own code. A type declaration (interface, type
//    alias, class) is followed by the functions it owns, then by their
//    helpers, before the next type starts. All type groups come before the
//    remaining free functions.
//    - A function is owned by a file-local type T when T is the only
//      file-local type its written signature names (parameters, type
//      parameters, return type). Two or more, or none: the function is free.
//    - A class also owns its body (its methods), which is a scope of its own.
//    - A helper is a free function only the group's code (the class body, the
//      owned functions, other helpers) calls.
//    - Within a group, rules 2 to 4 order the owned functions as they order a
//      class's methods; only the group's own code counts as their caller.
// 2. Callee below a caller: a function called from the same scope sits below
//    at least one of its callers.
// 3. A single-use helper sits inside its caller's block: if a function has
//    exactly one caller of its own kind (free, owned by the same type, or
//    helper of the same type), everything between the two is something that
//    caller calls.
// 4. Public entry points first: among the functions nothing in the scope
//    calls, the public ones come before the private ones. Public is `export`
//    (with `export { x }` lists and default exports); in a class, not
//    `private`, `protected` or `#`. A constructor is public.
// 5. Tables after their types: a fixed item sits below the definition of
//    every file-local type it names. A type derived from a value
//    (`type Block = (typeof BLOCKS)[number]`) is pinned: it never moves, and
//    sits below every const it reads.
//
// Calls are resolved with the checker's symbols, one file at a time, so
// shadowing is handled: `f(..)`, a function passed as a value (`xs.map(f)`,
// `{ f }`), `this.m(..)`, `this.m` and `C.m(..)`. Type positions are not
// calls. Recursion and call cycles are ignored.
//
// Fixed items never move: imports, `export` lists, top-level `const`/`let`
// and statements, and in a class its properties. A fixed item whose value is
// a function (`const f = () => g()`, an arrow class property) is a caller;
// other fixed items, tables included, are not. `function` declarations are
// hoisted, so moving one never changes what runs at import; a class or enum
// is not, so `--fix` never moves one below a fixed item, which may use it at
// import, even through a function.
//
// The ratchet: `reading-order-ts.ceilings.json` holds each file's count of
// misplaced items (an item counts once, however many rules it breaks), and
// the run fails when a count differs from its ceiling in either direction. A
// file with no entry has ceiling 0, so a new file starts in order.
//
//     node tests/enforced/reading-order-ts.mts                # the ratchet
//     node tests/enforced/reading-order-ts.mts --lower        # lower ceilings to the counts
//     node tests/enforced/reading-order-ts.mts --list FILE..  # what is misplaced in each FILE
//     node tests/enforced/reading-order-ts.mts --fix FILE..   # rewrite each FILE into reading order
//
// `--fix` rewrites each scope that breaks rules 1 to 4 into the canonical
// order: type groups in their current order (the type, its owned functions
// depth first from the public ones, then its helpers), then a depth-first
// walk from the public roots, then the private roots. Fixed items keep their
// slots; items move as whole lines with their comments. A scope that already
// passes is left alone. A rewrite is kept only if it moves no class or enum
// below a fixed item, still parses, then passes, and the checker reports no
// new "used before its declaration" error. Otherwise, and for rule 5, the
// scope is reported to be fixed by hand. `--root DIR` runs any of these on
// another checkout; FILE is relative to it.
//
// It loads `typescript5` (typescript@5.9): the repository's `typescript` 7
// offers only an `unstable/*` API.
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import ts from 'typescript5';

const REPO_ROOT = fileURLToPath(new URL('../../', import.meta.url));
const CEILINGS = 'tests/enforced/reading-order-ts.ceilings.json';
const SELF = 'node tests/enforced/reading-order-ts.mts';

/**
 * Checker codes for reading a value before its declaration ran: a
 * block-scoped variable, a class, an enum, and a class property read before
 * its initialiser.
 */
const LOAD_ORDER = new Set([2448, 2449, 2450, 2729]);

/** One file alone: every name the rules resolve is declared in it, so neither imports nor the standard library are loaded. */
const OPTIONS: ts.CompilerOptions = {
  allowJs: true, checkJs: true, noLib: true, noResolve: true, noEmit: true, types: [],
  target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext,
};

/** One scope's verdict: its name, what breaks rules 1 to 4, and the rule 5 breaches only a person can fix. */
export interface Scope {
  name: string;
  opensAfter: number;
  units: Unit[];
  found: string[];
  manual: string[];
  /** The items `found` and `manual` name, each once. */
  misplaced: number;
  order: number[] | undefined;
}

/** Every scope of one source text: the file, then each class body, with its verdict. */
export function scan(name: string, text: string): Scope[] {
  const { source, checker } = compile(name, text);
  const units = fileUnits(source, checker);
  const scopes = [judged(name, headerEnd(source), units)];
  for (const unit of units) {
    if (unit.kind === 'type' && ts.isClassDeclaration(unit.node)) {
      scopes.push(judged(`${name}::class ${unit.typeName}`, lineOf(source, unit.node.members.pos), classUnits(source, unit.node, checker)));
    }
  }
  return scopes;
}

/** A scope's verdict: what breaks rules 1 to 4, the canonical order if anything does, and the rule 5 breaches only a person can fix. */
function judged(name: string, opensAfter: number, units: Unit[]): Scope {
  const graph = callGraph(units);
  const found = violations(units, graph);
  const manual = misplacedFixedItems(units);
  return {
    name, opensAfter, units,
    found: found.map(finding => finding.text),
    manual: manual.map(finding => finding.text),
    misplaced: new Set([...found, ...manual].map(finding => finding.at)).size,
    order: found.length === 0 ? undefined : canonical(units, graph),
  };
}

/** Call-graph facts the rules and the canonical order share. */
function callGraph(units: Unit[]): Graph {
  const unit = (at: number): Unit => item(units, at);
  const callers: number[][] = units.map(() => []);
  units.forEach((caller, at) => {
    for (const callee of caller.calls) item(callers, callee).push(at);
  });
  const reach = units.map((_, at) => reachable(units, at));
  const helperOf = helpers(units, callers, reach);
  const tier = units.map((fn, at): string | undefined => {
    if (fn.kind !== 'fn') return undefined;
    if (fn.owner !== undefined) return `owned ${fn.owner}`;
    const helped = helperOf[at];
    return helped === undefined ? 'free' : `helper ${helped}`;
  });
  const region = (at: number): string | undefined => tier[at]?.split(' ')[0];
  // An owned function's callers are its own group's code: the type and its other owned functions.
  const counts = (caller: number, callee: number): boolean => region(callee) !== 'owned' || tier[caller] === tier[callee]
    || (unit(caller).kind === 'type' && unit(caller).group === unit(callee).owner);
  const callersOf = (at: number): number[] => item(callers, at).filter(caller => caller !== at && counts(caller, at));
  // The functions `at` calls and that call it back, itself included: one call cycle.
  const cycle = (at: number): number[] =>
    units.flatMap((_, member) => member === at || (item(reach, at).has(member) && item(reach, member).has(at)) ? [member] : []);
  const outerCallers = (at: number): number[] => callersOf(at).filter(caller => !item(reach, at).has(caller));
  // A free function stays a root when only types, owned functions or fixed items call it, as a Rust
  // function called only from `impl` blocks does.
  const blocks = (caller: number, at: number): boolean => unit(caller).kind === 'fn' && (region(at) === 'owned' || region(caller) !== 'owned');
  // A root: nothing outside its call cycle calls it or any function of the cycle.
  const isRoot = (at: number): boolean => unit(at).kind === 'fn' && region(at) !== 'helper'
    && cycle(at).every(member => outerCallers(member).every(caller => !blocks(caller, member)));
  return {
    reach, tier, callersOf, isRoot,
    group: at => {
      const { kind, group, owner: owning } = unit(at);
      return kind === 'type' ? group : owning !== undefined ? owning : helperOf[at];
    },
    // The first function of a root cycle, called only from inside it, is its entry point: nothing above can call it.
    entersCycle: at => isRoot(at) && Math.min(...cycle(at)) === at && callersOf(at).every(caller => cycle(at).includes(caller)),
    calledOnlyByFixedItems: at => callersOf(at).length > 0 && callersOf(at).every(caller => unit(caller).kind === 'fixed'),
  };
}

/** Every rule from 1 to 4 the current order of `units` breaks. */
function violations(units: Unit[], graph: Graph): Finding[] {
  const found: Finding[] = [];
  const order = units.flatMap((unit, at) => unit.kind === 'fixed' ? [] : [at]);
  const label = (at: number): string => item(units, at).label;
  const typeName = (group: number): string => item(units, group).typeName ?? label(group);

  // Rule 1.
  const firstFree = order.find(at => graph.group(at) === undefined);
  const closed = new Set<number>(), defined = new Set<number>();
  let current: number | undefined;
  for (const at of order) {
    const group = graph.group(at);
    if (group === undefined) continue;
    const isType = item(units, at).kind === 'type';
    if (firstFree !== undefined && firstFree < at) {
      const belongs = isType ? '' : ` belongs with type ${typeName(group)} but`;
      found.push({ at, text: `rule 1: ${label(at)}${belongs} comes after ${label(firstFree)}` });
    }
    if (current !== group) {
      if (current !== undefined) closed.add(current);
      if (closed.has(group)) found.push({ at, text: `rule 1: ${label(at)} is separated from the rest of type ${typeName(group)}` });
      current = group;
    }
    if (isType) defined.add(group);
    else if (!defined.has(group)) found.push({ at, text: `rule 1: ${label(at)} comes before the definition of ${typeName(group)}` });
  }

  for (const at of order) {
    if (item(units, at).kind !== 'fn') continue;
    const callers = graph.callersOf(at);
    // Rule 2. Within a call cycle any caller above will do.
    if (callers.length > 0 && callers.every(caller => caller > at) && !graph.entersCycle(at)) {
      found.push({ at, text: `rule 2: ${label(at)} comes before every caller (${callers.map(label).join(', ')})` });
      continue;
    }
    // Rule 3.
    const [caller] = callers;
    if (callers.length === 1 && caller !== undefined && item(units, caller).kind === 'fn' && graph.tier[caller] === graph.tier[at] && caller < at) {
      const stray = order.find(between => between > caller && between < at && !item(graph.reach, caller).has(between));
      if (stray !== undefined) {
        found.push({ at, text: `rule 3: ${label(at)} is called only by ${label(caller)}, but ${label(stray)} sits between them` });
      }
    }
  }

  // Rule 4: within each group's owned functions, and among the free functions.
  const firstPrivate = new Map<string | undefined, number>();
  for (const at of order) {
    if (!graph.isRoot(at)) continue;
    const key = graph.tier[at];
    const first = firstPrivate.get(key);
    if (!item(units, at).public) {
      if (first === undefined) firstPrivate.set(key, at);
    } else if (first !== undefined) {
      found.push({ at, text: `rule 4: public ${label(at)} comes after ${label(first)}, which nothing here calls` });
    }
  }
  return found;
}

/** Rule 5: a fixed item sits below every type it names, and a pinned type below every value it reads. Neither moves, so a person fixes a breach. */
function misplacedFixedItems(units: Unit[]): Finding[] {
  const found: Finding[] = [];
  units.forEach((unit, at) => {
    for (const group of unit.names) {
      if (!units.slice(0, at).some(other => other.kind === 'type' && other.group === group)) {
        found.push({ at, text: `rule 5: ${unit.label} names type ${item(units, group).typeName} before its definition` });
      }
    }
    for (const read of unit.reads) {
      if (read > at) found.push({ at, text: `rule 5: ${unit.label} reads ${item(units, read).label} before its definition` });
    }
  });
  return found;
}

/**
 * The canonical order of the units that move: each type group as it first
 * appears (the type, its owned functions depth first from its public roots,
 * then its helpers), then a depth-first walk from the public roots, then
 * from the private ones, then from those only fixed items call.
 */
function canonical(units: Unit[], graph: Graph): number[] {
  const out: number[] = [];
  const walk = (at: number, tier: string): void => {
    const unit = item(units, at);
    if (unit.kind !== 'fn' || out.includes(at) || graph.tier[at] !== tier) return;
    out.push(at);
    for (const callee of unit.calls) walk(callee, tier);
  };
  const fromRoots = (tier: string): void => {
    const roots = units.flatMap((_, at) => graph.tier[at] === tier && graph.isRoot(at) ? [at] : []);
    const hidden = roots.filter(at => !item(units, at).public);
    // A root only fixed items call goes last, so its slot falls below the item that calls it.
    for (const root of [
      ...roots.filter(at => item(units, at).public),
      ...hidden.filter(at => !graph.calledOnlyByFixedItems(at)),
      ...hidden.filter(at => graph.calledOnlyByFixedItems(at)),
    ]) walk(root, tier);
    units.forEach((_, at) => walk(at, tier));
  };
  for (const group of typeGroups(units)) {
    out.push(...units.flatMap((unit, at) => unit.kind === 'type' && unit.group === group && unit.moves ? [at] : []));
    const owned = `owned ${group}`;
    fromRoots(owned);
    const helper = `helper ${group}`;
    const members = [
      ...units.flatMap((unit, at) => unit.kind === 'type' && unit.group === group ? [at] : []),
      ...out.filter(at => graph.tier[at] === owned),
    ];
    for (const member of members) for (const callee of item(units, member).calls) walk(callee, helper);
    units.forEach((_, at) => walk(at, helper));
  }
  fromRoots('free');
  return out;
}

/** The last line of the file's leading comment, when a blank line parts it from the first item; 0 otherwise. */
function headerEnd(source: ts.SourceFile): number {
  const [first] = source.statements;
  if (first === undefined) return 0;
  const text = source.text;
  const ranges = ts.getLeadingCommentRanges(text, first.getFullStart()) ?? [];
  let end = text.startsWith('#!') ? 1 : 0;
  ranges.forEach((range, at) => {
    const next = ranges[at + 1]?.pos ?? first.getStart(source);
    if (text.slice(range.end, next).split('\n').length > 2) end = lineOf(source, range.end);
  });
  return end;
}

interface Unit {
  kind: 'type' | 'fn' | 'fixed';
  label: string;
  node: ts.Node;
  nodes: ts.Node[];
  symbol: ts.Symbol | undefined;
  public: boolean;
  moves: boolean;
  calls: number[];
  caller: boolean;
  owner: number | undefined;
  group: number | undefined;
  typeName: string | undefined;
  names: number[];
  reads: number[];
  first: number;
  last: number;
}

/**
 * The file's items: overloads merged into one function; each type, function
 * and fixed item with what the rules need (calls, owner, the types it names).
 */
function fileUnits(source: ts.SourceFile, checker: ts.TypeChecker): Unit[] {
  const units: Unit[] = [];
  for (const statement of source.statements) {
    const symbol = declaredSymbol(statement, checker);
    const previous = units.at(-1);
    if (ts.isFunctionDeclaration(statement) && previous !== undefined && previous.kind === 'fn' && symbol !== undefined && previous.symbol === symbol) {
      previous.nodes.push(statement);
      previous.last = lineOf(source, statement.getEnd());
    } else units.push(fileUnit(source, statement, symbol));
  }
  const types = new Map<ts.Symbol, number>(), functions = new Map<ts.Symbol, number[]>(), values = new Map<ts.Symbol, number>();
  units.forEach((unit, at) => {
    if (unit.kind === 'type' && unit.symbol !== undefined) {
      if (!types.has(unit.symbol)) types.set(unit.symbol, at);
      unit.group = types.get(unit.symbol);
    } else if (unit.kind === 'fn' && unit.symbol !== undefined) functions.set(unit.symbol, [...(functions.get(unit.symbol) ?? []), at]);
    else for (const declared of variableSymbols(unit.node, checker)) values.set(declared, at);
  });
  markListedExports(source, checker, units);
  for (const unit of units) {
    if (unit.kind === 'fn') {
      unit.calls = references(unit.nodes, functions, checker, unit.symbol);
      unit.caller = true;
      unit.owner = owner(unit.nodes, checker, types);
    } else if (unit.kind === 'type' && ts.isClassDeclaration(unit.node)) {
      unit.calls = references(unit.nodes, functions, checker, unit.symbol);
      unit.caller = true;
    } else if (unit.kind === 'type') {
      unit.reads = valueReads(unit.node, checker, values);
      unit.moves = unit.reads.length === 0;
      if (!unit.moves) unit.names = namedTypes(unit.node, checker, types, unit.group);
    } else {
      unit.names = namedTypes(unit.node, checker, types, undefined);
      if (holdsFunction(unit.node)) {
        unit.calls = references(unit.nodes, functions, checker, undefined);
        unit.caller = true;
      }
    }
  }
  return units;
}

function fileUnit(source: ts.SourceFile, statement: ts.Statement, symbol: ts.Symbol | undefined): Unit {
  const first = lineOf(source, statement.getStart(source));
  const unit: Unit = {
    kind: 'fixed', label: fixedLabel(statement) ?? `the statement on line ${first}`, node: statement, nodes: [statement], symbol,
    public: exported(statement), moves: false, calls: [], caller: false, owner: undefined, group: undefined, typeName: undefined,
    names: [], reads: [], first, last: lineOf(source, statement.getEnd()),
  };
  if (symbol === undefined) return unit;
  if (ts.isFunctionDeclaration(statement) && statement.name !== undefined) {
    return { ...unit, kind: 'fn', moves: true, label: `function ${statement.name.text}` };
  }
  if (!isTypeDeclaration(statement) || statement.name === undefined) return unit;
  const name = statement.name.text;
  return { ...unit, kind: 'type', moves: true, label: `${typeKeyword(statement)} ${name}`, typeName: name };
}

/** `export { x }` and `export default x` make `x` public. */
function markListedExports(source: ts.SourceFile, checker: ts.TypeChecker, units: Unit[]): void {
  const mark = (symbol: ts.Symbol | undefined): void => {
    for (const unit of units) if (symbol !== undefined && unit.symbol === symbol) unit.public = true;
  };
  for (const statement of source.statements) {
    if (ts.isExportDeclaration(statement) && statement.moduleSpecifier === undefined
      && statement.exportClause !== undefined && ts.isNamedExports(statement.exportClause)) {
      for (const element of statement.exportClause.elements) mark(checker.getExportSpecifierLocalTargetSymbol(element));
    } else if (ts.isExportAssignment(statement) && ts.isIdentifier(statement.expression)) {
      mark(checker.getSymbolAtLocation(statement.expression));
    }
  }
}

function reachable(units: Unit[], from: number): Set<number> {
  const seen = new Set<number>();
  const stack = [...item(units, from).calls];
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    if (!seen.has(next)) {
      seen.add(next);
      stack.push(...item(units, next).calls);
    }
  }
  return seen;
}

/** The group a free function is a helper of: every caller is that group's code or another of its helpers. */
function helpers(units: Unit[], callers: number[][], reach: Set<number>[]): (number | undefined)[] {
  const helperOf: (number | undefined)[] = units.map(() => undefined);
  for (const group of typeGroups(units)) {
    const members = new Set(units.flatMap((unit, at) =>
      (unit.kind === 'type' && unit.group === group && unit.caller) || (unit.kind === 'fn' && unit.owner === group) ? [at] : []));
    const helping = new Set([...members].flatMap(member => [...item(reach, member)])
      .filter(at => item(units, at).kind === 'fn' && item(units, at).owner === undefined && helperOf[at] === undefined));
    const outside = (): number | undefined =>
      [...helping].find(at => item(callers, at).some(caller => !members.has(caller) && !helping.has(caller)));
    for (let stray = outside(); stray !== undefined; stray = outside()) helping.delete(stray);
    for (const at of helping) helperOf[at] = group;
  }
  return helperOf;
}

function typeGroups(units: Unit[]): number[] {
  return [...new Set(units.flatMap(unit => unit.kind === 'type' && unit.group !== undefined ? [unit.group] : []))];
}

/** A class body's members: overloads and get/set pairs merged; properties fixed. */
function classUnits(source: ts.SourceFile, declaration: ts.ClassDeclaration, checker: ts.TypeChecker): Unit[] {
  const classSymbol = declaration.name === undefined ? undefined : checker.getSymbolAtLocation(declaration.name);
  const units: Unit[] = [];
  for (const member of declaration.members) {
    const symbol = member.name === undefined ? undefined : checker.getSymbolAtLocation(member.name);
    const previous = units.at(-1);
    const same = previous !== undefined && previous.kind === 'fn' && (symbol === undefined
      ? ts.isConstructorDeclaration(member) && ts.isConstructorDeclaration(previous.node)
      : previous.symbol === symbol);
    if (previous !== undefined && same && isMethodLike(member)) {
      previous.nodes.push(member);
      previous.last = lineOf(source, member.getEnd());
    } else units.push(memberUnit(source, member, symbol));
  }
  const methods = new Map<ts.Symbol, number[]>();
  units.forEach((unit, at) => {
    if (unit.kind === 'fn' && unit.symbol !== undefined) methods.set(unit.symbol, [...(methods.get(unit.symbol) ?? []), at]);
  });
  for (const unit of units) {
    if (unit.caller) unit.calls = memberCalls(unit.nodes, methods, checker, classSymbol, unit.symbol);
  }
  return units;
}

function memberUnit(source: ts.SourceFile, member: ts.ClassElement, symbol: ts.Symbol | undefined): Unit {
  const unit: Unit = {
    kind: 'fixed', label: 'a class member', node: member, nodes: [member], symbol, public: false, moves: false,
    calls: [], caller: false, owner: undefined, group: undefined, typeName: undefined, names: [], reads: [],
    first: lineOf(source, member.getStart(source)), last: lineOf(source, member.getEnd()),
  };
  const hidden = (ts.getCombinedModifierFlags(member) & (ts.ModifierFlags.Private | ts.ModifierFlags.Protected)) !== 0
    || (member.name !== undefined && ts.isPrivateIdentifier(member.name));
  if (ts.isConstructorDeclaration(member)) return { ...unit, kind: 'fn', label: 'constructor', public: true, moves: true, caller: true };
  const name = member.name === undefined ? '' : member.name.getText();
  if (ts.isMethodDeclaration(member)) return { ...unit, kind: 'fn', label: `method ${name}`, public: !hidden, moves: true, caller: true };
  if (ts.isGetAccessorDeclaration(member) || ts.isSetAccessorDeclaration(member)) {
    return { ...unit, kind: 'fn', label: `accessor ${name}`, public: !hidden, moves: true, caller: true };
  }
  if (ts.isPropertyDeclaration(member)) {
    const arrow = member.initializer !== undefined && isFunctionValue(member.initializer);
    return { ...unit, label: `property ${name}`, caller: arrow };
  }
  return unit;
}

function declaredSymbol(statement: ts.Statement, checker: ts.TypeChecker): ts.Symbol | undefined {
  if (!ts.isFunctionDeclaration(statement) && !isTypeDeclaration(statement)) return undefined;
  return statement.name === undefined ? undefined : checker.getSymbolAtLocation(statement.name);
}

/** The symbols a top-level `const`/`let`/`var` declares, destructured names included. */
function variableSymbols(statement: ts.Node, checker: ts.TypeChecker): ts.Symbol[] {
  if (!ts.isVariableStatement(statement)) return [];
  const symbols: ts.Symbol[] = [];
  const visit = (name: ts.BindingName): void => {
    if (ts.isIdentifier(name)) {
      const symbol = checker.getSymbolAtLocation(name);
      if (symbol !== undefined) symbols.push(symbol);
    } else for (const element of name.elements) if (!ts.isOmittedExpression(element)) visit(element.name);
  };
  for (const declaration of statement.declarationList.declarations) visit(declaration.name);
  return symbols;
}

/** The functions of `functions` that `nodes` call or pass as a value, in first-use order. Type positions are skipped. */
function references(nodes: ts.Node[], functions: Map<ts.Symbol, number[]>, checker: ts.TypeChecker, own: ts.Symbol | undefined): number[] {
  const calls: number[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isExpressionWithTypeArguments(node)) return visit(node.expression);
    if (ts.isTypeNode(node)) return;
    if (ts.isIdentifier(node)) {
      const symbol = ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
        ? checker.getShorthandAssignmentValueSymbol(node.parent)
        : checker.getSymbolAtLocation(node);
      if (symbol !== undefined && symbol !== own) addNew(calls, functions.get(symbol));
      return;
    }
    ts.forEachChild(node, visit);
  };
  for (const node of nodes) ts.forEachChild(node, visit);
  return calls;
}

function addNew(list: number[], items: number[] | undefined): void {
  for (const entry of items ?? []) if (!list.includes(entry)) list.push(entry);
}

/** The group of the one file-local type a function's written signature names, or `undefined`. */
function owner(nodes: ts.Node[], checker: ts.TypeChecker, types: Map<ts.Symbol, number>): number | undefined {
  const named = new Set<number>();
  const visit = (node: ts.Node): void => {
    if (ts.isTypeQueryNode(node)) return;
    if (ts.isTypeReferenceNode(node) && ts.isIdentifier(node.typeName)) {
      const symbol = checker.getSymbolAtLocation(node.typeName);
      const group = symbol === undefined ? undefined : types.get(symbol);
      if (group !== undefined) named.add(group);
    }
    ts.forEachChild(node, visit);
  };
  for (const fn of nodes) {
    if (!ts.isFunctionLike(fn)) continue;
    for (const parameter of fn.typeParameters ?? []) visit(parameter);
    for (const parameter of fn.parameters) if (parameter.type !== undefined) visit(parameter.type);
    if (fn.type !== undefined) visit(fn.type);
  }
  return named.size === 1 ? [...named][0] : undefined;
}

/** The fixed values a type reads through `typeof`: a type that reads one is pinned below it. */
function valueReads(node: ts.Node, checker: ts.TypeChecker, values: Map<ts.Symbol, number>): number[] {
  const reads: number[] = [];
  const visit = (child: ts.Node): void => {
    if (ts.isTypeQueryNode(child)) {
      let name: ts.EntityName = child.exprName;
      while (ts.isQualifiedName(name)) name = name.left;
      const symbol = checker.getSymbolAtLocation(name);
      const at = symbol === undefined ? undefined : values.get(symbol);
      if (at !== undefined) addNew(reads, [at]);
    }
    ts.forEachChild(child, visit);
  };
  visit(node);
  return reads;
}

/** The groups of the file-local types `node` names: in a type position, or a class used as a value. */
function namedTypes(node: ts.Node, checker: ts.TypeChecker, types: Map<ts.Symbol, number>, ownGroup: number | undefined): number[] {
  const named: number[] = [];
  const visit = (child: ts.Node, inType: boolean): void => {
    if (ts.isTypeQueryNode(child)) return;
    const typed = inType || ts.isTypeNode(child);
    if (ts.isIdentifier(child)) {
      const symbol = checker.getSymbolAtLocation(child);
      const group = symbol === undefined ? undefined : types.get(symbol);
      const declaration = symbol?.valueDeclaration;
      const meant = typed || (declaration !== undefined && ts.isClassDeclaration(declaration));
      if (group !== undefined && group !== ownGroup && meant) addNew(named, [group]);
      return;
    }
    ts.forEachChild(child, grand => visit(grand, typed));
  };
  ts.forEachChild(node, child => visit(child, false));
  return named;
}

/** A top-level `const`/`let` whose value is a function: its body is a caller. */
function holdsFunction(statement: ts.Node): boolean {
  return ts.isVariableStatement(statement) && statement.declarationList.declarations
    .some(declaration => declaration.initializer !== undefined && isFunctionValue(declaration.initializer));
}

function isFunctionValue(node: ts.Node): boolean {
  return ts.isArrowFunction(node) || ts.isFunctionExpression(node);
}

function fixedLabel(statement: ts.Statement): string | undefined {
  if (!ts.isVariableStatement(statement)) return undefined;
  const flags = statement.declarationList.flags;
  const keyword = (flags & ts.NodeFlags.Const) !== 0 ? 'const' : (flags & ts.NodeFlags.Let) !== 0 ? 'let' : 'var';
  const [declaration] = statement.declarationList.declarations;
  return declaration === undefined ? undefined : `${keyword} ${declaration.name.getText()}`;
}

function exported(statement: ts.Statement): boolean {
  return ts.canHaveModifiers(statement)
    && (ts.getModifiers(statement) ?? []).some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword);
}

function isMethodLike(member: ts.ClassElement): boolean {
  return ts.isConstructorDeclaration(member) || ts.isMethodDeclaration(member)
    || ts.isGetAccessorDeclaration(member) || ts.isSetAccessorDeclaration(member);
}

/** The functions a class member calls or reads through `this.m` or `C.m`. */
function memberCalls(nodes: ts.Node[], methods: Map<ts.Symbol, number[]>, checker: ts.TypeChecker,
  classSymbol: ts.Symbol | undefined, own: ts.Symbol | undefined): number[] {
  const calls: number[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && (node.expression.kind === ts.SyntaxKind.ThisKeyword
      || (ts.isIdentifier(node.expression) && checker.getSymbolAtLocation(node.expression) === classSymbol))) {
      const symbol = checker.getSymbolAtLocation(node.name);
      if (symbol !== undefined && symbol !== own) addNew(calls, methods.get(symbol));
    }
    ts.forEachChild(node, visit);
  };
  for (const node of nodes) ts.forEachChild(node, visit);
  return calls;
}

interface Finding { at: number; text: string }

interface Graph {
  reach: Set<number>[];
  tier: (string | undefined)[];
  callersOf: (at: number) => number[];
  isRoot: (at: number) => boolean;
  group: (at: number) => number | undefined;
  entersCycle: (at: number) => boolean;
  calledOnlyByFixedItems: (at: number) => boolean;
}

type TypeDeclaration = ts.InterfaceDeclaration | ts.TypeAliasDeclaration | ts.ClassDeclaration | ts.EnumDeclaration;

function isTypeDeclaration(node: ts.Node): node is TypeDeclaration {
  return ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node) || ts.isClassDeclaration(node) || ts.isEnumDeclaration(node);
}

function typeKeyword(declaration: TypeDeclaration): string {
  if (ts.isInterfaceDeclaration(declaration)) return 'interface';
  if (ts.isTypeAliasDeclaration(declaration)) return 'type';
  return ts.isClassDeclaration(declaration) ? 'class' : 'enum';
}

type Rewrite = { ok: true; text: string } | { ok: false; error: string };

/** Each top-level function of `text`, with the name of the type that owns it, or `undefined` when it is free. */
export function ownership(name: string, text: string): Record<string, string | undefined> {
  const [file] = scan(name, text);
  if (file === undefined) return {};
  return Object.fromEntries(file.units.flatMap(unit => {
    if (unit.kind !== 'fn' || !ts.isFunctionDeclaration(unit.node) || unit.node.name === undefined) return [];
    return [[unit.node.name.text, unit.owner === undefined ? undefined : item(file.units, unit.owner).typeName]];
  }));
}

function item<T>(list: readonly T[], at: number): T {
  const found = list[at];
  if (found === undefined) throw new Error(`no item ${at} of ${list.length}`);
  return found;
}

function main(): void {
  const { values, positionals } = parseArgs({
    options: { root: { type: 'string' }, lower: { type: 'boolean' }, list: { type: 'boolean' }, fix: { type: 'boolean' } },
    allowPositionals: true,
  });
  const root = resolve(values.root ?? REPO_ROOT);
  const files = positionals.map(file => relative(root, resolve(root, file)).split(sep).join('/'));
  if (values.list === true) {
    for (const file of files) {
      console.log(file);
      for (const line of listing(file, readFileSync(join(root, file), 'utf8'))) console.log(`  ${line}`);
    }
  } else if (values.fix === true) {
    if (files.length === 0) throw new Error('--fix needs the files to rewrite');
    fixFiles(root, files);
  } else if (values.lower === true) {
    const lowered = lower(root);
    console.log(`${lowered.size} files hold ${[...lowered.values()].reduce((sum, n) => sum + n, 0)} misplaced items`);
  } else {
    const problems = check(root);
    console.log(problems.length === 0 ? 'OK: every count sits exactly at its ceiling' : problems.join('\n'));
    if (problems.length > 0) process.exitCode = 1;
  }
}

function listing(name: string, text: string): string[] {
  return scan(name, text).flatMap(scope => [...scope.found, ...scope.manual].map(line => `${scope.name}: ${line}`));
}

function fixFiles(root: string, files: string[]): void {
  const left: string[] = [];
  for (const file of files) {
    const path = join(root, file);
    const before = readFileSync(path, 'utf8');
    const { text, problems } = fixSource(file, before);
    if (text !== before) {
      writeFileSync(path, text);
      console.log(`rewrote ${file}`);
    }
    left.push(...problems, ...scan(file, text).flatMap(scope => scope.manual.map(line => `${scope.name}: ${line}`)));
  }
  if (left.length > 0) {
    console.error(`\nFAIL: ${left.length} item(s) need a person to place them:`);
    for (const line of left) console.error(`  ${line}`);
    process.exitCode = 1;
    return;
  }
  console.log('OK: every scope reads top to bottom.');
}

/**
 * Rewrites, one at a time, each scope of `text` that breaks rules 1 to 4.
 * Returns the new text and what is left for a person.
 */
export function fixSource(name: string, text: string): { text: string; problems: string[] } {
  const problems: string[] = [];
  const skipped = new Set<string>();
  let current = text;
  for (let round = 0; round < 1000; round += 1) {
    const scope = scan(name, current).find(candidate => candidate.found.length > 0 && !skipped.has(candidate.name));
    if (scope === undefined) return { text: current, problems };
    skipped.add(scope.name);
    const rewritten = rewrite(current, scope);
    if (!rewritten.ok) {
      problems.push(rewritten.error);
      continue;
    }
    if (syntaxErrors(name, rewritten.text) > syntaxErrors(name, current)) {
      problems.push(`${scope.name}: the canonical order would break the syntax; order it by hand`);
      continue;
    }
    const after = scan(name, rewritten.text).find(candidate => candidate.name === scope.name);
    if (after === undefined || after.found.length > 0) {
      problems.push(`${scope.name}: the canonical order still breaks (${after === undefined ? 'scope lost' : after.found.join('; ')}); order it by hand`);
      continue;
    }
    const broken = newLoadOrderErrors(name, current, rewritten.text);
    if (broken.length > 0) {
      problems.push(`${scope.name}: the canonical order would break load order (${broken.join('; ')}); order it by hand`);
      continue;
    }
    skipped.delete(scope.name);
    current = rewritten.text;
  }
  problems.push(`${name}: no fixed point after 1000 rewrites`);
  return { text: current, problems };
}

/** Rewrites `scope`'s items in `text` into its canonical order; fixed items keep their slots. */
function rewrite(text: string, scope: Scope): Rewrite {
  const lines = text.split('\n');
  const chunks: [number, number][] = [];
  let previousEnd = scope.opensAfter;
  for (const unit of scope.units) {
    if (unit.first <= previousEnd) return { ok: false, error: `${scope.name}: two items share line ${unit.first}` };
    chunks.push([previousEnd + 1, unit.last]);
    previousEnd = unit.last;
  }
  const slots = scope.units.flatMap((unit, at) => unit.moves ? [at] : []);
  const order = scope.order ?? [];
  if (slots.length !== order.length) return { ok: false, error: `${scope.name}: the canonical order lost an item` };
  const placed = scope.units.map((_, at) => at);
  slots.forEach((slot, index) => {
    placed[slot] = item(order, index);
  });
  const sunk = placed.flatMap((unit, slot) => {
    const moved = item(scope.units, unit);
    if (moved.kind !== 'type' || !(ts.isClassDeclaration(moved.node) || ts.isEnumDeclaration(moved.node))) return [];
    const passed = scope.units.find((fixed, at) => fixed.kind === 'fixed' && at > unit && at < slot);
    return passed === undefined ? [] : [`${moved.label} below ${passed.label}`];
  });
  if (sunk.length > 0) {
    return { ok: false, error: `${scope.name}: the canonical order would move ${sunk.join(', ')}, which can break load order; order it by hand` };
  }
  const leadingBlanks = ([first, last]: [number, number]): number => {
    let blanks = 0;
    while (first + blanks <= last && (lines[first + blanks - 1] ?? '').trim() === '') blanks += 1;
    return blanks;
  };
  const out = lines.slice(0, scope.opensAfter);
  placed.forEach((unit, slot) => {
    const [first, last] = item(chunks, unit);
    out.push(...new Array<string>(leadingBlanks(item(chunks, slot))).fill(''), ...lines.slice(first - 1 + leadingBlanks(item(chunks, unit)), last));
  });
  out.push(...lines.slice(previousEnd));
  return { ok: true, text: out.join('\n') };
}

function syntaxErrors(name: string, text: string): number {
  return compile(name, text).program.getSyntacticDiagnostics().length;
}

/** A program over one in-memory file, for its checker. */
function compile(name: string, text: string): { source: ts.SourceFile; program: ts.Program; checker: ts.TypeChecker } {
  const fileName = `/${name}`;
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.ESNext, true);
  const host: ts.CompilerHost = {
    getSourceFile: requested => requested === fileName ? source : undefined,
    getDefaultLibFileName: () => '/lib.d.ts',
    writeFile: () => {},
    getCurrentDirectory: () => '/',
    getCanonicalFileName: file => file,
    useCaseSensitiveFileNames: () => true,
    getNewLine: () => '\n',
    fileExists: requested => requested === fileName,
    readFile: () => undefined,
  };
  const program = ts.createProgram([fileName], OPTIONS, host);
  if (program.getSourceFile(fileName) !== source) throw new Error(`${name}: the checker did not load the file; give its path relative to the root`);
  return { source, program, checker: program.getTypeChecker() };
}

/** The checker's "used before its declaration" errors `after` has and `before` did not. */
function newLoadOrderErrors(name: string, before: string, after: string): string[] {
  const was = loadOrderErrors(name, before);
  return loadOrderErrors(name, after).filter(message => {
    const at = was.indexOf(message);
    if (at === -1) return true;
    was.splice(at, 1);
    return false;
  });
}

function loadOrderErrors(name: string, text: string): string[] {
  const { source, program } = compile(name, text);
  return program.getSemanticDiagnostics(source)
    .filter(diagnostic => LOAD_ORDER.has(diagnostic.code))
    .map(diagnostic => ts.flattenDiagnosticMessageText(diagnostic.messageText, ' '));
}

/** Lowers each ceiling to its file's count, dropping those that reach 0; never adds or raises one. */
export function lower(root: string): Map<string, number> {
  const found = counts(root);
  const lowered = new Map<string, number>();
  for (const [path, ceiling] of readCeilings(join(root, CEILINGS))) {
    const kept = Math.min(ceiling, found.get(path) ?? 0);
    if (kept > 0) lowered.set(path, kept);
  }
  writeCeilings(join(root, CEILINGS), lowered);
  return lowered;
}

/** Misplaced items per TypeScript file git tracks under `root`. */
export function counts(root: string): Map<string, number> {
  return new Map(tracked(root).map(path => [path, count(path, readFileSync(join(root, path), 'utf8'))]));
}

/** TypeScript sources git tracks, without declaration files, fixtures (out of order on purpose), symlinks or deleted files. */
function tracked(root: string): string[] {
  const listed = execFileSync('git', ['ls-files', '-z', '--', '*.ts', '*.mts', '*.cts'], { cwd: root, encoding: 'utf8' });
  return listed.split('\0').filter(path => path !== ''
    && !/\.d\.[cm]?ts$/.test(path)
    && !path.split('/').includes('fixtures')
    && lstatSync(join(root, path), { throwIfNoEntry: false })?.isFile() === true).sort();
}

/** Misplaced items in one source text, each once however many rules it breaks. */
export function count(name: string, text: string): number {
  return scan(name, text).reduce((sum, scope) => sum + scope.misplaced, 0);
}

function readCeilings(path: string): Map<string, number> {
  const parsed: unknown = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {};
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw new Error(`${path}: expected {path: positive count}`);
  const entries: [string, unknown][] = Object.entries(parsed);
  const ceilings = new Map<string, number>();
  for (const [file, ceiling] of entries) {
    if (typeof ceiling !== 'number' || !Number.isInteger(ceiling) || ceiling <= 0) throw new Error(`${path}: expected {path: positive count}`);
    ceilings.set(file, ceiling);
  }
  return ceilings;
}

function writeCeilings(path: string, ceilings: Map<string, number>): void {
  const sorted = Object.fromEntries([...ceilings].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  writeFileSync(path, `${JSON.stringify(sorted, null, 2)}\n`);
}

/** Every file whose count differs from its ceiling, and every ceiling of a file that is gone. */
export function check(root: string): string[] {
  const found = counts(root);
  const ceilings = readCeilings(join(root, CEILINGS));
  const problems: string[] = [];
  for (const path of [...new Set([...found.keys(), ...ceilings.keys()])].sort()) {
    const misplaced = found.get(path);
    const ceiling = ceilings.get(path) ?? 0;
    if (misplaced === undefined) {
      problems.push(`${path}: has a ceiling but is not a tracked TypeScript file; run \`${SELF} --lower\``);
    } else if (misplaced > ceiling) {
      const lines = listing(path, readFileSync(join(root, path), 'utf8')).map(line => `    ${line}`);
      problems.push(`${path}: ${misplaced} misplaced, ceiling ${ceiling}; run \`${SELF} --fix ${path}\`, then place by hand what it reports:\n${lines.join('\n')}`);
    } else if (misplaced < ceiling) {
      problems.push(`${path}: ${misplaced} misplaced, ceiling ${ceiling}; lower the ceiling with \`${SELF} --lower\``);
    }
  }
  return problems;
}

function lineOf(source: ts.SourceFile, position: number): number {
  return source.getLineAndCharacterOfPosition(position).line + 1;
}

if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) main();
