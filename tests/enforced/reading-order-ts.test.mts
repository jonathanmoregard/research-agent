// node --test tests/enforced/reading-order-ts.test.mts
//
// tests/enforced/reading-order-ts.mts: the reading order of smarthome's
// `item-order.mjs`, the TypeScript twin of klaffat's `item_order_lint.rs`:
// types first, each with its own code; a callee below a caller; a single-use
// helper inside its caller's block; public entry points first; tables after
// their types. The rule cases are smarthome's; the ratchet cases are this
// repository's.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';

import { count, fixSource, ownership, scan, type Scope } from './reading-order-ts.mts';

const SCRIPT = join(import.meta.dirname, 'reading-order-ts.mts');
const CEILINGS = 'tests/enforced/reading-order-ts.ceilings.json';
const OUT_OF_ORDER = 'function helper() {}\nexport function run() { helper(); }\n';
const IN_ORDER = 'export function run() { helper(); }\nfunction helper() {}\n';
const TWO_OUT_OF_ORDER = 'function one() {}\nfunction two() {}\nexport function run() { one(); two(); }\n';
const BEFORE = 'function helper() {}\n\n/** Entry. */\nexport function run() { helper(); }\n\nclass S {\n  private h() {}\n  m() { this.h(); }\n}\n';

test('rule 1 puts a type and its code before free functions', () => {
  // Break: types are not judged against free functions, or a type's owned
  // function is read as free.
  assert.deepEqual(found('export function f() {}\ninterface S {}\nexport function sName(s: S): string { return ""; }\n'), [
    'rule 1: interface S comes after function f',
    'rule 1: function sName belongs with type S but comes after function f',
  ]);
  assert.deepEqual(found('interface S {}\ninterface T {}\nfunction sName(s: S): string { return ""; }\n'), [
    'rule 1: function sName is separated from the rest of type S',
  ]);
  assert.deepEqual(found('function sName(s: S): string { return ""; }\ninterface S {}\n'), [
    'rule 1: function sName comes before the definition of S',
  ]);
});

test('rule 1 keeps a type\'s helpers with the type', () => {
  // Break: a free function only the type's code calls is not a helper.
  assert.deepEqual(found('class S { m() { return help(); } }\nexport function f() {}\nfunction help() { return 1; }\n'), [
    'rule 1: function help belongs with type S but comes after function f',
  ]);
  assert.deepEqual(found('class S { m() { return help(); } }\nfunction help() { return 1; }\nexport function f() {}\n'), []);
  // An owned function's helper sits in the group too, below the owned functions.
  assert.deepEqual(found([
    'interface S { n: number }',
    'export function parseS(v: unknown): S { return { n: count(v) }; }',
    'export function sText(s: S): string { return String(s.n); }',
    'function count(v: unknown): number { return Number(v); }',
    'export function free(): void {}',
    '',
  ].join('\n')), []);
});

test('an owned function sits with its type even when free functions below call it', () => {
  // Break: a free caller counts for an owned function, as `Type::m` from
  // module scope would in Rust, so rule 2 pulls the parser below `run`.
  assert.deepEqual(found([
    'interface S { n: number }',
    'export function parseS(v: unknown): S { return { n: Number(v) }; }',
    'export function run(): number { return parseS(1).n; }',
    '',
  ].join('\n')), []);
});

test('a function is owned by the one file-local type its signature names', () => {
  // Break: ownership reads the body, counts imported types, or treats two
  // local types as owning.
  assert.deepEqual(ownership('f.ts', [
    'import type { Json } from "./json.ts";',
    'interface A { a: number }',
    'interface B { b: number }',
    'export function parseA(v: Json): A { return { a: 1 }; }',
    'function aText(a: A): string { const b: B = { b: 1 }; return String(a.a + b.b); }',
    'export function both(a: A): B { return { b: a.a }; }',
    'export function neither(v: Json): string { return String(v); }',
    '',
  ].join('\n')), { parseA: 'A', aText: 'A', both: undefined, neither: undefined });
});

test('rule 2 puts a callee below a caller', () => {
  // Break: rule 2 ignores order, or counts recursion as a constraint.
  assert.deepEqual(found('function helper() {}\nexport function mainOne() { helper(); }\n'), [
    'rule 2: function helper comes before every caller (function mainOne)',
  ]);
  // A diamond: one caller above is enough.
  assert.deepEqual(found('export function a() { c(); }\nfunction c() {}\nexport function b() { c(); }\n'), []);
  // Mutual recursion is not an ordering constraint.
  assert.deepEqual(found('export function a() { b(); }\nfunction b() { a(); }\n'), []);
});

test('a call cycle reached from outside has no entry point of its own', () => {
  // Break: a cycle member whose only callers are in the cycle reads as a
  // private root, so rule 4 contradicts the depth-first walk that reaches it.
  assert.deepEqual(found('export function a() { b(); }\nfunction b() { c(); }\nfunction c() { b(); }\nexport function d() {}\n'), []);
  // Break: cycle callers are dropped entirely, so a cycle member may sit
  // above every caller once the cycle has an outside caller.
  assert.deepEqual(found('function c() { b(); }\nexport function a() { b(); }\nfunction b() { c(); }\n'), [
    'rule 2: function c comes before every caller (function b)',
  ]);
});

test('a function only a fixed item calls is placed after the other roots, below its caller', () => {
  // Break: such a root is walked in position order and lands in a slot above
  // the const that calls it, so the fixer gives up on the scope.
  assert.equal(fixed([
    'function helper() { return 1; }',
    'export function api() { return 2; }',
    'export const run = () => helper();',
    'function tail() {}',
    '',
  ].join('\n')), [
    'export function api() { return 2; }',
    'function tail() {}',
    'export const run = () => helper();',
    'function helper() { return 1; }',
    '',
  ].join('\n'));
});

test('rule 3 lays a tree out depth first', () => {
  // Break: a single-use helper may drift away from its caller.
  assert.deepEqual(found('export function a() { x(); }\nexport function b() {}\nfunction x() {}\n'), [
    'rule 3: function x is called only by function a, but function b sits between them',
  ]);
  assert.deepEqual(found('export function a() { x(); }\nfunction x() { y(); }\nfunction y() {}\nexport function b() {}\n'), []);
});

test('rule 4 puts public entry points first', () => {
  // Break: rule 4 is skipped, or `export { .. }` lists and default exports are not public.
  assert.deepEqual(found('function unused() {}\nexport function api() {}\n'), [
    'rule 4: public function api comes after function unused, which nothing here calls',
  ]);
  assert.deepEqual(found('function unused() {}\nfunction api() {}\nexport { api };\n'), [
    'rule 4: public function api comes after function unused, which nothing here calls',
  ]);
  assert.deepEqual(found('function unused() {}\nexport default function api() {}\n'), [
    'rule 4: public function api comes after function unused, which nothing here calls',
  ]);
  assert.deepEqual(found('export function api() {}\nfunction unused() {}\n'), []);
});

test('rule 5 puts a type before a fixed item that names it', () => {
  // Break: tables are not judged, or a same-named type of another module counts.
  assert.deepEqual(found('const C: S = { n: 1 };\ninterface S { n: number }\n'), [
    'rule 5: const C names type S before its definition',
  ]);
  assert.deepEqual(found('interface S { n: number }\nconst C: S = { n: 1 };\n'), []);
  assert.deepEqual(found('import type * as other from "./other.ts";\nconst C: other.S = { n: 1 };\ninterface S { n: number }\n'), []);
});

test('a type derived from a value is pinned below that value', () => {
  // Break: a derived type is moved above its const, or read as an ordinary
  // movable type and its const as a rule 5 breach.
  assert.deepEqual(found([
    'const BLOCKS = ["day", "night"] as const;',
    'type Block = (typeof BLOCKS)[number];',
    'const DEFAULT: Block = "night";',
    'export function blockText(block: Block): string { return block; }',
    '',
  ].join('\n')), []);
  assert.deepEqual(found('type Block = (typeof BLOCKS)[number];\nconst BLOCKS = ["day"] as const;\n'), [
    'rule 5: type Block reads const BLOCKS before its definition',
  ]);
});

test('the fix leaves a fixed item for a person to place', () => {
  // Break: rule 5 breaches are counted as fixable, so the fixer would try to move a const.
  const [scope]: Scope[] = scan('f.ts', 'const C: S = { n: 1 };\ninterface S { n: number }\n');
  assert.deepEqual(scope?.found, []);
  assert.deepEqual(scope?.manual, ['rule 5: const C names type S before its definition']);
});

test('the rules hold inside a class body', () => {
  // Break: class bodies are not scopes, or `this.m()`, `C.m()` and `this.m` are not calls.
  assert.deepEqual(found('class S {\n  private helper() {}\n  run() { this.helper(); }\n}\n'), [
    'rule 2: method helper comes before every caller (method run)',
  ]);
  assert.deepEqual(found('class S {\n  private static helper() {}\n  run() { S.helper(); }\n}\n'), [
    'rule 2: method helper comes before every caller (method run)',
  ]);
  assert.deepEqual(found('class S {\n  private helper(n: number) { return n; }\n  run(xs: number[]) { return xs.map(this.helper); }\n}\n'), [
    'rule 2: method helper comes before every caller (method run)',
  ]);
  // The constructor is a public entry point.
  assert.deepEqual(found('class S {\n  private unused() {}\n  constructor() {}\n}\n'), [
    'rule 4: public constructor comes after method unused, which nothing here calls',
  ]);
});

test('a variable named like a function is not a call', () => {
  // Break: calls are matched by name, not by the checker's symbol.
  assert.deepEqual(found('export function request() {}\nexport function a(request: number): number { const x = request; return x; }\n'), []);
});

test('a field initialised by a function, and a function passed as a callback, are calls', () => {
  // Break: only `f(..)` counts, so a shorthand field or `xs.map(f)` escapes rule 2.
  assert.deepEqual(found('function port(): number { return 1; }\nexport function a() { return { port: port() }; }\n'), [
    'rule 2: function port comes before every caller (function a)',
  ]);
  assert.deepEqual(found('function port(): number { return 1; }\nexport function a() { return { port }; }\n'), [
    'rule 2: function port comes before every caller (function a)',
  ]);
  assert.deepEqual(found('function double(n: number) { return 2 * n; }\nexport function a(xs: number[]) { return xs.map(double); }\n'), [
    'rule 2: function double comes before every caller (function a)',
  ]);
});

test('a fixed arrow function is a caller', () => {
  // Break: a const arrow's body is not read, so what it calls may sit above it.
  assert.deepEqual(found('function helper() { return 1; }\nexport const run = () => helper();\n'), [
    'rule 2: function helper comes before every caller (const run)',
  ]);
  assert.deepEqual(found('export const run = () => helper();\nfunction helper() { return 1; }\n'), []);
});

test('an item counts once, however many rules it breaks', () => {
  // Break: the count is the number of messages, so one misplaced function
  // costs its file two units of ceiling.
  const source = 'interface S {}\nexport function f() {}\ninterface T {}\nexport function sName(s: S): string { return ""; }\n';
  assert.deepEqual(found(source), [
    'rule 1: interface T comes after function f',
    'rule 1: function sName belongs with type S but comes after function f',
    'rule 1: function sName is separated from the rest of type S',
  ]);
  assert.equal(count('f.ts', source), 2);
});

test('the fix moves items with their comments', () => {
  // Break: a moved item loses its comment, or the const moves.
  const source = 'import { b } from "./b.ts";\n\n// Helper.\nfunction helper() {}\n\nconst C = 1;\n\n/** Entry. */\nexport function run() {\n  helper();\n}\n';
  assert.equal(fixed(source),
    'import { b } from "./b.ts";\n\n/** Entry. */\nexport function run() {\n  helper();\n}\n\nconst C = 1;\n\n// Helper.\nfunction helper() {}\n');
});

test('a file\'s top comment stays at the top', () => {
  // Break: the file comment travels with the first item.
  assert.equal(fixed('/** The file. */\n\nfunction helper() {}\nexport function run() { helper(); }\n'),
    '/** The file. */\n\nexport function run() { helper(); }\nfunction helper() {}\n');
});

test('the fix lays out types, their code, then free functions depth first', () => {
  // Break: the canonical order differs from the Rust fixer's.
  const source = [
    'export function run(): void { bind(); log(); }',
    'function log(): void {}',
    'function bind(): void {}',
    'export interface Session { id: string }',
    'export function sessionText(s: Session): string { return quote(s.id); }',
    'function quote(text: string): string { return text; }',
    'export function parseSession(v: unknown): Session { return { id: String(v) }; }',
    '',
  ].join('\n');
  assert.equal(fixed(source), [
    'export interface Session { id: string }',
    'export function sessionText(s: Session): string { return quote(s.id); }',
    'export function parseSession(v: unknown): Session { return { id: String(v) }; }',
    'function quote(text: string): string { return text; }',
    'export function run(): void { bind(); log(); }',
    'function bind(): void {}',
    'function log(): void {}',
    '',
  ].join('\n'));
});

test('overloads and a get/set pair move as one unit', () => {
  // Break: one overload or accessor half moves without the other.
  assert.equal(fixed([
    'function helper(n: number): number;',
    'function helper(n: string): string;',
    'function helper(n: number | string) { return n; }',
    'export function run() { helper(1); }',
    '',
  ].join('\n')), [
    'export function run() { helper(1); }',
    'function helper(n: number): number;',
    'function helper(n: string): string;',
    'function helper(n: number | string) { return n; }',
    '',
  ].join('\n'));
  assert.equal(fixed([
    'class S {',
    '  private n = 0;',
    '  private get value() { return this.n; }',
    '  private set value(v: number) { this.n = v; }',
    '  run() { this.value = this.value + 1; }',
    '}',
    '',
  ].join('\n')), [
    'class S {',
    '  private n = 0;',
    '  run() { this.value = this.value + 1; }',
    '  private get value() { return this.n; }',
    '  private set value(v: number) { this.n = v; }',
    '}',
    '',
  ].join('\n'));
});

test('a scope that already passes is left alone', () => {
  // Break: the fixer rewrites every scope into canonical order, so a
  // hand-placed diamond is lost.
  const source = 'export function a() { c(); }\nfunction c() {}\nexport function b() { c(); }\n';
  assert.equal(fixed(source), source);
});

test('two items on one line are reported, never rewritten', () => {
  // Break: the fixer splices a line it cannot split.
  const source = 'function helper() {} export function run() { helper(); }\n';
  const result = fixSource('f.ts', source);
  assert.equal(result.text, source);
  assert.deepEqual(result.problems, ['f.ts: two items share line 1']);
});

test('the fix never moves a class below a statement that uses it at load time', () => {
  // Break: the fixer trusts the canonical order and leaves `new A()` above `class A`.
  const source = 'interface B { n: number }\nclass A {}\nconst a = new A();\nfunction bText(b: B): string { return String(b.n); }\n';
  const result = fixSource('f.ts', source);
  assert.equal(result.text, source);
  assert.equal(result.problems.length, 1);
  assert.match(result.problems[0] ?? '', /f\.ts: .*load order/);
});

test('the fix never moves a class below a statement that uses it through a function', () => {
  // Break: only the checker's direct "used before its declaration" errors
  // guard load order, so `const a = make()` ends up above `class A` and the
  // module throws at import.
  const source = 'interface B { n: number }\nclass A {}\nconst a = make();\nfunction bText(b: B): string { return String(b.n); }\nfunction make() { return new A(); }\n';
  const result = fixSource('f.ts', source);
  assert.equal(result.text, source);
  assert.deepEqual(result.problems, [
    'f.ts: the canonical order would move class A below const a, which can break load order; order it by hand',
  ]);
});

test('the fix never keeps a rewrite that breaks the syntax', () => {
  // Break: a class whose closing brace shares the last method's line loses a
  // method to the file scope, and the fixer reports the scope fixed.
  const source = 'class S {\n  private h() {}\n  m() { this.h(); } }\n';
  const result = fixSource('f.ts', source);
  assert.equal(result.text, source);
  assert.deepEqual(result.problems, ['f.ts::class S: the canonical order would break the syntax; order it by hand']);
});

test('the ratchet fails on a rise, names the site, and reads only tracked TypeScript sources', () => {
  // Break: the ratchet exits 0 on a new breach, or counts fixtures, declaration
  // files or files git does not track.
  const root = repo({
    'src/a.ts': OUT_OF_ORDER,
    'src/fixtures/b.ts': OUT_OF_ORDER,
    'src/c.d.mts': OUT_OF_ORDER,
  });
  try {
    writeFileSync(join(root, 'src/untracked.mts'), OUT_OF_ORDER);
    const { status, output } = cli(root);
    assert.equal(status, 1);
    assert.match(output, /src\/a\.ts: 1 misplaced, ceiling 0; run `node tests\/enforced\/reading-order-ts\.mts --fix src\/a\.ts`/);
    assert.match(output, /src\/a\.ts: rule 2: function helper comes before every caller \(function run\)/);
    assert.doesNotMatch(output, /fixtures|c\.d\.mts|untracked/);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test('a fall fails until --lower, which lowers and drops ceilings but never adds or raises one', () => {
  // Break: a count below its ceiling passes, so the slack lets a later breach
  // in unseen; or --lower writes the counts as they are, adding new files.
  const root = repo({
    'src/a.ts': OUT_OF_ORDER,
    'src/b.ts': IN_ORDER,
    'src/c.ts': OUT_OF_ORDER,
    'src/two.ts': TWO_OUT_OF_ORDER,
    'src/new.ts': OUT_OF_ORDER,
    [CEILINGS]: JSON.stringify({ 'src/a.ts': 1, 'src/b.ts': 2, 'src/c.ts': 3, 'src/gone.ts': 3, 'src/two.ts': 1 }),
  });
  try {
    const before = cli(root);
    assert.equal(before.status, 1);
    assert.match(before.output, /src\/b\.ts: 0 misplaced, ceiling 2; lower the ceiling/);
    assert.match(before.output, /src\/gone\.ts: has a ceiling but is not a tracked TypeScript file/);
    assert.equal(cli(root, '--lower').status, 0);
    assert.equal(readFileSync(join(root, CEILINGS), 'utf8'), '{\n  "src/a.ts": 1,\n  "src/c.ts": 1,\n  "src/two.ts": 1\n}\n');
    const after = cli(root);
    assert.equal(after.status, 1);
    assert.match(after.output, /src\/new\.ts: 1 misplaced, ceiling 0/);
    assert.match(after.output, /src\/two\.ts: 2 misplaced, ceiling 1/);
    assert.doesNotMatch(after.output, /src\/(a|b|c|gone)\.ts/);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test('the fixer is idempotent and its output passes the ratchet', () => {
  // Break: a second run still finds something to move, or the rewrite breaks a rule.
  const root = repo({ 'src/a.ts': BEFORE });
  try {
    assert.equal(cli(root, '--fix', 'src/a.ts').status, 0);
    const once = readFileSync(join(root, 'src/a.ts'), 'utf8');
    assert.notEqual(once, BEFORE);
    assert.equal(cli(root, '--fix', 'src/a.ts').status, 0);
    assert.equal(readFileSync(join(root, 'src/a.ts'), 'utf8'), once);
    assert.equal(cli(root).status, 0);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test('the fixer takes a path in any spelling of the same file', () => {
  // Break: `./src/a.ts` never matches the in-memory program's file, every
  // item reads as fixed, and the fixer reports OK without rewriting.
  const root = repo({ 'src/a.ts': OUT_OF_ORDER });
  try {
    const { status, output } = cli(root, '--fix', './src/a.ts');
    assert.equal(status, 0);
    assert.match(output, /rewrote src\/a\.ts/);
    assert.equal(readFileSync(join(root, 'src/a.ts'), 'utf8'), IN_ORDER);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test('the ratchet runs when started through a symlink', () => {
  // Break: the main guard compares the symlink's path with the real one,
  // so nothing runs and the ratchet exits 0 with no output.
  const root = repo({ 'src/a.ts': OUT_OF_ORDER });
  try {
    symlinkSync(SCRIPT, join(root, 'lint.mts'));
    const result = spawnSync(process.execPath, [join(root, 'lint.mts'), '--root', root], { encoding: 'utf8' });
    assert.equal(result.status, 1);
    assert.match(`${result.stdout}${result.stderr}`, /src\/a\.ts: 1 misplaced, ceiling 0/);
  } finally {
    rmSync(root, { recursive: true });
  }
});

function found(source: string, name = 'f.ts'): string[] {
  return scan(name, source).flatMap(scope => [...scope.found, ...scope.manual]);
}

function fixed(source: string, name = 'f.ts'): string {
  const result = fixSource(name, source);
  assert.deepEqual(result.problems, []);
  return result.text;
}

/** A git checkout of a small tree, every file staged. */
function repo(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'reading-order-ts-'));
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, file)), { recursive: true });
    writeFileSync(join(root, file), text);
  }
  execFileSync('git', ['init', '-q'], { cwd: root });
  execFileSync('git', ['add', '-A'], { cwd: root });
  return root;
}

function cli(root: string, ...args: string[]): { status: number | null; output: string } {
  const result = spawnSync(process.execPath, [SCRIPT, '--root', root, ...args], { encoding: 'utf8' });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}
