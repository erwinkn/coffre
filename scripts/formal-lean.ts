// Holds coffre's access rules, the AAD encoding and Merkle log
// to their Lean model, case by case
// (docs/formal.md). Each case runs through the TypeScript here and through
// formal/lean's oracle, which runs the model the proofs are about; any answer
// that differs fails the run and prints the case.
//
//   node --conditions=coffre:source scripts/formal-lean.ts <oracle> [--long] [--seed=<n>]
//
// scripts/formal-lean.sh builds the oracle and runs this.
import { spawnSync } from 'node:child_process';

import {
  allows,
  DEFAULT_POLICY,
  givesService,
  heldColumns,
  INSTANCE_ROLES,
  issuedGrant,
  issuesCredential,
  makesProjects,
  managesService,
  mayManageAccess,
  ownsProject,
  PERMISSIONS,
  readsSensitive,
  readsWholeLog,
  ROLES,
  runsInstance,
  useOnly,
  withinCredential,
  type CallerKind,
  type Columns,
  type CredentialScope,
  type Filter,
  type Holdings,
  type Permission,
  type Place,
  type Policy,
  type RoleDefinition,
  type Scope,
  type ScopeGrant,
  type ServiceAccount,
} from '../packages/core/src/access.ts';
import {
  consistencyProof, Edge, edgeOf, EMPTY_ROOT, inclusionProof, leafHash, nodeHash, nodesFrom, tileMap, tileOf, treeHash,
  verifyConsistency, verifyInclusion, type Hash, type Nodes,
} from '../packages/core/src/log/index.ts';
import { encodeAad, type SecretContext } from '../packages/core/src/context.ts';

const [oracle, ...flags] = process.argv.slice(2);
if (oracle === undefined || !flags.every((flag) => flag === '--long' || /^--seed=\d+$/.test(flag))) {
  throw new Error('Usage: scripts/formal-lean.ts <oracle> [--long] [--seed=<unsigned integer>]');
}
const seedFlag = flags.find((flag) => flag.startsWith('--seed='));
const seed = seedFlag === undefined ? 20261024 : Number(seedFlag.slice('--seed='.length));
const scale = flags.includes('--long') ? 10 : 1;

// mulberry32: a seeded generator, so that a run's cases are the same everywhere.
let state = seed >>> 0;
function random(): number {
  state = (state + 0x6d2b79f5) >>> 0;
  let t = state;
  t = Math.imul(t ^ (t >>> 15), t | 1);
  t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const chance = (p: number) => random() < p;
const pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)]!;
const some = <T>(items: readonly T[], max = items.length): T[] => {
  const n = Math.floor(random() * (max + 1));
  return Array.from({ length: n }, () => pick(items));
};
const unique = <T>(items: T[]): T[] => [...new Set(items)];

// A small world, so that places, grants and scopes meet often: two projects, their environments by id
// (`<project>/<slug>`), a fork, a personal config, and ids no row has.
const PROJECTS = ['market', 'ops'] as const;
// Names a plain object holds already: no lookup of the code's may find them.
const INHERITED = ['constructor', '__proto__', 'toString'] as const;
const SLUGS = ['dev', 'prod', 'fork'] as const;
const ENVIRONMENTS = [...PROJECTS.flatMap((project) => SLUGS.map((slug) => `${project}/${slug}`)), 'market/dev@ada', 'ghost', ''];
const ROLE_NAMES = [...Object.keys(ROLES), 'custom', 'ghost', ...INHERITED];
const INSTANCE_ROLE_NAMES = [...Object.keys(INSTANCE_ROLES), 'ghost', ...INHERITED];
const PEOPLE = ['user:ada', 'user:bo', 'token:ci', 'service:deploy'];
/** Key IDs a workload's `reads` lists, and one a plain object holds already. */
const KEYS = ['k1', 'k2', 'k3', 'constructor'];
const KINDS: readonly CallerKind[] = ['person', 'bearer', 'workload'];

const slugOf = (environmentId: string): string | null => (environmentId.includes('/') ? environmentId.split('/')[1]!.replace('@ada', '') : null);
const projectOf = (environmentId: string): string => (environmentId.includes('/') ? environmentId.split('/')[0]! : pick(PROJECTS));

const column = (): Permission[] => unique(some(PERMISSIONS, 5));
function definition(): RoleDefinition {
  const permissions = column();
  // Mostly valid, as `definitionProblem` keeps them; now and then not, which the rules must still decide.
  const guarded = chance(0.8) ? permissions.filter(() => chance(0.6)) : column();
  return { name: 'Edited', description: '', permissions, protected: guarded };
}
function filter(values: readonly string[]): Filter {
  const roll = random();
  if (roll < 0.5) return 'all';
  if (roll < 0.75) return { only: unique(some(values, 2)) };
  return { except: unique(some(values, 2)) };
}
const scope = (): Scope => ({ projects: filter([...PROJECTS, 'ghost']), environments: filter([...SLUGS, 'ghost']) });

function policy(): Policy {
  if (chance(0.15)) return DEFAULT_POLICY;
  const roles: Record<string, RoleDefinition> = { ...ROLES };
  for (const role of Object.keys(ROLES)) if (role !== 'owner' && chance(0.25)) roles[role] = definition();
  if (chance(0.5)) roles.custom = definition();
  const instanceRoles = { ...INSTANCE_ROLES } as Record<string, RoleDefinition>;
  for (const role of ['auditor', 'developer', 'admin']) if (chance(0.2)) instanceRoles[role] = definition();
  const guarded = unique(some(ENVIRONMENTS.filter((id) => id.includes('/')), 3));
  const protect = chance(0.05) ? ['*'] : guarded;
  const protectedIn: Record<string, { environmentId: string; slug: string | null }[]> = {};
  for (const id of guarded) {
    if (chance(0.15)) continue;
    (protectedIn[projectOf(id)] ??= []).push({ environmentId: id, slug: chance(0.1) ? null : slugOf(id) });
  }
  return { roles, instanceRoles: instanceRoles as Policy['instanceRoles'], protected: protect, protectedIn };
}

function place(): Place {
  const projectId = chance(0.9) ? pick(PROJECTS) : pick(['ghost', ...INHERITED]);
  if (chance(0.3)) return { projectId };
  const environmentId = chance(0.8) ? pick(ENVIRONMENTS.filter((id) => id.startsWith(projectId))) ?? pick(ENVIRONMENTS) : pick(ENVIRONMENTS);
  return { projectId, environmentId: environmentId ?? 'ghost', environmentSlug: chance(0.1) ? null : slugOf(environmentId ?? '') };
}
function grant(): { projectId: string | null; environmentId: string | null; role: string } {
  const projectId = chance(0.95) ? pick(PROJECTS) : null;
  return { projectId, environmentId: chance(0.5) ? null : pick(ENVIRONMENTS), role: pick(ROLE_NAMES) };
}
const columns = (): Columns => ({ normal: column(), protected: column() });
function scopeGrant(): ScopeGrant {
  const legacy = chance(0.2);
  return {
    // A scope the vault stores names a project; the type, and so `issuedGrant`, takes none too.
    projectId: chance(0.05) ? null : pick([...PROJECTS, 'ghost']),
    environmentId: chance(0.5) ? null : pick(ENVIRONMENTS),
    role: legacy ? pick([...Object.keys(ROLES), 'custom']) : pick(ROLE_NAMES),
    ...(legacy ? {} : { permissions: columns() }),
    ...(chance(0.5) ? { sensitive: chance(0.5) } : {}),
    ...(chance(0.6) ? {} : { reads: chance(0.3) ? '*' as const : unique(some(KEYS, 2)) }),
  };
}
function holdings(given?: Policy): Holdings {
  const credential = random();
  return {
    role: pick(INSTANCE_ROLE_NAMES) as Holdings['role'],
    scope: scope(),
    grants: some([grant(), grant(), grant(), grant()], 4),
    ...(credential < 0.4 ? {} : credential < 0.5 ? { credentialScope: null } : { credentialScope: some([scopeGrant(), scopeGrant(), scopeGrant()], 3) }),
    // No policy, now and then: the code reads DEFAULT_POLICY.
    ...(given === undefined && chance(0.1) ? {} : { policy: given ?? policy() }),
    ...(chance(0.7) ? {} : { service: chance(0.5) }),
    ...(chance(0.5) ? {} : { kind: pick(KINDS) }),
  };
}
const EVERYWHERE_SCOPE: Scope = { projects: 'all', environments: 'all' };
const setting = (): Scope | null => (chance(0.2) ? null : scope());
function account(): ServiceAccount {
  return { grants: some([{ role: pick(ROLE_NAMES), place: place() }, { role: pick(ROLE_NAMES), place: place() }], 2), admittedBy: chance(0.5) ? pick(PEOPLE) : null };
}

/** One case: its arguments for the oracle, as the code takes them, and the code's answer. */
type Case = { op: string; [argument: string]: unknown };
// Cases run through the oracle a batch at a time, so that ten times as many need no more memory.
const BATCH = 20_000;
let cases: { input: Case; expected: unknown }[] = [];
let total = 0;
const add = (input: Case, expected: unknown) => {
  cases.push({ input, expected });
  if (cases.length >= BATCH) compare();
};
// Both sides as JSON, keys sorted: the oracle writes objects in its own order.
const canonical = (value: unknown): unknown =>
  Array.isArray(value) ? value.map(canonical)
    : value !== null && typeof value === 'object' ? Object.fromEntries(Object.entries(value).filter(([, v]) => v !== undefined).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => [k, canonical(v)]))
      : value;
// How often each yes-or-no function says yes: a generator that only ever met one answer would hold the model to
// nothing. Undefined for functions that answer otherwise.
const yes = (value: unknown): boolean | undefined => {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'object' && value !== null && 'ok' in value) return value.ok === true;
  return undefined;
};
const counts = new Map<string, { cases: number; differ: number; yes: number | undefined }>();
const differing: string[] = [];

function compare(): void {
  if (cases.length === 0) return;
  const run = spawnSync(oracle!, { input: cases.map(({ input }) => JSON.stringify(input)).join('\n') + '\n', maxBuffer: 1 << 30, encoding: 'utf8' });
  if (run.status !== 0) throw new Error(`the oracle failed (${run.status}): ${run.stderr}`);
  const answers = run.stdout.trimEnd().split('\n');
  if (answers.length !== cases.length) throw new Error(`the oracle answered ${answers.length} of ${cases.length} cases`);
  cases.forEach(({ input, expected }, i) => {
    const count = counts.get(input.op) ?? { cases: 0, differ: 0, yes: yes(expected) === undefined ? undefined : 0 };
    counts.set(input.op, count);
    count.cases += 1;
    if (count.yes !== undefined && yes(expected) === true) count.yes += 1;
    const answer = JSON.parse(answers[i]!) as unknown;
    if (JSON.stringify(canonical(answer)) === JSON.stringify(canonical(expected))) return;
    count.differ += 1;
    if (differing.length < 5) differing.push(`${input.op}: TypeScript ${JSON.stringify(expected)}, Lean ${answers[i]}\n  case ${JSON.stringify(input)}`);
  });
  total += cases.length;
  cases = [];
}

const repeat = (n: number, f: () => void) => {
  for (let i = 0; i < n * scale; i += 1) f();
};

// --- access ------------------------------------------------------------------
repeat(20000, () => {
  const holder = holdings();
  const permission = pick(PERMISSIONS);
  const at = place();
  add({ op: 'allows', holder, permission, place: at }, allows(holder, permission, at));
  add({ op: 'withinCredential', holder, permission, place: at }, withinCredential(holder, permission, at));
});
repeat(4000, () => {
  const holder = holdings();
  const at = place();
  add({ op: 'heldColumns', holder, place: at }, heldColumns(holder, at));
  add({ op: 'mayManageAccess', holder, place: at }, mayManageAccess(holder, at));
  const projectId = pick([...PROJECTS, 'ghost', ...INHERITED]);
  // Services on sensitive grants, and Owners, as often as not: what these two are about.
  const service = { ...holder, service: chance(0.7), credentialScope: some([scopeGrant(), { ...scopeGrant(), projectId, sensitive: true }], 2) };
  add({ op: 'readsSensitive', holder: service, projectId }, readsSensitive(service, projectId));
  const owner = chance(0.5) ? { ...holder, role: 'owner' as const } : { ...holder, grants: [...holder.grants, { projectId, environmentId: chance(0.7) ? null : pick(ENVIRONMENTS), role: 'owner' }] };
  add({ op: 'ownsProject', holder: owner, projectId }, ownsProject(owner, projectId));
  add({ op: 'runsInstance', holder }, runsInstance(holder));
  add({ op: 'readsWholeLog', holder }, readsWholeLog(holder));
  add({ op: 'makesProjects', holder }, makesProjects(holder));
});
repeat(4000, () => {
  const given = policy();
  const g = { projectId: chance(0.05) ? null : pick(PROJECTS), environmentId: chance(0.5) ? null : pick(ENVIRONMENTS), role: pick(ROLE_NAMES) };
  const held = chance(0.3) ? undefined : heldColumns(holdings(given), place());
  add({ op: 'issuedGrant', grant: g, policy: given, ...(held === undefined ? {} : { held }) }, issuedGrant(g, given, held));
});
repeat(6000, () => {
  const holder = holdings();
  const at = place();
  const where = setting();
  const role = pick(ROLE_NAMES);
  const kept = chance(0.3) ? definition() : undefined;
  add({ op: 'givesService', holder, setting: where, role, place: at, ...(kept === undefined ? {} : { kept }) }, givesService(holder, where, role, at, kept));
  // An unscoped Developer giving viewer on a whole project of an inherited name: what reaches `protectedWithin` there.
  if (chance(0.1)) {
    const developer: Holdings = { ...holder, role: 'developer', scope: { projects: 'all', environments: 'all' }, credentialScope: null, service: false };
    const odd = { projectId: pick(INHERITED) };
    add({ op: 'givesService', holder: developer, setting: EVERYWHERE_SCOPE, role: 'viewer', place: odd }, givesService(developer, EVERYWHERE_SCOPE, 'viewer', odd));
  }
  const actor = pick(PEOPLE);
  const of = account();
  add({ op: 'managesService', holder, setting: where, actor, account: of }, managesService(holder, where, actor, of));
  const asked = some([{ role: pick(ROLE_NAMES), place: place() }, { role: pick(ROLE_NAMES), place: place(), kept: definition() }], 2);
  add({ op: 'issuesCredential', holder, setting: where, actor, account: of, scope: asked }, issuesCredential(holder, where, actor, of, asked));
});
// Whether a value is use-only: a workload's, unlisted by key where it is held; nobody else's.
/** A workload whose scope covers `key`'s place half the time, listing it, `'*'` or others. */
function workload(key: { projectId: string; environmentId: string }): Holdings {
  const at = (): ScopeGrant => ({ ...scopeGrant(), projectId: key.projectId, environmentId: chance(0.5) ? null : key.environmentId });
  return { ...holdings(), kind: 'workload', credentialScope: chance(0.1) ? null : some([at(), scopeGrant(), at()], 3) };
}
repeat(6000, () => {
  const environmentId = pick(ENVIRONMENTS);
  const key = { projectId: chance(0.9) ? projectOf(environmentId) : pick(PROJECTS), environmentId, secretId: pick(KEYS) };
  const holder = chance(0.7) ? workload(key) : holdings();
  add({ op: 'useOnly', holder, key }, useOnly(holder, key));
});

// --- envelope: the AAD -------------------------------------------------------
const hex = (bytes: number) => randomFrom(bytes).toString('hex');
function randomFrom(bytes: number): Buffer {
  return Buffer.from(Array.from({ length: bytes }, () => Math.floor(random() * 256)));
}
const uuid = () => {
  const h = hex(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};
// A version's number of 1 to 16 digits, the largest the code takes now and then; none, as a wrap of before envelope
// format 2 has. Sensitive, plain or neither, never both (`checkContext`).
const versionNumber = () => (chance(0.05) ? Number.MAX_SAFE_INTEGER : 1 + Math.floor(random() * 10 ** Math.floor(1 + random() * 15)));
repeat(2000, () => {
  const nature = pick([{}, { sensitive: true as const }, { plain: true as const }]);
  const ctx: SecretContext = {
    projectId: uuid(), environmentId: uuid(), secretId: uuid(), ...(chance(0.5) ? { owner: hex(32) } : {}), ...nature,
    ...(chance(0.2) ? {} : { version: versionNumber() }),
  };
  add({ op: 'encodeAad', ctx }, encodeAad(ctx).toString('utf8'));
});

// --- Merkle log -------------------------------------------------------------
// Name each real digest by the leaves it covers. Build this dictionary from
// the leaves alone, so even a misplaced sibling keeps its actual identity.
type Term = number | null | [Term, Term];
type Range = { start: number; count: number };
const leaves = Array.from({ length: 65537 }, (_, i) => leafHash(Buffer.from(String(i))));
const ranges = new Map<string, Range>();
const blocks = new Map<string, { hash: Hash; term: Term }>();
function block(start: number, count: number): { hash: Hash; term: Term } {
  const name = `${start}/${count}`;
  const known = blocks.get(name);
  if (known) return known;
  let hash: Hash;
  let term: Term;
  if (count < 2) {
    hash = count === 0 ? EMPTY_ROOT : leaves[start]!;
    term = count === 0 ? null : start;
  } else {
    const k = 2 ** Math.floor(Math.log2(count - 1));
    const a = block(start, k);
    const b = block(start + k, count - k);
    hash = nodeHash(a.hash, b.hash);
    term = [a.term, b.term];
  }
  ranges.set(hash.toString('hex'), { start, count });
  blocks.set(name, { hash, term });
  return { hash, term };
}
function rangeOf(hash: Hash): Range {
  const range = ranges.get(hash.toString('hex'));
  if (!range) throw new Error(`unrecognised subtree ${hash.toString('hex')}`);
  return range;
}

const tiles = tileMap(Edge.empty().append(leaves));
const read = nodesFrom(tiles);
const cached = new Map<string, Hash>();
const nodes: Nodes = (level, index) => {
  const key = `${level}/${index}`;
  const known = cached.get(key);
  if (known) return known;
  const hash = read(level, index);
  cached.set(key, hash);
  return hash;
};
const boundaries = [1, 2, 3, 7, 8, 9, 127, 128, 129, 255, 256, 257, 511, 512, 513];
const sizes = [...Array.from({ length: 1021 }, (_, n) => n), 65535, 65536, 65537];
const below = (limit: number) => Math.floor(random() * limit);
compare();
for (let run = 0; run < scale; run++) {
  for (const n of sizes) {
    const m = n > 1024 ? 65534 : below(n + 1);
    const edge = Edge.load(m, tiles);
    edge.append(leaves.slice(m, n));
    const root = treeHash(nodes, n);
    if (!edge.root().equals(root)) throw new Error(`edge from ${m} to ${n} disagrees with treeHash`);
    const { hash, term } = block(0, n);
    if (!hash.equals(root)) throw new Error(`treeHash for ${n} disagrees with the leaf expansion`);
    add({ op: 'treeHash', m, n }, [term, edgeOf(n).map(({ level, index, width }) => [level, index, width])]);
  }
  compare();
}
repeat(20_000 - sizes.length, () => {
  const m = below(53);
  const n = chance(0.5) ? pick(boundaries) : below(2 ** (53 - m));
  const { tile, offset, count } = tileOf(m, n);
  add({ op: 'tileOf', m, n }, [tile.level, tile.index, offset, count]);
});

function exercise(op: 'verifyInclusion' | 'verifyConsistency', m: number, n: number, first: Hash, proof: Hash[]) {
  const verify = (at: number, from: Hash, root: Hash, path: Hash[], valid: boolean) => {
    const ok = op === 'verifyInclusion' ? verifyInclusion(from, at, n, path, root) : verifyConsistency(at, n, from, root, path);
    if (ok !== valid) throw new Error(`${op}(${at}, ${n}) expected ${valid} for ${JSON.stringify(path.map(rangeOf))}`);
    add({ op, m: at, n, first: rangeOf(from), root: rangeOf(root), proof: path.map(rangeOf) }, ok);
  };
  const root = treeHash(nodes, n);
  verify(m, first, root, proof, true);
  const wrong = leaves[65536]!;
  switch (below(6)) {
    case 0: return verify(n + 1, first, root, proof, false);
    case 1: return verify(m, wrong, root, proof, false);
    case 2: if (op === 'verifyInclusion' || m > 0) return verify(m, first, wrong, proof, false); break;
    case 3: if (proof.length) return verify(m, first, root, proof.slice(1), false); break;
    case 4: if (proof.length) return verify(m, first, root, proof.with(below(proof.length), wrong), false); break;
  }
  verify(m, first, root, [...proof, wrong], false);
}
repeat(20000, () => {
  const n = chance(0.1) ? pick(boundaries) : 1 + below(64);
  const i = below(n);
  exercise('verifyInclusion', i, n, leaves[i]!, inclusionProof(nodes, i, n));
  const size = chance(0.03) ? 0 : n;
  const m = below(size + 1);
  exercise('verifyConsistency', m, size, treeHash(nodes, m), consistencyProof(nodes, m, size));
});

// --- the last batch, and the counts -----------------------------------------
compare();
for (const [op, { cases: n, differ, yes: hits }] of [...counts].sort(([a], [b]) => (a < b ? -1 : 1))) {
  const share = hits === undefined ? '' : `, ${`${Math.round((100 * hits) / n)}%`.padStart(4)} yes or allowed`;
  console.log(`${op.padEnd(18)} ${String(n).padStart(8)} cases${share}${differ === 0 ? '' : `, ${differ} differ`}`);
}
console.log(`seed ${seed}: ${total} cases`);
if (differing.length > 0) {
  console.error(`\nThe model and the code disagree:\n${differing.join('\n')}`);
  process.exit(1);
}
