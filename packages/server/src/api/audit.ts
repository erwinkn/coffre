import type { JsonObject } from '@coffre/client';
import { readsWholeLog } from '@coffre/core/access';
import { inclusionProof, leafHash, nodesFrom, tileKey, tilesFor, verifyInclusion, type Hash, type Nodes } from '@coffre/core/log';
import { personalOf } from '@coffre/core/schemas';
import type { Called, LogAction, SignedHead } from '@coffre/core/vault';

import { logPlaces, logProofs, logStretch, MOST_OBJECTS, type LogPlaces, type LogRow, type TileAt } from '../db/queries/audit.ts';
import { can, canAnywhere, placeOf, projectsReached } from './caller.ts';
import type { ApiContext } from './context.ts';
import { badRequest, forbidden, notFound } from './errors.ts';
import type { Path } from './paths.ts';
import { memberOf } from './routes/members.ts';

export type AuditEntryView = {
  seq: number;
  author: 'app' | 'vault';
  occurredAt: string;
  actorType: 'user' | 'service' | 'system';
  actorId: string;
  action: string;
  decision: 'allow' | 'deny';
  reason: string | null;
  detail: boolean;
  subject: string | null;
  project: string | null;
  environment: string | null;
  key: string | null;
  version: number | null;
  secrets: { key: string | null; version: number | null }[] | null;
  operationId: string | null;
  relatedSeq: number | null;
  requestId: string | null;
  run: { exchangeSeq: number; claims: Record<string, string | number> } | null;
  token: { id: string; label: string } | null;
  metadata: JsonObject;
  proof: 'proven' | 'unproven' | 'failed';
};

export const DETAIL_ACTIONS = [
  'sign_in',
  'sign_out',
  'token.create',
  'token.revoke',
  'device.start',
  'device.approve',
  'device.deny',
  'mcp.token',
  'oauth.register',
  'account.link',
  'account.unlink',
  'token.exchange',
  'workload.renew',
  'upkeep.expire',
] as const satisfies readonly LogAction[];

export type HiddenCount = { action: string; count: number };

export type AuditHole = { above: number | null; below: number | null; kept: number; aging: number };

export type AuditPage = {
  entries: AuditEntryView[];
  more: boolean;
  next: number | null;
  hidden?: HiddenCount[];
  head: { size: number; signedAt: string } | null;
  holes: AuditHole[] | null;
};

export type AuditQuery = {
  path?: Path;
  actor?: string;
  decision?: 'allow' | 'deny';
  detail?: boolean;
  before?: number;
  limit: number;
};

type Body = { at?: unknown; action?: unknown; actor?: unknown; credential?: unknown; request?: unknown; objects?: unknown; detail?: unknown };

const DETAIL = new Set<string>(DETAIL_ACTIONS);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const READ_PER_SHOWN = 2;
const MOST_READ = 1000;

export async function listAudit(ctx: ApiContext, query: AuditQuery): Promise<AuditPage> {
  const who = await ctx.caller({ head: true });
  const head = who.head ?? null;
  const whole = readsWholeLog(who.holds);
  if (!whole && !canAnywhere(who, 'audit.read')) throw forbidden('you do not hold audit.read on any project');

  const actors = query.actor === undefined ? null : actorsNamed(query.actor);
  let places: LogPlaces | null = null;
  let objects: string[] | null = null;
  let about: string[] | null = null;
  if (query.path !== undefined) {
    const at = await placeAt(ctx, who, whole, query.path);
    places = at.places;
    objects = about = at.objects;
  } else if (!whole) {
    places = await logPlaces(ctx.db, { within: projectsReached(who) });
    objects = readable(who, places);
    if (objects.length === 0) throw forbidden('you do not hold audit.read on any project');
  }
  if (actors !== null && query.path === undefined) objects = actors.map((actor) => `principal:${actor}`);
  const unfiltered = objects === null;
  const anchored = unfiltered && query.before !== undefined;
  const indexed = objects !== null && objects.length > MOST_OBJECTS ? null : objects;
  const reading = Math.min(query.limit * READ_PER_SHOWN, MOST_READ);
  const below = query.before === undefined ? null : anchored ? query.before : query.before - 1;
  const { rows: read, more: beyond, firsts } = await logStretch(ctx.db, { objects: indexed, below, rows: reading + (anchored ? 1 : 0) });
  const anchor = anchored && read[0]?.seq === query.before ? read.shift()! : null;
  if (anchor === null && anchored && read.length > reading) read.pop();

  const shown: { row: LogRow; body: Body }[] = [];
  const hidden = new Map<string, number>();
  let taken = 0;
  for (const row of read) {
    if (shown.length === query.limit) break;
    taken += 1;
    const body = parsed(row.body);
    const mentions = mentionsOf(body);
    if (!whole && !visibleTo(who, mentions, places!)) continue;
    if (about !== null && !about.some((object) => mentions.includes(object))) continue;
    if (actors !== null && !actors.includes(actorOf(body) ?? '')) continue;
    if (query.decision !== undefined && decisionOf(body) !== query.decision) continue;
    const action = actionOf(body);
    if (query.detail !== true && DETAIL.has(action)) hidden.set(action, (hidden.get(action) ?? 0) + 1);
    else shown.push({ row, body });
  }
  const stretch = read.slice(0, taken);
  const more = (taken < read.length || beyond) && stretch.at(-1)?.seq !== 0;
  const next = more && stretch.length > 0 ? stretch.at(-1)!.seq : null;

  const ids = { projects: new Set<string>(), environments: new Set<string>(), secrets: new Set<string>(), credentials: new Set<string>() };
  for (const { body } of shown) {
    for (const object of mentionsOf(body)) {
      const [kind, id] = [object.slice(0, object.indexOf(':')), object.slice(object.indexOf(':') + 1)];
      if (!UUID.test(id)) continue;
      if (kind === 'project') ids.projects.add(id);
      else if (kind === 'environment') ids.environments.add(id);
      else if (kind === 'secret') ids.secrets.add(id);
    }
    if (typeof body.credential === 'string' && UUID.test(body.credential)) ids.credentials.add(body.credential);
  }
  const exchanges = shown.flatMap(({ body }) => {
    const first = typeof body.credential === 'string' ? firsts.get(body.credential) : undefined;
    return first === undefined ? [] : [first];
  });
  const proving = head === null ? [] : [...shown.map(({ row }) => row), ...exchanges].filter((row) => placed(head, row) === 'within');
  const found = await logProofs(ctx.db, tilesOf(head, proving), {
    projects: [...ids.projects],
    environments: [...ids.environments],
    secrets: [...ids.secrets],
    credentials: [...ids.credentials],
  });
  const proofOf = prover(head, found.tiles);
  const entries = shown.map(({ row, body }) => {
    const proof = proofOf(row);
    return { ...viewOf(row, body, found, firsts, (exchange) => standsBy(proofOf(exchange), proof)), proof };
  });
  const holes = head !== null && unfiltered ? holesOf(head, query.before === undefined ? 'head' : anchor, stretch, more) : null;
  const page: AuditPage = { entries, more, next, head: head === null ? null : { size: head.size, signedAt: head.signedAt }, holes };
  if (query.detail === true) return page;
  return { ...page, hidden: [...hidden].map(([action, count]) => ({ action, count })).sort((a, b) => b.count - a.count || (a.action < b.action ? -1 : a.action > b.action ? 1 : 0)) };
}

function actorsNamed(actor: string): string[] {
  if (/^(user|token):/.test(actor)) return [memberOf(actor)];
  const named = [`user:${actor}`, `token:${actor}`].flatMap((member) => {
    try {
      return [memberOf(member)];
    } catch {
      return [];
    }
  });
  if (named.length === 0) throw badRequest('name a member as user:<email>, token:<name>, or either bare');
  return named;
}

async function placeAt(ctx: ApiContext, who: Called, whole: boolean, path: Path): Promise<{ places: LogPlaces; objects: string[] }> {
  const places = await logPlaces(ctx.db, { slug: path.project, ...(path.key === undefined ? {} : { key: path.key }), ...(whole ? {} : { within: projectsReached(who) }) });
  const hidden = (what: string) => (whole ? notFound(`no such ${what}`) : forbidden(`you do not hold audit.read at ${[path.project, path.environment].filter(Boolean).join('/')}`));
  const projectId = [...places.projects].find(([, slug]) => slug === path.project)?.[0];
  if (projectId === undefined) throw hidden('project');
  if (path.environment === undefined) {
    if (!whole && !can(who, 'audit.read', placeOf({ id: projectId }, null))) throw hidden('project');
    return { places, objects: [`project:${projectId}`] };
  }
  const mine = personalOf(path.environment);
  const environment = [...places.environments.values()].find((row) =>
    row.projectId === projectId && (mine === null ? row.slug === path.environment : row.owner === who.principal && row.parent?.slug === mine),
  );
  if (environment === undefined || (!whole && !can(who, 'audit.read', placeOf({ id: projectId }, environment)))) throw hidden('environment');
  if (path.key === undefined) return { places, objects: [`environment:${environment.id}`] };
  const secrets = places.secrets.filter((secret) => secret.environmentId === environment.id);
  if (secrets.length === 0) throw notFound('no such secret');
  return { places, objects: secrets.map((secret) => `secret:${secret.id}`) };
}

function readable(who: Called, places: LogPlaces): string[] {
  const objects: string[] = [];
  for (const [id] of places.projects) if (can(who, 'audit.read', placeOf({ id }, null))) objects.push(`project:${id}`);
  for (const environment of places.environments.values()) {
    if (can(who, 'audit.read', placeOf({ id: environment.projectId }, environment))) objects.push(`environment:${environment.id}`);
  }
  return objects;
}

function visibleTo(who: Called, mentions: readonly string[], places: LogPlaces): boolean {
  const environments = mentions.filter((object) => object.startsWith('environment:')).map((object) => object.slice('environment:'.length));
  const projects = mentions.filter((object) => object.startsWith('project:')).map((object) => object.slice('project:'.length));
  if (environments.length + projects.length === 0) return false;
  const within = new Set<string>();
  for (const id of environments) {
    const environment = places.environments.get(id);
    if (environment === undefined || !can(who, 'audit.read', placeOf({ id: environment.projectId }, environment))) return false;
    within.add(environment.projectId);
  }
  return projects.every((id) => within.has(id) || (places.projects.has(id) && can(who, 'audit.read', placeOf({ id }, null))));
}

function parsed(text: string): Body {
  try {
    const body = JSON.parse(text) as unknown;
    return typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Body) : {};
  } catch {
    return {};
  }
}

const mentionsOf = (body: Body): string[] => (Array.isArray(body.objects) ? body.objects.filter((object): object is string => typeof object === 'string') : []);
const detailOf = (body: Body): JsonObject => (typeof body.detail === 'object' && body.detail !== null && !Array.isArray(body.detail) ? (body.detail as JsonObject) : {});
const actionOf = (body: Body): string => (typeof body.action === 'string' ? body.action : '');
const actorOf = (body: Body): string | null => (typeof body.actor === 'string' ? body.actor : null);
const decisionOf = (body: Body): 'allow' | 'deny' => (typeof detailOf(body).refused === 'string' ? 'deny' : 'allow');
const timeOf = (at: unknown): string => {
  const date = new Date(typeof at === 'number' ? at : Number.NaN);
  return Number.isNaN(date.getTime()) ? '' : date.toISOString();
};
const sizeOf = (head: SignedHead, kept: boolean) => (kept ? head.keptSize : head.agingSize);

function placed(head: SignedHead, row: LogRow): 'within' | 'past' | 'nowhere' {
  if (row.leaf < sizeOf(head, row.kept)) return 'within';
  return row.seq - row.leaf >= sizeOf(head, !row.kept) ? 'past' : 'nowhere';
}

function tilesOf(head: SignedHead | null, rows: readonly LogRow[]): TileAt[] {
  if (head === null) return [];
  const tiles = new Map<string, TileAt>();
  for (const { kept, leaf } of rows) {
    for (const { level, index } of tilesFor((nodes) => inclusionProof(nodes, leaf, sizeOf(head, kept)))) tiles.set(`${kept} ${level}/${index}`, { kept, level, index });
  }
  return [...tiles.values()];
}

function prover(head: SignedHead | null, tiles: { kept: Map<string, Buffer>; aging: Map<string, Buffer> }): (row: LogRow) => AuditEntryView['proof'] {
  if (head === null) return () => 'unproven';
  const remembered = (from: Nodes): Nodes => {
    const known = new Map<string, Hash>();
    return (level, index) => {
      const key = tileKey(level, index);
      let hash = known.get(key);
      if (hash === undefined) known.set(key, (hash = from(level, index)));
      return hash;
    };
  };
  const trees = {
    kept: { nodes: remembered(nodesFrom(tiles.kept)), size: head.keptSize, root: Buffer.from(head.keptRoot, 'hex') },
    aging: { nodes: remembered(nodesFrom(tiles.aging)), size: head.agingSize, root: Buffer.from(head.agingRoot, 'hex') },
  };
  return (row) => {
    const { kept, leaf, body } = row;
    const where = placed(head, row);
    if (where !== 'within') return where === 'past' ? 'unproven' : 'failed';
    const { nodes, size, root } = trees[kept ? 'kept' : 'aging'];
    try {
      return verifyInclusion(leafHash(Buffer.from(body)), leaf, size, inclusionProof(nodes, leaf, size), root) ? 'proven' : 'failed';
    } catch {
      return 'failed';
    }
  };
}

export function holesOf(head: SignedHead, top: 'head' | LogRow | null, stretch: readonly LogRow[], more: boolean): AuditHole[] {
  const within = (row: LogRow) => placed(head, row) === 'within';
  const before = (row: LogRow) => ({ kept: row.kept ? row.leaf : row.seq - row.leaf, aging: row.kept ? row.seq - row.leaf : row.leaf });
  const holes: AuditHole[] = [];
  let at: { above: number | null; kept: number; aging: number } | null =
    top === null ? null : top === 'head' || !within(top) ? { above: null, kept: head.keptSize, aging: head.agingSize } : { above: top.seq, ...before(top) };
  const hole = (above: number | null, below: number | null, kept: number, agingAbove: number, agingBelow: number) => {
    const aging = Math.max(0, agingAbove - Math.max(agingBelow, head.agingFrom));
    if (kept > 0 || aging > 0) holes.push({ above, below, kept: Math.max(0, kept), aging });
  };
  for (const row of stretch) {
    if (!within(row)) continue;
    const counts = before(row);
    const own = { kept: row.kept ? 1 : 0, aging: row.kept ? 0 : 1 };
    if (at !== null) hole(at.above, row.seq, at.kept - counts.kept - own.kept, at.aging, counts.aging + own.aging);
    at = { above: row.seq, ...counts };
  }
  if (!more && at !== null) hole(at.above, null, at.kept, at.aging, 0);
  return holes;
}

function viewOf(row: LogRow, body: Body, names: Awaited<ReturnType<typeof logProofs>>, firsts: ReadonlyMap<string, LogRow>, stands: (exchange: LogRow) => boolean): Omit<AuditEntryView, 'proof'> {
  const detail = detailOf(body);
  const mentions = mentionsOf(body);
  const ids = (kind: string) => mentions.filter((object) => object.startsWith(`${kind}:`)).map((object) => object.slice(kind.length + 1));
  const [first] = (body.action === 'access.grant' || body.action === 'access.revoke') && Array.isArray(detail.changes) ? (detail.changes as unknown[]) : [];
  const { environment: changed, project: changedIn } = (first ?? {}) as { environment?: unknown; project?: unknown };
  const at = (kind: 'environment' | 'project', id: unknown) => (first === undefined ? ids(kind) : typeof id === 'string' ? [id] : []);
  const environment = at('environment', changed).map((id) => names.environments.get(id)).find((found) => found !== undefined);
  const projectId = environment?.projectId ?? at('project', changedIn).find((id) => names.projects.has(id));
  const actor = actorOf(body);
  const subject = ids('principal').find((principal) => principal !== actor) ?? null;
  const released = Array.isArray(detail.keys) && (body.action === 'secret.read' || body.action === 'secret.write' || body.action === 'secret.loosen')
    ? (detail.keys as unknown[]).map((item) => {
        const { key, version } = (item ?? {}) as { key?: unknown; version?: unknown };
        return { key: typeof key === 'string' ? key : null, version: typeof version === 'number' ? version : null };
      })
    : null;
  const secretIds = ids('secret');
  const key = released?.length === 1 ? released[0]!.key : released === null ? ((secretIds.length === 1 ? names.secrets.get(secretIds[0]!) : undefined) ?? (typeof detail.key === 'string' ? detail.key : null)) : null;
  const version = released?.length === 1 ? released[0]!.version : released === null && typeof detail.version === 'number' ? detail.version : null;
  const credential = typeof body.credential === 'string' ? names.credentials.get(body.credential) : undefined;
  const request = typeof body.request === 'string' ? body.request : null;
  return {
    seq: row.seq,
    author: 'vault',
    occurredAt: timeOf(body.at),
    ...actorParts(actor),
    action: actionOf(body),
    decision: decisionOf(body),
    reason: typeof detail.refused === 'string' ? detail.refused : null,
    detail: DETAIL.has(actionOf(body)),
    subject,
    project: projectId === undefined ? null : (names.projects.get(projectId) ?? null),
    environment: environment?.slug ?? null,
    key,
    version,
    secrets: released !== null && released.length !== 1 ? released : null,
    operationId: request,
    relatedSeq: null,
    requestId: request,
    run: body.action === 'token.exchange' ? { exchangeSeq: row.seq, claims: runClaims(detail.run) } : runOf(body, firsts, stands),
    token: credential?.kind === 'personal' ? { id: body.credential as string, label: credential.label ?? '' } : null,
    metadata: detail,
  };
}

function actorParts(actor: string | null): Pick<AuditEntryView, 'actorType' | 'actorId'> {
  if (actor === null) return { actorType: 'system', actorId: 'vault' };
  if (actor.startsWith('user:')) return { actorType: 'user', actorId: actor.slice('user:'.length) };
  if (actor.startsWith('token:')) return { actorType: 'service', actorId: actor.slice('token:'.length) };
  return { actorType: 'system', actorId: actor };
}

function runOf(body: Body, firsts: ReadonlyMap<string, LogRow>, stands: (exchange: LogRow) => boolean): AuditEntryView['run'] {
  const first = typeof body.credential === 'string' ? firsts.get(body.credential) : undefined;
  if (first === undefined || !stands(first)) return null;
  const exchange = parsed(first.body);
  if (actionOf(exchange) !== 'token.exchange' || actorOf(exchange) !== actorOf(body) || exchange.credential !== body.credential) return null;
  return { exchangeSeq: first.seq, claims: runClaims(detailOf(exchange).run) };
}

function standsBy(exchange: AuditEntryView['proof'], entry: AuditEntryView['proof']): boolean {
  return exchange === 'proven' || (exchange === 'unproven' && entry !== 'proven');
}

function runClaims(run: unknown): Record<string, string | number> {
  if (typeof run !== 'object' || run === null) return {};
  return Object.fromEntries(Object.entries(run).filter((pair): pair is [string, string | number] => typeof pair[1] === 'string' || typeof pair[1] === 'number'));
}
