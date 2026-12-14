import { newEnrollmentId } from '@coffre/core/brands';

import { allows, covers, heldColumns, isCredentialScope, ownsProject, PROJECT_ONLY_PERMISSIONS, scopeDefinition, type CredentialScope, type Place, type ScopeGrant } from '@coffre/core/access';
import { enrollmentContended, MAX_REPLICAS, POLICY_DEFAULTS, type BindingPolicy } from '@coffre/core/identity';
import { parseJson, ROW_ID, SERVICE_MEMBER } from '@coffre/core/schemas';
import type { Answers, Asked, EnrollmentChanges } from '@coffre/core/vault';
import { bindings, enrollmentCodes, type environments } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { live, type Asking } from '../caller.ts';
import { amended, part, put, rootTimes, WRITE_MS, type Operation, type Parts, type Refusal, type Seen, type Unsealed } from '../change.ts';
import { endOf, heldUntil } from '../credential-time.ts';
import type { Row, Wire } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { authenticatedOp, type CallerParts } from './op.ts';
import { asking } from './asking.ts';
import type { Operations } from './index.ts';
import { HASH, presented, text, traced } from './input.ts';
import { managesSealed, onSession, projectsOf, runs, serviceParts } from './services.ts';

function mintedScope(binding: Row<typeof bindings>, policy: BindingPolicy, caller: Asking, places: readonly Row<typeof environments>[]): CredentialScope {
  const scope: unknown = parseJson(binding.scope ?? '[]');
  if (!isCredentialScope(scope)) return [];
  const result: ScopeGrant[] = [];
  const projects = new Map<string, ScopeGrant>();
  const atPlace = (place: Place, grants: CredentialScope) => {
    const { projectId } = place;
    const environmentId = place.environmentId ?? null;
    const [first] = grants;
    if (!first) return;
    const held = environmentId === null ? heldColumns(caller.holds, place) : null;
    const may = (p: Parameters<typeof allows>[1]) => held !== null
      ? held.normal.includes(p) && held.protected.includes(p)
      : !PROJECT_ONLY_PERMISSIONS.includes(p) && allows(caller.holds, p, place);
    const normal = [...new Set(grants.flatMap(g => scopeDefinition(g).permissions))].filter(may);
    if (!normal.length) return;
    const guarded = [...new Set(grants.flatMap(g => scopeDefinition(g).protected))].filter(p => normal.includes(p));
    const sensitive = !caller.holds.service && ownsProject(caller.holds, projectId) && grants.some(g => g.sensitive === true);
    let reads = environmentId === null ? undefined : policy.reads?.[environmentId]?.keys;
    if (reads !== undefined && caller.workload !== null) {
      const lists = (caller.holds.credentialScope ?? []).filter(g => covers(g, place)).map(g => g.reads);
      if (!lists.includes('*')) {
        const keys = [...new Set(lists.flatMap(list => Array.isArray(list) ? list as string[] : []))];
        reads = reads === '*' ? keys : reads.filter(k => keys.includes(k));
      }
    }
    if (environmentId !== null && reads === undefined) {
      const project = projects.get(projectId);
      const columns = project?.permissions;
      if (columns && (!sensitive || project?.sensitive) && normal.every(p => columns.normal.includes(p))
        && guarded.every(p => columns.protected.includes(p))) return;
    }
    const grant = { projectId, environmentId, role: first.role, permissions: { normal, protected: guarded }, sensitive, ...(reads === undefined ? {} : { reads }) };
    if (environmentId === null) projects.set(projectId, grant);
    result.push(grant);
  };
  for (const grant of scope) {
    if (grant.projectId !== null && grant.environmentId === null) atPlace({ projectId: grant.projectId }, [grant]);
  }
  for (const e of places) {
    if (!live(e) || e.owner !== null) continue;
    const place = { projectId: e.projectId, environmentId: e.id, environmentSlug: e.slug };
    atPlace(place, scope.filter(g => covers(g, place)));
  }
  return result;
}

const MAX_ACTIVE_CODES = 32;

type Manage = Asked<'enrollment.mint' | 'enrollment.promote'>;
function management(input: Manage, vault: Deciding) {
  const shown = presented(input);
  const { member, binding } = input;
  if (!text(member) || !SERVICE_MEMBER.test(member) || !text(binding) || !ROW_ID.test(binding)) throw new TypeError('enrollment needs a service and a binding id');
  const read = {
    ...serviceParts(member),
    target: part(bindings, sql`${bindings.id} = ${binding}::uuid`),
    codes: part(enrollmentCodes, input.op === 'enrollment.promote' ? sql`${enrollmentCodes.bindingId} = ${binding} AND (superseded_at IS NULL OR id = ${input.enrollment})` : sql`false`),
  };
  type Read = CallerParts & typeof read;
  const authorized = (caller: Asking, seen: Seen<Read>, at: number, unsealed: Unsealed<Read>): { target: Row<typeof bindings>; policy: BindingPolicy; until: number } | Refusal => {
    if (Object.values(unsealed).some(n => n > 0)) return { refused: 'tampered' };
    if (caller.credential.ancestors !== null || caller.credential.enrollmentId !== null) return { refused: 'no_access' };
    const [target] = seen.target;
    const [account] = seen.account;
    if (!account || account.status !== 'active' || !target || target.generation !== account.generation || target.principal !== member || target.profile !== 'enrollment' || target.revokedAt !== null || target.policy === null) return { refused: 'unknown_binding' };
    const policy = parseJson(target.policy) as BindingPolicy;
    const mayManage = caller.holds.service ? caller.principal === policy.mintedBy : onSession(caller) && managesSealed(caller, seen, member, at);
    if (!mayManage) return { refused: 'no_access' };
    const needsManagementGrants = !caller.holds.service && !runs(caller);
    const grants = needsManagementGrants ? seen.grant.concat(seen.held) : input.op === 'enrollment.mint' ? seen.grant : [];
    const credentialEnd = endOf(caller.credential);
    const deadline = (after: number) => grants.reduce((end, grant) => {
      const expiry = grant.expiresAt?.getTime();
      return expiry !== undefined && expiry > after ? Math.min(end, expiry) : end;
    }, credentialEnd);
    let until = deadline(at);
    if (until <= at + WRITE_MS && credentialEnd > at + WRITE_MS) {
      const later = at + WRITE_MS;
      const standing = asking(seen, shown, vault, later);
      if (!('refused' in standing)) {
        const stillManages = !needsManagementGrants || (managesSealed(standing, seen, member, at) && managesSealed(standing, seen, member, later));
        const sameScope = input.op !== 'enrollment.mint'
          || JSON.stringify(mintedScope(target, policy, caller, seen.beside)) === JSON.stringify(mintedScope(target, policy, standing, seen.beside));
        if (stillManages && sameScope) until = deadline(later);
      }
    }
    if (until <= at + WRITE_MS) return { refused: 'expired' };
    return { target, policy, until: until - WRITE_MS };
  };
  const objects = [`principal:${member}`, `binding:${binding}`];
  const spec = { read, projects: projectsOf(member), action: input.op };
  return { spec, shown, authorized, objects };
}

function mint(input: Asked<'enrollment.mint'>, vault: Deciding): Operation<Parts, Answers['enrollment.mint']> {
  const { codeHash, codeHint, expiresAt } = input;
  if (!text(codeHash) || !HASH.test(codeHash) || !text(codeHint) || !/^coffre_enr_…[A-Za-z0-9_-]{4}$/.test(codeHint) || (expiresAt !== undefined && (!text(expiresAt) || !Number.isFinite(Date.parse(expiresAt))))) throw new TypeError('mint needs the code digest, its four-character hint and an optional expiry');
  const { spec, authorized, shown, objects } = management(input, vault);
  const id = newEnrollmentId();
  const beside = { outstanding: sql`SELECT jsonb_build_object('count', count(*)) AS row FROM enrollment_codes WHERE binding_id = ${input.binding} AND superseded_at IS NULL` };
  return authenticatedOp(shown, vault, {
    ...spec, beside,
    decide({ caller, seen, at, unsealed, audit, beside: counts }) {
      const auth = authorized(caller, seen, at, unsealed);
      if ('refused' in auth) return auth;
      const countRow = counts?.outstanding?.[0];
      if (Number(countRow?.count ?? 0) >= MAX_ACTIVE_CODES) return { refused: 'too_many_codes' };
      const { target, policy, until } = auth;
      const limit = at + (policy.sessionDays ?? POLICY_DEFAULTS.sessionDays) * 86_400_000;
      const end = expiresAt === undefined ? limit : Date.parse(expiresAt);
      const mintBy = end - 2 * WRITE_MS;
      if (mintBy <= at || end > limit) return { refused: 'invalid' };
      const scope = mintedScope(target, policy, caller, seen.beside);
      const row = { id, bindingId: target.id, codeHash: Buffer.from(codeHash, 'hex'), codeHint, scope: JSON.stringify(scope), createdAt: new Date(at), createdBy: caller.principal, createdWith: caller.credential.id, expiresAt: new Date(end), supersededAt: null };
      return { writes: [put(enrollmentCodes, row)], until: Math.min(until, mintBy),
        entry: audit([...objects, `enrollment_code:${id}`], { member: input.member, binding: target.id, enrollment: id, codeHint, scope, expiresAt: row.expiresAt.toISOString() }),
        answer: { id, binding: target.id, codeHint, scope, createdAt: row.createdAt.toISOString(), expiresAt: row.expiresAt.toISOString() } };
    },
  });
}

function promote(input: Asked<'enrollment.promote'>, vault: Deciding): Operation<Parts, Answers['enrollment.promote']> {
  if (!text(input.enrollment) || !ROW_ID.test(input.enrollment)) throw new TypeError('promote needs an enrollment id');
  const { spec, authorized, shown, objects } = management(input, vault);
  const beside = { drain: sql`SELECT jsonb_build_object('end', max(c.expires_at)) AS row FROM credentials c
    WHERE c.kind = 'workload' AND c.ancestors IS NULL AND c.enrollment_id IN
      (SELECT id FROM enrollment_codes WHERE binding_id = ${input.binding} AND id <> ${input.enrollment} AND superseded_at IS NULL)` };
  return authenticatedOp(shown, vault, {
    ...spec, beside,
    decide({ caller, seen, at, unsealed, audit }) {
      const auth = authorized(caller, seen, at, unsealed);
      if ('refused' in auth) return auth;
      const code = seen.codes.find(row => row.id === input.enrollment);
      if (!code) return { refused: 'unknown_code' };
      if (code.supersededAt !== null) return { refused: 'superseded' };
      if (code.expiresAt.getTime() <= at + WRITE_MS) return { refused: 'expired' };
      const others = seen.codes.filter(row => row.id !== code.id);
      const superseded = others.map(row => row.id).sort();
      const now = new Date(at);
      const detail = { promoted: code.id, superseded, promotedAt: now.toISOString() };
      return { writes: others.map(row => amended(enrollmentCodes, row, { supersededAt: now })), until: Math.min(auth.until, heldUntil(code)),
        entry: audit([...objects, ...seen.codes.map(row => `enrollment_code:${row.id}`)], { member: input.member, binding: input.binding, ...detail }), answer: detail };
    },
  });
}

function fenceIdOf(snapshot?: Readonly<Record<string, readonly Wire[]>>): string | null {
  const value = snapshot?.fence?.[0]?.id;
  return typeof value === 'string' ? value : null;
}

function tripwire(input: Asked<'enrollment.tripwire'>): Operation<Parts, Answers['enrollment.tripwire']> {
  const { enrollment } = input;
  if (!text(enrollment) || !ROW_ID.test(enrollment)) throw new TypeError('the contention check needs an enrollment id');
  const from = traced(input);
  const bindingId = sql`(SELECT binding_id FROM enrollment_codes WHERE id = ${enrollment})`;
  const marker = sql`('binding-transition:' || ${bindingId}::text)`;
  const cutoff = sql`statement_timestamp() - interval '1 hour'`;
  const roots = sql`credentials.id IN (SELECT c.id FROM credentials c
    WHERE c.enrollment_id = ${enrollment} AND c.kind = 'workload' AND c.ancestors IS NULL AND c.expires_at > ${cutoff}
    ORDER BY least(c.expires_at, c.revoked_at) DESC, c.id
    LIMIT ${(2 + 4) * MAX_REPLICAS + 1})`;
  const read = {
    code: part(enrollmentCodes, sql`${enrollmentCodes.id} = ${enrollment}`),
    binding: part(bindings, sql`${bindings.id} = ${bindingId}`),
    roots: rootTimes(roots),
  };
  const beside = { fence: sql`SELECT jsonb_build_object('id', body::jsonb->>'id', 'at', body::jsonb->'detail'->'transitionAt') AS row FROM (
    (SELECT body, 1 AS pending FROM log_pending WHERE kept AND (body::jsonb->'objects') ? ${marker} ORDER BY id DESC LIMIT 1)
    UNION ALL (SELECT body, 0 AS pending FROM log_index i JOIN log l USING (seq) WHERE i.object = ${marker} ORDER BY seq DESC LIMIT 1)
  ) latest ORDER BY pending DESC LIMIT 1` };
  return { read, beside, decide(seen: Seen<typeof read>, at, unsealed: Unsealed<typeof read>, _checked, beside?: Readonly<Record<string, readonly Wire[]>>, firstBeside?: Readonly<Record<string, readonly Wire[]>>) {
    if (Object.values(unsealed).some(n => n > 0)) return { refused: 'tampered' };
    const [code] = seen.code;
    const [binding] = seen.binding;
    if (!code || !binding || binding.id !== code.bindingId || binding.profile !== 'enrollment' || !binding.policy || binding.revokedAt !== null) return { refused: 'unknown_code' };
    const parsedPolicy: unknown = parseJson(binding.policy);
    if (typeof parsedPolicy !== 'object' || parsedPolicy === null || !('replicas' in parsedPolicy) || typeof parsedPolicy.replicas !== 'number') return { refused: 'tampered' };
    const replicas = parsedPolicy.replicas;
    const overlapMinutes = 'overlapMinutes' in parsedPolicy && typeof parsedPolicy.overlapMinutes === 'number' ? parsedPolicy.overlapMinutes : POLICY_DEFAULTS.overlapMinutes;
    const onContention = 'onContention' in parsedPolicy && typeof parsedPolicy.onContention === 'string' ? parsedPolicy.onContention : undefined;
    const fence = beside?.fence?.[0];
    const id = fenceIdOf(beside);
    const initialId = firstBeside === undefined ? id : fenceIdOf(firstBeside);
    const contended = initialId === id && binding.frozenAt === null && enrollmentContended(seen.roots, replicas, overlapMinutes, Number(fence?.at ?? -Infinity), at);
    const freeze = contended && onContention !== 'alert';
    const target = `binding:${binding.id}`;
    return { writes: freeze ? [amended(bindings, binding, { frozenAt: new Date(at) })] : [], skipWrite: !freeze,
      entry: { kept: true, action: 'workload.freeze', actor: null, credential: null, ...from, objects: [target, `binding-transition:${binding.id}`, `enrollment_code:${code.id}`, `principal:${binding.principal}`],
        detail: { target, enrollment: code.id, reason: 'enrollment contention', since: id } },
      answer: { contended, frozen: freeze || binding.frozenAt !== null } };
  } };
}

export const enrollmentOperations: Operations<EnrollmentChanges> = { 'enrollment.mint': mint, 'enrollment.promote': promote, 'enrollment.tripwire': tripwire };
