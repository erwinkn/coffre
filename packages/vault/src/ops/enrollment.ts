import { newEnrollmentId } from '@coffre/core/brands';
import { allows, covers, heldColumns, isCredentialScope, ownsProject, PROJECT_ONLY_PERMISSIONS, scopeDefinition, type CredentialScope, type Place, type ScopeGrant } from '@coffre/core/access';
import { enrollmentContended, MAX_REPLICAS, POLICY_DEFAULTS, type BindingPolicy } from '@coffre/core/identity';
import { parseJson, SERVICE_MEMBER } from '@coffre/core/schemas';
import type { Answers, Asked, EnrollmentChanges } from '@coffre/core/vault';
import { bindings, enrollmentCodes, type environments } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { live, type Asking } from '../caller.ts';
import { amended, part, put, rootTimes, WRITE_MS, type Operation, type Parts, type Refusal, type Seen, type Unsealed } from '../change.ts';
import { endOf, heldUntil } from '../credential-time.ts';
import type { Row, Wire } from '../rows.ts';
import type { Deciding } from '../vault.ts';
import { asking } from './asking.ts';
import type { Operations } from './index.ts';
import { isHash, isUuid, parseBindingPolicy, text, traced, unsealedAny, type ShownInput } from './input.ts';
import { defineOp, type CallerParts } from './op.ts';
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
    const normal = [...new Set(grants.flatMap((g) => scopeDefinition(g).permissions))].filter(may);
    if (!normal.length) return;
    const guarded = [...new Set(grants.flatMap((g) => scopeDefinition(g).protected))].filter((p) => normal.includes(p));
    const sensitive = !caller.holds.service && ownsProject(caller.holds, projectId) && grants.some((g) => g.sensitive === true);
    let reads = environmentId === null ? undefined : policy.reads?.[environmentId]?.keys;
    if (reads !== undefined && caller.workload !== null) {
      const lists = (caller.holds.credentialScope ?? []).filter((g) => covers(g, place)).map((g) => g.reads);
      if (!lists.includes('*')) {
        const keys = [...new Set(lists.flatMap((list) => (list !== undefined && list !== '*' ? list : [])))];
        reads = reads === '*' ? keys : reads.filter((k) => keys.includes(k));
      }
    }
    if (environmentId !== null && reads === undefined) {
      const project = projects.get(projectId);
      const columns = project?.permissions;
      if (columns && (!sensitive || project?.sensitive) && normal.every((p) => columns.normal.includes(p))
        && guarded.every((p) => columns.protected.includes(p))) return;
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
    atPlace(place, scope.filter((g) => covers(g, place)));
  }
  return result;
}

const MAX_ACTIVE_CODES = 32;

function enrollmentRead(member: string, binding: string, enrollment?: string) {
  return {
    ...serviceParts(member),
    target: part(bindings, sql`${bindings.id} = ${binding}::uuid`),
    codes: part(enrollmentCodes, enrollment !== undefined ? sql`${enrollmentCodes.bindingId} = ${binding} AND (superseded_at IS NULL OR id = ${enrollment})` : sql`false`),
  };
}

type EnrollmentParts = CallerParts & ReturnType<typeof enrollmentRead>;

function authorizeEnrollment(
  op: 'enrollment.mint' | 'enrollment.promote',
  member: string,
  shown: ShownInput,
  vault: Deciding,
  caller: Asking,
  seen: Seen<EnrollmentParts>,
  at: number,
  unsealed: Unsealed<EnrollmentParts>,
): { target: Row<typeof bindings>; policy: BindingPolicy; until: number } | Refusal {
  if (unsealedAny(unsealed)) return { refused: 'tampered' };
  if (caller.credential.ancestors !== null || caller.credential.enrollmentId !== null) return { refused: 'no_access' };
  const [target] = seen.target;
  const [account] = seen.account;
  if (!account || account.status !== 'active' || !target || target.generation !== account.generation || target.principal !== member || target.profile !== 'enrollment' || target.revokedAt !== null) return { refused: 'unknown_binding' };
  const policy = parseBindingPolicy(target.policy);
  if (policy === null) return { refused: 'unknown_binding' };
  const mayManage = caller.holds.service ? caller.principal === policy.mintedBy : onSession(caller) && managesSealed(caller, seen, member, at);
  if (!mayManage) return { refused: 'no_access' };
  const needsManagementGrants = !caller.holds.service && !runs(caller);
  const grants = needsManagementGrants ? seen.grant.concat(seen.held) : op === 'enrollment.mint' ? seen.grant : [];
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
      const sameScope = op !== 'enrollment.mint'
        || JSON.stringify(mintedScope(target, policy, caller, seen.beside)) === JSON.stringify(mintedScope(target, policy, standing, seen.beside));
      if (stillManages && sameScope) until = deadline(later);
    }
  }
  if (until <= at + WRITE_MS) return { refused: 'expired' };
  return { target, policy, until: until - WRITE_MS };
}

const mint = defineOp({
  action: 'enrollment.mint',
  parse(input: Asked<'enrollment.mint'>) {
    const { member, binding, codeHash, codeHint, expiresAt } = input;
    if (!isHash(codeHash) || !text(codeHint) || !/^coffre_enr_…[A-Za-z0-9_-]{4}$/.test(codeHint) || (expiresAt !== undefined && (!text(expiresAt) || !Number.isFinite(Date.parse(expiresAt))))) {
      throw new TypeError('mint needs the code digest, its four-character hint and an optional expiry');
    }
    if (!text(member) || !SERVICE_MEMBER.test(member) || !isUuid(binding)) throw new TypeError('enrollment needs a service and a binding id');
    return { member, binding, codeHash, codeHint, expiresAt, id: newEnrollmentId() };
  },
  projects: ({ member }) => projectsOf(member),
  read: ({ member, binding }) => enrollmentRead(member, binding),
  beside: ({ binding }) => ({
    outstanding: sql`SELECT jsonb_build_object('count', count(*)) AS row FROM enrollment_codes WHERE binding_id = ${binding} AND superseded_at IS NULL`,
  }),
  decide({ parsed: { member, binding, codeHash, codeHint, expiresAt, id }, caller, seen, at, unsealed, audit, beside: counts, shown, vault }) {
    const auth = authorizeEnrollment('enrollment.mint', member, shown, vault, caller, seen, at, unsealed);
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
    return {
      writes: [put(enrollmentCodes, row)],
      until: Math.min(until, mintBy),
      entry: audit([`principal:${member}`, `binding:${binding}`, `enrollment_code:${id}`], { member, binding: target.id, enrollment: id, codeHint, scope, expiresAt: row.expiresAt.toISOString() }),
      answer: { id, binding: target.id, codeHint, scope, createdAt: row.createdAt.toISOString(), expiresAt: row.expiresAt.toISOString() },
    };
  },
});

const promote = defineOp({
  action: 'enrollment.promote',
  parse(input: Asked<'enrollment.promote'>) {
    const { member, binding, enrollment } = input;
    if (!isUuid(enrollment)) throw new TypeError('promote needs an enrollment id');
    if (!text(member) || !SERVICE_MEMBER.test(member) || !isUuid(binding)) throw new TypeError('enrollment needs a service and a binding id');
    return { member, binding, enrollment };
  },
  projects: ({ member }) => projectsOf(member),
  read: ({ member, binding, enrollment }) => enrollmentRead(member, binding, enrollment),
  beside: ({ binding, enrollment }) => ({
    drain: sql`SELECT jsonb_build_object('end', max(c.expires_at)) AS row FROM credentials c
      WHERE c.kind = 'workload' AND c.ancestors IS NULL AND c.enrollment_id IN
        (SELECT id FROM enrollment_codes WHERE binding_id = ${binding} AND id <> ${enrollment} AND superseded_at IS NULL)`,
  }),
  decide({ parsed: { member, binding, enrollment }, caller, seen, at, unsealed, audit, shown, vault }) {
    const auth = authorizeEnrollment('enrollment.promote', member, shown, vault, caller, seen, at, unsealed);
    if ('refused' in auth) return auth;
    const code = seen.codes.find((row) => row.id === enrollment);
    if (!code) return { refused: 'unknown_code' };
    if (code.supersededAt !== null) return { refused: 'superseded' };
    if (code.expiresAt.getTime() <= at + WRITE_MS) return { refused: 'expired' };
    const others = seen.codes.filter((row) => row.id !== code.id);
    const superseded = others.map((row) => row.id).sort();
    const now = new Date(at);
    const detail = { promoted: code.id, superseded, promotedAt: now.toISOString() };
    return {
      writes: others.map((row) => amended(enrollmentCodes, row, { supersededAt: now })),
      until: Math.min(auth.until, heldUntil(code)),
      entry: audit([`principal:${member}`, `binding:${binding}`, ...seen.codes.map((row) => `enrollment_code:${row.id}`)], { member, binding, ...detail }),
      answer: detail,
    };
  },
});

function fenceIdOf(snapshot?: Readonly<Record<string, readonly Wire[]>>): string | null {
  const value = snapshot?.fence?.[0]?.id;
  return typeof value === 'string' ? value : null;
}

function tripwire(input: Asked<'enrollment.tripwire'>): Operation<Parts, Answers['enrollment.tripwire']> {
  const { enrollment } = input;
  if (!isUuid(enrollment)) throw new TypeError('the contention check needs an enrollment id');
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
    if (unsealedAny(unsealed)) return { refused: 'tampered' };
    const [code] = seen.code;
    const [binding] = seen.binding;
    if (!code || !binding || binding.id !== code.bindingId || binding.profile !== 'enrollment' || !binding.policy || binding.revokedAt !== null) return { refused: 'unknown_code' };
    const parsedPolicy = parseBindingPolicy(binding.policy);
    if (parsedPolicy === null || parsedPolicy.replicas === undefined) return { refused: 'tampered' };
    const overlapMinutes = parsedPolicy.overlapMinutes ?? POLICY_DEFAULTS.overlapMinutes;
    const fence = beside?.fence?.[0];
    const id = fenceIdOf(beside);
    const initialId = firstBeside === undefined ? id : fenceIdOf(firstBeside);
    const contended = initialId === id && binding.frozenAt === null && enrollmentContended(seen.roots, parsedPolicy.replicas, overlapMinutes, Number(fence?.at ?? -Infinity), at);
    const freeze = contended && parsedPolicy.onContention !== 'alert';
    const target = `binding:${binding.id}`;
    return {
      writes: freeze ? [amended(bindings, binding, { frozenAt: new Date(at) })] : [],
      skipWrite: !freeze,
      entry: {
        kept: true, action: 'workload.freeze', actor: null, credential: null, ...from,
        objects: [target, `binding-transition:${binding.id}`, `enrollment_code:${code.id}`, `principal:${binding.principal}`],
        detail: { target, enrollment: code.id, reason: 'enrollment contention', since: id },
      },
      answer: { contended, frozen: freeze || binding.frozenAt !== null },
    };
  } };
}

export const enrollmentOperations: Operations<EnrollmentChanges> = { 'enrollment.mint': mint, 'enrollment.promote': promote, 'enrollment.tripwire': tripwire };
