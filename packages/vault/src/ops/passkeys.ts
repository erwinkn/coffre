import { createHash, randomUUID } from 'node:crypto';
import { challengeFreshAt, isPasskeyAlgorithm, MAX_PASSKEYS, shouldExtendFreshness, type NewPasskey, type Touch } from '@coffre/core/passkeys';
import type { PasskeyChanges } from '@coffre/core/vault';
import { credentials, passkeys, principals, spentIdTokens } from '@coffre/db/schema';
import { eq, sql } from 'drizzle-orm';

import { callerParts, refusedTo } from '../caller.ts';
import { amended, part, put, type Seen, type Write } from '../change.ts';
import { verifyPasskeyAssertion, verifyPasskeyRegistration } from '../passkeys.ts';
import type { Row } from '../rows.ts';
import { asking, NOWHERE, ownsAllAsking, said } from './asking.ts';
import type { Operations } from './index.ts';
import { HASH, presented, text } from './input.ts';

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const failed = { refused: 'touch_failed' };
type KeyRow = Row<typeof passkeys>;
export function keyPart(input: NewPasskey | Touch | undefined) {
  const id = input?.credential;
  return part(passkeys, typeof id === 'string' && id.length <= 1364 ? eq(passkeys.credentialId, Buffer.from(id, 'base64url')) : sql`false`);
}

// An enrollment retry encounters its newly inserted credential before it reaches
// the write's atomic spend. Distinguish that retry from a new challenge for a taken id.
export function priorRegistration(add: NewPasskey | undefined) {
  if (typeof add?.challenge !== 'string' || add.challenge.length !== 98) return undefined;
  const digest = createHash('sha256').update(Buffer.from(add.challenge, 'base64url')).digest('hex');
  return { spent: sql`SELECT '{}'::jsonb AS row FROM ${spentIdTokens} WHERE hash = decode(${digest}, 'hex')` };
}

function expectedOrigin(origin: string, purpose: string) {
  const url = URL.parse(origin);
  return url && url.origin === origin && ['https:', 'http:'].includes(url.protocol) ? { origin, rpId: url.hostname, purpose } : null;
}

export async function checkRegistration(origin: string, purpose: string, add: NewPasskey) {
  const expected = expectedOrigin(origin, purpose);
  if (!expected) return null;
  const proof = await verifyPasskeyRegistration(add, expected);
  return proof.ok ? { ...proof, name: add.name } : null;
}

export async function checkAssertion(origin: string, purpose: string, touch: Touch, row?: KeyRow) {
  const expected = expectedOrigin(origin, purpose);
  if (!expected || !row || row.removedAt !== null || !isPasskeyAlgorithm(row.algorithm) || row.credentialId.toString('base64url') !== touch?.credential) return null;
  const proof = await verifyPasskeyAssertion(touch, { ...expected, publicKey: row.publicKey, algorithm: row.algorithm });
  return proof.ok ? proof : null;
}
export type Checked = Awaited<ReturnType<typeof checkRegistration | typeof checkAssertion>>;
export function added(id: string, principal: string, generation: number, createdBy: string, at: Date, proof: Extract<NonNullable<Checked>, { name: string }>) {
  const { name, publicKey, credentialId, algorithm } = proof;
  return put(passkeys, { id, principal, generation, createdBy, createdAt: at, lastTouchedAt: at, removedAt: null, removedBy: null, name, publicKey, credentialId, algorithm });
}

export const passkeyOperations: Operations<PasskeyChanges> = {
  'passkey.confirm'(input, vault) {
    const shown = presented(input);
    const read = { ...callerParts(shown.token, NOWHERE), key: keyPart(input.touch) };
    return {
      read, denied: refusedTo(input.op, shown, vault),
      async check(seen: Seen<typeof read>) {
        const session = seen.credential[0];
        const row = seen.key[0];
        if (session?.kind !== 'browser' || !row || row.principal !== session.principal || row.generation !== session.generation) return null;
        return checkAssertion(input.origin, 'confirm:' + session.id, input.touch, row);
      },
      decide(seen: Seen<typeof read>, at, _unsealed, checked) {
        const caller = asking(seen, shown, vault, at);
        if ('refused' in caller) return caller;
        if (caller.credential.kind !== 'browser') return { refused: 'no_access' };
        const proof = checked as Checked;
        if (!proof || !challengeFreshAt(proof.drawnAt, at)) return failed;
        const now = new Date(at);
        const row = seen.key[0]!;
        return {
          writes: [amended(credentials, caller.credential, { confirmedAt: now }), amended(passkeys, row, { lastTouchedAt: now })],
          once: proof.challengeDigest, entry: { ...said(input.op, caller, shown, [`passkey:${row.id}`], {}), kept: false }, answer: { confirmedAt: now.toISOString() },
        };
      },
    };
  },
  'passkey.add'(input, vault) {
    const shown = presented(input);
    const read = { ...callerParts(shown.token, NOWHERE), key: keyPart(input.passkey) };
    const id = randomUUID();
    return {
      read, beside: priorRegistration(input.passkey), denied: refusedTo(input.op, shown, vault),
      async check(seen: Seen<typeof read>) {
        const session = seen.credential[0];
        if (vault.passkeys === 'off' || session?.kind !== 'browser') return null;
        return checkRegistration(input.origin, 'add:' + session.id, input.passkey);
      },
      decide(seen: Seen<typeof read>, at, unsealed, checked, beside) {
        const caller = asking(seen, shown, vault, at);
        if ('refused' in caller) return caller;
        if (caller.credential.kind !== 'browser' || vault.passkeys === 'off') return { refused: 'no_access' };
        const proof = checked as Checked;
        if (!proof || !('name' in proof) || !challengeFreshAt(proof.drawnAt, at)) return failed;
        if (beside?.spent?.length) return { refused: 'replayed' };
        const member = seen.principal[0]!;
        if ((member.passkeys ?? 0) >= MAX_PASSKEYS) return { refused: 'too_many_passkeys' };
        if (seen.key.length || unsealed.key) return { refused: 'exists' };
        const now = new Date(at);
        const writes = [added(id, member.id, member.generation, member.id, now, proof), amended(principals, member, { passkeys: (member.passkeys ?? 0) + 1 })];
        if (member.passkeys === null) writes.push(amended(credentials, caller.credential, { confirmedAt: now }));
        const answer = { id, name: proof.name, createdAt: now.toISOString() };
        return { writes, once: proof.challengeDigest, entry: said(input.op, caller, shown, [`passkey:${id}`], answer), answer };
      },
    };
  },
  'passkey.extend'(input, vault) {
    const shown = presented(input);
    const read = callerParts(shown.token, NOWHERE);
    return { read, denied: refusedTo(input.op, shown, vault), decide(seen: Seen<typeof read>, at) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (caller.credential.kind !== 'browser') return { refused: 'no_access' };
      const extended = shouldExtendFreshness(caller.credential.confirmedAt, at);
      const confirmedAt = extended ? new Date(at) : caller.credential.confirmedAt;
      const answer = { extended, confirmedAt: confirmedAt?.toISOString() ?? null };
      return { writes: extended ? [amended(credentials, caller.credential, { confirmedAt })] : [], skipWrite: !extended, entry: { ...said(input.op, caller, shown, [], {}), kept: false }, answer };
    } };
  },
  'passkey.rename'(input, vault) {
    const shown = presented(input);
    if (!text(input.passkey) || !UUID.test(input.passkey) || !text(input.name)) throw new TypeError('invalid passkey rename');
    const name = input.name.trim();
    if (!name || [...name].length > 64 || /[\p{Cc}\p{Cs}]/u.test(name)) throw new TypeError('invalid passkey name');
    const read = { ...callerParts(shown.token, NOWHERE), key: part(passkeys, eq(passkeys.id, input.passkey)) };
    return { read, denied: refusedTo(input.op, shown, vault), decide(seen: Seen<typeof read>, at) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      const row = seen.key[0];
      if (!['browser', 'cli'].includes(caller.credential.kind) || !row || row.principal !== caller.principal || row.generation !== caller.credential.generation || row.removedAt !== null) return { refused: 'no_access' };
      const answer = { id: row.id, name };
      return { writes: [amended(passkeys, row, { name })], entry: said(input.op, caller, shown, [], answer), answer };
    } };
  },
  'passkey.remove'(input, vault) {
    const shown = presented(input);
    const { member, passkey, session } = input;
    if (!text(member) || !member.startsWith('user:') || !(passkey === null || (text(passkey) && UUID.test(passkey)))) throw new TypeError('invalid passkey removal');
    const reset = passkey === null;
    const action = reset ? 'passkey.reset' : input.op;
    if (session && (reset || !text(session.token) || !HASH.test(session.token) || session.token === input.token || !Number.isInteger(session.minutes) || session.minutes < 1 || !(session.label === null || text(session.label)))) throw new TypeError('invalid replacement session');
    const read = { ...callerParts(shown.token, NOWHERE), target: part(principals, eq(principals.id, member)),
      keys: part(passkeys, sql`${passkeys.principal} = ${member} AND ${passkeys.generation} = (SELECT generation FROM principals WHERE id = ${member}) AND ${passkeys.removedAt} IS NULL`) };
    const id = randomUUID();
    return { read, denied: refusedTo(action, shown, vault), decide(seen: Seen<typeof read>, at) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (caller.credential.kind !== 'browser' || (reset ? member === caller.principal || !ownsAllAsking(caller) : member !== caller.principal)) return { refused: 'no_access' };
      const target = seen.target[0];
      if (!target?.passkeys) return { refused: 'no_passkeys' };
      if (seen.keys.length !== target.passkeys) return { refused: 'tampered' };
      const removed = seen.keys.filter(row => reset || row.id === passkey);
      if (!removed.length) return { refused: 'no_passkeys' };
      const remaining = target.passkeys - removed.length;
      if (!reset && !remaining && vault.passkeys === 'required') return { refused: 'last_passkey' };
      const now = new Date(at);
      const writes: Write[] = removed.map(row => amended(passkeys, row, { removedAt: now, removedBy: caller.principal }));
      writes.push(amended(principals, target, { passkeys: remaining || null, passkeysResetAt: now }));
      if (session) {
        writes.push(amended(credentials, caller.credential, { revokedAt: now, revokedBy: member }));
        const { mac: _, ...old } = caller.credential;
        const confirmedAt = !remaining ? null : vault.passkeys === 'off' ? old.confirmedAt : now;
        writes.push(put(credentials, { ...old, id, label: session.label, tokenHash: Buffer.from(session.token, 'hex'), createdAt: now, confirmedAt, lastUsedAt: null, lastUsedIp: null }));
      }
      return { writes, entry: said(action, caller, shown, [`principal:${member}`], { member, passkey }), answer: { remaining } };
    } };
  },
};
