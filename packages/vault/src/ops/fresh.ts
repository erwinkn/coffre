import { isFresh, shouldExtendFreshness, type PasskeyPolicy } from '@coffre/core/passkeys';
import type { Change } from '@coffre/core/vault';
import { credentials, principals } from '@coffre/db/schema';
import { amended, type Operation, type Parts } from '../change.ts';
import type { Row } from '../rows.ts';

const FRESH = {
  'access.grant': 'grant',
  'account.link': true,
  'account.unlink': false,
  'credential.end': false,
  'device.decide': false,
  'device.redeem': false,
  'device.start': false,
  'enrollment.mint': true,
  'enrollment.promote': false,
  'enrollment.tripwire': false,
  'environment.archive': false,
  'environment.create': false,
  'environment.delete': false,
  'environment.protect': false,
  'environment.restore': false,
  'environment.unprotect': false,
  'environment.update': false,
  'folder.refile': false,
  'mcp.ask': false,
  'mcp.connect': false,
  'mcp.decide': false,
  'mcp.revoke': false,
  'mcp.token': false,
  'member.put': true,
  'member.remove': 'owner',
  'missing.dismiss': false,
  'oauth.register': false,
  'passkey.add': 'enrolled',
  'passkey.confirm': false,
  'passkey.extend': false,
  'passkey.remove': true,
  'passkey.rename': false,
  'policy.change': true,
  'project.archive': false,
  'project.create': false,
  'project.delete': false,
  'project.move': false,
  'project.restore': false,
  'project.update': false,
  'proxy.save': false,
  'reference.break': false,
  'secret.prune': false,
  'secret.refile': false,
  'secret.rename': false,
  'secret.write': false,
  'settings.change': true,
  'signin': false,
  'token.bind': true,
  'token.create': 'service',
  'token.exchange': false,
  'token.unbind': false,
  'upstream.freeze': false,
  'upstream.thaw': false,
  'workload.freeze': false,
  'workload.renew': false,
  'workload.signin': false,
  'workload.unfreeze': false,
} as const satisfies Record<Change['op'], boolean | 'owner' | 'grant' | 'service' | 'enrolled'>;

function isCredentialRow(value: unknown): value is Row<typeof credentials> {
  return typeof value === 'object' && value !== null && 'kind' in value && 'tokenHash' in value && 'confirmedAt' in value;
}

function isPrincipalRow(value: unknown): value is Row<typeof principals> {
  return typeof value === 'object' && value !== null && 'id' in value && 'role' in value && 'passkeys' in value;
}

export function withFreshness<A>(input: Change, operation: Operation<Parts, A, unknown>, policy: PasskeyPolicy): Operation<Parts, A, unknown> {
  if (FRESH[input.op] === false && operation.read.credential?.table !== credentials) return operation;
  return { ...operation, decide(seen, at, unsealed, checked, beside, firstBeside) {
    const plan = operation.decide(seen, at, unsealed, checked, beside, firstBeside);
    if ('refused' in plan) return plan;
    const rawSession = seen.credential?.[0];
    const rawMember = seen.principal?.[0];
    const session = isCredentialRow(rawSession) ? rawSession : undefined;
    const member = isPrincipalRow(rawMember) ? rawMember : undefined;
    if (!session || !member) {
      if (FRESH[input.op] !== false) throw new Error('guarded operation requires an authorized caller');
      return plan;
    }
    if (!member.id.startsWith('user:')) return plan;
    const rule = FRESH[input.op];
    const guarded = rule === true || (rule === 'enrolled' && member.passkeys !== null)
      || (rule === 'service' && input.op === 'token.create' && input.kind === 'service')
      || (rule === 'owner' && plan.writes.some((w) => w.table === principals && isPrincipalRow(w.was) && w.was.role === 'owner'))
      || (rule === 'grant' && input.op === 'access.grant' && (input.changes.some((c) => c.role !== null) || plan.writes.some((w) => w.table === principals)));
    if (guarded && policy !== 'off') {
      if (session.kind !== 'browser') return { refused: 'fresh_check_required' };
      if (!isFresh(session.confirmedAt, at)) return { refused: policy === 'optional' && member.passkeys === null ? 'add_passkey' : 'fresh_check_required' };
    }
    if (session.kind === 'browser' && shouldExtendFreshness(session.confirmedAt, at) && !plan.writes.some((w) => w.table === credentials && typeof w.was === 'object' && w.was !== null && 'id' in w.was && w.was.id === session.id)) {
      return { ...plan, writes: [...plan.writes, amended(credentials, session, { confirmedAt: new Date(at) })] };
    }
    return plan;
  } };
}
