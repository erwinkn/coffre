import type { GateCount, WorkloadAlert, WorkloadsConfig } from '@coffre/core/identity';
import { logged } from '@coffre/db/dialect';

import type { Gates } from './gate.ts';

const ALERT_WAIT_MS = 2_000;

export async function deliverAlert(workloads: WorkloadsConfig, alert: WorkloadAlert): Promise<void> {
  try {
    await workloads.alert?.(alert);
  } catch (error) {
    console.error("the deployment's workload alert failed", logged(error));
  }
}

export async function sendAlert(workloads: WorkloadsConfig, alert: WorkloadAlert, track: (work: Promise<unknown>) => void): Promise<void> {
  if (workloads.alert === null) return;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const sent = deliverAlert(workloads, alert);
  track(sent);
  await Promise.race([sent, new Promise<void>((resolve) => (timer = setTimeout(resolve, ALERT_WAIT_MS)))]);
  clearTimeout(timer);
}

export function limitAlert(caller: { principal: string; session: string | null; sourceIp: string | null }, count: { key: string; retryAfterMs: number }): WorkloadAlert {
  const from = caller.sourceIp === null ? '' : `, from ${caller.sourceIp}`;
  return {
    kind: 'limit',
    service: caller.principal,
    binding: null,
    session: caller.session,
    ip: caller.sourceIp,
    text: `${caller.principal.slice('token:'.length)} is past its limit for ${count.key}${from}: refused for ${Math.ceil(count.retryAfterMs / 1000)} s`,
  };
}

const UNKNOWN_KEY_ALERT_MS = 60 * 60 * 1000;
const UNKNOWN_KEY_COUNT: GateCount = { key: 'unknown_key alert', windowMs: UNKNOWN_KEY_ALERT_MS, most: 1 };
const quiet = new WeakMap<WorkloadsConfig, Map<string, number>>();
const MAX_QUIET = 1_000;

async function unknownKeyDue(workloads: WorkloadsConfig, gates: Gates | null, service: string): Promise<boolean> {
  let until = quiet.get(workloads);
  if (until === undefined) quiet.set(workloads, (until = new Map()));
  const now = Date.now();
  if (now < (until.get(service) ?? -Infinity)) return false;
  let due = true;
  let ends = now + UNKNOWN_KEY_ALERT_MS;
  if (gates !== null) {
    try {
      const admitted = await gates(service).admit({ counts: [UNKNOWN_KEY_COUNT] });
      if (!admitted.ok && admitted.reason !== 'limit') return false;
      ends = admitted.ok ? (Math.floor(now / UNKNOWN_KEY_ALERT_MS) + 1) * UNKNOWN_KEY_ALERT_MS : now + admitted.retryAfterMs;
      due = admitted.ok;
    } catch (error) {
      console.error("the workload gate failed: an unknown key's alert is capped in this isolate alone", logged(error));
      if (Date.now() < (until.get(service) ?? -Infinity)) return false;
    }
  }
  until.delete(service);
  until.set(service, ends);
  while (until.size > MAX_QUIET) until.delete(until.keys().next().value!);
  return due;
}

export async function unknownKeyAlert(
  workloads: WorkloadsConfig,
  gates: Gates | null,
  refusal: { service: string; binding: { id: string; profile: string }; issuer: string; kid: string | null },
  sourceIp: string | null,
  track: (work: Promise<unknown>) => void,
): Promise<void> {
  const { service, binding, issuer, kid } = refusal;
  if (workloads.alert === null || !(await unknownKeyDue(workloads, gates, service))) return;
  const name = service.slice('token:'.length);
  const fetch = binding.profile === 'kubernetes' ? 'kubectl get --raw /openid/v1/jwks > keys.json' : 'save its JWKS as keys.json';
  await sendAlert(workloads, {
    kind: 'unknown_key',
    service,
    binding: binding.id,
    session: null,
    ip: sourceIp,
    text: `${name}'s sign-in${sourceIp === null ? '' : ` from ${sourceIp}`} was refused: its token ${kid === null ? 'names no key' : `names key "${kid}"`}, not one uploaded for ${issuer}. `
      + `If that issuer rotated its keys, upload them again: ${fetch}, then coffre trust ${shellWord(`service:${name}`)} --issuer ${shellWord(issuer)} --replace-keys --jwks-file keys.json --apply. Said once an hour at most.`,
  }, track);
}

function shellWord(word: string): string {
  return /^[A-Za-z0-9._~:/@%+=,-]+$/.test(word) ? word : `'${word.replaceAll("'", "'\\''")}'`;
}
