import { type CloudflareApi, CloudflareError, type CustomHostname, denied, type Zone } from './cloudflare.ts';
import { idempotentUpsert, pollUntil } from './steps.ts';
import { listed } from './tty.ts';

export const FALLBACK = 'coffre-fallback';
const EVERY_MS = 10_000;
const NO_SAAS = 1404;

export function zoneOf(address: string, zones: readonly Zone[]): Zone | undefined {
  return zones.filter(({ name }) => address === name || address.endsWith(`.${name}`)).sort((a, b) => b.name.length - a.name.length)[0];
}

export class Refused extends Error {
  readonly zones: string[];
  constructor(zones: string[]) {
    super(`Cloudflare refused this login the custom hostnames of ${listed(zones, 'and')}`);
    this.zones = zones;
  }
}

export function tokenNeeded(zones: readonly string[]): string {
  return (
    `Cloudflare refused this login the custom hostnames of ${listed(zones, 'and')}: wrangler's login may not manage them, and has no scope for DNS records. ` +
    'Make a token at https://dash.cloudflare.com/profile/api-tokens with Account: Workers Scripts Edit, Hyperdrive Edit and Account Settings Read; ' +
    `and Zone, for ${zones.length === 1 ? zones[0] : 'the domain coffre goes through'}: Zone Read, Workers Routes Edit, SSL and Certificates Edit and DNS Edit. ` +
    'Setup goes on under it, and so does each wrangler it runs.'
  );
}

export function saasNeeded(account: string, zone: string): string {
  return (
    `Cloudflare for SaaS isn't enabled on ${zone}. Enable it at https://dash.cloudflare.com/${account}/${zone}/ssl-tls/custom-hostnames: ` +
    'Cloudflare asks for a payment method, and the first 100 custom hostnames are free. Then run setup again.'
  );
}

export async function saasZone(
  api: CloudflareApi,
  account: string,
  zones: readonly Zone[],
  address: string,
  choose: (question: string, options: readonly string[]) => Promise<number>,
): Promise<Zone> {
  const off = new Set<string>();
  let refused = 0;
  for (const zone of zones) {
    try {
      if ((await api.customHostname(zone.id, address)) !== null) return zone;
    } catch (error) {
      if (error instanceof CloudflareError && error.codes.includes(NO_SAAS)) off.add(zone.id);
      else if (denied(error)) refused += 1;
      else throw error;
    }
  }
  if (refused === zones.length) throw new Refused(zones.map(({ name }) => name));
  const zone = zones.length === 1 ? zones[0] : zones[await choose(`Which of your domains serves ${address}?`, zones.map(({ name }) => name))];
  if (!zone) throw new Error('no domain selected');
  if (off.has(zone.id)) throw new Error(saasNeeded(account, zone.name));
  return zone;
}

export type Served = { zone: Zone; target: string; hostname: CustomHostname };

const gaveUp = ({ status, ssl }: CustomHostname) => status === 'moved' || ssl?.status?.endsWith('_timed_out') === true;

export async function serveThrough(api: CloudflareApi, zone: Zone, address: string, settle = 1_000): Promise<Served & { details: string[] }> {
  try {
    const fallback = await idempotentUpsert<string>({
      read: async () => (await api.fallbackOrigin(zone.id))?.origin ?? null,
      create: async () => {
        const target = `${FALLBACK}.${zone.name}`;
        if (!(await api.hasDnsRecord(zone.id, target))) await api.createOriginlessRecord(zone.id, target, "coffre's fallback origin: its Worker answers there");
        await api.setFallbackOrigin(zone.id, target);
        return target;
      },
    });
    const host = await idempotentUpsert<CustomHostname>({
      read: () => api.customHostname(zone.id, address),
      matches: (current) => !gaveUp(current),
      create: async () => {
        const made = await api.createCustomHostname(zone.id, address);
        await new Promise((resolve) => setTimeout(resolve, settle));
        return api.customHostnameById(zone.id, made.id);
      },
      update: (current) => api.revalidate(zone.id, current.id),
    });
    const hostState = { created: 'made', updated: 'kept, asked to validate again', kept: 'kept' }[host.state];
    return {
      zone,
      target: fallback.value,
      hostname: host.value,
      details: [`fallback origin  ${fallback.value}, ${fallback.state === 'created' ? 'made' : 'kept'}`, `custom hostname  ${address}, ${hostState}`],
    };
  } catch (error) {
    if (denied(error)) throw new Refused([zone.name]);
    throw error;
  }
}

export type DnsRecord = { type: 'CNAME' | 'TXT'; name: string; value: string };

export function recordsToAdd({ hostname, status, ownership_verification: owner, ssl }: CustomHostname, target: string): DnsRecord[] {
  const records: DnsRecord[] = [{ type: 'CNAME', name: hostname, value: target }];
  if (status !== 'active' && owner?.name && owner.value) records.push({ type: 'TXT', name: owner.name, value: owner.value });
  if (ssl?.status !== 'active') {
    for (const { txt_name, txt_value } of ssl?.validation_records ?? []) {
      if (txt_name && txt_value) records.push({ type: 'TXT', name: txt_name, value: txt_value });
    }
  }
  return records;
}

export function recordLines(records: readonly DnsRecord[]): string[] {
  const width = Math.max(...records.map(({ name }) => name.length));
  return records.map(({ type, name, value }) => `${type.padEnd(5)}  ${name.padEnd(width)}  ${type === 'CNAME' ? `→  ${value}` : JSON.stringify(value)}`);
}

export function standing({ hostname, status, ssl, verification_errors }: CustomHostname): { done: boolean; stopped: string | null; text: string; why: string[] } {
  const certificate = ssl?.status ?? 'initializing';
  const stopped = ['blocked', 'deleted', 'pending_deletion'].includes(status)
    ? `Cloudflare marked ${hostname} ${status.replace(/_/g, ' ')}: see SSL/TLS, Custom Hostnames, on its dashboard`
    : status === 'moved' || certificate.endsWith('_timed_out')
      ? `Cloudflare stopped waiting for ${hostname}'s records. Once they are in, run setup again: it asks Cloudflare to validate again`
      : null;
  return {
    done: status === 'active' && certificate === 'active',
    stopped,
    text: `hostname ${status.replace(/_/g, ' ')}, certificate ${certificate.replace(/_/g, ' ')}`,
    why: [...(verification_errors ?? []), ...(ssl?.validation_errors ?? []).flatMap(({ message }) => (message ? [message] : []))],
  };
}

export type Watching = { records(lines: string[]): void; note(text: string): void; under(lines: string[]): void };

export async function waitForRecords(api: CloudflareApi, served: Served, watching: Watching, every = EVERY_MS): Promise<void> {
  let shown = '';
  await pollUntil<true>({
    everyMs: every,
    check: async (elapsed) => {
      const hostname = await api.customHostnameById(served.zone.id, served.hostname.id);
      const now = standing(hostname);
      if (now.stopped !== null) throw new Error(now.stopped);
      if (now.done) return { done: true, value: true };
      const records = recordsToAdd(hostname, served.target);
      if (JSON.stringify(records) !== shown) {
        shown = JSON.stringify(records);
        watching.records(recordLines(records));
      }
      const seconds = Math.round(elapsed / 1000);
      watching.note(`Wait for the DNS records: ${now.text} (${seconds < 60 ? `${seconds}s` : `${Math.floor(seconds / 60)}m ${seconds % 60}s`})`);
      watching.under(now.why);
      return { done: false };
    },
  });
}
