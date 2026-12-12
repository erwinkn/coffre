import { parseJson } from '@coffre/core/schemas';
import { createHash } from 'node:crypto';
import { CREDENTIAL_NAME } from '@coffre/core/identity';
import { proxyRoutesDigest, type Answers, type Asked } from '@coffre/core/vault';
import { projects, proxyRoutes } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { callerParts, refusedTo } from '../caller.ts';
import { drop, part, put, type Operation, type Parts, type Seen, type Unsealed, type Write } from '../change.ts';
import type { Deciding } from '../vault.ts';
import { asking, NOWHERE, ownsAllAsking, said } from './asking.ts';
import { HASH, long, presented, text } from './input.ts';

export function proxySave(input: Asked<'proxy.save'>, vault: Deciding): Operation<Parts, Answers['proxy.save']> {
  const shown = presented(input);
  const { name, definition, routes } = input;
  if (!text(name) || !text(routes) || !HASH.test(routes)) throw new TypeError('a proxy change names a route and the digest of the listed routes');
  if (definition !== null) {
    if (!CREDENTIAL_NAME.test(name) || !long(definition, 8192) || Buffer.byteLength(definition) > 8192) throw new TypeError('a proxy save needs a valid route name and at most 8 KiB of JSON');
    parseJson(definition);
  }
  const read = {
    ...callerParts(shown.token, NOWHERE),
    routes: part(proxyRoutes, sql`true`),
    project: part(projects, definition === null ? sql`false` : sql`${projects.slug} = ${name} AND ${projects.archivedAt} IS NULL`),
  };
  return {
    read,
    denied: refusedTo('proxy.save', shown, vault, { where: { name } }),
    decide(seen: Seen<typeof read>, at: number, unsealed: Unsealed<typeof read>) {
      const caller = asking(seen, shown, vault, at);
      if ('refused' in caller) return caller;
      if (!caller.principal.startsWith('user:') || !['cli', 'browser'].includes(caller.credential.kind) || !ownsAllAsking(caller)) return { refused: 'no_access' };
      if (unsealed.routes) return { refused: 'tampered' };
      if (routes !== proxyRoutesDigest(seen.routes)) return { refused: 'stale' };
      const was = seen.routes.find((row) => row.name === name);
      const savedAt = new Date(at);
      let write: Write;
      if (definition === null) {
        if (!was) return { refused: 'unknown_route' };
        write = drop(proxyRoutes, was);
      } else {
        if (seen.project.length || unsealed.project) return { refused: 'exists' };
        if (!was && seen.routes.length >= 128) return { refused: 'route_limit' };
        const digest = createHash('sha256').update(definition).digest('hex');
        write = put(proxyRoutes, { name, definition, digest, savedBy: caller.principal, savedAt }, was ?? null);
      }
      const answer = { name, savedAt: savedAt.toISOString() };
      return { writes: [write], entry: said('proxy.save', caller, shown, [], { ...answer, definition }), answer };
    },
  };
}
