import { asProxyRouteName } from '@coffre/core/brands';
import { sha256Hex } from '@coffre/core/encoding';
import { parseJson } from '@coffre/core/schemas';
import { CREDENTIAL_NAME } from '@coffre/core/identity';
import { proxyRoutesDigest, type Answers, type Asked } from '@coffre/core/vault';
import { projects, proxyRoutes } from '@coffre/db/schema';
import { sql } from 'drizzle-orm';

import { drop, part, put, type Operation, type Parts, type Write } from '../change.ts';
import type { Deciding } from '../vault.ts';
import { ownsAllAsking } from './asking.ts';
import { authenticatedOp } from './op.ts';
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
    routes: part(proxyRoutes, sql`true`),
    project: part(projects, definition === null ? sql`false` : sql`${projects.slug} = ${name} AND ${projects.archivedAt} IS NULL`),
  };
  return authenticatedOp(shown, vault, {
    action: 'proxy.save', read,
    denied: { where: { name } },
    decide({ caller, seen, at, unsealed, audit }) {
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
        const digest = sha256Hex(definition);
        write = put(proxyRoutes, { name: asProxyRouteName(name), definition, digest, savedBy: caller.principal, savedAt }, was ?? null);
      }
      const answer = { name, savedAt: savedAt.toISOString() };
      return { writes: [write], entry: audit([], { ...answer, definition }), answer };
    },
  });
}
