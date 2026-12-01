import { createHash } from 'node:crypto';
import { ownsInstance } from '@coffre/core/access';
import { CREDENTIAL_NAME } from '@coffre/core/identity';
import { proxyRoutesDigest } from '@coffre/core/vault';
import { z } from 'zod';

import { storedProxyRoutes } from '../../db/queries/proxy.ts';
import { definitionSchema, type Definition } from '../../plugins/definition.ts';
import { mergeProxyRows, proxyConfig, proxyOf } from '../../proxy.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { badRequest, conflict, refusal } from '../errors.ts';
import { route } from '../route.ts';

const revision = z.strictObject({ digest: z.string().regex(/^[0-9a-f]{64}$/) });
const saveProxy = revision.extend({ definition: definitionSchema });

async function owner(ctx: ApiContext) {
  const who = await ctx.caller();
  if (!who.principal.startsWith('user:') || !['cli', 'browser'].includes(who.credential.kind) || who.holds.credentialScope != null || !ownsInstance(who.holds)) throw refusal('no_access');
  return proxyConfig(ctx.plugins);
}

async function editing(ctx: ApiContext, name: string, digest: string) {
  const config = await owner(ctx);
  if (!CREDENTIAL_NAME.test(name)) throw badRequest('invalid proxy route name');
  if (config.code.some((entry) => entry.definition.name === name)) throw conflict('this proxy route is configured in code');
  const rows = await storedProxyRoutes(ctx.db);
  if (proxyRoutesDigest(rows) !== digest) throw refusal('stale');
  return { config, others: rows.filter((row) => row.name !== name) };
}

// Deployment code may supply a literal Basic password. The management API only shows key references.
function shown(definition: Definition): Definition {
  if (definition.kind !== 'credential') return definition;
  const { inject } = definition;
  if (inject.kind === 'basic' && !/^\{[A-Za-z_][A-Za-z0-9_]{0,127}\}$/.test(inject.password)) {
    return { ...definition, inject: { ...inject, password: '[redacted]' } };
  }
  if (inject.kind === 'sigv4') {
    const reference = (text: string) => /^\{[A-Za-z_][A-Za-z0-9_]{0,127}\}$/.test(text) ? text : '[redacted]';
    return { ...definition, inject: { ...inject, secretAccessKey: reference(inject.secretAccessKey), ...(inject.sessionToken === undefined ? {} : { sessionToken: reference(inject.sessionToken) }) } };
  }
  return definition;
}

export const proxyManagementRoutes = {
  ...route('GET /proxy', {
    run: async (ctx) => {
      const config = await owner(ctx);
      const rows = await storedProxyRoutes(ctx.db);
      const { entries, stored } = mergeProxyRows(config, rows);
      const routes = entries.map(({ definition }) => {
        const { name, kind } = definition;
        const row = stored.get(name);
        return { name, kind, definition: shown(definition), source: row ? 'database' as const : 'code' as const,
          digest: row?.digest ?? null, savedBy: row?.savedBy ?? null, savedAt: row ? new Date(row.savedAt).toISOString() : null };
      }).sort((a, b) => a.name < b.name ? -1 : 1);
      return { digest: proxyRoutesDigest(rows), routes };
    },
  }),
  ...route('PUT /proxy/:name', {
    input: saveProxy,
    run: async (ctx, { params: { name }, input }) => {
      const { config, others } = await editing(ctx, name, input.digest);
      if (input.definition.name !== name) throw badRequest('definition.name must match the route name');
      let entry;
      try {
        entry = config.compile(input.definition);
      } catch (error) {
        throw badRequest((error as Error).message);
      }
      const definition = JSON.stringify(entry.definition);
      if (Buffer.byteLength(definition) > 8192) throw badRequest('a proxy definition is at most 8192 UTF-8 bytes');
      const { entries } = mergeProxyRows(config, others);
      try {
        proxyOf([...entries, entry]);
      } catch (error) {
        throw conflict((error as Error).message);
      }
      const saved = await changed<'proxy.save'>(ctx, { op: 'proxy.save', name, definition, routes: input.digest }, name);
      config.invalidate(ctx.plugins);
      const routeDigest: string = createHash('sha256').update(definition).digest('hex');
      return { ...saved, routeDigest, digest: proxyRoutesDigest([...others, { name, digest: routeDigest }]) };
    },
  }),
  ...route('DELETE /proxy/:name', {
    input: revision,
    run: async (ctx, { params: { name }, input }) => {
      const { config, others } = await editing(ctx, name, input.digest);
      const saved = await changed<'proxy.save'>(ctx, { op: 'proxy.save', name, definition: null, routes: input.digest }, name);
      config.invalidate(ctx.plugins);
      return { ...saved, digest: proxyRoutesDigest(others) };
    },
  }),
};
