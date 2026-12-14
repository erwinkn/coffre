import { runsInstance } from '@coffre/core/access';
import { environmentPath, secretKey, slug, tombstoneSlug } from '@coffre/core/schemas';
import type { About } from '@coffre/core/vault';
import { z } from 'zod';

import { listAudit, type AuditPage } from '../audit.ts';
import { badRequest, forbidden } from '../errors.ts';
import { parsePath, type Path } from '../paths.ts';
import { route } from '../route.ts';

export const auditRoutes = {
  ...route('GET /audit', {
    input: z.object({
      path: z.string().max(400).optional(),
      actor: z.string().max(330).optional(),
      decision: z.enum(['allow', 'deny']).optional(),
      detail: z.enum(['1', 'true']).optional(),
      before: z.coerce.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional(),
      limit: z.coerce.number().int().min(1).max(500).default(100),
    }),
    run: (ctx, { input: { path, detail, actor, decision, before, limit } }): Promise<AuditPage> =>
      listAudit(ctx, {
        limit,
        detail: detail !== undefined,
        ...(actor === undefined ? {} : { actor }),
        ...(decision === undefined ? {} : { decision }),
        ...(before === undefined ? {} : { before }),
        ...(path === undefined ? {} : { path: placeNamed(path) }),
      }),
  }),
  ...route('GET /audit/keys', {
    run: async (ctx): Promise<About> => {
      if (!runsInstance((await ctx.caller()).holds)) throw forbidden('only an admin or owner of the whole instance may read what the keys are checked against');
      return ctx.vault.about();
    },
  }),
};

function placeNamed(text: string): Path {
  const path = parsePath(text);
  const place = (part: string, live: typeof slug) => live.safeParse(part).success || tombstoneSlug.safeParse(part).success;
  const named = place(path.project, slug)
    && (path.environment === undefined || place(path.environment, environmentPath))
    && (path.key === undefined || secretKey.safeParse(path.key).success);
  if (!named) throw badRequest('name a project, an environment or a key by its name: market, market/prod, market/prod/DATABASE_URL');
  return path;
}
