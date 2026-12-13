import { normalScope, runsInstance, type Scope } from '@coffre/core/access';
import { scopeInput } from '@coffre/core/schemas';
import { z } from 'zod';

import { settingsRow } from '../../db/queries/policy.ts';
import { EMPTY_SCOPE, parseScope } from '../caller.ts';
import { changed } from '../change.ts';
import { refusal } from '../errors.ts';
import { route } from '../route.ts';
import { scopeView } from './members.ts';

export type SettingsView = { serviceAccounts: Scope };

export const settingsRoutes = {
  ...route('GET /settings', {
    run: async (ctx): Promise<SettingsView> => {
      if (!runsInstance((await ctx.caller()).holds)) throw refusal('no_access');
      const row = await settingsRow(ctx.db);
      if (row === null) throw refusal('tampered');
      return { serviceAccounts: scopeView(parseScope(row.serviceAccounts, EMPTY_SCOPE), row.slugs) };
    },
  }),

  ...route('PUT /settings', {
    input: z.object({ serviceAccounts: scopeInput }).strict(),
    run: async (ctx, { input }): Promise<SettingsView> => {
      const serviceAccounts = normalScope({ projects: input.serviceAccounts.projects ?? 'all', environments: input.serviceAccounts.environments ?? 'all' });
      await changed(ctx, { op: 'settings.change', serviceAccounts }, 'settings');
      return { serviceAccounts };
    },
  }),
};
