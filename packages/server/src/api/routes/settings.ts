import { isScope, normalScope, runsInstance, type Scope } from '@coffre/core/access';
import { scopeInput } from '@coffre/core/schemas';
import { z } from 'zod';

import { settingsRow } from '../../db/queries/policy.ts';
import { changed } from '../change.ts';
import { refusal } from '../errors.ts';
import { route } from '../route.ts';
import { scopeView } from './members.ts';

function settingOf(text: string): Scope {
  try {
    const setting: unknown = JSON.parse(text);
    if (isScope(setting)) return setting;
  } catch {
  }
  return { projects: { only: [] }, environments: { only: [] } };
}

export type SettingsView = { serviceAccounts: Scope };

export const settingsRoutes = {
  ...route('GET /settings', {
    run: async (ctx): Promise<SettingsView> => {
      const who = await ctx.caller();
      if (!runsInstance(who.holds)) throw refusal('no_access');
      const row = await settingsRow(ctx.db);
      if (row === null) throw refusal('tampered');
      return { serviceAccounts: scopeView(settingOf(row.serviceAccounts), row.slugs) };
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
