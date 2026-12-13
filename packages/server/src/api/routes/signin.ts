import { z } from 'zod';

import { linkedIdentities, liveSessions, waitingDeviceLogin, type DeviceLoginRow, type IdentityRow, type SessionRow } from '../../db/queries/signin.ts';
import { normalizeUserCode } from '../../signin.ts';
import { isOwnSession, requireOwnSession } from '../authority.ts';
import { changed } from '../change.ts';
import { refusal } from '../errors.ts';
import { route } from '../route.ts';

export { requireOwnSession as ownSession } from '../authority.ts';

export const signinRoutes = {
  ...route('GET /sessions', {
    run: async (ctx): Promise<{ sessions: SessionRow[]; more: boolean }> => {
      const who = await requireOwnSession(ctx);
      return liveSessions(ctx.db, who.principal, new Date(), who.passkeys?.policy ?? 'off', who.credential.id);
    },
  }),
  ...route('GET /identities', {
    run: async (ctx): Promise<{ identities: IdentityRow[]; more: boolean }> => linkedIdentities(ctx.db, (await requireOwnSession(ctx)).principal),
  }),
  ...route('DELETE /identities/:id', {
    run: async (ctx, { params }): Promise<{ unlinked: true }> => {
      await changed(ctx, { op: 'account.unlink', identity: params.id }, 'that account');
      return { unlinked: true };
    },
  }),
  ...route('GET /device-logins/:code', {
    run: async (ctx, { params }): Promise<{ request: DeviceLoginRow | null; sessionDays: number }> => {
      if (!isOwnSession(await ctx.caller())) throw refusal('no_access');
      const code = normalizeUserCode(params.code);
      const request = code === null ? null : await waitingDeviceLogin(ctx.db, code, new Date());
      return { request, sessionDays: ctx.auth.mode === 'signin' ? ctx.auth.signin.cliSessionDays : 0 };
    },
  }),
  ...route('POST /device-logins/:code', {
    input: z.object({ approve: z.boolean() }).strict(),
    run: async (ctx, { params, input }): Promise<{ decided: true }> => {
      const code = normalizeUserCode(params.code);
      if (code === null) throw refusal('unknown_code');
      await changed(ctx, { op: 'device.decide', userCode: code, approve: input.approve }, code);
      return { decided: true };
    },
  }),
};
