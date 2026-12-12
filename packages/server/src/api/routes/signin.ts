import { z } from 'zod';

import type { Called } from '@coffre/core/vault';

import { linkedIdentities, liveSessions, waitingDeviceLogin, type DeviceLoginRow, type IdentityRow, type SessionRow } from '../../db/queries/signin.ts';
import { normalizeUserCode } from '../../signin.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { forbidden, refusal } from '../errors.ts';
import { route } from '../route.ts';
import { signsIn } from './tokens.ts';

const onOwnSession = (who: Called) => who.principal.startsWith('user:') && who.holds.credentialScope == null;

export async function ownSession(ctx: ApiContext): Promise<Called> {
  signsIn(ctx);
  const who = await ctx.caller();
  if (!onOwnSession(who)) throw forbidden('only a person, signed in as themselves, lists their sessions and accounts');
  return who;
}

export const signinRoutes = {
  ...route('GET /sessions', {
    run: async (ctx): Promise<{ sessions: SessionRow[]; more: boolean }> => {
      const who = await ownSession(ctx);
      const { sessions, more } = await liveSessions(ctx.db, who.principal, new Date(), who.passkeys?.policy ?? 'off');
      return { sessions: sessions.map((session) => ({ ...session, current: session.id === who.credential.id })), more };
    },
  }),
  ...route('GET /identities', {
    run: async (ctx): Promise<{ identities: IdentityRow[]; more: boolean }> => {
      const who = await ownSession(ctx);
      return await linkedIdentities(ctx.db, who.principal);
    },
  }),
  ...route('DELETE /identities/:id', {
    run: async (ctx, { params }): Promise<{ unlinked: true }> => {
      await changed(ctx, { op: 'account.unlink', identity: params.id }, 'that account');
      return { unlinked: true };
    },
  }),
  ...route('GET /device-logins/:code', {
    run: async (ctx, { params }): Promise<{ request: DeviceLoginRow | null; sessionDays: number }> => {
      if (!onOwnSession(await ctx.caller())) throw refusal('no_access');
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
