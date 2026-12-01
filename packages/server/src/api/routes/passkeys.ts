import { generateToken } from '@coffre/core/identity';
import { drawChallenge, verifyChallengeTag } from '@coffre/core/passkeys';
import type { PasskeyChanges } from '@coffre/core/vault';
import { z } from 'zod';

import { sessionCookieName } from '../../auth.ts';
import { listPasskeys } from '../../db/queries/signin.ts';
import { challengeOptions, registrationBody, touchBody } from '../../passkeys.ts';
import { browserCredential, cookieHeader } from '../../signin.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, forbidden, refusal } from '../errors.ts';
import { route } from '../route.ts';
import { memberOf } from './members.ts';
import { ownSession } from './signin.ts';

const unsupported = () => new ApiError('not_found', 'this vault does not support passkeys', 'passkeys_unsupported');

function browserRequest(ctx: ApiContext) {
  if (!ctx.browser) throw new ApiError('cross_origin', 'manage passkeys from coffre itself');
  if (ctx.auth.mode !== 'signin') throw forbidden();
  return { ...ctx.browser, origin: ctx.auth.signin.publicUrl, hours: ctx.auth.signin.browserSessionHours };
}

async function browserSession(ctx: ApiContext) {
  const browser = browserRequest(ctx);
  const who = await ctx.caller();
  if (!who.passkeys) throw unsupported();
  if (who.credential.kind !== 'browser') throw forbidden();
  return { who, browser };
}

async function change<O extends PasskeyChanges['op']>(ctx: ApiContext, input: Extract<PasskeyChanges, { op: O }>) {
  try {
    return await changed<O>(ctx, input, 'passkey');
  } catch (error) {
    const unknownOp = 'a change names an operation the contract has';
    if ((error instanceof TypeError && error.message === unknownOp) || (error instanceof Error && error.message === 'vault change: ' + unknownOp)) throw unsupported();
    throw error;
  }
}

export const passkeyRoutes = {
  ...route('POST /auth/challenge', {
    input: z.object({ act: z.enum(['confirm', 'add']) }),
    run: async (ctx, { input }) => {
      const { who, browser } = await browserSession(ctx);
      return { challenge: drawChallenge(browser.challengeKey, `${input.act}:${who.credential.id}`), ...challengeOptions(browser.origin, who.principal.slice('user:'.length)) };
    },
  }),
  ...route('POST /auth/confirm', {
    input: touchBody,
    run: async (ctx, { input }) => {
      const { who, browser } = await browserSession(ctx);
      if (!verifyChallengeTag(browser.challengeKey, input.touch.challenge, `confirm:${who.credential.id}`).ok) throw refusal('touch_failed');
      return change<'passkey.confirm'>(ctx, { op: 'passkey.confirm', origin: browser.origin, touch: input.touch });
    },
  }),
  ...route('GET /passkeys', { run: async (ctx) => listPasskeys(ctx.db, (await ownSession(ctx)).principal) }),
  ...route('POST /passkeys', {
    input: registrationBody,
    run: async (ctx, { input }) => {
      const { who, browser } = await browserSession(ctx);
      if (!verifyChallengeTag(browser.challengeKey, input.passkey.challenge, `add:${who.credential.id}`).ok) throw refusal('touch_failed');
      return change<'passkey.add'>(ctx, { op: 'passkey.add', origin: browser.origin, passkey: input.passkey });
    },
  }),
  ...route('PATCH /passkeys/:id', {
    input: z.object({ name: z.string().trim().min(1).refine(name => [...name].length <= 64 && !/[\p{Cc}\p{Cs}]/u.test(name), 'invalid passkey name') }),
    run: async (ctx, { params, input }) => {
      return change<'passkey.rename'>(ctx, { op: 'passkey.rename', passkey: params.id, name: input.name });
    },
  }),
  ...route('DELETE /passkeys/:id', {
    run: async (ctx, { params }) => {
      const { who, browser } = await browserSession(ctx);
      const token = generateToken('browser');
      const result = await change<'passkey.remove'>(ctx, { op: 'passkey.remove', member: who.principal, passkey: params.id,
        session: browserCredential(token, browser.hours, who.credential.label),
      });
      const seconds = who.credential.expiresAt ? (Date.parse(who.credential.expiresAt) - Date.now()) / 1000 : browser.hours * 3600;
      browser.headers.append('set-cookie', cookieHeader(ctx.auth, sessionCookieName(ctx.auth), token, seconds));
      return result;
    },
  }),
  ...route('DELETE /members/:member/passkeys', {
    run: async (ctx, { params }) => {
      browserRequest(ctx);
      const member = memberOf(params.member);
      if (!member.startsWith('user:')) throw forbidden('only a person has passkeys');
      return change<'passkey.remove'>(ctx, { op: 'passkey.remove', member, passkey: null });
    },
  }),
};
