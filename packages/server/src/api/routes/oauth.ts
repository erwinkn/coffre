import { hashToken } from '@coffre/core/identity';
import { grantedScopes } from '@coffre/core/mcp';
import type { Called } from '@coffre/core/vault';
import { z } from 'zod';

import { connectedApps, consentRead, registeredClient, type ConnectedApp } from '../../db/queries/mcp.ts';
import { checkAuthorization, mcpOf, readyView, redirectTo, type AuthorizationView } from '../../mcp/oauth.ts';
import { changed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, notFound, refusal } from '../errors.ts';
import { route } from '../route.ts';

export type { AuthorizationView } from '../../mcp/oauth.ts';
export type { ConnectedApp } from '../../db/queries/mcp.ts';

const authorization = z.object({
  client_id: z.string().max(2048).optional(),
  redirect_uri: z.string().max(2048).optional(),
  response_type: z.string().max(64).optional(),
  code_challenge: z.string().max(128).optional(),
  code_challenge_method: z.string().max(16).optional(),
  state: z.string().max(4096).optional(),
  scope: z.string().max(256).optional(),
  resource: z.string().max(2048).optional(),
});

const onOwnSession = (who: Called) => who.principal.startsWith('user:') && who.holds.credentialScope == null;

function mcpFor(ctx: ApiContext) {
  const mcp = mcpOf(ctx.auth);
  if (mcp === null) throw notFound("this instance serves no MCP: the deployment's signin({ mcp }) turns it on");
  return mcp;
}

export const oauthRoutes = {
  ...route('GET /oauth/authorizations', {
    input: authorization,
    run: async (ctx, { input }): Promise<AuthorizationView> => {
      const mcp = mcpFor(ctx);
      if (ctx.crossSite) throw new ApiError('cross_origin', 'an app connects on coffre\'s own page, opened in its own tab');
      const who = await ctx.caller();
      if (!onOwnSession(who)) throw refusal('no_access');
      const { registered, connections } = await consentRead(ctx.db, who.principal, input.client_id ?? '', new Date());
      const checked = await checkAuthorization(mcp, ctx, input, registered, ctx.shown.ip);
      return checked.status === 'ready' ? readyView(mcp, checked, connections) : checked;
    },
  }),
  ...route('POST /oauth/authorizations', {
    input: z.object({ request: authorization, approve: z.boolean(), scopes: z.array(z.string().max(32)).max(8).optional() }).strict(),
    run: async (ctx, { input }): Promise<{ redirect: string }> => {
      const mcp = mcpFor(ctx);
      const who = await ctx.caller();
      if (!onOwnSession(who)) throw refusal('no_access');
      const { request } = input;
      const registered = await registeredClient(ctx.db, request.client_id ?? '');
      const checked = await checkAuthorization(mcp, ctx, request, registered, ctx.shown.ip);
      if (checked.status === 'invalid') throw badRequest(checked.message);
      if (checked.status === 'refused') return { redirect: checked.redirect };
      const back = (params: Record<string, string>) => ({ redirect: redirectTo(mcp.publicUrl, checked.redirectUri, request.state, params) });
      if (!input.approve) return back({ error: 'access_denied', error_description: 'the person did not approve the connection' });
      const { client } = checked;
      const code = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
      await changed(ctx, {
        op: 'mcp.connect',
        client: { id: client.clientId, name: client.name, host: client.host, registration: client.registration, redirectUri: checked.redirectUri },
        scopes: grantedScopes(input.scopes ?? []),
        code: hashToken(code).toString('hex'),
        challenge: checked.challenge,
      }, client.name);
      return back({ code });
    },
  }),
  ...route('GET /apps', {
    run: async (ctx): Promise<{ apps: ConnectedApp[] }> => {
      const who = await ctx.caller();
      if (mcpOf(ctx.auth) === null) return { apps: [] };
      return { apps: await connectedApps(ctx.db, who.principal, new Date()) };
    },
  }),
  ...route('DELETE /apps/:id', {
    run: async (ctx, { params }): Promise<{ disconnected: true }> => {
      await changed(ctx, { op: 'credential.end', credential: params.id, of: null }, 'that app');
      return { disconnected: true };
    },
  }),
};
