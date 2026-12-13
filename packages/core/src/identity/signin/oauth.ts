import * as oauth from 'oauth4webapi';

import { SigninError, type PendingSignin } from './types.ts';

export async function oauthExchange(endpoint: string, clientId: string, redirectUri: string, scope: string, oidc: boolean) {
  const pending: PendingSignin = {
    state: oauth.generateRandomState(),
    codeVerifier: oauth.generateRandomCodeVerifier(),
    nonce: oidc ? oauth.generateRandomNonce() : null,
  };
  const url = new URL(endpoint);
  const params = url.searchParams;
  params.set('client_id', clientId);
  params.set('redirect_uri', redirectUri);
  if (oidc) params.set('response_type', 'code');
  params.set('scope', scope);
  params.set('state', pending.state);
  if (pending.nonce !== null) params.set('nonce', pending.nonce);
  params.set('code_challenge', await oauth.calculatePKCECodeChallenge(pending.codeVerifier));
  params.set('code_challenge_method', 'S256');
  return { url, pending };
}

export function unavailable(label: string, cause: unknown): SigninError {
  const error = new SigninError('provider_unavailable', `${label} could not be reached`);
  error.cause = cause;
  return error;
}
