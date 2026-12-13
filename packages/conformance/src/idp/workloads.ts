import type { JsonObject } from '@coffre/client';
import { randomBytes } from 'node:crypto';

import { get, KeyedIssuer, post, readParams, sendJson, type Route, type SigningAlg } from './http.ts';

export class WorkloadIssuer {
  readonly #origin: () => string;
  readonly requestToken = randomBytes(16).toString('hex');
  readonly #keys = new KeyedIssuer();

  constructor(origin: () => string) {
    this.#origin = origin;
  }

  get issuer(): string {
    return `${this.#origin()}/workloads`;
  }

  get jwksUrl(): string {
    return `${this.issuer}/jwks`;
  }

  get requestUrl(): string {
    return `${this.issuer}/actions?api-version=2.0`;
  }

  async start(): Promise<void> {
    await this.#keys.start([
      { alg: 'RS256', kid: 'dev-workloads-rs256' },
      { alg: 'ES256', kid: 'dev-workloads-es256' },
    ]);
  }

  async mint(audience: string, claims: JsonObject = {}, alg: SigningAlg = 'RS256'): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return this.#keys.sign(
      { ...GITHUB_RUN, iss: this.issuer, aud: audience, iat: now, nbf: now - 5, exp: now + 300, jti: crypto.randomUUID(), ...claims },
      { alg, issuer: typeof claims.iss === 'string' ? claims.iss : this.issuer, audience, expiresIn: typeof claims.exp === 'number' ? claims.exp - now : 300, notBefore: typeof claims.nbf === 'number' ? claims.nbf - now : -5, typ: 'JWT' },
    );
  }

  routes(): Route[] {
    return [
      get('/workloads/.well-known/openid-configuration', (_req, res) =>
        sendJson(res, 200, {
          issuer: this.issuer, jwks_uri: this.jwksUrl, subject_types_supported: ['public'],
          response_types_supported: ['id_token'], id_token_signing_alg_values_supported: ['RS256', 'ES256'], claims_supported: Object.keys(GITHUB_RUN),
        })),
      get('/workloads/jwks', (_req, res) => sendJson(res, 200, this.#keys.jwks())),
      get('/workloads/actions', async (req, res, url) => {
        if (req.headers.authorization?.replace(/^bearer /i, '') !== this.requestToken) return sendJson(res, 401, { message: 'Bad credentials' });
        const audience = url.searchParams.get('audience');
        if (audience === null) return sendJson(res, 400, { message: 'no audience' });
        sendJson(res, 200, { count: 1, value: await this.mint(audience) });
      }),
      post('/workloads/token', async (req, res) => {
        const params = await readParams(req);
        sendJson(res, 200, { token: await this.mint(params?.get('aud') ?? 'http://127.0.0.1:3000', {}, params?.get('alg') === 'ES256' ? 'ES256' : 'RS256') });
      }),
    ];
  }
}

export const GITHUB_RUN = {
  sub: 'repo:acme/api:ref:refs/heads/main',
  repository: 'acme/api',
  repository_id: '41532',
  repository_owner: 'acme',
  repository_owner_id: '9919',
  workflow_ref: 'acme/api/.github/workflows/deploy.yml@refs/heads/main',
  ref: 'refs/heads/main',
  ref_type: 'branch',
  event_name: 'push',
  run_id: '7001',
  run_attempt: '1',
  sha: '3f2a9c1e7b6d5c4a3f2a9c1e7b6d5c4a3f2a9c1e',
  actor: 'ada',
} as const;
