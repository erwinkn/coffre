import type { JsonObject } from '@coffre/client';
import { createServer, type Server } from 'node:http';
import type { CryptoKey, JWK } from 'jose';

import { AuthorizationServer } from './authorize.ts';
import { FakeGitHub } from './github.ts';
import { FakeGitHubApp } from './github-app.ts';
import { dispatchRoutes, get, KeyedIssuer, sendJson, type Route } from './http.ts';
import { OidcProvider } from './oidc.ts';
import { WorkloadIssuer } from './workloads.ts';
import { defaultGitHubAccount, defaultSubject, displayName, gitHubEmails, normalizeEmail, PERSONAS, type GitHubAccount, type GitHubAccountPatch } from './people.ts';

export interface DevIdpClient {
  clientId: string;
  clientSecret: string;
  redirectUris: readonly string[];
}

export interface RegisteredClient extends DevIdpClient {
  anyLoopbackRedirect: boolean;
  redirectOrigins: readonly string[];
}

export interface DevIdpOptions {
  clients?: readonly DevIdpClient[];
  autoApprove?: boolean;
  githubAppKey?: string;
  publicOrigin?: string;
  redirectOrigins?: readonly string[];
}

export const DEFAULT_CLIENT = Object.freeze({ clientId: 'coffre-local', clientSecret: 'coffre-local-secret' });

type Signing = { audience: string; issuer?: string; expiresIn?: number; key?: CryptoKey };

export class DevIdp {
  #server: Server | null = null;
  #port = 0;
  #publicOrigin: string | undefined;
  #clients = new Map<string, RegisteredClient>();
  #subjects = new Map<string, string>();
  #gitHubAccounts = new Map<string, GitHubAccount>();
  #keys = new KeyedIssuer();
  #routes: Route[];

  privateKey!: CryptoKey;
  publicJwk!: JWK;
  readonly kid = 'dev-idp-key-1';
  defaultAudience = 'coffre-local-dev-aud';
  listenPort = 0;
  autoApprove: boolean;
  readonly workloads = new WorkloadIssuer(() => this.origin);
  readonly githubApp: FakeGitHubApp;

  constructor(options: DevIdpOptions = {}) {
    this.autoApprove = options.autoApprove ?? false;
    this.#publicOrigin = options.publicOrigin === undefined ? undefined : new URL(options.publicOrigin).origin;
    const redirectOrigins = (options.redirectOrigins ?? []).map((each) => new URL(each).origin);
    this.githubApp = new FakeGitHubApp(() => this.origin, options.githubAppKey);
    for (const base of [DEFAULT_CLIENT, { clientId: this.githubApp.clientId, clientSecret: this.githubApp.clientSecret }]) {
      this.#clients.set(base.clientId, { ...base, redirectUris: [], anyLoopbackRedirect: true, redirectOrigins });
    }
    for (const client of options.clients ?? []) this.registerClient(client);

    const authz = new AuthorizationServer(this);
    this.#routes = [
      get('/dev/mint', async (_req, res, url) => {
        const audience = url.searchParams.get('aud') ?? this.defaultAudience;
        const email = url.searchParams.get('email');
        const commonName = url.searchParams.get('common_name');
        const requested = Number(url.searchParams.get('expires_in'));
        const expiresIn = Number.isInteger(requested) && requested > 0 ? requested : undefined;
        const token = commonName
          ? await this.mintServiceToken({ audience, commonName, ...(expiresIn === undefined ? {} : { expiresIn }) })
          : await this.mintUserToken({ audience, email: email ?? 'admin@acme.example', ...(expiresIn === undefined ? {} : { expiresIn }) });
        sendJson(res, 200, { token });
      }),
      get('/cdn-cgi/access/certs', (_req, res) => sendJson(res, 200, { keys: [this.publicJwk] })),
      ...new OidcProvider(this, authz).routes(),
      ...new FakeGitHub(this, authz).routes(),
      ...this.githubApp.routes(),
      ...this.workloads.routes(),
    ];
  }

  get origin(): string {
    if (this.#port === 0) throw new Error('DevIdp is not started');
    return this.#publicOrigin ?? `http://127.0.0.1:${this.#port}`;
  }

  get issuer(): string {
    return this.origin;
  }

  get jwksUrl(): string {
    return `${this.origin}/cdn-cgi/access/certs`;
  }

  async start(): Promise<void> {
    await this.#keys.start([{ alg: 'RS256', kid: this.kid }]);
    const primary = this.#keys.key('RS256');
    this.privateKey = primary.privateKey;
    this.publicJwk = primary.jwk;
    await this.workloads.start();
    await this.githubApp.start();
    this.#server = createServer((req, res) => dispatchRoutes(this.#routes, req, res, this.origin));
    await new Promise<void>((resolve) => {
      this.#server!.listen(this.listenPort, '127.0.0.1', () => {
        const address = this.#server!.address();
        if (address === null || typeof address === 'string') throw new Error('no port');
        this.#port = address.port;
        resolve();
      });
    });
  }

  async stop(): Promise<void> {
    if (!this.#server) return;
    await new Promise<void>((resolve) => this.#server!.close(() => resolve()));
    this.#server = null;
    this.#port = 0;
  }

  registerClient(client: DevIdpClient): void {
    this.#clients.set(client.clientId, { ...client, redirectUris: [...client.redirectUris], anyLoopbackRedirect: false, redirectOrigins: [] });
  }

  client(clientId: string): RegisteredClient | undefined {
    return this.#clients.get(clientId);
  }

  subjectFor(email: string): string {
    const normalized = normalizeEmail(email);
    return this.#subjects.get(normalized) ?? defaultSubject(normalized);
  }

  setSubject(email: string, subject: string): void {
    this.#subjects.set(normalizeEmail(email), subject);
  }

  gitHubUserFor(email: string): GitHubAccount {
    const normalized = normalizeEmail(email);
    return this.#gitHubAccounts.get(normalized) ?? defaultGitHubAccount(normalized);
  }

  setGitHubUser(email: string, patch: GitHubAccountPatch): void {
    const current = this.gitHubUserFor(email);
    this.#gitHubAccounts.set(normalizeEmail(email), {
      id: patch.id ?? current.id,
      login: patch.login ?? current.login,
      name: patch.name ?? current.name,
      emails: patch.emails ? gitHubEmails(patch.emails) : current.emails,
      orgs: patch.orgs ? [...patch.orgs] : current.orgs,
    });
  }

  emailForGitHubLogin(login: string): string | undefined {
    const wanted = login.toLowerCase();
    for (const [email, account] of this.#gitHubAccounts) if (account.login.toLowerCase() === wanted) return email;
    return PERSONAS.find((p) => this.gitHubUserFor(p.email).login.toLowerCase() === wanted)?.email;
  }

  userInfo(email: string) {
    return { sub: this.subjectFor(email), email, email_verified: true, name: displayName(email) };
  }

  mintIdToken(opts: { clientId: string; email: string; nonce?: string; authTime?: number; expiresIn?: number }): Promise<string> {
    return this.#sign(
      { ...this.userInfo(normalizeEmail(opts.email)), auth_time: opts.authTime ?? Math.floor(Date.now() / 1000), ...(opts.nonce !== undefined && { nonce: opts.nonce }) },
      { audience: opts.clientId, expiresIn: opts.expiresIn ?? 600 },
    );
  }

  mintUserToken(opts: Signing & { email?: string; sub?: string; notBefore?: number }): Promise<string> {
    return this.#sign({ email: opts.email ?? 'admin@acme.example', sub: opts.sub ?? '0f9a1c2e-1111-2222-3333-444455556666', identity_nonce: 'devnonce' }, opts);
  }

  mintServiceToken(opts: Signing & { commonName?: string }): Promise<string> {
    return this.#sign({ sub: '', common_name: opts.commonName ?? 'e367826f93b8d71185e03fe518aff3b4.access' }, opts);
  }

  #sign(claims: JsonObject, opts: Signing & { notBefore?: number }): Promise<string> {
    return this.#keys.sign(claims, { ...opts, issuer: opts.issuer ?? this.issuer });
  }
}
