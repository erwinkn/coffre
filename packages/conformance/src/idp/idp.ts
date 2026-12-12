import type { JsonObject } from '@coffre/client';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { exportJWK, generateKeyPair, SignJWT, type JWK, type CryptoKey } from 'jose';

import { AuthorizationServer } from './authorize.ts';
import { FakeGitHub } from './github.ts';
import { FakeGitHubApp } from './github-app.ts';
import type { Route } from './http.ts';
import { OidcProvider } from './oidc.ts';
import { WorkloadIssuer } from './workloads.ts';
import {
  defaultGitHubAccount,
  defaultSubject,
  displayName,
  gitHubEmails,
  normalizeEmail,
  PERSONAS,
  type GitHubAccount,
  type GitHubAccountPatch,
} from './people.ts';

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

export const DEFAULT_CLIENT = Object.freeze({
  clientId: 'coffre-local',
  clientSecret: 'coffre-local-secret',
});

export class DevIdp {
  #server: Server | null = null;
  #port = 0;
  #publicOrigin: string | undefined;
  #clients = new Map<string, RegisteredClient>();
  #subjects = new Map<string, string>();
  #gitHubAccounts = new Map<string, GitHubAccount>();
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
    this.#clients.set(DEFAULT_CLIENT.clientId, {
      ...DEFAULT_CLIENT,
      redirectUris: [],
      anyLoopbackRedirect: true,
      redirectOrigins,
    });
    for (const client of options.clients ?? []) this.registerClient(client);
    this.#clients.set(this.githubApp.clientId, {
      clientId: this.githubApp.clientId,
      clientSecret: this.githubApp.clientSecret,
      redirectUris: [],
      anyLoopbackRedirect: true,
      redirectOrigins,
    });

    const authz = new AuthorizationServer(this);
    this.#routes = [...new OidcProvider(this, authz).routes(), ...new FakeGitHub(this, authz).routes(), ...this.githubApp.routes(), ...this.workloads.routes()];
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
    const { privateKey, publicKey } = await generateKeyPair('RS256', { extractable: true });
    this.privateKey = privateKey;
    this.publicJwk = { ...(await exportJWK(publicKey)), kid: this.kid, alg: 'RS256', use: 'sig' };
    await this.workloads.start();
    await this.githubApp.start();

    this.#server = createServer((req, res) => {
      if (req.url?.startsWith('/dev/mint')) {
        const url = new URL(req.url, this.origin);
        const audience = url.searchParams.get('aud') ?? this.defaultAudience;
        const email = url.searchParams.get('email');
        const commonName = url.searchParams.get('common_name');

        const requested = Number(url.searchParams.get('expires_in'));
        const expiresIn =
          Number.isInteger(requested) && requested > 0 ? requested : undefined;

        const minted = commonName
          ? this.mintServiceToken({ audience, commonName, expiresIn })
          : this.mintUserToken({ audience, email: email ?? 'admin@acme.example', expiresIn });

        minted.then((token) => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ token }));
        });
        return;
      }
      if (req.url === '/cdn-cgi/access/certs') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: [this.publicJwk] }));
        return;
      }
      this.#dispatch(req, res);
    });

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
    this.#clients.set(client.clientId, {
      clientId: client.clientId,
      clientSecret: client.clientSecret,
      redirectUris: [...client.redirectUris],
      anyLoopbackRedirect: false,
      redirectOrigins: [],
    });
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
    for (const [email, account] of this.#gitHubAccounts) {
      if (account.login.toLowerCase() === wanted) return email;
    }
    return PERSONAS.find((p) => this.gitHubUserFor(p.email).login.toLowerCase() === wanted)?.email;
  }

  async mintIdToken(opts: {
    clientId: string;
    email: string;
    nonce?: string;
    authTime?: number;
    expiresIn?: number;
  }): Promise<string> {
    const email = normalizeEmail(opts.email);
    return this.#sign(
      {
        sub: this.subjectFor(email),
        auth_time: opts.authTime ?? Math.floor(Date.now() / 1000),
        ...(opts.nonce !== undefined && { nonce: opts.nonce }),
        email,
        email_verified: true,
        name: displayName(email),
      },
      { audience: opts.clientId, expiresIn: opts.expiresIn ?? 600 },
    );
  }

  async mintUserToken(opts: {
    audience: string;
    email?: string;
    sub?: string;
    issuer?: string;
    expiresIn?: number;
    notBefore?: number;
    key?: CryptoKey;
  }): Promise<string> {
    return this.#sign(
      {
        email: opts.email ?? 'admin@acme.example',
        sub: opts.sub ?? '0f9a1c2e-1111-2222-3333-444455556666',
        identity_nonce: 'devnonce',
      },
      opts,
    );
  }

  async mintServiceToken(opts: {
    audience: string;
    commonName?: string;
    issuer?: string;
    expiresIn?: number;
    key?: CryptoKey;
  }): Promise<string> {
    return this.#sign(
      {
        sub: '',
        common_name: opts.commonName ?? 'e367826f93b8d71185e03fe518aff3b4.access',
      },
      opts,
    );
  }

  #dispatch(req: IncomingMessage, res: ServerResponse): void {
    const url = new URL(req.url ?? '/', this.origin);
    const matches = this.#routes.filter((route) =>
      typeof route.path === 'string' ? route.path === url.pathname : route.path.test(url.pathname),
    );
    if (matches.length === 0) {
      res.writeHead(404).end();
      return;
    }
    const route = matches.find((r) => r.method === req.method);
    if (!route) {
      res.writeHead(405, { allow: matches.map((r) => r.method).join(', ') }).end();
      return;
    }
    route.handler(req, res, url).catch((error: unknown) => {
      console.error(error);
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
  }

  async #sign(
    claims: JsonObject,
    opts: {
      audience: string;
      issuer?: string;
      expiresIn?: number;
      notBefore?: number;
      key?: CryptoKey;
    },
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    const expiresIn = opts.expiresIn ?? 900;

    const jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid: this.kid })
      .setIssuedAt(now)
      .setIssuer(opts.issuer ?? this.issuer)
      .setAudience(opts.audience)
      .setExpirationTime(now + expiresIn);

    if (opts.notBefore !== undefined) jwt.setNotBefore(now + opts.notBefore);

    return jwt.sign(opts.key ?? this.privateKey);
  }
}
