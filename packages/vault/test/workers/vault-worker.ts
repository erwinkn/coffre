// The vault Worker as a deployment writes it: its entrypoint, its signer,
// and the binding between them. Its fetch plays the app's side of a reveal
// (POST), a peek (PUT), a write (PATCH), a sign-in (`/signin`) and `about`
// (GET /about), as the app's routes do them: the token hashed, never looked
// up, and the vault called over a service binding. `/signer` asks the signer
// how it stands: the one the vault calls, or the object its body names, or,
// past the object's own calls, what it keeps, or its alarm fired. `/logs`
// gives the lines the isolate logged of its calls' time on the database.
import type { NewPasskey, Touch } from '@coffre/core/passkeys';
import type { Account, Vault as Contract } from '@coffre/core/vault';

import { createDatabase } from '@coffre/db';
import { HyperdrivePool } from '@coffre/db/hyperdrive';
import { sql } from 'drizzle-orm';

import { CoffreSigner as Signer, postgres, vault } from '../../src/cloudflare.ts';
import { verifyPasskeyAssertion, verifyPasskeyRegistration } from '../../src/passkeys.ts';
import { SIGNER, signerOf, type SignerNamespace } from '../../src/cloudflare-signer.ts';

/** The vault's signer, as it exports it, counting how often the vault asked whether the database is adopted. */
export class CoffreSigner extends Signer {
  #asked = 0;
  override adopt(): Promise<boolean> {
    this.#asked += 1;
    return super.adopt();
  }
  asked(): number {
    return this.#asked;
  }
  /** Its storage, every key and value, and when its alarm is set. */
  async kept(): Promise<unknown> {
    return { storage: JSON.stringify([...this.ctx.storage.kv.list()]), alarm: await this.ctx.storage.getAlarm() };
  }
  /** Its alarm, as the runtime fires it. */
  ring(): Promise<void> {
    return this.alarm();
  }
}

/** What the isolate's calls logged of their time on the database (`coffre: database …`), as `console.log` writes it. */
const timings: string[] = [];
const log = console.log.bind(console);
console.log = (...args: unknown[]) => {
  if (typeof args[0] === 'string' && args[0].startsWith('coffre: database')) timings.push(args.map(String).join(' '));
  log(...args);
};

type Env = { VAULT_HYPERDRIVE: { connectionString: string }; VAULT_KEY_ID: string; VAULT_KEY: string; SIGNING_KEY?: string; SIGNER_NAME?: string; PING?: string; VAULT: Contract; SIGNER: SignerNamespace };

export const Vault = vault((env: Env) => ({
  database: postgres(env.VAULT_HYPERDRIVE),
  kek: { id: env.VAULT_KEY_ID, key: env.VAULT_KEY },
  ...(env.SIGNING_KEY === undefined ? {} : { signingKey: env.SIGNING_KEY }),
  ...(env.SIGNER_NAME === undefined ? {} : { signerName: env.SIGNER_NAME }),
  ping: env.PING === 'true',
  owners: ['root@acme.example'],
  workloads: null,
}));

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (new URL(request.url).pathname === '/passkeys') {
      const { registration, assertion, expected } = await request.json() as {
        registration: NewPasskey; assertion: Touch; expected: { origin: string; rpId: string; purpose: string };
      };
      const key = await verifyPasskeyRegistration(registration, expected);
      if (!key.ok) return Response.json({ error: key.reason });
      const proof = await verifyPasskeyAssertion(assertion, { ...expected, publicKey: key.publicKey, algorithm: key.algorithm });
      return Response.json(proof.ok ? { ok: true } : { error: proof.reason });
    }
    // A query on the database inside its own transaction, as no code may make: refused at once, here in workerd too.
    if (new URL(request.url).pathname === '/query-outside-transaction') {
      const pool = new HyperdrivePool(env.VAULT_HYPERDRIVE.connectionString);
      const db = createDatabase(pool);
      try {
        await db.transaction(async () => db.execute(sql`select 1`));
        return Response.json({ error: 'the query ran' });
      } catch (error) {
        return Response.json({ error: error instanceof Error ? `${error.name}: ${error.message}` : String(error) });
      } finally {
        await pool.end();
      }
    }
    // The vault's configuration, as GET /audit/keys asks it: no token, and nothing read.
    if (new URL(request.url).pathname === '/logs') return Response.json(timings);
    if (new URL(request.url).pathname === '/about') return Response.json(await env.VAULT.about());
    if (new URL(request.url).pathname === '/signer') {
      const { name, ask } = (await request.json()) as { name?: string; ask?: 'kept' | 'ring' };
      const signer = signerOf(env.SIGNER, name ?? env.SIGNER_NAME ?? SIGNER) as unknown as CoffreSigner;
      if (ask === 'kept') return Response.json(await signer.kept());
      if (ask === 'ring') {
        await signer.ring();
        return Response.json({});
      }
      try {
        return Response.json({ ...(await signer.status()), asked: await signer.asked() });
      } catch (error) {
        return Response.json({ error: error instanceof Error ? error.message : String(error) });
      }
    }
    const bearer = /^Bearer (\S+)$/.exec(request.headers.get('authorization') ?? '')?.[1];
    if (bearer === undefined) return Response.json({ refused: 'unauthenticated' }, { status: 401 });
    const { path, keys, values, account } = (await request.json()) as { path: string; keys?: string[] | null; values?: Record<string, string>; account?: Account };
    const [project, environment] = (path ?? '/').split('/') as [string, string];
    // `sha256:<hex>`: a token known by its hash alone, as a fixture of 0.14's rows knows it.
    const hash = bearer.startsWith('sha256:') ? bearer.slice('sha256:'.length) : Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(bearer))).toString('hex');
    const shown = { token: hash, proof: null, request: crypto.randomUUID(), ip: request.headers.get('cf-connecting-ip') };
    try {
      const answer = account !== undefined
        ? await env.VAULT.change({ op: 'signin', request: shown.request, ip: shown.ip, account, session: { token: shown.token, minutes: 60, label: null }, replaces: null })
        : request.method === 'PATCH'
        ? await env.VAULT.change({ ...shown, op: 'secret.write', project, environment, keys: Object.entries(values!).map(([key, value]) => ({ key, value })) })
        : request.method === 'PUT'
          ? await env.VAULT.peek({ ...shown, project, environment, mine: false, keys: keys ?? null, purpose: 'reveal', upstream: null })
          : await env.VAULT.use({ ...shown, project, environment, mine: false, keys: keys ?? null, purpose: 'reveal', upstream: null });
      return Response.json(answer, { status: !('refused' in answer) ? 200 : answer.refused === 'unauthenticated' ? 401 : answer.refused === 'adopting' ? 503 : 403 });
    } catch (error) {
      // Its code too, as the app reads it on the other side of the binding (`isUnavailable`).
      const code = (error as { code?: unknown }).code;
      return Response.json({ error: error instanceof Error ? error.message : String(error), ...(typeof code === 'string' ? { code } : {}) }, { status: 500 });
    }
  },
};
