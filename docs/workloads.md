# Workloads

A workload is an app or a job that uses coffre without a person: a server on
Railway, a pod, a Lambda, a CI run. It proves who it is with its platform's
own identity and gets a session bound to a key that never leaves its
process. The session is use-only. The app calls Stripe or OpenAI through
coffre, which adds the real key on the way out, so the app never holds it.
The platform's variable store holds nothing, or a single enrollment code on
a platform that has no identity to prove.

On Railway, with Node:

```ts
import { workload, enrollment } from '@coffre/client/workload';

const coffre = await workload({ url: 'https://secrets.acme.example', service: 'api-prod', proof: enrollment(process.env.COFFRE_ENROLL) });
const charge = await coffre.credential('stripe').fetch('/v1/charges', { method: 'POST', body: new URLSearchParams({ amount: '2000', currency: 'eur' }) });
```

Someone who copies Railway's variables gets `COFFRE_ENROLL`. It works only
through coffre, raises an alert the moment it is used, and stops working once
the next deploy promotes a new code. Stripe's key was never there to copy.

The SDK, `coffre serve` and key-bound `coffre run` support enrollment
codes. Use `coffre trust --enrollment` to configure the service and
`coffre enroll` to issue a code for a deploy. The Workers
binding is: its `fetch` (0.16.10), and its RPC methods `sign`, `verify` and
`presign` ([below](#over-rpc-sign-verify-presign)); `mint` comes with minting. `coffre
freeze` is built (0.16), and `verify` (0.14.3,
[below](#inbound-webhooks-verify)). Until an instance
answers the workload exchange, `coffre --service … run` falls back to the
bearer exchange [ci.md](ci.md) describes.

Workloads use the built-in `/use` and `/compute` routes. Configure the credentials they can use in the deployment’s `proxy` option.

## The SDK: Node, Bun, Deno

`@coffre/client/workload` has no dependencies and runs on Node 20 and later,
Bun and Deno. The common case is two lines:

```ts
import { workload, kubernetes } from '@coffre/client/workload';

const coffre = await workload({ url: 'https://secrets.acme.example', service: 'api-prod', proof: kubernetes() });
```

| Option | What it is |
|---|---|
| `url` | The instance, `https://secrets.acme.example`. |
| `service` | The service account it signs in as, `api-prod` or `token:api-prod`. |
| `proof` | How it proves who it is: `kubernetes()`, `aws()`, `gcp()`, `azure({ audience })`, `fly()`, `vercel()`, `github()`, `oidc(token)` or `enrollment(code)`. |
| `place` | Which environment `url()`, `credential()` and `read()` mean when the binding reaches several: `market/prod`. |
| `fetch` | The `fetch` it sends with, for tests or odd runtimes. |
| `log` | Where it says what it is waiting for. Standard error unless set. |

`workload()` rejects with a `CoffreError` if the first exchange is refused.
The error carries the status and the server's reason, as `superseded` or
`source`.

### Typed application environment

Use [an application schema](../packages/client/README.md#proxy-credentials-and-workloads)
to combine a secret this process must read with a proxy it can use.

```ts
import { defineEnv } from '@coffre/client/env';

const schema = defineEnv({
  WEBHOOK_SECRET: { type: 'string', secret: true },
  STRIPE: { type: 'credential', name: 'stripe' },
});
const env = await schema.load(coffre);
const response = await env.STRIPE.fetch('/v1/balance');
```

Here the binding must list `WEBHOOK_SECRET` in `reads`. Only that key
is requested in the reveal. The Stripe call uses
`coffre.credential('stripe')`, with the session’s proofs and renewal.
`coffre.place()` returns the selected environment or asks you to choose
one if the session reaches several. Under `coffre run`, use
`schema.parse(process.env)` with the same schema.

### Any SDK that takes a base URL

```ts
import OpenAI from 'openai';

const openai = new OpenAI({ apiKey: 'coffre', baseURL: coffre.url('openai'), fetch: coffre.fetch });
```

`coffre.url('openai')` is `https://secrets.acme.example/use/openai`, or
`…/use/market/prod/openai` when the session reaches several environments.
`coffre.fetch` signs every request under `<url>/use/` (method, URL, query,
headers and body) and passes any other request through untouched. The
`apiKey` is only there because OpenAI's constructor wants one. `coffre.fetch`
replaces the `Authorization` header with the session's, and coffre's proxy
puts the real key in its place.

### One credential

```ts
const stripe = coffre.credential('stripe');
const refund = await stripe.fetch('/v1/refunds', { method: 'POST', body: new URLSearchParams({ charge: 'ch_1' }) });

const signature = await coffre.credential('dfns-key').sign(challenge);               // base64url; the private key stays in coffre
const valid = await coffre.credential('stripe-webhook').verify(rawBody, stripeSignature); // the webhook secret is never read
const sealed = await coffre.credential('payer-session').encrypt(token, rowId);        // AES-256-GCM: { iv, ciphertext, tag }, coffre's IV
const opened = await coffre.credential('payer-session').decrypt(sealed, rowId);       // the bytes, or null for anything that does not open
const { url } = await coffre.credential('s3').presign('/uploads/report.pdf', { expiresIn: 900 });
const { token } = await coffre.credential('github').mint<{ token: string }>();        // where the binding lists the minter
```

A credential's `fetch` reaches its own upstream only: a path that climbs out of
it (`/../stripe/…`, from an object key or a file name) is refused before
anything is sent. `presign` gives the upstream's own URL, usable by anyone
until `expiresAt`.
`mint` answers only where the binding's `reads` lists the minter.

### Inbound webhooks: `verify`

A provider signs each webhook with a secret it shares with the app. With
`verify`, the secret stays in coffre: the deployment lists it among the
credential proxy's `verifiers`, with how the provider writes its signature,

```ts
verifiers: {
  yousign: hmac('YOUSIGN_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }),   // x-yousign-signature-256
  dfns: hmac('DFNS_WEBHOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }),         // x-dfns-webhook-signature
},
```

and the app hands coffre the body exactly as it came, with the header:

```ts
// NestFactory.create(AppModule, { rawBody: true }), so that req.rawBody is the bytes the provider signed.
const signature = req.headers['x-dfns-webhook-signature'];
if (typeof signature !== 'string' || !(await coffre.credential('dfns').verify(req.rawBody, signature))) throw new UnauthorizedException();
const { timestampSent } = JSON.parse(req.rawBody.toString());
if (!(Math.abs(Date.now() / 1000 - timestampSent) <= 300)) throw new UnauthorizedException();
```

- **The raw body.** `JSON.stringify(req.body)` is not what the provider
  signed whenever its spacing or key order differ: pass the bytes.
- **The answer is yes or no.** Coffre compares in constant time and says
  nothing more, whatever is wrong with the signature. A replay check, such
  as DFNS's five minutes on `timestampSent`, stays in the app, which reads
  the body anyway; write it to fail when the field is missing.
- **From any language,** through `coffre serve`: `POST
  http://127.0.0.1:7300/use/market/prod` with `{"verify": {"credential":
  "dfns", "message": "<the body, base64url>", "signature": "<the header>"}}`
  answers `{"valid": true}` or `{"valid": false}`.
- **Bounded.** A body is 64 KiB at most unless the `hmac()` says `maxBytes`,
  up to 1 MiB; past it, 413, and `verify` throws: answer the provider 413
  too, so that it does not retry a body that will never pass.
- **Cheap.** The secret is opened once a minute per session and logged
  then, as a credential's key is: a warm `verify` is one statement and no
  vault call.

An HMAC among `signers` signs too (`credential('iframe-token').sign(payload)`,
as its scheme writes the signature) and checks its own signatures. A
verifier never signs, so a stolen session cannot forge the provider's calls.

### A long message to sign: SumSub's document upload

SumSub signs each request as HMAC-SHA256(secret, `ts + method + path + body`),
hex, and a document upload's body is the whole file. The deployment lets its
signer take one (`hmac('SUMSUB_SECRET_KEY', { encoding: 'hex', maxBytes: 11 *
1024 * 1024 })`, 12 MiB at most), and the app signs the bytes it will send:
`ts + method + path`, then the multipart body, boundary and all, as one
message: `await coffre.credential('sumsub-key').sign(message)`.

A message past 1 MiB goes raw: its bytes are the request's body, which coffre
signs as they come and never holds, and the signature answers once they match
the `Content-Digest` the SDK declares and the proof signs. From another
language, through `coffre serve`: `POST
http://127.0.0.1:7300/use/market/prod?sign=sumsub-key` with `Content-Type:
application/octet-stream`, `Content-Length` and `Content-Digest:
sha-256=:<base64>:`, the message as the body, answers `{"signature": "…"}`.

### A key in the body

Some upstreams take their key in a body field: Turnstile's siteverify takes
its `secret` there, and Firebase's token refresh its `refresh_token`. The
credential names that field, `form('secret', '{TURNSTILE_SECRET_KEY}')` or
`json('secret', …)`. The app sends its usual body, of the rule's type, with
anything in that field, and coffre replaces it. For the `form()` rule:

```ts
const verdict = await coffre.credential('turnstile').fetch('/siteverify', {
  method: 'POST',
  body: new URLSearchParams({ secret: 'coffre', response: token, remoteip }),
});
```

The field must be there exactly once, in a body of the rule's type, 64 KiB
and 256 fields at most. Every other byte goes on as the app sent it. The proof signs the
body as sent, and coffre recomputes the `Content-Digest` of the body that
goes out.

### `read`: the escape hatch

```ts
const sid = await coffre.read('TWILIO_SID');                  // in the session's place
const name = await coffre.read('market/staging/APP_NAME');    // in another it reaches
```

A workload reads plain values, and the secrets its binding lists in `reads`.
Anything else rejects with a `CoffreError` whose reason is `use_only`. For a
binding that gives `viewer` on `market/prod`:

| Key in `market/prod` | Without `reads` | With `STRIPE_WEBHOOK_SECRET` in `reads` |
|---|---|---|
| `TWILIO_SID`, plain | read | read |
| `STRIPE_SECRET_KEY`, secret | use | use |
| `STRIPE_WEBHOOK_SECRET`, secret | use | read, and the binding's page says "exposed if Railway is breached" |
| `DATABASE_URL`, sensitive | use, through the tunnel | read only if listed and an Owner of `market` made the binding |

`reads` belongs to a binding, so the same service can read nothing on
Cloudflare and hold one webhook secret on Railway. Most reads have a
use-only replacement: `verify`, `sign`, or the tunnel. Outside the SDK,
the sidecar answers the same reads over HTTP
([`/read/`](#values-in-memory-read)).

### `write`: a key the workload keeps

```ts
await coffre.write('rehearsals/prod/COPY_7F3K', JSON.stringify({ password, cert }));
await coffre.write('rehearsals/prod/COPY_7F3K', null); // archives it, its versions kept
```

A workload writes a key where its grant holds `secret.write`, and archives
one, `null`, where it holds `secret.archive`: a bare `KEY` is in the
session's place, `<project>/<environment>/KEY` in another its scope
reaches. What it writes, it reads back only as `read` does. A role that
writes and archives and reads nothing (`coffre roles set keeper
--permissions write,archive --protected write,archive`) lets a workload
hand people what it made, a database copy's password, that it never reads
again. Its proof signs the request's method and URL, as every call to
coffre's API is held.

### The AWS SDK

```ts
import { S3Client } from '@aws-sdk/client-s3';
import { fromCoffre } from '@coffre/client/workload';

const s3 = new S3Client({ region: 'eu-west-3', credentials: fromCoffre(coffre, 'aws') });
```

`fromCoffre` mints a session from the `aws` minter and keeps it until a
minute before it expires. The parent keys stay in coffre, and the binding
must list the minter. For ordinary calls, prefer a credential coffre signs
with SigV4 itself, so nothing leaves. Delivered minting is for traffic that
should not pass through coffre, such as gigabyte S3 objects.

### Postgres

```ts
import pg from 'pg';
import { connect } from '@coffre/client/workload/postgres';

const pool = new pg.Pool({ stream: () => connect(coffre, 'db') });
```

`connect` gives node-postgres a stream over the tunnel's WebSocket, signed
by the session. There is no listener, no password and no database URL in
the app: coffre logs in to the database. It uses the runtime's own
`WebSocket` (Node 22 and later, Bun, Deno). Node 20 has none, so pass the
`ws` package's: `connect(coffre, 'db', { WebSocket })`. A coffre on Workers
paces the bytes both ways. One on Node does not, and only the `ws` package's
WebSocket can pause it while the app reads nothing, so pass that one there
for results larger than memory.

### `narrow`

The SDK exposes this method. The server still returns HTTP 501 at
`/api/auth/workload/narrow`.

A part of the app that needs less, such as an AI agent's tool sandbox, gets
a session with less:

```ts
const refunds = await coffre.narrow({ credentials: ['stripe'], methods: ['POST'], paths: ['/v1/refunds'], expiresIn: 600, label: 'refund-agent' });
await refunds.credential('stripe').fetch('/v1/refunds', { method: 'POST', body });
```

The child has a key of its own. It reaches only what both it and its parent
allow, matches `paths` by whole segments (`/v1/refunds` admits
`/v1/refunds/re_1`, never `/v1/refundsX`), cannot read, mint or renew, and
ends when its parent ends. For a child in another process, that process
makes the key and sends only its public half:
`coffre.narrow({ …, key: publicJwk })` answers `{ token, expiresAt }`, which
it uses with its own key.

`await coffre.close()` logs out, and the session's children end with it.

### What the SDK does on its own

- **Renews** at half-life, every 30 minutes for an hour-long session. An
  enrollment session lasts 90 seconds past its last renewal and renews every
  30 seconds, so a crashed process is gone from coffre within 90 seconds.
- **Proves again** with a fresh platform proof and the same key at 90% of
  the way to the session's hard end, `notAfter` (24 hours by default).
  Requests in flight finish on the old session.
- **Recovers a lost session.** If renewal is refused (revoked, frozen) or a
  process slept past expiry, as Lambda does between invocations, it proves
  again before the next request, with backoff from 1 second to a minute,
  and at least as long as coffre's `Retry-After` when it refused the
  proof (5 seconds when it could not answer).
  A superseded enrollment code is final.
- **Signs with the newest nonce**, and sends a request once more if coffre
  asks for a fresh one. A stream cannot be sent twice, so it goes with a
  nonce under 100 seconds old.
- **Declares the body's digest.** A proof signs the body's SHA-256, so the
  SDK reads a body whole before it sends it, and sends its digest with it,
  `Content-Digest: sha-256=:<base64>:` (RFC 9530), and its length. Coffre
  then streams the body to the upstream instead of reading it whole, up to
  95 MiB (below). A stream that already declares both, as `coffre serve`
  sends one, goes as it is, never read here. A `Content-Digest` the app set
  itself stays as it is: a SHA-256 in it is the body's line, and one
  without (`sha-512` alone) declares nothing to coffre, so the body is read
  whole, up to 16 MiB.
- **Waits** for an enrollment code that is `full` (up to 5 minutes), for a
  person to approve a pending session (up to 10 minutes, every 5 seconds),
  and for the kubelet to write the next projected token when the file still
  holds the one already used, at a renewal or after a restart (up to 10
  minutes). It says so once on standard error, or through `log`.
- **Follows redirects hop by hop**, signing each hop within coffre afresh,
  and sending a hop elsewhere with the app's own headers alone, never the
  session's, and, as fetch does, without the app's `Authorization` and
  `Cookie` once it leaves the origin. Its own calls to coffre, the
  exchange above all, follow no redirect.
- **Logs out on `SIGTERM`**, every session it proved, then lets the signal
  end the process if no other handler is listening. `close()` does the same
  on demand, waits at most 3 seconds for coffre to confirm, and rejects if
  it did not. A process that stops its own way passes `sigterm: false` and
  calls `close()` itself.

### What never happens

- The key is a P-256 key made with WebCrypto as non-extractable:
  `exportKey` rejects. The key, the session token and the nonce live in
  `workload()`'s closure and nowhere else.
- Nothing is written to disk or to the environment.
- No proof crosses plain HTTP: `workload()` takes an `https` URL, or an
  `http` one on this machine.
- `enrollment(code)` deletes the code from `process.env`, under whatever
  name held it, so the app's own environment dumps stop showing it. The
  platform's store still holds it.

## Each platform

Each section shows the app's side and the trust binding beside it. The binding pins the claims that
name one workload by IDs the platform never reuses.

### Railway, Render, a VM

These platforms sign nothing, so CI mints an enrollment code for each
deploy, and the platform holds it.

```sh
coffre trust api-prod --enrollment --replicas 2 --source 162.220.232.0/24 --minted-by deploy --apply
```

```sh
# CI, each deploy, as the service --minted-by names
railway variables --set "COFFRE_ENROLL=$(coffre enroll api-prod)" --service api --environment production
railway up --service api --environment production
coffre enroll api-prod --promote <code-id>    # once the deploy is healthy: the old code's sessions drain within 90 s
```

Minting writes the code to stdout and its ID to stderr. Use `--json` to read
`id`, `code`, `hint` and `expiresAt` together. Set a shorter lifetime with
`--expires 4h`. The default is the binding's session lifetime (30 days unless
configured). `coffre enroll api-prod --list` shows hints and active session
counts. Add `--binding <id>` when the service has several enrollment bindings.
Promotion supersedes every other outstanding code on the binding.
On GitHub Actions, `coffre --url <url> --service deploy enroll api-prod`
uses a key-bound session when the instance trusts the job as a workload.
This works on a `useOnly` deployment.

The app is the opening example. In another language, pipe the code to the
sidecar, which reads it from standard input and never from an argument:

```sh
printf %s "$COFFRE_ENROLL" | coffre serve --url https://secrets.acme.example --service api-prod --proof enrollment
```

Set `--replicas` to exactly what runs. A code admits twice that many
sessions, so a deploy can overlap old and new instances, and every new
session raises an `enrolled` alert naming its address. `--source` narrows
where a copy works from, but on Railway it is not proof of anything:
Railway's static outbound addresses may be shared with other customers. It
holds where the addresses are yours, such as a NAT gateway or a VM's static
IP. A coffre on Node needs `clientAddress(request)` configured for any
binding with sources. A rolled-back deploy needs a fresh code once its previous code has been superseded.

### Cloudflare Workers

A Worker in the same account binds coffre's entrypoint, and its deploy
configuration names the service. There is nothing to prove and nothing to
store: the Worker never holds the credential's value, only what the
upstream answers.

```jsonc
// the app's wrangler.jsonc
"services": [{ "binding": "COFFRE", "service": "coffre", "entrypoint": "CoffreWorkload", "props": { "service": "edge-api" } }]
```

```ts
// the app Worker: OpenAI's SDK through coffre, no key anywhere
const openai = new OpenAI({ apiKey: 'coffre', baseURL: 'https://coffre/use/openai', fetch: (input, init) => env.COFFRE.fetch(new Request(input, init)) });
```

```sh
coffre trust edge-api --cloudflare --scope market/prod=viewer
```

coffre's deployment exports the entrypoint,
`export const CoffreWorkload = coffre.Workload` (`coffre init` writes it),
and the host in the URL is ignored: the binding is the route. Only
`/use/<credential>/<path>` and `/use/<project>/<env>/<credential>/<path>`
answer, along with `POST /compute` and `POST /compute/<project>/<env>` for computations;
the API, a plan and a tunnel do not.

If the Worker always uses `market/prod`, name it in the call.

```ts
const sealed = await env.COFFRE.encrypt('box', bytes, { place: 'market/prod' });
const response = await env.COFFRE.fetch('https://coffre/use/market/prod/openai/v1/models');
```

With `place` or `/use/<project>/<env>/<credential>/…`, the app Worker
can ask the vault directly, skipping the database lookup that finds the
environment. The vault still checks access. The same shortcut applies to
a handle at a qualified URL. A DPoP session still needs its session lookup
to check the proof and find its gate, even with an explicit place.

Omit the place to follow the binding's single environment through a rename.
An explicit place keeps naming the old path until you update the caller.

What a call reaches:

- **The service its `props` name**, `edge-api` or `token:edge-api`,
  whatever the request carries: a handle or a session token sent along
  changes nothing, and goes no further than coffre (any coffre token in a
  header, the URL or the body is refused, 400). A binding with no `props.service` is refused, 403 `props`.
- **Where its `cloudflare` bindings' scopes reach, within its grants.** The
  service needs a live binding of profile `cloudflare`; with several, a call
  reaches what any of them does. `/use/<credential>` works when they name
  exactly one live environment. An empty scope, a whole project, several
  environments or a deleted one require an explicit place. The app reads
  the implicit route on every healthy call. During a database outage it
  can reuse a route it read in the last hour. An explicit place needs no
  remembered route. In either case the vault must still be able to serve
  the use. Other bindings (GitHub, Kubernetes) give this call nothing.
- **Use, never a value.** Each call is one `use` of the vault, purpose
  `use`. A plan (`GET /use/<project>/<env>`) is 403 `bound`, `reads` are
  never handed back, and a value the upstream echoes is redacted as for
  any caller.
- **The credential's rules and limit**, as for a session: an unmatched
  method or path is 403 `rule` before anything opens, and a `limit` is
  counted by the service's gate (`GATES`; a credential with a limit is
  refused, 503 `no_gate`, without one).
- **Freezes and revocations** at the next call, within the vault's memory:
  the instance's workloads, the service, or its binding.

The vault logs each use as the service's, naming the bindings it stood on
(`binding:<id>`) and no credential; the request has no address of its own.

#### Over RPC: `sign`, `verify`, `presign`

The same binding carries coffre's operations as methods, typed by
`CoffreBinding` (`import type { CoffreBinding } from
'@coffre/client/workload'`, then `COFFRE: CoffreBinding` in the Worker's
`Env`):

```ts
const signature = await env.COFFRE.sign('dfns-key', challenge);                     // base64url, or as an hmac() writes it
const valid = await env.COFFRE.verify('stripe-webhook', rawBody, stripeSignature);   // true or false
const { url, expiresAt } = await env.COFFRE.presign('s3', '/uploads/report.pdf', { expiresIn: 900 });
```

| Method | The operation it is | Answers |
|---|---|---|
| `sign(signer, message, { place?, purpose?, format? })` | `POST /compute[/<project>/<env>]` with `{ sign }`; past 1 MiB, raw, `?sign=` | the signature, a string |
| `verify(verifier, message, signature, { place?, purpose?, version? })` | the same with `{ verify }` | a boolean |
| `signBatch(signer, items, { place?, purpose? })` | the same with `{ sign: { …, items } }` (HMAC only) | `{ signature, version, alg }[]` |
| `verifyBatch(verifier, items, { place?, purpose? })` | the same with `{ verify: { …, items } }` | one `{ valid: true, version, stale }` or `{ valid: false }` per item |
| `jwks(signer, { place? })` | the same with `{ jwks }` | `{ keys }` |
| `presign(credential, path, { method?, expiresIn?, query?, place? })` | the same with `{ presign }` | `{ url, expiresAt }` |
| `encrypt(cipher, plaintext, { place?, aad?, purpose? })` | the same with `{ encrypt }` | `{ iv, ciphertext, tag, version, alg }` |
| `decrypt(cipher, sealed, { place?, aad?, purpose?, version?, details? })` | the same with `{ decrypt }` | `Uint8Array`, `{ plaintext, version, stale }`, or `null` |
| `rewrap(cipher, sealed, { place?, aad?, purpose?, version? })` | the same with `{ rewrap }` | `{ iv, ciphertext, tag, version, alg }` or `null` |
| `encryptBatch(cipher, items, { place?, purpose? })` | the same with `{ encrypt: { …, items } }` | `{ iv, ciphertext, tag, version, alg }[]` |
| `decryptBatch(cipher, items, { place?, purpose?, details? })` | the same with `{ decrypt: { …, items } }` | `(Uint8Array \| null)[]` or `(Decrypted \| null)[]` |
| `rewrapBatch(cipher, items, { place?, purpose? })` | the same with `{ rewrap: { …, items } }` | `(Rewrapped \| null)[]` |

A message is a string, sent as its UTF-8, or a `Uint8Array`. `place`,
`market/prod`, names the environment; without it, the one the service's
`cloudflare` bindings name, as `/use/<credential>` finds it. Each method
builds the HTTP form's request and sends it through the binding's own
route, so each call is one use of the vault, held to everything a `fetch`
is above, and logged as one. What comes back is what the operation makes,
never a value. A refusal rejects with the status, code and reason the
HTTP form answers: RPC carries an error's fields, not its class, so test
`error.name === 'CoffreError'`, then `error.status`, `error.code` and
`error.reason` (`404` for a signer the deployment does not name, `403`
with reason `frozen`, `429` with reason `limit`). An argument of the wrong
type, or a `place` that is not two slugs, is `400` with code
`bad_request`. Unlike a URL, `place` is always a place, even one whose
project shares a credential's name. `mint`
comes with minting.

Whoever can deploy Workers to the account can set any `props`, so keep
coffre in an account of its own if those people should not reach its
services. Preview builds keep the Worker's bindings: turn off
non-production branch builds, or bind previews to a service of their own.
Deploy with wrangler, since Cloudflare's API and Terraform may not carry
`props` yet.

### Kubernetes

A native sidecar holds the session, so an app restart keeps it, and the
single-use projected token is read once per pod.

```yaml
spec:
  serviceAccountName: api
  initContainers:
    - name: coffre
      image: ghcr.io/erwinkn/coffre-cli:0.16.2@sha256:…   # coffre's image, by its digest (below)
      restartPolicy: Always            # a native sidecar: an app restart keeps the session
      args: [serve, --url, https://secrets.acme.example, --service, api-prod, --proof, 'kubernetes:/var/run/secrets/coffre/token', --listen, '127.0.0.1:7300']
      volumeMounts: [{ name: coffre-token, mountPath: /var/run/secrets/coffre, readOnly: true }]
  containers:
    - { name: api, image: registry.acme.example/api:1.4.2 }   # its config: OPENAI_BASE_URL=http://127.0.0.1:7300/use/openai
  volumes:
    - { name: coffre-token, projected: { sources: [{ serviceAccountToken: { audience: https://secrets.acme.example, expirationSeconds: 600, path: token } }] } }
```

```sh
coffre trust api-prod --kubernetes …   # pins sub and kubernetes.io.serviceaccount.uid
```

For a private cluster, coffre takes the cluster's public keys with the
binding, as [kubernetes.md](kubernetes.md) does today. With the SDK
instead, mount the same volume in the app's container and use
`kubernetes()`, which reads `/var/run/secrets/coffre/token` unless given
another path. A projected token is spent once coffre takes it, so the SDK
never sends one coffre took: at a renewal, and when a restarted app finds
the last start's token (`replayed`), it waits for the kubelet's next, which
comes at 80% of the token's life (8 minutes with 600 seconds) on the
kubelet's next volume sync, which can land a minute or so late, after the
session's re-proof is due. It logs
`coffre: the token at <path> is already used; waiting for the next one`
once per wait, and the old session keeps serving until its token expires.
A token coffre did not take (a 503 while its database is out or it
migrates, a network failure) is not spent: the retry sends it again, so a
pod signs in again within a minute or so of coffre's return.

### ECS, Lambda, EC2, EKS

```ts
import { workload, aws, fromCoffre } from '@coffre/client/workload';

const coffre = await workload({ url: 'https://secrets.acme.example', service: 'ingest', proof: aws() });
const s3 = new S3Client({ region: 'eu-west-3', credentials: fromCoffre(coffre, 'aws') });
```

```sh
coffre trust ingest --aws arn:aws:iam::671742253563:role/ingest-task
```

`aws()` signs an STS `GetCallerIdentity` with the role's credentials and
sends coffre the signed request, never the credentials. The signature covers
the session key, so the proof works for that key only. Credentials come from
the environment, the ECS endpoint or IMDSv2, or from an AWS SDK provider,
`aws({ credentials: fromNodeProviderChain() })`. The binding names the role
by its unique `AROA…` ID. IAM users are refused. On Lambda, call
`workload()` outside the handler, so a cold start pays one exchange.

### Google Cloud Run

```ts
const coffre = await workload({ url: 'https://secrets.acme.example', service: 'web', proof: gcp() });
```

```sh
coffre trust web --gcp 104729384756102938475   # the service account's unique ID
```

`gcp()` asks the metadata server for an ID token of the default service
account, whose audience names the session key. A copied token is useless to
any other key. The same proof works on GKE and Compute Engine.

### Azure Container Apps, App Service, Functions

```ts
const coffre = await workload({ url: 'https://secrets.acme.example', service: 'web', proof: azure({ audience: 'api://coffre-acme' }) });
```

```sh
coffre trust web --azure --tenant <tid> --object <managed identity's object id> --audience api://coffre-acme
```

`audience` is coffre's Entra application ID URI. Entra mints only for a
registered audience, so the token cannot name the key (see the limits).
`azure({ audience, clientId })` picks a user-assigned identity.

### Fly

```ts
const coffre = await workload({ url: 'https://secrets.acme.example', service: 'api', proof: fly() });
```

```sh
coffre trust api --fly …   # pins org_id and app_id
```

`fly()` asks the machine's `/.fly/api` socket for a token naming the key.

### Vercel

```ts
const coffre = await workload({ url: 'https://secrets.acme.example', service: 'web', proof: vercel() });
```

```sh
coffre trust web --vercel …   # pins owner_id, project_id and environment
```

Turn on OIDC federation for the project. `vercel()` takes the function's
token from `VERCEL_OIDC_TOKEN` and exchanges it at Vercel for one whose
audience names the session key. Where the runtime gives the token only in
the request's `x-vercel-oidc-token` header, pass a function that returns the
latest one: `vercel(() => latestToken)`. Pin `environment` to `production`
to keep preview deployments out.

### GitHub Actions

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v4
  - run: coffre --url https://secrets.acme.example --service deploy run -- ./deploy.sh
```

In a GitHub Actions job, `coffre run` needs no `--proof`: it asks the runner
for an ID token naming the key. `--url` and `--service` go before the
command. `./deploy.sh` gets the plain values and the binding's `reads`,
`COFFRE_CREDENTIALS` with a local listener's URL for each credential, and a
local URL for each tunnel. A secret it may no longer read is named at once:

```text
coffre: market/prod: STRIPE_SECRET_KEY is used through coffre now; list it in the binding's reads if this job must hold it
```

In JavaScript, the proof is `github()`. The binding is the one
[ci.md](ci.md#github-actions) makes.

### GitLab CI

```yaml
deploy:
  id_tokens:
    COFFRE_ID_TOKEN:
      aud: https://secrets.acme.example
  script:
    - printf %s "$COFFRE_ID_TOKEN" | coffre --url https://secrets.acme.example --service api-deploy run --proof oidc -- ./deploy
```

`--proof oidc` reads the ID token from standard input. In JavaScript, the
proof is `oidc(process.env.COFFRE_ID_TOKEN)`. GitLab fixes the audience in the
job's YAML, so the token cannot name the key. It is spent once used, which
makes one session per job, ending at the token's own expiry. On an instance
without the workload exchange, keep the `coffre login --id-token` recipe in
[ci.md](ci.md).

### Capy, and any issuer whose `sub` names each run

Some issuers put the run's own ID in `sub`, so no exact `sub` names every
run of a project. Capy signs a token for each sandbox thread: its issuer is
`https://api.capy.ai/oidc/orgs/<org>`, its `sub`
`org/<org>/project/<project>/thread/<thread>`, beside `org`, `project`,
`thread`, `machine` and `user` claims. It writes the token to
`$CAPY_OIDC_TOKEN_FILE`, an hour-long token it serves for about 45 minutes
and replaces before it expires. Set the project's audience, in Capy's
Generic OIDC settings, to the instance's URL, then:

```sh
coffre trust capy-agent --issuer https://api.capy.ai/oidc/orgs/org_7Q --workload \
  --claim-prefix sub=org/org_7Q/project/prj_42/ --claim project=prj_42 --repeats --token-minutes 70 \
  --scope market/dev=viewer --apply
```

```sh
# in the sandbox
coffre --url https://secrets.acme.example --service capy-agent run --proof "oidc:$CAPY_OIDC_TOKEN_FILE" -- ./task.sh
```

- **`--claim-prefix <name>=<prefix>`** takes a claim that starts with the
  prefix and goes on after it: `org/org_7Q/project/prj_42/` takes
  `org/org_7Q/project/prj_42/thread/t_1`, and never
  `org/org_7Q/project/prj_423/thread/t_1`. Choose a delimiter that separates IDs in your issuer’s claim format. Coffre accepts
  `/`, `:`, `|` or `.` at the end and compares the prefix literally. With slash-separated IDs,
  `org/org_7Q/project/prj_42` is refused by `coffre trust`, the API and
  the vault. A token whose claim is the
  prefix alone, or no string, does not match. Only a `custom` binding
  (`--issuer`) takes a prefix: the platforms' profiles pin IDs their
  platform never reuses. Every other claim still matches exactly
  (`--claim project=prj_42`), and the token must match them all.
- **`--repeats`** says the issuer hands out the same token again until it
  expires. Coffre then never spends it, as it never spends Azure's, so a
  second `coffre run` in the sandbox signs in with the token the first one
  used. Without it, that second run is refused `replayed`. In exchange,
  the binding takes such a token only on these terms:
  - it lives `--token-minutes` at most, from its `iat` to its `exp`, an
    hour unless set, and is taken no later than that after its `iat`;
  - each session it makes ends at its `exp`;
  - its audience is the instance's URL and its issuer the binding's,
    signed by that issuer's keys, as for every token;
  - only a key-bound session's binding (`--workload`) repeats:
    `/api/auth/oidc`'s bearer credential, which reads values, still spends
    every token.
- **`--token-minutes <n>`**, beside `--repeats` alone, is how long the
  binding lets one of its tokens live: whole minutes, 60 unless set, 1440
  (a day) at most. It bounds the tokens coffre accepts, not those the
  issuer signs: a copy works until its token's `exp`, so this is the
  longest window a copy can have. Set it to the issuer's lifetime with a
  little room. Capy's tokens live exactly 3600 seconds, at the default's
  edge: should Capy sign them a second longer, every sign-in would be
  refused `too_long`. With 70, a token up to ten minutes longer still signs
  in, and a larger change at Capy is refused until you raise it. Repeating bindings use the same limit with uploaded and fetched keys. A
  non-repeating binding with uploaded keys retains a one-hour maximum lifetime.
  Excess lifetime is refused as `too_long`, and excess age since issuance as `too_old`.
- **`--proof oidc:<file>`** reads the token from the file before each
  sign-in, so a session's next proof sends the issuer's next token.
  `--proof oidc` still reads one token from standard input.

**What a copy of a repeating token does.** Without `--repeats`, a copy of
a token signs in only if it reaches coffre before the sandbox's own
sign-in, and once. With it, a copy, taken from the sandbox's disk or its
logs, signs in for any key until the token's `exp`, `--token-minutes`
after its issuer signed it at most, as many times as it is sent. Its sessions are
the binding's: use-only, within its scope, reading only its `reads`, and
each ends at that `exp`. `--source` narrows where a copy works from, where
the sandboxes' egress addresses are yours, and freezing the binding stops
its sessions at once (`coffre freeze`). Nor is a copy's use seen: where
a spent token's second use is refused `replayed`, a repeating one's signs
in, with no refusal and no alert. The log names the token by its hash in
each sign-in's `token.exchange` entry, beside the address it came from, so
an audit lists the sessions one token made. Nothing else changes: a prefix
admits only the `sub`s under it, an exact claim only its value, and no
binding takes a token of another issuer or audience.

**In the web UI.** A service account's Trust a workload, under Other
issuer, makes the same binding with no CLI step, but for
`--token-minutes`: its tokens live 60 minutes at most, the default, so a
Capy binding needs the command above for its 70. The form names no issuer
of its own: each field is one of the flags above and one field of the API's
request, which both send as they are. The issuer is `--issuer`. Each claim
is a row (`sub` first, then any others) that matches exactly (`--claim`)
or by its prefix (`--claim-prefix`), so a prefix applies to any claim, as
the API allows, not only `sub`. Pasted keys are `--jwks-file`, the
repeating-tokens checkbox is `--workload --repeats`, and Reaches is
`--scope` over the account's grants as it holds them, each kept or left
out, at its role or a smaller one: narrowing a project-wide grant to one of
its environments (`--scope market/dev=viewer` under `developer` on
`market`) is the CLI's alone, as it is for a service token. The form checks a prefix with the rule `coffre trust` uses
(`claimPrefix` in `@coffre/core/workloads`), and the server checks every
request again, whichever sent it. A claim's name and value in the form are
printable ASCII on one line (`0x20` to `0x7E`), typed or pasted; the name
is trimmed and the value goes as typed, spaces and all; any other value, a line break or `café`, goes with
`coffre trust --claim`. The review and the binding's Claims table say how
each claim matches (`is …`, `starts with …`) apart from its value, which
shows bare when it is plain ASCII, else in quotes, in escaped ASCII: a
value with a quote, a comma, a backslash, spaces a page would blur, or
any other character (`"caf\u00e9"`), so that two values, which coffre
matches byte for byte, never look alike. A claim named `__proto__` is
refused by the form and cannot be matched at all: the API's parser drops
it, and so does `--claim`.
`--source`, `--reads`, `--token-minutes` and a key-bound binding whose
tokens are spent are still made with `coffre trust`.

### Any language

Run the sidecar beside the app, or wrap the app's command:

```sh
coffre serve --url https://secrets.acme.example --service web --proof gcp --listen 127.0.0.1:7300
coffre --url https://secrets.acme.example --service web run --proof gcp -- ./server
```

## The sidecar: `coffre serve`

```sh
coffre serve --url https://secrets.acme.example --service api-prod \
  --proof kubernetes:/var/run/secrets/coffre/token --listen 127.0.0.1:7300 --tunnel db=127.0.0.1:7432
```

| Flag | What it does |
|---|---|
| `--url` | The instance. |
| `--service` | The service account. |
| `--proof` | `kubernetes[:<file>]`, `aws`, `gcp`, `azure:<audience>`, `fly`, `vercel`, `github`, `enrollment`, `oidc` or `oidc:<file>`. `enrollment` and `oidc` read their secret from standard input, never an argument or a variable; `oidc:<file>` reads the file before each sign-in. |
| `--listen` | Where the app reaches it: `127.0.0.1:7300` unless given, `[::1]:7300`, or `unix:<path>`. |
| `--tunnel` | `<name>=<host>:<port>`, a Postgres listener for the database tunnel `name`. Repeat it for each. |
| `--place` | Which environment the tunnels are in, `market/prod`, when the session reaches several. |

It signs in once, holds the session and its key in memory, and forwards each
request under `/use` or `/compute` to coffre, signed, with its method, path, query,
headers and body as the app sent them. `GET /read/…` answers a value the
session reads ([below](#values-in-memory-read)), and anything else
answers 404. It keeps no value, and writes no URL into the app's
environment: the app's own config names the listener.

**Bodies, and the sidecar's memory.** The proof signs the body's SHA-256
and goes out in the headers, so the sidecar reads a body whole before it
sends anything. It holds the body **in memory**, as the chunks it came in,
one copy, and hashes it as it comes. It never writes it to disk: a
signature or KYC document never lands on the pod's filesystem. It then
sends the chunks to coffre with the body's `Content-Digest` and length, and
coffre streams them to the upstream, checking the bytes against the digest
as they pass. A body is at most **95 MiB** (99,614,720 bytes), which the
sidecar refuses past with a 413 before sending anything. That is under the
100 MB (decimal) Cloudflare takes in one request on Free and Pro zones, so
a body near the limit gets coffre's answer, not the zone's. **Size the
sidecar's memory limit for the uploads you run at once**: the process's
own (about 120 MB at its peak in the test, signed in and idle), and up to
95 MiB more for each upload in flight. A 55 MB Yousign document raised the
sidecar's peak by 70 MB. A body goes to coffre as a stream, which the SDK
sends with a nonce under 100 seconds old: after a quieter spell than that, a
request first renews the session, one short call, so that a large body is
not sent twice for a stale nonce. If coffre still asks for a fresh one, the
sidecar sends the body again from what it holds. An app's own `Content-Digest` of another
algorithm (`sha-512`) keeps its member, and the sidecar adds its `sha-256`
beside it. An S3 upload, which
declares its own hash, streams through without being held, up to 5 GiB.

```sh
OPENAI_BASE_URL=http://127.0.0.1:7300/use/openai
DATABASE_URL=postgres://app@127.0.0.1:7432/app?sslmode=disable
```

Use `POST /compute` to sign, verify, presign, encrypt, decrypt, rewrap, or fetch a
`privateKey` signer's live public `jwks` in the one environment a session or
handle reaches. Name the environment with `POST /compute/<project>/<env>` when
it reaches several. `encrypt` and `sign` always use `current_version` and return
version and algorithm metadata (`alg`, plus deterministic RFC 7638 `kid` for
`privateKey` signers). `hmac()` accepts optional `hash: 'sha256' | 'sha512'`
(default `'sha256'`, returning `alg: 'hs512'` for SHA-512), and `privateKey`
`sign` accepts optional `format: 'der' | 'p1363'` (`'der'` by default; `'p1363'`
returns WebCrypto's raw 64-byte IEEE P1363 `r || s` for ECDSA P-256 and fails
closed with `400` on Ed25519, RSA, or HMAC). `decrypt` accepts an optional
`version` to read non-pruned historical versions and reports `stale` when
`version` differs from `current_version`, failing closed (`{ plaintext: null }`)
on pruned or unknown versions. `verify` checks the named version when `version`
is provided, or `current_version` alone by default when `version` is omitted
(so rotating a leaked secret invalidates old versions immediately and opens one
version); with opt-in `multiVersion: true` on `hmac()`, unversioned `verify`
checks the newest 32 non-pruned versions in constant time in a single vault
call (skipping malformed non-current historical versions, preferring the newest
match, and reporting `version` and `stale`). `jwks` similarly skips malformed
non-current historical versions while failing with `409` if `current_version`
itself is malformed. `rewrap` decrypts an older live version and re-encrypts
under `current_version` with a fresh random 96-bit IV in memory in one vault
call without ever returning plaintext, failing closed with `{ ciphertext: null }`
on pruned, unknown, or tampered inputs. `encrypt`, `decrypt`, and `rewrap` also
accept `items` (1 to 256 items, subject to the cipher's `maxBytes` total payload
cap) to execute an entire batch in one vault call and cache derived `CryptoKey`s
per `(version, purpose)` within the request. HMAC `sign` and `verify` also accept
1 to 256 items in one vault call. Each item carries a base64url `message` and can
override the batch's `purpose`. A verify item also carries a `signature` and
can select a `version`. Items without a version follow the verifier's usual
rotation policy. An explicit version can reach any unpruned version, even outside
the newest 32. The decoded messages together must fit both `maxBytes` and the
1 MiB JSON message limit. Results appear in input order under `items`.
Opt-in `hkdf: true` on
`aesGcm` or `hmac` requires a 1 to 128 character printable ASCII `purpose` on
every call and derives a 32-byte subkey with HKDF-SHA256 salted by
`SHA-256("coffre:hkdf:v1\0" + project + "\0" + environment + "\0" + credentialName)`.
The sidecar forwards both forms. Older clients can still POST to the corresponding
`/use` URLs. `GET /use/<project>/<env>` returns the plan. New projects
and project renames must use a slug distinct from every configured credential.
If an existing project shares an upstream credential's name, rename one before
using the plain plan URL for that project. A tunnel opens only for each
`--tunnel` named. Its password is empty: each WebSocket upgrade is signed by
the session instead.

Anything that can reach the listener uses the session, as anything in a
process can use the SDK's key. The boundary is the pod, or the container's
network namespace. On a shared machine, `--listen unix:/run/coffre/api.sock`
makes a socket of mode `0600`, which only the user running `coffre serve`
can open. `SIGTERM` or `SIGINT` logs out before the sidecar exits, so the
session ends with the pod.

`coffre --url <url> --service <name> run [--proof <proof>] [<project>/<env>…] -- <command>`
does the same for one command's life, on a port of its own, and the child
can use `credential(name)` from `@coffre/client/credential`.

### Values in memory: `/read/`

A value the app must hold, a database password or an encryption key, can
come from the sidecar at boot and live in the app's config object, never
in its environment:

```sh
curl -fsS http://127.0.0.1:7300/read/market/prod/ROOT_ENCRYPTION_KEY
curl -fsS http://127.0.0.1:7300/read/TWILIO_SID   # in --place, or the session's one environment
```

```python
from urllib.request import urlopen

def coffre(key: str) -> str:
    return urlopen(f'http://127.0.0.1:7300/read/market/prod/{key}').read().decode()

config = {'db_password': coffre('DB_PASSWORD'), 'root_key': coffre('ROOT_ENCRYPTION_KEY')}
```

`GET /read/<project>/<env>/<KEY>` answers 200 with the value as the whole
body, byte for byte (no JSON, no newline added), `Content-Type:
text/plain; charset=utf-8` and `Cache-Control: no-store`. `GET
/read/<KEY>` reads in `--place`, or in the session's one environment; a
session of several with no `--place` gets a 400 that names them. It is the
SDK's `read` ([above](#read-the-escape-hatch)) under the same rules: a
plain value, or a secret the binding lists in `reads`. Any other key gets
a 403 and no value:

```json
{ "error": "forbidden", "reason": "use_only", "message": "api-prod reads no STRIPE_SECRET_KEY in market/prod: it reads plain values and those its binding lists in reads, and uses every other through coffre" }
```

An environment the session does not reach gets a 404. A refusal of
coffre's, or a sign-in the session could not renew, keeps its status and
those of its codes (`error`, `reason`) coffre's API names, in the SDK's
own words, never the answer's. An answer that is no plan for the place
asked about (cut short, or a redirect) gets a 502 in the sidecar's own
words, never `use_only`. Each request reads the
environment's plan once, as the service: one request to coffre, sent
again if coffre asks for a fresh DPoP nonce, and after a sign-in when the
session is near its end. coffre's log records that read, of every value
the plan holds, the asked one or not. The vault skips an entry for a value it logged in the last
minute for the same session, in its own memory: replicas, each with its
own session, and calls another vault isolate answers log it again. Each
answer is the value as it stands. The sidecar keeps no value, and writes none in
its output, an error's included.

**Who may ask.** Anything that reaches the listener, at any time, as for
`/use/`: there is no token and no boot window. That gives nothing away,
because the same listener already forwards `GET /use/<project>/<env>`,
the session's plan, which carries every value it reads, and already uses
every credential and database the binding gives. A gate on `/read/` alone
would close nothing. Against env vars, the values reach fewer places:

| | Env vars | `/read/`, kept in memory |
|---|---|---|
| Who can read them later | Any process of the same user, from `/proc/<pid>/environ`, at any time | Any process in the pod that asks the listener, which already reaches them through `/use/`; in the app's memory, only a process allowed to trace it |
| Child processes | Inherit them all | Get none |
| Dumps of the environment (`env`, Node's diagnostic report, debug pages) | Carry them | Do not |
| A trace | None | The plan's reads in coffre's log, as the service |

Two gates were weighed and left out. A token the sidecar writes to a
shared volume of mode `0600` keeps out only processes of other users, the
pod's other containers, which reach the same values through `/use/`; to
mean anything it would have to gate `/use/` and the tunnels too, and every
SDK's base URL and database driver would then have to send it. Serving
each key only in a window after start breaks an app container that
restarts: a native sidecar outlives it, and the app would find its config
closed. To keep the listener to one user, `--listen unix:<path>` on a
volume both containers mount makes a socket only the sidecar's user opens,
for `/read/` and `/use/` alike; the app then runs as that user.

### The image

Each release publishes the CLI as an image, `ghcr.io/erwinkn/coffre-cli`,
for `linux/amd64` and `linux/arm64`, so a sidecar needs no image of its
own. Its entrypoint is `coffre`: the arguments are the command, and
`command: [coffre, serve, …]` works too.

```sh
docker run --rm ghcr.io/erwinkn/coffre-cli:0.16.2 --version
```

It is tagged with the version (`0.16.2`), its line (`0.16`, the newest
patch of it) and `latest` (the newest release). A tag can move; pin the
digest in anything that runs, as the Kubernetes example does.
`docker buildx imagetools inspect ghcr.io/erwinkn/coffre-cli:0.16.2`
prints it. Its signed provenance names the workflow run and the commit
that built it. Check that its signer is coffre's release workflow, since
any workflow in the repository could sign: on a release tag, as each
release builds its image, or on `main`, where an image is published again
for a version npm already has (a release from before the image, or a
failed image job). `main`, as its branch protection stands, takes changes only through pull
requests that pass Validate (admins aside), where a tag may name any commit, so `main` is no weaker a
signer than a tag:

```sh
gh attestation verify oci://ghcr.io/erwinkn/coffre-cli@sha256:… --repo erwinkn/coffre \
  --cert-identity-regex '^https://github\.com/erwinkn/coffre/\.github/workflows/release\.yml@refs/(heads/main|tags/v[0-9][0-9.]*(-[0-9A-Za-z.-]+)?)$'
```

The image's label `org.opencontainers.image.revision` names the CLI's
commit, its release tag's, and the attestation the commit that built the
image: the same for a release, `main`'s for an image published again. Each
image also carries its SBOM
(`docker buildx imagetools inspect … --format '{{json .SBOM}}'`).

Inside is npm's own tarball of that version, checked against its
integrity, on distroless Node 26 (Debian 13): no shell and no package
manager. It runs as uid 65532 (`nonroot`), which cannot change the CLI's
files. `coffre serve` keeps nothing on disk, so it runs with a read-only
root and no capabilities:

```yaml
securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
```

A command that saves a session, as `coffre login`, writes
`/home/nonroot/.coffre`, which needs a writable root or a volume there.
`coffre update` cannot update an image: run a new one. The kubelet's
`tcpSocket` probe dials the pod's address, not its loopback, so a probe of
a sidecar on `127.0.0.1` runs a command, and `node` is on the image's path:

```yaml
startupProbe:
  exec: { command: [node, -e, "require('net').connect(7300, '127.0.0.1').on('connect', () => process.exit(0)).on('error', () => process.exit(1))"] }
  periodSeconds: 2
  failureThreshold: 30   # a minute to sign in
```

Give the first sign-in time: a probe that gives up restarts the sidecar,
whose projected token its first attempt spent, so it waits for the
kubelet's next one, eight minutes with 600 seconds, and the app's
containers wait with it.

**Docker and Compose.** In a pod, the app and the sidecar share
`127.0.0.1`, where `coffre serve` listens unless told otherwise. Containers
on a Docker network each have their own, so there the sidecar listens on
`0.0.0.0` and the app names it by its service:

```yaml
# compose.yaml, on a Compute Engine VM (any proof works the same)
services:
  coffre:
    image: ghcr.io/erwinkn/coffre-cli:0.16.2@sha256:…
    command: [serve, --url, https://secrets.acme.example, --service, web, --proof, gcp, --listen, '0.0.0.0:7300']
    read_only: true
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
  api:
    image: registry.acme.example/api:1.4.2
    environment: { OPENAI_BASE_URL: 'http://coffre:7300/use/openai' }
    depends_on: [coffre]
```

`0.0.0.0` opens the session to every container on that network, as a pod
opens it to every container in the pod: keep the network to the app and
its sidecar (Compose's default network holds only its project's services),
and never publish the port (`ports:`, `-p`). A published port is open on
the host's interfaces, ahead of a host firewall such as ufw, to anyone who
reaches the host. Stopping the container sends `SIGTERM`, and the sidecar
logs out before it exits.

## Upstreams that accept only coffre

Use-only protects a value only if its upstream refuses that value from
anyone but coffre. If Stripe accepts the same key from anywhere, a copy from
an earlier exposure still works. By kind of credential:

| The upstream's credential | Make it accept only coffre by | Examples |
|---|---|---|
| Issues short-lived children from a parent | Minting. The parent stays in coffre's vault, and the upstream sees only children. | AWS (`AssumeRole`), GitHub App installations, R2 temporary credentials, GCP service-account impersonation, Azure client credentials |
| A static key whose issuer can pin a source address | Pinning coffre's egress. On Workers, through a credential's `egress`: a VPC Service to a fixed-address host, or Cloudflare's dedicated egress where the account has it. Never Cloudflare's shared addresses, which would admit every Worker. | Stripe restricted keys (IP allowlist), AWS IAM users (`aws:SourceIp`), Cloudflare API tokens (client IP filtering), most banking APIs (Schuman) |
| A static key that cannot be pinned | Keeping it in the vault. Mark it sensitive, list it in no binding's `reads`, and rotate it on a schedule through the provider's API. A copy from an earlier exposure works until that rotation. | OpenAI project keys, most SaaS API keys |
| A database password | The network. `pg_hba.conf` or a firewall admits the role only from coffre's address. Minted logins come later. | Postgres |
| A key the workload must hold | Reading it: listed in `reads`, and flagged on the binding's page. Prefer a key whose upstream can pin source addresses. | An SDK with no base URL |

## Limits

- **Code inside the process is the workload.** A malicious dependency can
  call the key's `sign` through the SDK, and root on the host can read the
  process's memory or a fresh projected token. Non-extractable stops the key
  from being copied out, not from being used in place. What bounds these
  cases is use: per-credential limits, `narrow`, alerts and freezes. Neither
  reads a value the binding does not list.
- **An enrollment code is detection, not prevention.** A copy enrolls, and
  shares the code's slots until a person acts on the alert or the next
  deploy promotes a new code. A thief who keeps reading the platform's
  store reads every new code too: the answer is a platform with an identity.
- **coffre is on the request path.** Each upstream call is one more hop, and
  coffre's availability becomes the app's. A short outage stops uses but not
  sessions, which last an hour.
- **A streamed body is checked as it passes, not before.** Coffre sends a
  body with a `Content-Digest` on as it comes and holds back only its last
  bytes until the digest matches; one that does not, or ends short or runs
  long, is cut off before its last byte, so the upstream never gets a
  complete request, and the app gets coffre's 400. An upstream that acts on
  part of a request before it ends, a multipart part it stores as soon as
  it has read it, can still have done so. That takes a request whose bytes
  are not the ones its proof signed: from a client holding the session,
  which could sign those bytes anyway, or from someone who read a proof on
  its way to coffre and sent a copy first, with other bytes.
- **On Node, coffre runs as one process.** The replay gate lives in the app
  process. Several replicas would each hold their own nonces, and clients
  would bounce between them and fail. Run coffre on Node as a single
  process, or on Workers, where the gate is a Durable Object.
- **Azure's tokens repeat.** A managed identity hands the same cached token
  to every replica and restart for up to 24 hours, so coffre cannot spend it
  once. A leaked one works with any key until it expires. A NAT gateway's
  dedicated addresses in `sources` close that. A `custom` binding with
  `--repeats` takes its issuer's tokens the same way, for as long as its
  `--token-minutes` says, an hour unless set
  ([above](#capy-and-any-issuer-whose-sub-names-each-run)). Vercel's function token
  repeats too. `vercel()` exchanges it for one that names the key, so a
  token copied on its way to coffre is useless to another key, but a leaked
  function token can still be exchanged, for any key, until it expires.
- **Not yet checked live.** Google and Fly may refuse a `#` in the audience
  string (`https://secrets.acme.example#jkt=…`), which the SDK sends today.
  If either does, the fallback is `?jkt=`, which the exchange accepts the
  same way, and `gcp()` or `fly()` changes to send it. Vercel's token
  exchange has not been run against a real project yet. Whether a Workers
  preview version keeps `props` has not been checked on Cloudflare: the
  binding is tested in local workerd (wrangler), so take it that a preview
  does.
