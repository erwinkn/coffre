# @coffre/client

coffre's API as typed function calls, generated from the server's routes,
with the API's types: `createClient({ … })`. The `coffre` CLI and the web
pages are built on it.

The published client has no dependency and runs on Node 20 or newer, and in
browsers and other runtimes with `fetch`. It is an ES module: `import` it, or
`require` it from CommonJS on Node 20.19 or newer and 22.12 or newer, where
`require` loads ES modules (before that, load it with `await import(…)`).
Developing coffre from its TypeScript sources requires Node 24.

Part of [coffre](https://github.com/erwinkn/coffre), a secrets manager you
deploy as a small project of your own. Its eight `@coffre/*` packages are
released together, at one version. MIT licensed.

## Typed application environments

Keep a schema in each app’s server-side `src/env.ts`. Check it at startup,
before opening a connection or accepting a request. The schema itself does
no I/O, so tests can supply a small object directly.

```ts
import { defineEnv } from '@coffre/client/env';

export const schema = defineEnv({
  DATABASE_URL: { type: 'url', secret: true, description: 'Primary database' },
  PORT: { type: 'integer', default: 3000 },
  TRACE: { type: 'boolean', default: false },
  SAMPLE_RATE: { type: 'number', required: false },
  REGION: { type: 'string', required: true, secret: false },
});

export type AppEnv = ReturnType<typeof schema.parse>;
```

**Already using `coffre run`?** Keep the command and pass the final
environment to `parse`. The same call works with a string map from a
deployment, a test fixture or an existing reveal’s `values`.

```ts
import { schema } from './env.ts';

const env = schema.parse(process.env);
if (env.TRACE) enableTracing(env.SAMPLE_RATE ?? 1);
server.listen(env.PORT);
```

This checks exactly what the child received, including any shell overrides
from `--keep-existing`. It makes no requests and leaves the input alone.
Only declared fields appear on the frozen result. To migrate incrementally,
start with one key and replace each direct environment read as you add its
declaration. Existing CLI invocations and stored keys need no changes.

**Fetching secrets in the app?** Pass the client you already authenticated,
one environment path and, optionally, a map of local settings.

```ts
const env = await schema.load(coffre, 'market/prod', process.env);
```

Here `load` asks for `DATABASE_URL` alone through `coffre.secrets.reveal`.
It takes the other four fields from the supplied map. A local
`DATABASE_URL` cannot override or stand in for a missing secret. The read
uses the caller’s permissions and is audited even if validation later fails.
With no secret fields there is no request. A single reveal accepts up to
1,000 names. The schema never changes a key’s sensitivity in coffre.

A missing optional secret gives `undefined`. A key the server explicitly
withholds as sensitive or use-only raises an error even if optional. For
apps using placeholders or tunnels, keep using `coffre run` and `parse`.
A rejected request still throws the client’s original error.

### Proxy credentials and workloads

A key the app must hold and a credential it uses have different types.
Here the app reads a webhook secret and sends requests through a proxy
called `stripe`. The deployment owns the upstream, injection rules and
permissions. The app only needs the credential’s name.

```ts
const payments = defineEnv({
  WEBHOOK_SECRET: { type: 'string', secret: true },
  STRIPE: { type: 'credential', name: 'stripe' },
  PORT: { type: 'integer', default: 3000 },
});
```

| How the app starts | How to load it | Where the proxy comes from |
| --- | --- | --- |
| `coffre run` | `payments.parse(process.env)` | The CLI’s credential URLs and handle |
| Signed-in workload | `await payments.load(session, process.env)` | The session’s URL and signed requests |
| API client with a CLI proxy | `await payments.load(client, 'market/prod', process.env)` | The supplied CLI environment, alongside one API reveal |

The same code consumes all three results.

```ts
const response = await env.STRIPE.fetch('/v1/balance');
```

`env.STRIPE` is a `ProxiedCredential`. Its `url` is the proxy base URL and
its `fetch` takes a path relative to it. A signer or verifier uses the same
field type, for example `env.HOOKS.verify(body, signature)`. The field never
requests a plaintext key or falls back to one. The client never writes
values to the process environment.

**Under `coffre run`**, credential fields use the same configuration as
`credential('stripe')` from `@coffre/client/credential`. Pass the trusted
environment supplied by the CLI. The schema reads `COFFRE_CREDENTIALS` and
`COFFRE_HANDLE` itself, including the empty handle for a local workload
forwarder. A missing optional credential yields `undefined`. Malformed
configuration fails validation. A normal string field still gets exactly
what the CLI injected, including a shaped placeholder. For a third-party
SDK that takes an API key and a base URL, declare both fields explicitly.

```ts
const env = defineEnv({
  STRIPE_KEY: { type: 'string', secret: true },
  STRIPE: { type: 'credential', name: 'stripe' },
}).parse(process.env);

const options = { apiKey: env.STRIPE_KEY, baseURL: env.STRIPE.url };
```

Treat a placeholder as confidential. It can authorize requests for the
life of the command. Reserve this example for a CLI run that supplies
placeholders. With `load`, a string marked `secret: true` explicitly asks
for the actual value.

**In a workload**, pass the session returned by `workload()`. If the
session reaches several environments, set `place` when signing in. The
schema uses the session’s signed client to reveal just the declared
secret fields in one call. The binding must allow those reads. A schema
of credentials and local settings alone makes no request. As with
`session.credential(name)`, the SDK constructs the credential locally and
the server checks availability and permissions on first use, including
for optional credentials. The app owns the session and closes it at
shutdown.

### Field rules

Names follow coffre’s key syntax, `[A-Za-z_][A-Za-z0-9_]{0,127}`. Fields
are required by default. Use `required: false` for an optional field
(`SAMPLE_RATE` is `number | undefined`) or give a typed default
(`PORT` is always a `number`). Only absence or `undefined` selects a
default. A default on a secret or an explicitly required field is an error.

| Type | Accepted input | Result |
| --- | --- | --- |
| `string` | Text as supplied, including empty strings and whitespace | `string` |
| `url` | An absolute URL, including `postgres://…`, without surrounding whitespace | Original `string` |
| `integer` | Signed or unsigned decimal digits in the safe integer range | `number` |
| `number` | Finite decimal, including fractions and exponents | `number` |
| `boolean` | Exactly `true` or `false` | `boolean` |

No field accepts NUL. Validation reports all problems in one `EnvError`.
For example, with `PORT=abc`, a missing database URL and a valid region,
the message reads

```text
Invalid environment
  DATABASE_URL: missing required variable (Primary database)
  PORT: expected a safe integer
```

`error.issues` gives the same names, reasons and descriptions. Keep
descriptions free of secrets. Errors omit input values, but the successful
result contains the values your app needs. Keep it out of logs and client
bundles.
