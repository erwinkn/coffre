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
