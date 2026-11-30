# Proxy definitions in the UI, on 0.16

Written on 2026-11-30 (W450), before any of its code, after Erwin's answer
to D281: UI routes and code routes are two ways of defining the same thing,
and they run the same path. It replaces this note's first draft (PR #859 up
to `d1e40b410`), which stored UI definitions per environment, gave them URL
rules and checks of their own in the vault, and kept finding gaps where the
two paths differed.

A credential proxy definition says where a key may go: `openai` sends
`{OPENAI_API_KEY}` as a bearer header to `https://api.openai.com/v1`, for
`POST /chat/completions` alone. Today only the deployment's code writes
them, in `credentialProxy({ … })`. This note lets an Owner write the same
definitions in the browser.

## In short

1. **One shape.** A definition is data: a name, a kind, and the fields
   `credentialProxy` takes today. Code's config and a UI save go through one
   parser and give the same value. Four fields hold code or a Worker binding
   and stay code's (section 2).
2. **One namespace, the instance's.** A UI definition is named and scoped as
   a code one is: instance-wide, with an upstream per environment where it
   needs one. So the URL alone names the definition, before a byte of the
   body is read, whoever wrote it.
3. **One path.** From dispatch on, a request runs today's code: `aim`,
   `carried`, the workload gate, one `use`, `send`. The app holds UI
   definitions in a settled cache per isolate. The one difference: the `use`
   names a UI definition's digest, the vault checks it against the sealed
   row in the read it already makes, and the app sends only on an answer
   that confirms it.
4. **One set of trust rules.** SigV4 uploads stream for both sources, under
   one condition; JWT placeholders work for both. Code routes lose nothing.
5. **An Owner of the whole instance edits,** who can already read every
   value. Code wins when names collide.
6. **A code definition costs what it costs today.** A UI definition costs the
   same once its isolate holds the cache. Loading the cache is one app
   statement, on an isolate's first need and after an edit.
7. **One release, one table** (`proxy_routes`, already counted by D227), no
   format levels.

## 1. How a code definition runs today

`credentialProxy(options)`
(`packages/server/src/plugins/credential-proxy.ts`) checks every definition
at startup (`resolve`, `rulesOf`, `placeholderShape`, `checkTunnel`,
`checkSigner`) and keeps the results in five maps by name, one per kind:
credentials, tunnels, signers, verifiers, ciphers. A request under `/use`
then goes:

1. **Dispatch** (`serve`). The URL names the definition: `/use/<name>/…`,
   the stable URL, the same in every environment; or
   `/use/<project>/<environment>/<name>/…`. A sign, verify, encrypt or
   presign names it in its JSON body, a tunnel in its WebSocket URL. So
   dispatch knows the definition, its kind and its injection from the name
   alone, before any byte of the body.
2. **Aim** (`aim`, before the body). The path may not climb out of the
   upstream. `methods`, `paths` and `rules` hold. A SigV4 definition refuses
   a presigned query and an aws-chunked upload. A method override is refused
   where methods are limited.
3. **Body** (`carried`), as the definition says. Read whole, up to 16 MiB;
   64 KiB when a form or JSON field is filled or a body rule checks it.
   Streamed when it declares its length and a digest: a `Content-Digest` up
   to 95 MiB, which coffre checks as the bytes pass (`scanned`); through a
   `sigv4` definition, an `x-amz-content-sha256` up to 5 GiB, which coffre
   leaves to the upstream.
4. **Who asks.** A person's handle, found where the definition takes its key
   (a header, the query, the path, a body field), or in `x-coffre-handle`. Or
   a workload's session, whose DPoP proof signs the body's line
   (`bodyLine`), and whose gate takes the proof once and counts the
   definition's `limit`. Or a Worker over a service binding. On the stable
   URL, the handle's row or the session says the environment;
   `forEnvironment` then picks that environment's upstream, or refuses.
5. **One `use`** of the vault, purpose `use`, with
   `upstream: { credential: <name>, host }`. The vault decides on its own
   rows, opens the keys, logs one entry (one per minute per key, version,
   definition and host) and answers the values.
6. **Send** (`send`). The values go into the request, which leaves through
   `egress` or `fetch`. The answer comes back redacted; a redirect stays on
   the proxy.

`coffre run`'s plan, `GET /use/<project>/<environment>`, lists every
definition whose keys the environment holds, with one `held` peek and one
`expose`.

Steps 2 to 6 read the definition and never ask where it came from. That is
the property this design keeps.

## 2. One definition

```ts
type Definition = { name: string } & (
  | { kind: 'credential'; upstream: string | Record<string, string>; inject: Inject; placeholder?: Placeholder;
      methods?: string[]; paths?: string[]; rules?: Rule[]; limit?: Limit }
  | { kind: 'tunnel'; key: string; hosts?: string[] }
  | { kind: 'signer'; signer: Signer }
  | { kind: 'verifier'; verifier: Hmac }
  | { kind: 'cipher'; cipher: Cipher }
);
```

`Inject`, `Placeholder`, `Rule`, `Signer`, `Hmac`, `Cipher` and `Limit` are
today's types. `credentialProxy`'s five maps become the kinds of one list:
`credentials: { openai: … }` is `{ name: 'openai', kind: 'credential', … }`.
Names share one namespace across kinds, as they do today.

One function, `definitionOf(input, { insecureUpstreams })`, replaces the
startup checks. It validates, normalizes (methods in capitals, header names
in lower case, JSON keys in order) and works out once what the path needs:
the keys, the compiled rules, the placeholder's shape, a path rule's slot.
Code's config goes through it at startup, a row when an isolate loads it. It
refuses a field it does not know.

**What only code can hold.** Four fields are code or a platform object,
which a row cannot store and a browser cannot hand over. `definitionOf`
takes them as a second argument that only `credentialProxy` passes:

| Field | Why it stays code's |
|---|---|
| `rules[].body` | A function of the parsed body. |
| `egress` | A Worker binding (a VPC Service). It reaches hosts the public internet does not, so which definitions use it is a deploy decision. |
| A tunnel's `connect` | A VPC Network binding, for the same reason. |
| `limit` as a function of the service | A function. A UI definition takes `limit` as data, `{ perMinute, perDay }`, the same for every workload. |

**What differs by source,** and nothing else:

| | Code | UI |
|---|---|---|
| Stored in | The deployment's code | A row of `proxy_routes`, under the vault's MAC |
| Edited by | The deploy | An Owner of the whole instance (`ownsInstance`), on a browser or CLI session |
| When names collide | Wins | Shadowed: listed, never served |
| How many | Any | 128, each at most 8 KiB of canonical JSON: every isolate loads them whole (section 3) |

**Why an Owner of the instance.** A definition is instance-wide: `openai`
sends whichever environment's `OPENAI_API_KEY` its caller uses, in any
project. Whoever edits it decides where every project's key goes, which is a
read of that key. An Owner of the whole instance already reads every value
(break-glass, `ownsProject`), so editing gives them nothing new. A project's
Owner does not: editing an instance-wide definition would hand them other
projects' values. Letting project Owners edit means project-scoped
definitions, which is a second shape (Q1).

The editor is checked at the save, as every change checks its caller. The
definition then belongs to the instance, as a code definition belongs to the
deployment, and keeps working when its editor leaves.

## 3. One path

**Dispatch.** Code is read first, at each place the URL may name a
definition: the first segment (a stable URL), then the third (a named URL).
Only when code names neither does dispatch read the rows, in the same order.
So a code definition never waits for the rows, and a row named like a
project (`market`) never takes `/use/market/dev/openai/…` from code's
`openai`. After dispatch, one value, the definition, goes down section 1's
steps 2 to 6.

**The cache.** Each isolate keeps the rows it last loaded, parsed: settled
values, never a pending load (AGENTS.md, "What an isolate keeps"). One
statement loads them all, `SELECT name, definition, digest FROM
proxy_routes`, 128 rows at most. An isolate loads:

- the first time dispatch needs a name code lacks: any URL whose first
  segment is no code definition, a plan's and a compute's included, since
  `/use/market/dev` could be a stable URL of a definition named `market`;
- after a vault answer says the table changed since its load.

Every answer of the vault's (`use`, `peek`) carries `routes`, a digest of
the table, `md5(string_agg(name || encode(digest, 'hex'), ',' ORDER BY
name))` over at most 128 short rows, as one more part of the read it already
makes. A warm isolate is as fresh as the vault's last answer: a name missing
from its rows is a 404 with no statement.

The load is a statement of its own. It cannot fold into the vault's read: the
app needs the definition before it reads the body, and the vault reads after.
A named URL makes no other app statement for it to join.

**The vault confirms.** The app reads `proxy_routes` through its own login,
and a database writer can forge a row there. So a UI definition's `use`
names the digest of the bytes the app parsed:

```ts
use({ …, purpose: 'use', upstream: { credential: 'openai', host: 'api.openai.com', digest: 'b3c1…' } })
```

The vault's one read takes that row by name beside the caller's rows (one
more `UNION ALL` part, `proxy_routes WHERE name = $1`, which finds nothing
for a code definition). It checks the row's MAC and compares the digest. On
a match the answer says `route: 'b3c1…'` and the app sends. On a mismatch,
a missing row or a bad MAC, the vault refuses `route_changed` and opens
nothing. The app sends a UI definition's values only on an answer that names
its digest, so an older vault, which drops the field, fails closed
(section 6).

The body was read under the same definition, before the `use`. So what goes
out (its upstream, injection, rules, body handling) is the definition the
vault confirmed.

This digest is the one place the source shows after dispatch. A code
definition has no row to check against: it is as trusted as the code that
holds the values. The log entry is the same for both, name and host. The
save's entry holds the definition whole, so the log says which definition a
use went under, by time.

**Edits.** An Owner saves at time T. For up to `memorySeconds` (2 seconds),
the vault may answer from its memory of an earlier read, as it does after a
revocation (D218), so a request may still go under the old definition. Then:

- An isolate that loaded before T still dispatches with the old definition.
  The vault refuses it `route_changed` (503, `Retry-After: 1`), and the
  isolate loads before its next request. Only requests on the edited
  definition, in flight in that window, are refused.
- An isolate that loaded after T may ask with the new digest while the vault
  still remembers the old row. The vault reads again (`fresh`) rather than
  refuse: one more vault statement, once.
- A request already sent goes where its answer said. An open tunnel keeps
  the definition it opened under until it closes or its handle stops
  standing. New connections take the new one.

A retry inside the app would hide the refusal, but the body may have
streamed, and the retry would be a second `use` in a path that otherwise
has one. A refused request, rare and retriable, is simpler.

**Each flow,** with nothing changed but dispatch and the digest:

- *A handle's request*, at either URL, as in section 1. The stable URL
  serves UI definitions too: the name is instance-wide, so the body is read
  by the definition before the handle's row says the environment.
- *A workload's request.* The gate counts the definition's `limit` before
  the `use`, as today: the cache already holds it.
- *Sign, verify, encrypt, decrypt, presign.* The JSON body names the
  definition; then as today.
- *A tunnel.* The WebSocket URL names it. Each connection's `use` carries
  the digest.
- *A plan* lists the definitions from the cache and opens values with `held`
  and `expose`, which name no definition, as today. A stale or forged list
  changes only which keys stay placeholders. What a person is handed is the
  vault's decision on its own rows, and a placeholder of a definition that
  does not hold is refused at its first use. A `jwt` placeholder's own
  `use` carries the digest.

## 4. Trust rules belong to the definition

For each rule, the question is whether it leans on who wrote the
definition. Both writers can already read every value a definition sends:
the deploy runs the code that holds them, and the instance's Owner reads
them. So no rule may assume one writer is more trusted than the other. Each
holds by what the definition says.

**A body's digest.** A body matters only where something binds it. A
workload's proof signs the body's line, so that whoever copies the request
on its way (a logging middleware, a proxy) cannot change what goes
upstream. A handle's request binds no body at all.

- With a `Content-Digest`, coffre checks the bytes, whole or as they stream,
  95 MiB at most. Both sources.
- With an `x-amz-content-sha256` through a `sigv4` definition, streamed,
  coffre does not hash the bytes: up to 5 GiB is more CPU than a Worker has.
  It signs the request again with the declared hash, which the SigV4
  signature covers. The signature carries authority only at a server that
  checks it, and such a server hashes the body to check it: S3 refuses a
  body that differs from `x-amz-content-sha256`
  (`XAmzContentSHA256Mismatch`), and the other AWS services hash the body
  into the canonical request. A host that does not check SigV4 gives the
  signature no authority, and gets nothing from a changed body it would not
  get from the request itself. So the condition is the definition's: kind
  `sigv4`, a literal hash. `UNSIGNED-PAYLOAD` binds nothing and needs the
  workload binding's `unsignedUploads`, as today.

Both sources delegate under that one condition, which is today's rule for
code. Having coffre hash the bytes itself, for both, would cap uploads at
what a Worker can hash and take streamed S3 uploads from code routes; the
argument above says it buys nothing.

The gap left is an S3-compatible server that checks the signature but trusts
the header without hashing the bytes. That is the server's flaw, the same
for a code definition pointed at it. The `sigv4` docs name it.

**JWT placeholders.** A `jwt({ claims })` placeholder copies the named
claims of the real token into what the app holds. That shows those claims to
whoever runs the app, as the definition's writer chose. Both writers could
read the whole token, so both may write one. Same path: one `use` at plan
time, logged under the definition, with its digest for a row.

**Upstreams.** One check for both (`upstreamOf`): HTTPS, a public address,
no query or user, unless the deployment sets `insecureUpstreams`.

## 5. Saving

`proxy_routes`, one row per UI definition:

| Column | |
|---|---|
| `name` | Primary key, `^[a-z][a-z0-9-]{0,31}$` |
| `definition` | Canonical JSON text, 8 KiB at most |
| `digest` | SHA-256 of `definition` |
| `saved_by`, `saved_at` | The editor's principal, the vault's clock |
| `mac` | The vault's, over every column; the signer mirrors it |

`coffre_app` and `coffre_backup` read it, and only `coffre_vault` writes it.

A save is one change, `proxy.save { name, definition, replaces }`, with
`definition: null` to delete. The app first runs `definitionOf` on the
input, refuses a name its code defines, and sends the canonical text. Then
the vault, in its two round trips:

1. reads the caller, the row of that name, the table's count, and any
   project of that slug;
2. decides: the caller owns the instance (`ownsInstance`), on a person's own
   session, at their current generation; `replaces` is the current row's
   digest, or null for a new name, so two Owners saving at once never
   overwrite each other; no project has the name; 128 rows at most; the
   text is JSON of 8 KiB at most;
3. writes the row under its MAC, or deletes it, and logs one `proxy.save`
   entry with the definition whole.

The vault does not parse the definition: it seals bytes and confirms them.
What they mean is `definitionOf`'s, in the app, at the save and at each
load. A row that fails it at load (a field from a newer release, say) is
absent: nothing serves it, and the page shows it invalid.

A later deploy that adds a code definition of a row's name shadows the row;
the page shows it and offers to delete it. A project made later with a
row's name has the problem code has today: the stable URL takes
`/use/<name>/…`.

## 6. Costs

Vault calls and app statements for each request, with the vault's read
unchanged in count:

| Flow | Code definition, today and after | UI definition, warm isolate | Added by a load |
|---|---|---|---|
| Handle, named URL `/use/p/e/name/…` | 1 `use`, 0 statements | the same | +1 statement |
| Handle, stable URL `/use/name/…` | 1 `use`, 1 statement (the handle's row) | the same | +1 |
| Workload session | gate, 1 `use`, 1 statement (the session's row) | the same | +1 |
| Sign, verify, encrypt, decrypt, presign | 1 `use`, 0 statements | the same | +1 |
| Tunnel connection | 1 `use`, 1 statement | the same | +1 |
| Plan, `GET /use/p/e` | `peek` and `expose`, 0 statements; one `use` more for each `jwt` placeholder | the same | +1 |
| `GET /use` | 0 | 0 | +1 |
| Save | | 1 change, its 2 round trips | |
| The Proxy page | | 1 statement, beside the shell's `GET /me` | |

**When a load happens:** once per isolate, at the first request whose URL
code does not resolve (a plan or a compute in a deployment with no rows
included); then once after each change of the table, at that isolate's next
such request. A request for a code definition by name never loads.

**On the vault's side,** its one read gains two parts: the row by its
primary key (none for a code definition) and the table's digest over at most
128 rows. No new statement, no lock. The one extra statement is the re-read
of an edit's first seconds, above.

`request-cost.test.ts` gets each UI row, warm and loading, beside the code
rows it has, and holds the warm ones equal to code's.

## 7. Rollout

One release:

- **The migration** creates `proxy_routes` and its grants. It only adds;
  the previous release's code never reads it.
- **The vault and its signer** (one Worker): the change, the read's two
  parts, `route` and `routes` in the answers, `digest` in `Upstream`. The
  signer mirrors the table from this release on: `MIRRORED` is every sealed
  table of the schema.
- **The app**: `definitionOf`, the cache, the digest in each `use`, the
  page.

While the two Workers' versions differ during a deploy:

- **New app, old vault:** the old vault answers without `route`, so the app
  refuses each UI definition's use (503 `vault_outdated`). Code definitions
  run as before, and no row exists yet: only the new vault saves.
- **Old app, new vault:** the app knows no UI definition, and ignores the
  answers' new fields.
- **Old and new isolates of the app** (a gradual deployment): the old ones
  serve no UI definition, a 404; the new ones do.

No format level is needed. When a later release adds a field to
`Definition`, an older isolate refuses the field it does not know and serves
the definition as absent: an isolate that cannot read a restriction never
drops it.

**Going back** to the previous release, the rows stay, and nothing older
reads or serves them. The older signer still holds their MACs in its mirror
but no longer reads the table, so its next full check reports each row
(a `row` finding naming `proxy_routes`). The runbook therefore deletes the
UI definitions before going back (one logged save each) and saves them again
after. Shipping the table and its mirror one release before the saves would
make going back silent, at the cost of a second release (Q2).

## 8. The page, tests, models, PR split

**The page** sits in Settings, beside the roles, and is read as Settings is.
It lists every definition by name: its kind, upstreams, injection, rules and
limits, and its source: code (read-only), UI (an instance Owner edits it),
shadowed, or invalid. One form per kind. A save sends `replaces`; a 409
`stale` reloads the form. The edit form says that requests may use the old
definition for 2 seconds. The API is `GET /api/proxy`,
`PUT /api/proxy/:name` and `DELETE /api/proxy/:name`, which the UI's parity
check maps to the page. The page exists when the deployment configures
`credentialProxy` (Q3).

**Tests.**

- *One shape.* Each fixture of today's proxy tests, as code and as a row,
  gives the same `definitionOf` value. A row with a code-only field or an
  unknown one is absent.
- *One path.* The proxy suites (`proxy-use`, `proxy-workload`,
  `proxy-rules`, `proxy-credential-rules`, `proxy-upstreams`,
  `proxy-compute`, `proxy-tunnel`, `proxy-plan`, `credential-proxy-s3`, the
  sign, HMAC and AES ones) run once per source: the second run moves the
  definitions they configure into rows and expects the same answers. Any
  branch on the source fails there.
- *Costs.* The request-cost rows above: warm, loading, after an edit.
- *The vault's check.* A forged row (a bad MAC), a row edited behind the
  vault, a digest the row no longer has, an older vault's answer: each
  refused, nothing opened, nothing sent. An edit's race: refused once,
  served after one load.
- *Saves.* A project's Owner, a token and a service are refused; a stale
  `replaces`, the cap and a project's slug too; the entry holds the
  definition.
- *Schema.* `pnpm test:schema` (the grants, the backup login reads it) and
  `pnpm test:upgrade` (the schema from migrations is `schema.ts`'s).
- *Going back.* An older signer over the table with rows in it reports
  them; with the rows deleted first, nothing.

**Models.** None changes. A save is an ordinary change of one row that no
other flow writes, under the change lock as every change. A use takes no
lock and reads the row in its one snapshot, as it reads a grant;
`formal/Coffre.tla` already holds a use to rows up to `memorySeconds` old.
The Lean proofs are about `@coffre/core/access`, which does not change.

**PR split,** all three in one release:

- **A. One definition**, server only, no change of behavior. `Definition`,
  `definitionOf`, `credentialProxy` building one list through it, dispatch
  through `definition(name)` with code as its only source, and the suites
  run per source against an in-memory row source. This shows the path is one
  before any row exists.
- **B. The table and the vault.** Schema, migration, grants, `proxy.save`,
  the read's two parts, `route` and `routes` in the answers, `digest` in
  `@coffre/core/vault`'s `Upstream`.
- **C. The app.** The cache and its loads, the digest check, the API and the
  page, and the docs: `docs/design/0.16.md`'s Pages row, the proxy's docs.

## 9. Open questions for Erwin

**Q1. Who edits?** (a) An Owner of the whole instance, as above; a
definition is instance-wide, as code's is. (b) Project Owners too, each
definition scoped to one project: a `project` field the shape gains, names
unique per project, and the stable URL then unable to tell two projects'
`openai` apart before the handle is read. Recommended: (a).

**Q2. How many releases?** (a) One, with the runbook deleting UI
definitions before going back. (b) Two: the table and the signer's mirror
first, the saves and the page one release later, so going back from the
second is silent. Recommended: (a); going back is rare, and the finding it
would raise names exactly what to do.

**Q3. Does `coffre init` write `credentialProxy({ credentials: {} })`** into
a new Workers deployment, so it has the Proxy page from the start? Today's
`examples/workers` configures no proxy, and the page exists only where the
plugin does. Recommended: yes.
