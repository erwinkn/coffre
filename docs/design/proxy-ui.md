# Proxy definitions in the UI, on 0.16

Written on 2026-11-30 (W450), before any of its code, after Erwin's answer
to D281: UI routes and code routes are two ways of defining the same thing,
and they run the same path. Revised on 2026-12-01 after review r4 and his
answer to D284 (streamed SigV4 uploads, section 4). It replaces this note's
first draft (PR #859 up to `d1e40b410`), which stored UI definitions per
environment, gave them URL rules and checks of their own in the vault, and
kept finding gaps where the two paths differed.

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
2. **One set.** UI definitions are named and scoped as code's are:
   instance-wide. The app merges the two by name, code winning a collision,
   and runs today's `serve()` over the merged set, unchanged. A URL reaches
   the definition it would reach if the same definitions were all in code.
3. **One path.** The app holds the merged set as a settled value per
   isolate. The one difference after dispatch: a UI definition's `use`
   names its digest, the vault checks it against the sealed row in the read
   it already makes, and the app sends only on an answer that confirms it.
4. **One set of trust rules.** SigV4 uploads stream for both sources, as
   code's do today (D284); JWT placeholders work for both.
5. **An Owner of the whole instance edits,** who can already read every
   value.
6. **Costs.** Every flow costs what it costs today, for both sources. On
   top: one app statement to load the rows, once per isolate and then at
   most once per `memorySeconds` after an edit or a miss (section 6).
7. **One release, one table** (`proxy_routes`, already counted by D227), no
   format levels.

## 1. How a code definition runs today

`credentialProxy(options)`
(`packages/server/src/plugins/credential-proxy.ts`) checks every definition
at startup, alone (`resolve`, `checkTunnel`, `checkSigner`) and against the
others (two credentials that read one key give it one placeholder; a signer
does not share its key with a credential that shapes it). It keeps the
results in five maps by name, one per kind: credentials, tunnels, signers,
verifiers, ciphers; and `messageBytes`, the longest JSON message any signer,
verifier or cipher takes. A request under `/use` then goes:

1. **Dispatch** (`serve`). The URL names up to two candidates: its first
   segment (`/use/<name>/…`, the stable URL, the same in every environment)
   and its third (`/use/<project>/<environment>/<name>/…`). A workload's URL
   alone decides. For a handle, when the first segment is a credential,
   dispatch looks for the handle where each candidate takes its key (a
   header, the query, the path, or a form or JSON field read under that
   candidate's rules), and the handle's environments say which URL it is.
   Compute (sign, verify, encrypt, decrypt, presign) names its definition in
   its JSON body, or a raw HMAC signature in `?sign=`; a tunnel in its
   WebSocket URL. In every case each candidate is a definition the app holds
   before it reads a byte of the body.
2. **Aim** (`aim`, before the body). The path may not climb out of the
   upstream. `methods`, `paths` and `rules` hold. A SigV4 definition refuses
   a presigned query and an aws-chunked upload. A method override is refused
   where methods are limited.
3. **Body** (`carried`), as the definition says. Read whole, up to 16 MiB;
   64 KiB when a form or JSON field is filled or a body rule checks it.
   Streamed when it declares its length and a digest: a `Content-Digest` up
   to 95 MiB, which coffre checks as the bytes pass (`scanned`); through a
   `sigv4` definition, an `x-amz-content-sha256` up to 5 GiB, which coffre
   leaves to the upstream (section 4).
4. **Who asks.** A person's handle; a workload's session, whose DPoP proof
   signs the body's line (`bodyLine`) and whose gate counts the definition's
   `limit`; or a Worker over a service binding. On the stable URL, the
   handle's row or the session says the environment; `forEnvironment` then
   picks that environment's upstream, or refuses.
5. **One `use`** of the vault, purpose `use`, with
   `upstream: { credential: <name>, host }`. The vault decides on its own
   rows, opens the keys, logs one entry (one per minute per key, version,
   definition and host) and answers the values.
6. **Send** (`send`). The values go into the request, which leaves through
   `egress` or `fetch`. The answer comes back redacted; a redirect stays on
   the proxy.

`coffre run`'s plan, `GET /use/<project>/<environment>`, lists every
definition whose keys the environment holds: a person's with one `held`
peek, then one `expose` of the values it hands; a workload's with one
`expose` of every key.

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
today's types. `credentials: { openai: … }` is
`{ name: 'openai', kind: 'credential', … }`. Names share one namespace
across kinds, as they do today.

Two functions replace the startup checks:

- `definitionOf(input, { insecureUpstreams })` checks one definition alone:
  it validates, normalizes (methods in capitals, header names in lower case,
  JSON keys in order) and works out once what the path needs: the keys, the
  compiled rules, the placeholder's shape, a path rule's slot. It refuses a
  field it does not know.
- `proxyOf(definitions)` checks them together, today's cross checks, and
  builds what `serve()` reads: the five maps and `messageBytes`.

At startup, `credentialProxy` runs both over code's definitions and throws
on any fault, as today. A load runs `definitionOf` over each row, then
`proxyOf` over code's and the rows' together (section 3).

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
| A set that fails `proxyOf` | The deploy fails | The rows in the conflict are left out |
| How many | Any | 128, each at most 8 KiB of canonical JSON: every isolate loads them whole |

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

**The merged set.** An isolate holds the rows it last loaded and the
`proxyOf` value built from code's definitions and theirs. Code wins a name
both define; the row is shadowed. Rows that conflict with code, or with
each other (two that give one key different placeholders), are left out,
every row of the conflict, so every isolate leaves out the same ones. A
request takes the isolate's set once, when it starts, and keeps that one
value to its end: dispatch, body, `use`, send, a compute's operation, a
tunnel's session, a plan's choice. `serve()` runs over it unchanged, so a
URL reaches the definition it would reach with the same definitions all in
code, and `GET /use` lists the merged set's credentials.

**Loading.** One statement, `SELECT name, definition, digest FROM
proxy_routes`, 128 rows at most. The isolate keeps the result as a settled
value, never a pending load (AGENTS.md, "What an isolate keeps"). Two
requests that start a load together each make their own; the isolate keeps
the one read last. An isolate loads:

1. **cold:** before its first request under `/use`;
2. **after an answer:** every vault answer (`use`, `peek`, `expose`) carries
   `routes`, a digest of the table (below). When it differs from the
   isolate's, the next request loads first;
3. **after a miss:** a request that dispatch cannot place (404), or that a
   definition refuses before its `use` (a method, a path, a rule, a limit),
   loads before it answers. Its refusal stands; the caller's retry runs on
   the new rows.

Loads 2 and 3 happen at most once per `memorySeconds` (2 seconds) per
isolate. So a save reaches each isolate within `memorySeconds` of its first
request after it, at the cost of at most one refused request there. Without
load 3, a warm isolate would answer a new name 404 forever, since a 404
never reaches the vault to learn of the save.

`routes` is `md5(string_agg(name || encode(digest, 'hex'), ',' ORDER BY
name))` over the table, one more part of the read the vault already makes.
An answer from the vault's memory carries the digest of the read it
remembers.

**The vault confirms.** The app reads `proxy_routes` through its own login,
and a database writer can forge a row there. So a UI definition's `use`
names the digest of the bytes the app parsed, in a field of its own:

```ts
use({ …, purpose: 'use', upstream: { credential: 'openai', host: 'api.openai.com' }, route: 'b3c1…' })
```

The vault's one read takes that row by name beside the caller's rows (one
more `UNION ALL` part, `proxy_routes WHERE name = $1`). It checks the row's
MAC and compares the digest. On a match the answer says `route: 'b3c1…'` and
the app sends. On a mismatch, a missing row or a bad MAC, the vault refuses
`route_changed` (503, `Retry-After: 1`) and opens nothing. The app sends a
UI definition's values only on an answer that names its digest. A code
definition's `use` names no `route`, and the vault reads no row for it: a
code definition is as trusted as the code that holds the values.

**The vault's memory.** It remembers a use's rows by caller, place and keys
(`shapeOfAsk`). An ask with a `route` adds the route's name to that key, so
a UI use is answered from its own row and never from a snapshot a code
definition or another route left. When the remembered row's digest is not
the asked one, the vault reads again before it opens anything: one vault
statement. During an outage (`outageSeconds`, off by default, D238), a UI
use is answered from the remembered rows only when their row has the asked
digest; else it fails with the database. An edit made during an outage is
not seen until it ends, as a revoked grant is not.

The body was read under the request's definition, before the `use`, and the
same value sends. So what goes out (its upstream, injection, rules, body
handling) is the definition the vault confirmed.

**Edits.** An Owner saves at time T. For up to `memorySeconds` the vault may
answer from its memory of an earlier read, as it does after a revocation
(D218), so a request may still go under the old definition. Then:

- An isolate that loaded before T dispatches with the old definition. Once
  the vault reads the new row, it refuses `route_changed`; its answer
  carries the new `routes`, and the isolate loads before its next request.
  Only requests on the edited definition, in flight in that window, are
  refused.
- An isolate that loaded after T asks with the new digest while the vault
  may remember the old row: it reads again, as above.
- A request already sent goes where its answer said. An open tunnel keeps
  the definition it opened under until it closes or its caller stops
  standing. Tunnel groups (`groupKey`) are keyed by the definition's digest
  too, so each group's periodic check asks for the keys its own connections
  use, and a connection under the new definition never joins a group
  checking the old one.

A retry inside the app would hide the refusal, but the body may have
streamed, and the retry would be a second `use` in a path that has one. A
refused request, rare and retriable, is simpler.

**Plans.** A plan chooses which keys stay placeholders from the merged set.
A stale set could hand a person the value of a readable secret that a new
definition covers, and a later refusal cannot take it back. So a plan
checks `routes` in the answer it chooses from (a person's `held`, which
reads now, or a workload's one `expose`). When it differs, the plan loads
first, whatever the last load's age, and chooses on the new set: a person's
plan before its `expose`, a workload's from the same answer. One app
statement, on the first plan after an edit. A save that commits between
`held` and `expose` is a plan made just before it, as a deploy's is. What a
person is handed stays the vault's decision on their read rights. A `jwt`
placeholder's own `use` carries its definition's `route`.

**The log.** A use's entry names the definition and the host, for both
sources, as today; it does not say which revision of a definition ran, as
it does not for code. The save entries hold each revision whole and when it
was saved; a use within `memorySeconds` of a save may have run under either.

## 4. Trust rules belong to the definition

For each rule, the question is whether it leans on who wrote the
definition. Both writers can already read every value a definition sends:
the deploy runs the code that holds them, and the instance's Owner reads
them. So no rule assumes one writer is more trusted than the other. Each
holds by what the definition says.

**A body's digest.** With a `Content-Digest`, coffre checks the bytes,
whole or as they stream, 95 MiB at most. Both sources.

**A streamed SigV4 upload (D284).** Through a `sigv4` definition, a body
that declares a literal `x-amz-content-sha256` streams up to 5 GiB. Coffre
checks its length and scans it for leaked values, but does not hash it: it
signs the request again with the declared hash and leaves the check of the
bytes to the upstream. S3 refuses a body that differs
(`XAmzContentSHA256Mismatch`). An S3-compatible server that checks the
signature but not the bytes would act on a body other than the one a
workload's proof signed. Erwin chose (D284, 2026-12-01) to keep this
delegation for both sources, as code has it today, and to document the
limit: point a `sigv4` definition only at a server that checks the payload
hash. `UNSIGNED-PAYLOAD` binds nothing and needs the workload binding's
`unsignedUploads`, as today.

**JWT placeholders.** A `jwt({ claims })` placeholder copies the named
claims of the real token into what the app holds. That discloses those
claims to whoever runs the app, as the definition's writer chose. Both
writers could read the whole token, so both may authorize it.

**Upstreams.** One check for both (`upstreamOf`): HTTPS, no query or user,
and a host that is not a private address or a local name as written. It
does not resolve names: a public name that resolves privately is stopped by
the runtime's network, which on Workers reaches no private address.
`insecureUpstreams`, a deployment setting, lifts the check for both
sources: there an Owner can point a UI definition at a private host, as
code can. Node serves no UI definition until its egress resolves each
connection and refuses private addresses.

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
`definition: null` to delete. For a definition, the app first runs
`definitionOf` on it and `proxyOf` on its current set with it, refuses a
name its code defines or a set that conflicts (409), and sends the canonical
text. A delete needs neither, so a shadowed or left-out row can always be
deleted. Then the vault, in its two round trips:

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
What they mean is the app's, at the save and at each load. A row that fails
`definitionOf` at load (a field from a newer release, say) is left out, and
the page shows it invalid. Two saves of different names at once each pass
`proxyOf` without the other, and may conflict together; the load then leaves
both out, and the page says so.

A later deploy that adds a code definition of a row's name shadows the row,
or one that conflicts with it leaves the row out; the page shows either and
offers to delete it. A project made later with a row's name has the problem
code has today: the stable URL takes `/use/<name>/…`.

## 6. Costs

Every flow costs what `request-cost.test.ts` and the proxy suites hold it
to today, for a code definition and a UI one alike: dispatch, the gate, the
handle's or the session's row, `use`, `held`, `expose`, the tunnels'
checks. A UI definition adds no statement on a warm isolate, and the
vault's read gains two parts (the route's row by its primary key, the
table's digest over at most 128 rows) but no statement and no lock. What
this design adds:

| When | App statements | Vault statements |
|---|---|---|
| An isolate's first request under `/use`, any definition's | +1, the load | |
| After an answer names another `routes`, or a miss or an early refusal | +1, at most once per `memorySeconds` per isolate | |
| A plan whose answer names another `routes` | +1, on the first plan after an edit | |
| A UI use whose vault memory holds another digest of its row | | +1, a fresh read, once per edit |
| A save | | 1 change, its 2 round trips |
| The Proxy page | 1, beside the shell's `GET /me` | |

`request-cost.test.ts` gets the UI rows of each flow, warm, cold and after
an edit, and holds the warm ones equal to code's.

## 7. Rollout

One release:

- **The migration** creates `proxy_routes` and its grants. It only adds;
  the previous release's code never reads it.
- **The vault and its signer** (one Worker): the change, the read's two
  parts, `route` and `routes` in the answers, `route` in `UseInput`, the
  route in the memory's key. The signer mirrors the table from this release
  on: `MIRRORED` is every sealed table of the schema.
- **The app**: `definitionOf`, `proxyOf`, the loads, `route` in each UI
  use, tunnel groups by digest, the page.

While the versions differ during a deploy:

- **New app, old vault:** the old vault ignores `route`, a field it does not
  read, and answers without it. The app sends nothing on such an answer:
  503 `vault_outdated`. The old vault has opened and logged the values,
  which never leave the app. Code definitions run as before.
- **Old app, new vault:** the app knows no UI definition, and ignores the
  answers' new fields.
- **Old and new isolates of the app** (a gradual deployment): the old ones
  serve no UI definition (404), and their plans choose as if no row existed,
  so they may hand a person a readable value a UI definition covers. The
  runbook saves the first UI definitions once the deploy is complete.

No format level is needed. When a later release adds a field to
`Definition`, an older isolate refuses the field it does not know and
leaves the definition out: an isolate that cannot read a restriction never
drops it.

**Going back** to the previous release, the rows stay, and nothing older
reads or serves them, so no mixed pair can send under them: an older app
names no `route`, and a newer app on an older vault gets 503. The older
signer still holds their MACs in its mirror but no longer reads the table,
so its next full check reports each row (a `row` finding naming
`proxy_routes`). The runbook therefore deletes the UI definitions before
going back (one logged save each) and saves them again after. Shipping the
table and its mirror one release before the saves would make going back
silent, at the cost of a second release (Q2).

## 8. The page, tests, PR split

**The page** sits in Settings, beside the roles, and is read as Settings is.
It lists every definition by name: its kind, upstreams, injection, rules and
limits, and its source: code (read-only), UI (an instance Owner edits it),
shadowed, conflicting, or invalid. One form per kind. A save sends
`replaces`; a 409 `stale` reloads the form. The edit form says that requests
may use the old definition for 2 seconds. The API is `GET /api/proxy`,
`PUT /api/proxy/:name` and `DELETE /api/proxy/:name`, which the UI's parity
check maps to the page. The page exists when the deployment configures
`credentialProxy` (Q3).

**Tests.**

- *One shape.* Each fixture of today's proxy tests, as code and as a row,
  gives the same `definitionOf` value. A row with a code-only field or an
  unknown one is left out. Today's startup conflicts, as rows, are left out
  together; as code against a row, the row is.
- *One path.* The proxy suites (`proxy-use`, `proxy-workload`,
  `proxy-rules`, `proxy-credential-rules`, `proxy-upstreams`,
  `proxy-compute`, `proxy-tunnel`, `proxy-plan`, `credential-proxy-s3`, the
  sign, HMAC and AES ones) run once per source: the second run moves the
  definitions they configure into rows and expects the same answers,
  `proxy-rules`' handle and collision cases included. Any branch on the
  source fails there.
- *Costs.* The request-cost rows above: warm, cold, after an edit.
- *The vault's check.* A forged row (a bad MAC), a row edited behind the
  vault, a digest the row no longer has, an older vault's answer without
  `route`: each refused, nothing sent. A code use and a UI use of the same
  key and caller: neither answers the other from memory.
- *Races,* each with a clock the test moves: a new name on a warm isolate
  (one 404, a load, then served); a relaxed method rule (one refusal, then
  served); an edit in flight (refused once, served after one load); loads
  limited to one per `memorySeconds`; two loads at once, the later read
  kept; a plan after an edit (it loads before its `expose`); a tunnel edited
  with a connection open (two groups, each checking its own key); an outage
  with a digest the remembered row lacks (fails with the database).
- *Saves.* A project's Owner, a token and a service are refused; a stale
  `replaces`, the cap, a project's slug and a conflicting set too; a
  shadowed row's delete is not; the entry holds the definition.
- *Schema.* `pnpm test:schema` (the grants, the backup login reads it) and
  `pnpm test:upgrade` (the schema from migrations is `schema.ts`'s).
- *Going back.* An older signer over the table with rows in it reports
  them; with the rows deleted first, nothing.

**Models.** None changes. A save is an ordinary change of one row that no
other flow writes, under the change lock as every change. A use takes no
lock and reads the row in its one snapshot, as it reads a grant. The
freshness bounds of this note (`memorySeconds`, the isolate's loads) are
held by the race tests above. The Lean proofs are about
`@coffre/core/access`, which does not change.

**PR split,** all three in one release:

- **A. One definition**, server only, no change of behavior. `Definition`,
  `definitionOf`, `proxyOf`, `credentialProxy` building its set through
  them, and the suites run per source against an in-memory row source. This
  shows the path is one before any row exists.
- **B. The table and the vault.** Schema, migration, grants, `proxy.save`,
  the read's two parts, `route` in `UseInput` and the memory's key, `route`
  and `routes` in the answers.
- **C. The app.** The loads, `route` in each UI use, plans' check, tunnel
  groups by digest, the API and the page, and the docs:
  `docs/design/0.16.md`'s Pages row, the proxy's docs and the `sigv4`
  limit (D284).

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
