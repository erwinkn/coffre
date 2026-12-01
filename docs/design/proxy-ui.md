# Proxy definitions in the UI, on 0.16

Written on 2026-11-30 (W450), before any of its code, after Erwin's answer
to D281: UI routes and code routes are two ways of defining the same thing,
and they run the same path. Revised on 2026-12-01 after review r4 and his
answer to D284 (streamed SigV4 uploads, section 4), and again after review
r5 and the answer to A967: one freshness rule (section 3), after r6
and his answer to D288: personal configs (section 2), and last after r9:
no key reservation for rows an isolate cannot serve, and a deadline on the
load's query. It replaces this note's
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
   isolate, and refreshes it by one rule: in the background, at most every
   5 seconds. The one difference after dispatch: a UI definition's `use`
   names its digest, the vault checks it against the sealed row in the read
   it already makes, and the app sends only on an answer that confirms it.
4. **One set of trust rules.** SigV4 uploads stream for both sources, as
   code's do today (D284); JWT placeholders work for both.
5. **An Owner of the whole instance edits.** They can already reach every
   shared value, through a service credential they issue; a person's `@me`
   value they cannot read, but a definition they write decides where it
   goes when its owner uses it, as a deployment's code does (D288).
6. **Costs.** Every flow costs what it costs today, for both sources. On
   top: one app round trip to load the rows, before an isolate's first
   request, then at most once per 5 seconds after an answer, which no
   request waits for (section 6).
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
   WebSocket URL. Each candidate is a definition the app holds; a forwarded
   request's is known from its URL, before its body is read, except where a
   handle's stable URL peeks at a form or JSON field (64 KiB at most) to
   choose between its two candidates; a JSON compute's once its envelope is
   read, up to `messageBytes`, the set's largest.
2. **Aim** (`aim`, before the body). The path may not climb out of the
   upstream. `methods`, `paths` and `rules` hold. A SigV4 definition refuses
   a presigned query and an aws-chunked upload. A method override is refused
   where methods are limited.
3. **Body** (`carried`) of a forwarded request, as the definition says.
   Read whole, up to 16 MiB; 64 KiB when a form or JSON field is filled or
   a body rule checks it. Streamed when it declares its length and a
   digest: a `Content-Digest` up to 95 MiB, which coffre checks as the
   bytes pass (`scanned`). Through a `sigv4` definition an
   `x-amz-content-sha256` wins over a `Content-Digest` the request also
   sends. A workload's request (`workloadForward`) checks it against a
   body read whole; a handle's passes it on to the signing as declared; a
   body that streams, up to 5 GiB, is left to the upstream on either
   (section 4). A raw HMAC call
   asks the vault before it reads its message.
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
read of that key. An Owner of the whole instance can already reach every
shared value: not through their own session, which shows no sensitive
value, but through a service credential they can issue and grant
(break-glass). So for shared values editing gives them nothing new; for a
person's own `@me` values it gives them where a use sends them, never a
read (below, D288). A project's Owner holds neither: editing
an instance-wide definition would hand them other projects' values. Letting project Owners edit means project-scoped
definitions, which is a second shape (Q1).

**Personal configs (D288).** A definition sends whatever value its caller's
use opens, a personal config's included: a person whose run reads
`market/dev@me` sends their own `OPENAI_API_KEY` through `openai`
(`readOf`). So whoever writes `openai` decides where that value goes, as a
deploy's code does today. Erwin decided (D288, 2026-12-01) that this holds
for a UI definition too, with no refusal of its own: an instance Owner
routes a personal value as code does, and `forking.md` no longer promises
that personal configs are out of instance Owners' reach. Nobody but the
owner reads one: `@me` always names the caller's own config, and the vault
refuses a place the caller has no access to (`no_access`).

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

**One freshness rule.** An isolate keeps settled values only, never a
pending load (AGENTS.md, "What an isolate keeps"): its set, `{ rows,
routes }` with `routes` the rows' digest (below), and its last
load's `attempt`, `startedAt` and `settled`: a counter, a time and a
flag. `S` is 5 seconds,
fixed, whatever the vault's `memorySeconds`.

**Admission.** A request may start a load when the last one has settled
and started at least `S` ago. It bumps `attempt` and sets `startedAt`
(now) and `settled` (false) in one synchronous step, at the moment it
starts the query, so `S` runs from one query's start to the next's. When
the query ends, whatever the outcome, the load acts only if its attempt is
still the isolate's: it then sets `settled` and, on success, the set. A
load whose invocation was cancelled never settles, so one that started more
than 30 seconds ago counts as abandoned, and the next admitted load bumps
`attempt` past it: if the abandoned query answers after all, its answer is
dropped, so the set never moves back to an older table.

The load's query runs under a `statement_timeout` of 20 seconds, its own
(`SET LOCAL` and the read in one simple-query message, one round trip, one
implicit transaction), so the server ends it before the 30-second
abandonment, even one stuck behind a table lock. Its connection is free
again by then: on a tunnel, whose Durable Object shares one database client
across connections (`cloudflare-handler.ts`), the next load does not queue
behind an abandoned one.

- **Cold** (no set yet): an admitted request loads, then serves. A request
  that is not admitted (another's cold load is running, or the last one
  failed and started less than `S` ago) never waits on that other request's work: it serves
  code's definitions alone, as a request does after a failed load. That
  answers 503 `routes_unavailable` (`Retry-After: 1`) to a plan and to a
  URL whose names code does not define, which may be UI ones.
- **Warm:** a request serves on the set the isolate holds, with no wait.
  Once its own answer is ready, if the request is admitted, it loads in
  the background, as work it hands the platform
  (`track`; on Workers the invocation and its Hyperdrive client stay open
  until that work settles, `cloudflare-handler.ts`). The new set replaces
  the old when it lands; a load that fails leaves the old set.
- A `route_changed` refusal (the vault's below, or a plan's) asks for the
  same background load, under the same admission.

So an isolate admits one load at a time, their starts at least `S` apart,
whatever its traffic; only the latest admitted one can change the set; two
overlap only past a 30-second abandonment; and a warm request never waits
for a load. The
promise of a load belongs to the request that started it, as its own
query does.

The load is one read. It returns the table's digest alone when that
equals the isolate's, else every row, 128 at most. `routes` is a SHA-256
over each row's name and digest, in name order. The app computes each
row's digest itself, from the `definition` bytes it loaded, parsed or not,
and `routes` over those; the vault computes `routes` over its rows,
refusing if one's MAC fails. A row a database writer changed under its old
digest therefore makes the two differ.

**What freshness bounds, and what it does not.** No safety property rests
on it: a UI use sends only on the vault's confirmation of its row (below),
a plan chooses only from a set its answers confirm (Plans, below). Freshness
bounds when an isolate sees a save: once a load whose snapshot includes it
succeeds. Such a load starts no sooner than the first answer that comes `S`
or more after the previous load started, and no sooner than that load ends;
a load that fails leaves the save unseen until a later one succeeds. So `S`
is a minimum between starts, not a bound on staleness. Until then, the isolate answers as just before the save: a new name 404, `GET
/use` the old list, a compute 413 above the old `messageBytes`, and a use
of an edited or deleted definition `route_changed`. An isolate idle for an
hour serves its first request on an hour-old set, under the same
guarantees, and loads after it.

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
statement. While isolates on both revisions ask for the same caller, place
and keys, until each has loaded, each ask replaces the other's memory, so
each such use may read again. During an outage (`outageSeconds`, off by
default, D238), a UI use is answered from the remembered rows only when their row has the asked
digest; else it fails with the database. An edit made during an outage is
not seen until it ends, as a revoked grant is not.

Whatever a flow reads before or after its `use` (a forwarded body, a
compute's message), it reads under the request's one set, and what goes out
(its upstream, injection, rules, body handling) is the definition the vault
confirmed.

**Edits.** An Owner saves at time T. For up to `memorySeconds` the vault may
answer from its memory of an earlier read, as it does after a revocation
(D218), so a request may still go under the old definition. Then:

- An isolate holding the old set dispatches with the old definition. Once
  the vault reads the new row, it refuses `route_changed`, which asks for the
  isolate's load. Only requests on the edited definition, until that load
  lands, are refused.
- An isolate that loaded after T asks with the new digest while the vault
  may remember the old row: it reads again, as above.
- A request already sent goes where its answer said. An open tunnel keeps
  the definition it opened under until it closes or its caller stops
  standing. Its periodic check (`watch`, kept in `proxy.groups`) is keyed
  by the row's digest too, so each check asks for the keys its own
  connections use, and a connection under the new definition never joins a
  check of the old one. The session's `group` (`groupKey`: caller,
  environment, name), which a PostgreSQL `CancelRequest` must match
  (`postgres-tunnel.ts`), stays as today, so a cancel still reaches a
  connection opened before the edit. A cancel arrives on a new connection,
  which is admitted as any other, under the new definition: when the edit
  changed the tunnel's key to one the caller's environment lacks, the
  cancel is refused and the old session's query runs on until it ends or
  the app closes the connection. That is a limit of the edit's window,
  accepted rather than admitting a connection before its key is checked.

A retry inside the app would hide the refusal, but the body may have
streamed, and the retry would be a second `use` in a path that has one. A
refused request, rare and retriable, is simpler.

**Plans.** A plan chooses which keys stay placeholders. A choice from a
stale set, or from two snapshots mixed, could hand a person the value of a
readable secret that a definition covers, and a later refusal cannot take
it back. So `held` and `expose` answers carry `routes`, read in the same
snapshot. A person's plan makes up to two reads: `held` chooses the keys,
from the request's set, and `expose` opens them, when there is any to open
(today's `plan` skips it otherwise). `held`'s `routes`, and `expose`'s when
it runs, must equal the set's, or the plan refuses `route_changed` (503,
`Retry-After: 1`), hands nothing, and asks for the load. A retry runs on
the new set once that load has landed; until then (admission put it off,
or it failed and the old set stays) the retry is refused the same way. A save that commits between the two reads changes `expose`'s
`routes`, so its values, opened under the new table and perhaps a newer
version, never leave the app, as with `vault_outdated` (section 7).

Which keys a person's plan hands is today's rule, key by key, over the
merged set (`plan`): a credential whose keys the handle all holds covers
them; a covered secret stays a placeholder; a plain key is handed unless
the proxy fills it in (a signer's, a tunnel's, or a credential's whose
injection would leave the handle nowhere, `carriesHandle`), so a Basic
definition's plain account ID is handed beside its secret's placeholder;
an uncovered secret the person reads is handed; a sensitive one never. A
row the isolate leaves out (a field from a newer release, a conflict, a
shadow) does not exist for the plan: its keys follow the same rule as if
no row named them. So while an older isolate cannot parse a newer row, a
person's `coffre run` may hand a secret that row covers as its value
rather than a placeholder. That is no access beyond theirs: the vault hands
only what the person already reads, and a sensitive value never.

A workload's plan hands what the vault authorizes it to read, and no
placeholder (`workloadPlan`): what definitions cover changes no value it
gets, only the names it lists, so it makes no `routes` check. A `jwt`
placeholder's own `use` carries its definition's `route`.

**The log.** A use's entry names the definition and the host, for both
sources, as today; it does not say which revision of a definition ran, as
it does not for code. The save entries hold each revision's projection
(section 8), which the app sends with the save, and its revision, the
row's `saved_at`; a use within
`memorySeconds` of a save may have run under either.

## 4. Trust rules belong to the definition

For each rule, the question is whether it leans on who wrote the
definition. Both writers already decide where every value a definition
sends goes: the deploy runs the code that holds them; the instance's Owner
can reach every shared value through a service credential they issue,
and a person's `@me` value, which the API does not show them, reaches the definition's upstream when
its owner uses it (D288), as it does through code's. So no rule assumes one writer is more trusted than the other. Each
holds by what the definition says.

**A body's digest.** With a `Content-Digest`, coffre checks the bytes,
whole or as they stream, 95 MiB at most, except where a `sigv4`
definition's `x-amz-content-sha256` wins (section 1, step 3). Both
sources.

**A streamed SigV4 upload (D284).** Through a `sigv4` definition, a body
that declares a literal `x-amz-content-sha256` streams up to 5 GiB. Coffre
checks its length and scans it for leaked values, but does not hash it: it
signs the request again with the declared hash and leaves the check of the
bytes to the upstream. S3 refuses a body that differs
(`XAmzContentSHA256Mismatch`). (The scan looks for coffre tokens and
handles, not for the key's own values.) An S3-compatible server that checks the
signature but not the bytes would act on a body other than the one a
workload's proof signed. Erwin chose (D284, 2026-12-01) to keep this
delegation for both sources, as code has it today, and to document the
limit: point a `sigv4` definition only at a server that checks the payload
hash. `UNSIGNED-PAYLOAD` binds nothing; a DPoP workload's call needs its
binding's `unsignedUploads` for it, and a call over a Worker service
binding, which has no proof to bind a body to, does not, as today.

**JWT placeholders.** A `jwt({ claims })` placeholder copies the named
claims of the real token into what the app holds. That discloses those
claims to whoever runs the app, as the definition's writer chose. Either
writer already decides where the whole token goes (for a person's `@me`
token, where their use sends it, not a read of it: D288), so both may
authorize sending part of it to the app.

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

A save is one change, `proxy.save { name, definition, projection, routes }`,
with `definition: null` to delete. The app first reads the table afresh
(the load's read, whole), never its isolate's set. For a definition,
it runs `definitionOf` on it and `proxyOf` on the set the save would
leave: code's definitions and every stored row that parses and is not
shadowed (served or left out), with the row of the saved name, if any,
replaced by the new definition. So an edit that keeps a route's name and
key and changes its prefix checks against the others, not its old self.
It refuses a name its code defines or a set that conflicts (409). A
stored row this app cannot parse is not checked against: should a newer
release that reads it find a conflict, it leaves the rows of the conflict
out and the page shows them. The app then sends the canonical text, its
projection (section 8), which it computes from the definition it just
checked, and the `routes` of what it read; a delete sends neither text nor
projection. A delete needs no check, so a shadowed, left-out or unreadable
row can always be deleted. Then the vault, in its two round trips:

1. reads the caller, the table's `routes` and count, and, for a save that
   writes a definition, any project of that slug;
2. decides: the caller owns the instance (`ownsInstance`), on a person's own
   session, at their current generation; `routes` is the table's now, so a
   save checked against an older table, whatever name changed, is refused
   409 `stale` and the app checks it again. A save that writes a
   definition also needs no project to have the name, 128 rows at most,
   and JSON text of 8 KiB at most; a delete needs none of these, so a row
   whose name a project took later can still go;
3. writes the row under its MAC, or deletes it, and logs one `proxy.save`
   entry: the name, the revision (the row's `saved_at`) and the
   projection the app sent, as given. The definition whole, and its
   digest, which a guess at a short literal could be checked against, stay
   in the sealed row.

So saves take turns, and every save is checked against every row stored
before it: two saves never conflict unseen, in sequence or at once.

The vault does not parse the definition: it seals bytes and confirms them.
What they mean is the app's, at the save and at each load, and so is the
projection it logs. A row that fails `definitionOf` at load (a field from a
newer release, say) is left out, and the page shows it invalid.

A later deploy that adds a code definition of a row's name shadows the row,
or one that conflicts with it leaves the row out; the page shows either and
offers to delete it. A project made later with a row's name has the problem
code has today: the stable URL takes `/use/<name>/…`.

## 6. Costs

Every flow costs what `request-cost.test.ts` and the proxy suites hold it
to today, for a code definition and a UI one alike: dispatch, the gate, the
handle's or the session's row, `use`, `held`, `expose`, the tunnels'
checks. A UI definition adds no statement to a warm request, and the
vault's read gains a part but no statement and no lock: a UI use's route
row by its primary key; a plan's `held` or `expose`, the table's `routes`
over at most 128 rows. What this design adds:

| When | App statements | Vault statements |
|---|---|---|
| An isolate's first request under `/use`, any definition's | +1, the load (its timeout and its read, one round trip), before it serves | |
| A warm isolate | +1 at most once per `S` (5 s), after an answer, in the background; one row when nothing changed | |
| A UI use whose vault memory holds another digest of its row | | +1, a fresh read: once per remembered ask (caller, place, keys, route) after an edit, and on each such use while isolates on both revisions ask, until all have loaded |
| A save | +1, the table read afresh | 1 change, its 2 round trips |
| The Proxy page | 1, beside the shell's `GET /me` | |

A refused plan or use costs what its flow costs, and the load it starts is
the warm row's. `request-cost.test.ts` gets the UI rows of each flow, warm,
cold and with a background load due, and holds the warm ones equal to
code's.

## 7. Rollout

One release:

- **The migration** creates `proxy_routes` and its grants. It only adds;
  the previous release's code never reads it.
- **The vault and its signer** (one Worker): the change, the read's two
  parts, `route` in a use's answer and `routes` in `held`'s and
  `expose`'s, `route` in `UseInput`, the route in the memory's key. The
  signer mirrors the table from this release on: `MIRRORED` is every sealed
  table of the schema.
- **The app**: `definitionOf`, `proxyOf`, the freshness rule, `route` in
  each UI use, plans' check, tunnel checks by digest, the projection, the
  page.

While the versions differ during a deploy:

- **New app, old vault:** the old vault ignores `route`, a field it does not
  read, and answers without it. The app sends nothing on such an answer:
  503 `vault_outdated`. The old vault has opened and logged the values,
  which never leave the app. A plan whose answer has no `routes` is
  refused the same way. Code definitions run as before.
- **Old app, new vault:** the app knows no UI definition, and ignores the
  answers' new fields.
- **Old and new isolates of the app** (a gradual deployment): the old ones
  serve no UI definition (404), and their plans choose as if no row existed,
  so they may hand a person a readable value a UI definition covers. The
  runbook saves the first UI definitions once the deploy is complete.

No format level is needed. When a later release adds a field to
`Definition`, an older isolate refuses the field it does not know and
leaves the definition out: an isolate that cannot read a restriction never
drops it, as it serves nothing under it.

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

**Errors** name no template. Today `aim()` quotes a path injection's
template twice, when the path has no segment for the key and when the
handle is not in that segment (`… ${inject.template}`), which would show a
literal to any caller; PR C drops the template from both, for both
sources.

**The page** sits in Settings, beside the roles, and is read as Settings is
(`runsInstance`: Owners and unscoped Admins). It lists every definition by
name, as its projection: its kind, upstreams, rules and limits whole, and
each template (an injection's, a placeholder's) as its key references, its
literal text masked: `header('authorization', '…{OPENAI_API_KEY}')`. A
literal may be a credential, `basic('{TWILIO_SID}', 'hunter2')`, so no page,
log entry or error shows one, from code or from a row. Beside it, its source:
code (read-only), UI (an instance Owner edits it), shadowed, conflicting, or
invalid. The edit form, for an instance Owner and a UI definition only,
holds the text whole, as its editor saved it; it says that a literal sits
in clear in the row, which the app and backup logins read, so a secret
belongs in a key. One form per kind. A 409 `stale` reloads the form. The
edit form says that requests may use the old definition until each server
has loaded the new one, which it does after its next request. The API is `GET /api/proxy`,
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
  sign, HMAC and AES ones) run their serializable cases once per source:
  the second run moves those definitions into rows and expects the same
  answers, `proxy-rules`' handle and collision cases included. Many
  fixtures carry a code-only field (every credential in `proxy-use.test.ts`
  has a fake `egress`), so the row runs reach their test upstream from
  outside the definition (the runtime's `fetch`), and the code-only
  behaviors keep their existing tests. Any branch on the source fails
  there.
- *Costs.* The request-cost rows above: warm, cold, after an edit.
- *The vault's check.* A forged row (a bad MAC), a row edited behind the
  vault, a digest the row no longer has, an older vault's answer without
  `route`: each refused, nothing sent. A code use and a UI use of the same
  key and caller: neither answers the other from memory.
- *Freshness,* with a clock the test moves: a load stuck behind a table
  lock ends by its `statement_timeout`, before 30 seconds, and the next
  load on the same client runs; a warm request never waits for
  a load; many requests and plans at once start one load per `S`; a slow
  load admits no second until it settles, and a slow answer that starts
  its load late starts none if another started within `S`; a load whose
  request was cancelled holds admission 30 seconds, no longer; a slow load
  past 30 seconds that answers after the next one started, before or after
  that one lands, changes neither the set nor `settled`; cold
  requests beside a cold load serve code and answer 503 to the rest; a new
  name answers 404 until the background load lands, then is served; a
  failed load keeps the old set, and UI uses on it still confirm; a cold
  load that fails serves code and answers 503 to the rest.
- *Races:* an edit in flight (refused `route_changed`, served after the
  load it starts); a plan whose set and `held` differ, either way round
  (refused, nothing exposed, served after the load; while admission puts
  the load off or it fails, retries are refused the same way); a save
  between a plan's `held` and `expose` (refused, nothing handed); a plan
  that asks nothing of `expose` checks `held` alone; a row
  a test changes under its digest (plans refused); a tunnel edited with a
  connection open (two checks, each of its own key; a cancel from a new
  connection reaches the old one; a cancel after an edit to a key the
  caller lacks is refused, the old session runs on); an outage with a
  digest the remembered row lacks (fails with the database).
- *Plans:* a Basic definition, from either source, hands its plain account
  ID beside its secret's placeholder; a row the isolate cannot parse, or a
  conflicting one, changes no plan: its keys are planned as if it did not
  exist, a sensitive one never handed; a row shadowed by its code twin
  leaves the plan as the code route alone makes it;
  a workload's plan is today's, its list from the merged set.
- *Saves.* A project's Owner, a token and a service are refused; a stale
  `routes`, the cap, a project's slug and a conflicting set too; two Owners
  saving two names that conflict, at once or one after the other on an
  isolate that has not loaded the first (the second refused); a save beside
  a row the app cannot parse (saved); an edit that keeps a route's name and key and
  changes its prefix (saved); a signer sharing a key with a credential
  that sets no `placeholder` (saved) and with one that does (refused); deletes of a shadowed row, an unreadable one and one
  whose name a project took later (none refused).
- *Masking.* An unscoped Admin's page and the save entry show a code
  `basic()` literal and a row's masked; the entry holds the projection the
  app sent and the revision, not the digest; neither of a path injection's
  two refusals (no segment, handle not in it) quotes its template.
- *Schema.* `pnpm test:schema` (the grants, the backup login reads it) and
  `pnpm test:upgrade` (the schema from migrations is `schema.ts`'s).
- *Going back.* An older signer over the table with rows in it reports
  them; with the rows deleted first, nothing.

**Models.** None changes. A save is an ordinary change of one row that no
other flow writes, under the change lock as every change. A use takes no
lock and reads the row in its one snapshot, as it reads a grant. The
freshness rule (`S`, one admitted load at a time per isolate, the latest
alone changing the set) is held by the
tests above; no safety property rests on it. The Lean proofs are about
`@coffre/core/access`, which does not change.

**PR split,** all three in one release:

- **A. One definition**, server only, no change of behavior. `Definition`,
  `definitionOf`, `proxyOf`, `credentialProxy` building its set through
  them, and the suites run per source against an in-memory row source. This
  shows the path is one before any row exists.
- **B. The table and the vault.** Schema, migration, grants,
  `proxy.save` with the app's projection and its `routes` check, the read's two parts, `route` in
  `UseInput` and the memory's key, `route` and `routes` in the answers.
- **C. The app.** The freshness rule, `route` in each UI use, plans' check,
  tunnel checks by digest, the projection (Settings and the save entry,
  code's definitions included), the template dropped from both of
  `aim()`'s path refusals, the load's `statement_timeout`, the API and the page, and the docs:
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
