# Proxy definitions in the UI, on 0.16

Written on 2026-11-30 (W450), before any of its code. It brings back the
environment's Proxy tab, where an Owner writes a credential proxy
definition (a route like `openai`, a signer, a verifier, a cipher, a
database tunnel) in the browser instead of in the deployment's
`credentialProxy({ … })`. The 0.15 line built one, described in
`git show origin/0.15-archive:docs/design/proxy-ui.md` and modelled in that
branch's `formal/Routing.tla`. No deployment ran it. This note starts again
from 0.16's tables, its vault contract (`packages/core/src/vault.ts`) and
its `/use` path, keeps the 0.15 decisions that still hold, and says which it
drops and why (section 9).

Every decision here is a proposal until Erwin takes it. The open ones are in
section 11.

The question under all of it is **where may a key go**. A definition that
points `{STRIPE_KEY}` at a new upstream is a read of that key by whoever
controls the upstream. It is more than that, too: every request the route
carries, and every answer it brings back, goes through that host. So a
route is a standing read of its keys and a tap on its traffic, and the rules
below treat it as one.

## In short

1. **A UI definition is a code definition as data.** The same shapes as
   `credentialProxy`'s, minus what only code can hold (a function, a Worker
   binding). One validator and one matcher, in `@coffre/core/proxy`, serve
   both.
2. **One table, `proxy_routes`, one row per definition, under the vault's
   MAC.** The vault writes it; the app's login reads it for the tab. It is
   the 25th table 0.16.md already counts (D227).
3. **Only an Owner of the project saves one,** on a browser or CLI session.
   Each use then sends a value only while the definition's editor still owns
   both the definition's project and the project that holds the value. No
   new permission, no frozen holdings.
4. **A use of a UI route is one vault call and no app statement,** as a
   code route's at its named URL, `/use/<project>/<environment>/<name>/…`.
   The vault's one read statement takes the route by name with the caller
   and the keys, in one snapshot. The vault decides the route's rules, opens
   the keys, and answers the definition with the values. The app sends by
   that definition and no other. No lock.
5. **Code wins, by name.** A UI definition named as code names one is
   shadowed: shown in the tab, never served. No reserved names, no gate.
6. **An edit reaches new uses within the vault's memory,** 2 seconds by
   default, as a revocation does (D218). A request already answered goes
   where its answer said.

## 1. An example, end to end

Ada is an Owner of `market`. In `market/dev`'s Proxy tab she adds:

```
openai   route   https://api.openai.com/v1
  sends   header authorization: Bearer {OPENAI_API_KEY}
  allows  POST /chat/completions, GET /models/**
```

She saves. The app calls `change({ op: 'proxy.save', … })`. The vault reads
her session, the project, the environment and its current definitions,
checks that she owns `market`, validates the definition, works out its keys
(`OPENAI_API_KEY`), writes one `proxy_routes` row under its MAC and logs one
`proxy.save` entry naming the route whole. Two round trips, as every change.

Bo runs `coffre run market/dev -- pnpm dev`. The plan now lists `openai`
beside the code credentials, with its URL, and Bo's app holds the handle in
place of `OPENAI_API_KEY`. His app calls
`https://secrets.acme.example/use/market/dev/openai/chat/completions`. The
app sees that `market` and `openai` are no names of its code, so the URL
names a UI definition of `market/dev`. It finds the handle in the
`authorization` header by its shape and makes one `use`, with no statement
of its own:

```ts
use({ token, project: 'market', environment: 'dev', mine: false, keys: [], purpose: 'use', upstream: null,
      route: { name: 'openai', does: 'fetch', serves: 1, method: 'POST', path: '/chat/completions' } })
```

The vault's one read finds Bo's handle, his grants, `market/dev` and its
parents, `openai`'s row, Ada's principal row and her owner grants on
`market`, and `OPENAI_API_KEY`'s current version. It decides that Bo may
use the place, that `POST /chat/completions` passes the route's rules, and
that Ada still owns `market`. It opens the key, logs one entry (`openai`,
host `api.openai.com`) and answers the value with the definition. The app
puts `Bearer sk-…` in the header and sends the request to
`https://api.openai.com/v1/chat/completions`.

Ten minutes later Ada points `openai` at `https://eu.api.openai.com/v1`. A
use whose rows are read after her save goes to the EU host. A use answered
from the vault's memory of an earlier read may still go to the old host, for
2 seconds at most. Nothing ever sends values decided under the old
definition to the new host, or the reverse: each answer carries its values
and its definition together.

Ada leaves the company and is removed. Her generation moves on, and the
next use of `openai` is refused `route_not_cleared` until another Owner of
`market` saves it again. Nobody's traffic goes on to an upstream she chose.

## 2. What a definition is

The shapes are those `credentialProxy` already takes, which are plain data:
`Inject` (`header`, `query`, `basic`, `path`, `form`, `json`, `sigv4`),
`Placeholder` (`jwt`, `prefix`), the rule list of `allow` and `deny`, a
signer (`private-key` or `hmac`), a verifier (`hmac`), a cipher (`aes-gcm`)
and a Postgres tunnel (`key`, `hosts`). They move from
`packages/server/src/plugins/credential-proxy.ts` to `@coffre/core/proxy`,
with the checks the plugin runs at startup and the rule matcher, so that
the vault validates a save and decides a use with the same functions code
is held to.

| Kind | Fields a UI definition may set |
|---|---|
| Route | `upstream` (one URL), `inject` (one rule, as code), `rules` (an ordered `allow` and `deny` list, no body checks), `placeholder` (`prefix` only, for now) |
| Signer | `private-key` with its `key`; or `hmac` with `key`, `encoding`, `prefix`, `keyEncoding`, `maxBytes` |
| Verifier | `hmac`, as a signer's |
| Cipher | `aes-gcm` with `key`, `keyEncoding`, `maxBytes` |
| Tunnel | `postgres` with `key` and `hosts` |

What only code can say stays code's:

- **`egress` and a tunnel's `connect`** are Worker bindings (a VPC Service,
  a VPC Network). A save that names one is refused.
- **A body check** (`allow(…, { body })`) is a function.
- **`limit`** is left out for now (section 11, Q4). The workload's gate
  counts a credential's limit before the use (workload-access.md, 8.1), and
  a UI definition is known only from the use's answer.
- **A `jwt` placeholder** is left out of the first kinds. Code's copies the
  real token's claims at plan time, which costs the plan one more `use` and
  the handle's row for its expiry (`shaped`). It comes with F (section 10),
  with that cost counted.
- **An upstream per environment** (`upstream: { prod, dev }`) has no reason
  to exist: a UI definition belongs to one environment already.
- **`methods` and `paths`** are two ways of writing what `rules` says. The
  tab writes `rules` only, so the stored definition has one form.

A definition's canonical JSON is at most 8 KiB, it names at most 8 distinct
keys (SigV4 needs two; no template in the repository needs more than
three), and an environment holds at most 64 of its own (`MAX_ROUTES`). Its
name follows code's, `^[a-z][a-z0-9-]{0,31}$`, and is unique in the
environment across the five kinds, since routes and tunnels share
`/use/<…>/<name>` and the others are named in the same `credential(name)`
space. Code keeps its per-kind rule.

An `inject` into a header or a query parameter that an upstream reads as
the request's method (`X-HTTP-Method-Override`, `_method` and the rest of
the app's list) is refused at save: a definition never adds the override
the app refuses from a caller (section 5).

**The upstream.** `https://` to a DNS name of at least two labels, with no
user, password, query or fragment. Not `localhost`, not an IP literal in a
loopback, private, link-local or metadata range (`169.254.169.254`). The
same goes for a tunnel's `hosts`. A deployment with `insecureUpstreams` (its
local fakes) lifts this for its own sends. The app checks it at save, as a
courtesy that names the problem early, and again before each send, with its
own config: the send is what holds. On Workers a `fetch` and a `connect()`
leave from Cloudflare's network and reach no private address, so a name
that resolves to `10.0.0.5` gets nowhere. 0.16.0 ships for Workers only.
On Node, a UI definition's send and dial must resolve through a lookup that
refuses private addresses as the connection opens (`publicFetch` and
`publicConnect` in 0.15's terms); until the port has one, a Node
deployment serves no UI definition. 0.16.md's Node section lists it in the
port's checklist.

## 3. Storage

```sql
CREATE TABLE proxy_routes (
  environment_id   uuid NOT NULL REFERENCES environments(id) ON DELETE RESTRICT,
  name             text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,31}$'),
  definition       text NOT NULL,      -- canonical JSON, kind included
  keys             text[] NOT NULL,    -- the keys it reads, worked out by the vault at save
  level            integer NOT NULL,   -- the first release format that serves it (section 5)
  saved_by         text NOT NULL REFERENCES principals(id) ON DELETE RESTRICT,
  saved_generation integer NOT NULL,   -- the editor's generation at the save
  saved_at         timestamptz(3) NOT NULL,
  mac              bytea NOT NULL,
  PRIMARY KEY (environment_id, name)
);
GRANT SELECT ON proxy_routes TO coffre_app, coffre_vault, coffre_backup;
GRANT INSERT, UPDATE, DELETE ON proxy_routes TO coffre_vault;
```

The migration is this and nothing else: a new table, its key, its grants.
A row has one identity, `(environment_id, name)`: every use, save and the
signer's mirror (`nameOf` in `packages/vault/src/rows.ts`, which names a
row by its primary key) name it so, and no caller needs a UUID.
It is expand-only, and the release before it never reads the table. No
deployment ran 0.15, so nothing comes from 0.15's `proxy_definitions`.

- **One row per definition, not one per environment.** A use reads one
  route by name through the unique index, so its rows stay the same whether
  the environment has one definition or 64. A save of several is one change
  that writes several rows. 0.15 put an environment's definitions in one
  sealed object because its seal had to be checked against the log's newest
  change; 0.16's row MAC needs no such thing (section 9).
- **Under the vault's MAC, and in the signer's mirror.** It is a starred
  table like `grants`: the MAC covers the table, the key and every column,
  `keys` and the editor included, and the signer keeps each row's MAC and
  checks the rows every minute. So a database writer cannot forge one or
  edit one that the vault would take, and a genuine old row put back, or a
  row deleted, alerts within the minute (D215, D216). The signer's list of
  mirrored tables (`MIRRORED` in `packages/vault/src/signer.ts`) is every
  schema table with a `mac`, so it gains the table with the schema; what
  that means for a signer of an older release is section 5, "Two releases
  at once".
- **`keys` is a column, not a field of the JSON,** so that the use's
  statement can read the keys by `= ANY(keys)` without parsing anything
  before the MAC is checked. A row someone wrote with broken JSON is a row
  whose MAC fails, never a statement that fails.
- **`saved_generation`** makes a route its editor's in the generation they
  saved it in, as a grant is its member's. Removed and let back in, Ada is a
  new member, and her old routes are cleared by nobody until saved again.
- **A save writes by key.** An item is an upsert on `(environment_id,
  name)`, a removal a delete by key, both in the change's locked write,
  which re-reads the rows it decided on as every change's does. The
  decision has already held each item to the row it read, so a row of that
  key the vault did not count (one whose MAC fails) is written over in
  place, under the new MAC, and the entry names the row by the same key.
  There is never a second row, and never a key failure.
- **`level`** is the release format a definition needs: 1 for the kinds of
  PR D, 2 for those of F, 3 for tunnels (G). The vault works it out at
  save, from the kind and the inject, so an app can say what it serves and
  be refused, before anything opens, a definition it does not.
- **Deleting a definition deletes its row.** The `proxy.save` entry holds
  it whole, so the audit page can show what was removed and an Owner can
  put it back.

0.16.md's tables, its "In short" and its Pages row already name
`proxy_routes`; this note fixes its shape. The Pages row said "the
environment's `proxy_routes` row", in the singular; it becomes rows.

## 4. Who saves, and what a route may send

### Saving

`proxy.save` is a change like any other (`packages/vault/src/change.ts`):
one read, one decision, one write under the change lock, two round trips.
Its input is the environment and a list of items:

```ts
{ op: 'proxy.save', project: 'market', environment: 'dev',
  items: [{ name: 'openai', was: '3f9a0c1b2d4e5f60', definition: { kind: 'route', … } },
          { name: 'maps', was: '77aa01bc9e2d3f40', definition: null }] }   // null deletes it
```

The read takes the caller (`callerParts`, the project's grants), the
project, the environment and its parents, and every `proxy_routes` row of
the environment, 64 at most. The decision:

- **The caller owns the project,** `ownsProject` in `@coffre/core/access`,
  as a person on a browser or CLI session. A personal token, a service
  token, a handle, a workload or an MCP connection is refused
  (`not_allowed`). An instance Owner owns every project in their scope.
- **The environment** is live, not archived or deleted, and not a personal
  config (`@me`): a definition there is refused (`route_not_personal`).
- **Each item's `was`** is the revision the page showed, or null for a new
  name. The revision is `routeRevision(row)`, a hash of the definition, the
  editor and the time, in `@coffre/core/proxy`, as `roleRevision` is for a
  role. It must match the row the vault reads, or the save is `stale` and
  names each item that moved, with the revision the vault holds (or none).
  So two Owners who save different routes of one environment both succeed
  (the change engine starts the second over, out of sight), and one who
  saves over a change they never saw is told.
- **Each definition passes `definitionProblem`**, the same check code's
  definitions get at startup, and its keys are worked out by the one
  template parser. The count stays at 64 or under.
- **A save that changes nothing writes nothing.** An item it names is saved
  again under the caller even with its definition unchanged: that is how an
  Owner clears a route whose editor left.

A save may name a definition the deployment's code also names. It is saved
shadowed (section 6), and the app's answer says so: `shadowed: ['maps']`.
The review step has said it before the save.

The entry, `proxy.save`, names the environment and each item added, changed
or removed, with its definition before and after, whole, and its keys.

A row whose MAC fails is no row to the vault. A page that read a forged row
sends its revision, the vault holds none, and the save is `stale` with
"none". The page then shows that item as "not written by coffre" and offers
to replace it, which sends `was: null`, and the upsert writes over it. The
signer alerts on a row whose stored MAC moved; a writer who edits a row's
text and keeps its MAC moves nothing the signer compares, so only the
vault's refusal of the row tells (section 6).

### What a route may send, at each use

A use of a UI definition decides each key twice: for the caller, as every
proxied use is decided today (purpose `use`, which takes `secret.use`), and
for the definition's editor, as they stand now:

> A UI definition sends a value only while its editor, in the generation
> they saved it in, owns both the definition's project and the project that
> holds the value; and a value of a personal config only if the editor is
> that config's person.

"Owns" is `ownsProject` over the editor's holdings read as `callerOf` reads
a caller's: the principal active and in `saved_generation`, its grants of
that generation and unexpired, an instance Owner's role within its scope.
That is one function in the vault (`routeCleared`), built on `ownsProject`,
which formal/lean already models. No rule of `@coffre/core/access` changes,
so the Lean model does not either.

The definition's project is the place's: a fork inherits only from its own
project's environments. It counts because the route carries that project's
requests, bodies and answers, whatever key it sends.

| Case | Outcome |
|---|---|
| Ada, an Owner of `market`, routes `{OPENAI_API_KEY}` of `market/dev` | sent |
| The same key is marked sensitive later | sent: an Owner may already make it a secret and read it (0.15's decision 1) |
| Ada routes `{API_KEY}` of `market/dev`, a reference into `billing/prod` | sent only if Ada owns `billing` too, where the value is held |
| Ada loses her owner grant on `market` and keeps `billing`'s | refused `route_not_cleared`: the route carries `market`'s traffic |
| Ada's owner grant on `market` has expired | refused `route_not_cleared` |
| Ada leaves, or is removed and let back in | refused `route_not_cleared` (403), until an Owner saves it again |
| Bo uses `openai` at `market/dev@me`, with his own `OPENAI_API_KEY` | refused `route_not_cleared`: Ada would read Bo's own value |
| Bo, at `market/dev@me` with no value of his own there | sent: the value is `market/dev`'s |
| Lin, a Developer of `market`, tries to save | refused `not_allowed`: she owns nothing |

The refusal of the caller's own standing stays `no_access`, which says
nothing about the place. `route_not_cleared` comes only after the caller
stands, and says no more than they could learn from the tab.

So an editor can never route a value they could not get some other way: an
Owner of the project reads any secret there, loosens any sensitive one, and
can give a service account a sensitive read (credential-proxy.md, section
2, "Break-glass").

The rule is the editor's standing now, not at the save. So a route Ada saved
for `billing`'s key while she did not own `billing` starts sending the day
she is made its Owner. That is accepted: from that day she could save it
again and have the same, and until then its uses are refused
`route_not_cleared`. The tab does not resolve references (section 8), so
it marks only what its one statement reads: whether the editor still owns
the definition's project.

## 5. A use, step by step

### The contract

`UseInput` gains two optional fields, and what comes back gains two:

```ts
/** A use of the place's UI definition `name`, for what the app is about to do with it. */
route?: { name: string; does: 'fetch' | 'presign' | 'sign' | 'verify' | 'encrypt' | 'decrypt' | 'dial'; serves: number; method?: string; path?: string; revision?: string };
/** On a `peek` or an `expose`: every UI definition the place serves, for a plan. */
routes?: { serves: number };

// Used, Peeked:
route?: { name: string; revision: string; in: string; keys: string[]; definition: ProxyDefinition };
routes?: { name: string; revision: string; in: string; keys: string[]; level: number; definition: ProxyDefinition | null; cleared: boolean }[];
```

`method` and `path` are the request's, the path below the route as the app
sent it, for `fetch` and `presign`. `revision` is a tunnel's, on its
rechecks (below). `serves` is the highest `level` the app's release serves
(section 3). `in` is the environment that defines it, `market/dev`, so the
tab and the log can say where an inherited definition lives. With `route`,
`keys` is empty and `upstream` is `null`, as `asked` in
`packages/vault/src/vault.ts` already takes it: the keys are the
definition's, and the vault names the upstream itself,
`{ credential: route.name, host }` from the definition. That is the name a
narrowed session's `credentials` list is held to, as code's credential name
is today (`within(…, ask.upstream?.credential)` in `use.ts` reads it). A
plan's `routes` lists a definition above its `serves` with its keys and
`definition: null`: the app covers those keys and serves nothing by it.

A vault of this release answers `routes` whenever it was asked, an empty
list included.

**What the app can tell of an answer.** A refusal is served as a refusal,
whichever release of the vault gave it: it fails closed, and only its
reason can differ. An older vault ignores `route`, so a narrowed session
may hear its `narrowed` (it sees no credential name), and anyone else an
answer that opened nothing. An answer that is not a refusal and carries no
`route` is a 503 `vault_outdated`, never a send.

### In the vault

`read` in `packages/vault/src/use.ts` is one prepared statement. With a
route it gains four parts and two conditions, and stays one statement:

```sql
-- A use of one route: its row by name, at each layer of the chain.
r AS (SELECT t.* FROM proxy_routes t WHERE t.environment_id IN (SELECT id FROM chain) AND t.name = $route),
-- With a route, the keys it reads; with a list, those keys: one selection for the secrets and the dismissals.
wanted AS (SELECT unnest(t.keys) AS key FROM r t),
keyed AS (SELECT s.* FROM secrets s WHERE … AND s.key IN (SELECT key FROM wanted)),
…
UNION ALL SELECT 'dismissed', to_jsonb(t) FROM dismissed_keys t WHERE … AND t.key IN (SELECT key FROM wanted)
UNION ALL SELECT 'route', to_jsonb(t) FROM r t
UNION ALL SELECT 'editor', to_jsonb(t) FROM principals t WHERE t.id IN (SELECT saved_by FROM r)
UNION ALL SELECT 'editorGrant', to_jsonb(t) FROM grants t
  WHERE t.principal IN (SELECT saved_by FROM r) AND t.role = 'owner'
    AND t.project_id IN (SELECT id FROM p UNION SELECT project_id FROM held)
```

The key selection is today's `keyed` (`packages/vault/src/use.ts`): `true`
when the ask's `keys` is null, `= ANY($keys)` when it names keys, and, with
`route`, the route's own `keys`, which is what `wanted` above spells out.
The secrets and the fork's dismissed keys are read by that one selection,
so a fork that dismissed `OPENAI_API_KEY` sends none of its parent's. A
plan's `peek` and a workload's `expose` ask `keys: null` and keep reading
every key and every dismissal the environment holds, as today: `routes`
adds the chain's definitions beside them (64 a layer at most) and their
editors, and narrows nothing. The editors' grants are their owner grants
on the place's project and on the projects the keys' references reach, and
no others, so an editor with owner grants on 400 projects adds at most one
row per project the use touches.

The statement's text is one of four today, by whether the ask names keys
and whether it comes over a service binding. The key selection becomes one
of four (every key, every key with the definitions, a list, a route), so
the text is one of eight. Each is still prepared once per connection.

Then `decide`, in this order, with nothing opened until the last step:

1. The caller, as today. A refusal here says nothing about the route.
2. The place and its chain, as today: `no_access`, `broken_chain`.
3. **The route.** The nearest layer of the chain (the personal config, the
   environment, then its parents) with a genuine row by that name. None:
   `unknown_route`. A row whose MAC fails is not there, as any row.
4. **Its kind and rules.** `does` must suit the kind (`fetch` and `presign`
   a route, `presign` one whose inject is `sigv4`, `sign` a signer, `verify`
   a verifier or a signer as code's does, `encrypt` and `decrypt` a cipher,
   `dial` a tunnel), else `not_<kind>`, which the app words as 404. A
   definition whose `level` is above the ask's `serves` is
   `route_unsupported`, a 503 that says the app's release is older than
   the definition. A route's `rules` decide `method` and `path` with the matcher code uses:
   none matching, or a deny, is `rule` (403). So a UI route, like a code
   one, refuses a request before any value opens, and the log never says a
   key was used for a request that was not sent.
5. **A narrowed session** names the route in its `credentials`, if it lists
   any, else `narrowed`, as for code.
6. **The freeze.** `frozenCredentials` of the environment names the route:
   `frozen`, as for a code credential of that name.
7. **The keys,** the serving row's `keys`, each resolved and decided for the
   caller as `decide` does now, and then for the editor (`routeCleared`,
   section 4). Every key must pass, or the use is refused as a whole: a
   SigV4 route never goes out with one key of its two.
8. Opened, logged, answered with the route.

The use's entry is today's, with `upstream: { credential: 'openai', host:
'api.openai.com' }` filled by the vault from the definition, not on the
app's word, and the route's `revision` and `in` in its detail, so the log
says which definition sent the value. The once-a-minute mark already keys
on the credential and the host; it adds the revision, so an edit writes a
new entry at the next use.

The vault's memory keys a read by its ask, which now includes the route's
name, so a route's rows are remembered for `memorySeconds` with the
caller's and decided again as of now at each use. An answer from memory may
carry the definition read up to 2 seconds earlier, and its values go to
that definition's host, never another. Through an outage (`outageSeconds`,
D238) a UI route is answered from the rows it was last answered from,
definition included, as any proxied use.

### In the app

The app's job is the request: read the URL, find the caller's token, make
the one use, and send by what comes back.

**The URL.** A UI definition has the named URL alone. `serve` in
`packages/server/src/plugins/credential-proxy.ts` keeps its order, and a UI
name takes only the paths where it answers 404 today. In that order, first
match wins:

| # | Request | Read as, today and after |
|---|---|---|
| 1 | `/use`, `GET` | the list of code names, as today (`GET /use`, below) |
| 2 | `/use`, `POST` | a workload's computation for the one environment its session reaches: a UI signer, verifier or cipher named in the body that no code one names is one use with `route` |
| 3 | a bound Worker's RPC operation (`isOperation`) | its computation at `/use/<a>/<b>`, a UI kind as in 2 |
| 4 | `/use/<a>/…`, `<a>` a code name, from a workload's session or a bound Worker | code's stable URL, as today, always |
| 5 | `/use/<a>/…`, `<a>` a code name, from a handle | code's stable URL, unless the handle's row names `<a>/<b>` as its place: then on to 6 to 8 |
| 6 | `/use/<a>/<b>` | the plan (`GET`) or a computation (`POST`), as today, a UI kind as in 2 |
| 7 | `/use/<a>/<b>/<c>/…`, `<c>` a code name | code's named URL, as today, for every caller |
| 8 | `/use/<a>/<b>/<c>/…`, otherwise | UI definition `<c>` of `<a>/<b>`: one use with `route`, for every caller |

So a code name always means code, every path served today is read as
today, and a UI route at its named URL costs what code's does there. A name
that is neither code's nor the place's is the vault's `unknown_route`, a
404. Section 7 counts each row by caller.

Row 4 is a collision today's code has too: if `maps` is both a code
credential and a project, a workload's `/use/maps/dev/openai` is code's
`maps` with the path `/dev/openai`, whether `openai` is code's or the
UI's, since nothing tells a session's place before its one statement. So a
UI definition in a project whose slug is a code name is served to handles
(row 5, at the one statement the handle's row costs) and not to workloads
or bound Workers. The save's review says so ("workloads cannot reach
definitions of maps: maps is also a code credential"), and so does the tab.
Fixing it for code and the UI alike is a change to row 4 that this note
leaves alone.

UI names get no stable URL. To serve `/use/openai/…` for a UI `openai`, the
app would have to read the handle's row at every three-segment request,
code's named ones included, to choose between the two readings: a
statement on today's free path. The plan already gives the app each
credential's named URL (`/use/<project>/<environment>/<name>`), so a
`coffre run` app loses nothing; an app configured with a fixed URL for
every environment keeps a code credential (Q7).

**The token.** A workload presents its session, and a bound Worker its
binding, as today. For a person's handle the slot is unknown before the
answer, so the app finds the handle by its shape (`coffre_use_` and 43
characters) in `x-coffre-handle`, the bearer, any header (Basic decoded,
SigV4's `Credential=` included), the query, or a path segment. Two
different handles is a 400. The body is not searched in the first kinds;
`form` and `json` routes, when they come, read a small body once to find
it, as code's do today. After the answer, the handle must be where the
definition takes its key, or in `x-coffre-handle`, else 400 and nothing is
sent. A handle anywhere else in the request after filling is refused, never
sent, as today.

**A method override** (`X-HTTP-Method-Override`, `?_method=` and the rest
of today's list) is refused 405 on every UI route, before the use. Code
refuses one only where `methods` or `rules` are set, which the app cannot
know of a UI route before the answer. A definition cannot add one either
(section 2).

**A workload's request.** The gate runs before the use, as today, on the
request's proof, and the proof's body line must be one coffre can hold the
bytes to whatever the definition turns out to be. For a code credential
the app knows the kind before the gate (`carried` and `workloadForward`):
a SigV4 credential takes the line from `x-amz-content-sha256`, checks a
buffered body against it and leaves a streamed one to AWS, which checks
the bytes against the hash coffre signs; every other credential takes a
`Content-Digest`, which coffre checks itself as the bytes pass (`scanned`),
or the digest of the bytes read whole. For a UI route the kind comes with
the answer, after the gate, so the line is chosen by what the request
declares, and each choice is checked for every kind:

| The request declares | Line | Bytes held to it |
|---|---|---|
| `Content-Digest` (with or without `x-amz-content-sha256`; if both, they must name the same SHA-256, else 400) | its SHA-256 | by coffre, buffered or streamed (`scanned`), for every kind |
| `x-amz-content-sha256`, a hex SHA-256, alone | that hash | buffered: by coffre, before the gate. Streamed: by AWS if the answer is a SigV4 definition, as code's; by coffre (`scanned`) otherwise |
| `x-amz-content-sha256: UNSIGNED-PAYLOAD` | none | refused, after the answer and before any byte goes, unless the definition is SigV4 and the binding says `unsignedUploads`, as code's refusal is placed today |
| neither | the bytes' digest | by coffre, read whole (16 MiB) |

A stream's declared length is held, after the answer and before any byte
goes, to the cap of what checks it: 5 GiB where AWS does, `MAX_DIGESTED_BODY`
where coffre does, as code's caps are. The header that chose the line must
be in the proof's `hdr`, as today. A `STREAMING-…` hash or `aws-chunked` encoding is refused before the gate,
as code's SigV4 refuses it. A SigV4 definition is then signed with the
line the gate authenticated, and nothing else. After the answer, as for
code: `constraintsAllow` against the route's name, the final target and the
method; the narrowed session's own override check on the headers that
leave.

**The send.** The app takes the definition from the answer and nowhere else:
the target is rebuilt from its `upstream`, the climb check and the inject
run as for a code credential, and redaction takes every value the use
opened but plain ones, as today. An answer to a route use that does not
carry its route (a vault of an older release, which ignores the field) is a
503, never a send by anything the app read itself. That one rule is what
replaces 0.15's release gate.

**A request already answered** goes where its answer says, however long its
body takes to stream. An edit reaches the uses that come after it, as a
revocation does today: a code credential's request in flight is not called
back either. Everything the app checks of the body (its digest, a form's
field) it checks before the use, so between the answer and the first byte
out there is only filling and signing. 0.15's send-by deadline guarded
values its isolate kept between requests; 0.16's app keeps none.

### The plan, signers, tunnels

- **What a plan hands back is what its caller reads, routes or none.**
  Coverage, a key a definition uses becoming the handle in the app's
  environment, is a rule of the handle's plan about placeholders: it
  hands back less, never more, and decides no access. A workload's plan has
  no placeholders and is not held to it.
- **`coffre run`'s plan** (`GET /use/<p>/<e>`) is a `peek` of every key, then
  an `expose` of the keys the app is handed, skipped when there are none,
  as today (`plan` in the plugin). The peek asks `routes` and answers every
  definition the place serves (nearest layer first, 64 a layer at most),
  each with `cleared`, from rows its one statement reads beside the keys.
  The plan shapes UI definitions as it shapes code's: a key a route covers
  becomes the handle, the route's URL is its named one, and two routes
  reading one key with different placeholders are a 409, as for code. A
  definition that is not cleared, or whose `level` the app does not serve,
  still covers its keys, as a code credential with no upstream for the
  environment does: the app holds the handle, its uses are refused, and
  `coffre run` says why. A UI definition code shadows is left out. Coverage
  is fixed at the peek: the `expose` asks only the keys the peek left
  uncovered, and the vault hands each only if the person reads it (plain,
  or a secret they read; never a sensitive one). A save that lands between
  the two calls changes the next plan, and lets this one hand nothing the
  person could not `coffre read`.
- **A peek asked for `routes` that answers none** is a vault of an older
  release, and the plan is a 503: never a plan built on a list the app did
  not get.
- **A workload's plan** is one `expose` of every key after its gate, and
  stays one: the `expose` asks `routes`, and the plan lists the UI
  definitions it may use beside code's. Its `values` are what the vault
  hands the workload, as today: plain values and the keys its binding
  lists in `reads`, a sensitive one only where `readsSensitive` in
  `@coffre/core/access` allows it (workload-access.md, 6.2). A UI
  definition that uses one of those keys
  does not withhold it: the binding's `reads` is the Owner's explicit
  grant of that read.
- **Sign, verify, encrypt, decrypt and presign** (`POST /use/<p>/<e>` with
  `{ sign: { credential: 'dfns-key', … } }`) make one use with `does` set, as
  code's make one use now. The definition in the answer says the encoding,
  the prefix and `maxBytes`. A presign rebuilds its URL from the answer's
  upstream.
- **A tunnel** admits each connection with one use, `does: 'dial'`, and
  dials the answer's `hosts`. Its group key, today the caller, the place and
  the name (`groupKey`), gains the revision the admission was answered
  with, so sessions of two revisions never share a group or its checks. Its
  rechecks are today's `stands`, plus `route` with that revision: a recheck
  whose route has another revision, or none, says no and ends the group. A
  session's pre-login check carries the revision it was admitted on. A
  group's watchdog is armed from its admitting use's start, not from when
  the session joins. So an Owner who narrows `hosts` ends the old sessions
  within one recheck, and an edit of another definition of the environment
  changes nothing here.

### Two releases at once

An app, a vault and the vault's signer (a Durable Object, which Cloudflare
may keep on its old code for a while after a deploy) of different releases
meet during a deploy. The rule: an older component can fail to use a UI
definition, never send by one, and a plan never hands a value its caller
does not read.

- **A newer app, an older vault.** A route use that opens is a 503
  `vault_outdated` (no `route` in the answer); a refusal is a refusal
  (section 5, "The contract"). A plan is a 503 (no `routes`). An older vault
  refuses `proxy.save` as an unknown change.
- **An older app, a newer vault.** An app before D does not know UI names,
  so their URLs are its 404, and its plans leave UI definitions out. A key a
  UI route covers is then handed as any key is: a person's plain values and
  the secrets they read, never a sensitive one; a workload's plain values
  and its `reads`. Nothing the caller could not read already.
- **An app of D, a definition of F or G.** The app's `serves` is 1, so a use
  of a level-2 definition is refused `route_unsupported` before anything
  opens, and its plan covers the definition's keys and serves nothing by it
  (section 5, "The plan").
- **An older signer.** A signer before C mirrors every row an entry names,
  but its full check reads only the tables of its own schema. Given a
  `proxy.save`, it would mirror the rows and then report each as missing
  at every minute's check: a false alarm, never a silent one, but an alarm
  that must not happen. So the table and the signer's scan ship in C, and
  `proxy.save` one release later, in D: every signer that meets a save has
  scanned the table since the release before.

**Rolling back.** Below D, with definitions saved: the vault refuses saves
and serves none, the app 404s UI names, and C's signer keeps checking the
rows. Nothing to do. Below C, with definitions saved: the older signer
raises the false alarm above. So an Owner deletes every definition first
(one save per environment that has any), which the signer's mirror follows, and
the release notes of C and D say so. A UI definition is never served by a
release that does not know it.

## 6. Code and UI definitions together

**Code wins, by name.** The app resolves a name in its code first. A UI
definition of the same name is shadowed: the tab shows it, marked "shadowed
by code", with code's definition above it, locked. It is never served, and
the plan leaves it out. When a later deployment drops the code name, the
UI definition serves again.

That last sentence is a choice. 0.15 refused it: its log reserved every name
code ever defined, each isolate reserved its code's names before its first
proxy request, a reservation deleted the UI definition, and only an
instance Owner could release a name. It was there so that a UI `maps` hidden
for months would not come back "with an upstream nobody has looked at
since". This design drops all of it (Q2), for three reasons:

- The shadowed definition is not unseen. It sits in the tab, marked.
- It is still held to its editor at every use. A definition whose editor
  has since left serves nothing (`route_not_cleared`).
- Moving a credential from code to the UI is one save and one deploy: save
  the UI `maps`, which the save says is shadowed, then deploy without
  code's. Back the other way is a deploy that adds code's `maps`, then a
  delete of the UI one.

During that deploy, old isolates serve code's `maps` and new ones the UI's,
for the minutes Cloudflare takes to roll it out. Both were chosen by an
Owner, one in code and one in the tab. What the UI one lacks, code's
`limit` and body checks, it lacks from the first new isolate, and the save's
review says so: "code's maps limits each workload to 600 requests a minute;
this one does not".

What is left is a definition an Owner who still owns the project saved,
hid behind code, and forgot. If its domain lapses in between, its keys go to
whoever bought the domain, once code drops the name. That is the case Q2
asks Erwin about.

**A code name is taken in every environment,** including one where it
serves nothing (a credential whose `upstream` map names no upstream for
it). Otherwise renaming `market/dev` to `market/prod` would hide or reveal
a UI definition with no save.

**`GET /use`** lists code names only, as now. It answers with no credential,
so it must not name an environment's own.

**Inheritance.** A fork serves its parents' UI definitions, nearest first,
as it reads their keys. `market/dev-eu` with its own `openai` serves it;
without one, `market/dev`'s, which sends `market/dev-eu`'s
`OPENAI_API_KEY` (the fork's own value, or the one it inherits) to dev's
upstream, cleared by dev's editor. A personal config holds no definition of
its own and serves its environment's. Q3 asks whether forks should inherit.

### What a database writer can do

coffre's adversary writes any row and holds no key (AGENTS.md, "Reviews").
Three edges follow from this design, each needing that write access, each
proposed as accepted beside D234 and D241:

- **A fork's row deleted.** Uses of `market/dev-eu`'s `openai` then take
  `market/dev`'s. The value goes to an upstream an Owner of the same
  project wrote, and the signer alerts within the minute, as for any
  deleted row. It is the edge a deleted `dismissed_keys` row has today.
- **A fork's row hidden for one use and put back** between two of the
  signer's checks: that use goes to the parent's upstream, and nothing
  alerts. It is D234's edge, a row put back, used and withdrawn between two
  checks, for a route.
- **A forged row copied.** The tab reads rows with the app's login and does
  not check their MAC, so it can show a destination a writer forged. An
  Owner who copies it into another environment seals it there under their
  own name. The safeguard is Copy's review, which shows each item's full
  upstream URL and the keys it will send, so what the Owner authorizes is
  what they read. Nothing else need tell: a writer who edits a row's text
  and keeps its MAC moves nothing the signer compares, and the vault, which
  refuses the source row, is not asked. 0.15's tab, which the vault
  answered, did not have this edge; 0.16's pages read the app's tables
  (section 9).

## 7. What each flow costs

Each row is one request, by caller and by the URL table's row (section 5).
"Vault calls" are the app's calls to the vault, by name, as
`request-cost.test.ts` lists them. "Gate" is the workload gate's Durable
Object, which takes the proof and counts limits and is no vault call.
"App statements" are the app's own. "Vault trips" are the vault's round
trips to the database for those calls:

- a `use` is 0 trips when its memory answers (2 seconds), else 1 read; then
  1 write, `bounded`, whose statements (exposures, the bulk cap, the log
  entry, the credential's last use) are pipelined in one trip, when a key's
  once-a-minute mark is cold (by credential, key, purpose, upstream
  credential, host and, now, revision) or the credential's last use is due
  (every five minutes). So 0 to 2;
- a `peek` or a `stands` asked fresh is 1 read and writes nothing;
- a `change` is 2: its read, then its locked write.

| Flow | Row | Vault calls | Gate | App statements | Vault trips |
|---|---|---|---|---|---|
| A code credential, any URL | 4 to 7 | as today | as today | as today | as today |
| A handle, a UI route, at its named URL | 8 | `use` | no | 0 | 0 to 2 |
| The same, in a project whose slug is a code name | 5, then 8 | `use` | no | 1, the handle's row | 0 to 2 |
| A workload's session, a UI route, at its named URL | 8 | `use` | yes | 1, the session's row (gate, key, place) | 0 to 2 |
| A bound Worker, a UI route, at its named URL | 8 | `use` | yes | 0 | 0 to 2 |
| A handle's sign, verify, encrypt, decrypt or presign by a UI definition | 6 | `use` | no | 0 | 0 to 2 |
| The same, a workload's session | 2 or 6 | `use` | yes | 1, the session's row | 0 to 2 |
| The same, a bound Worker's operation | 3 | `use` | yes | 0, or 1 to find its one environment when the URL names none | 0 to 2 |
| A handle's UI tunnel, its connection | 8 | `use` | no | 1, the handle's row, for where its run ends | 0 to 2 |
| The same tunnel, its session's login | | `stands` | no | 0 | 1 |
| The same tunnel, each check of its group, an interval apart | | `stands` | no | 0 | 1 |
| A handle's plan | 6 | `peek` (every key, `routes`), then `expose`, skipped when no key is handed | no | 0 | 1, then 0 or 1 to 2 |
| A workload's plan | 6 | `expose` (every key, `routes`) | yes | 1, the session's row | 1 to 2 |
| The Proxy tab, read | | `caller` | no | 1 | the caller's, as every page's |
| A save | | `change` | no | 0 | 2 |

Every row's vault calls and app statements are a budget in
`request-cost.test.ts` (section 10), beside code's at the same row, and the
vault's trips are counted where today's are (`test/proxy-plan.test.ts`, the
vault's use tests).

The use's one read reads, beside what it reads today, at most one route row
per layer of the chain (4), one principal row per such row's editor (4),
and those editors' owner grants on the projects the use touches. None of
that grows with the number of definitions an environment has, with the
log, with the instance's members, or with the editor's other grants. The
plan's read takes every definition of the chain, 256 at most, their keys
and their editors. The tab's statement reads the chain's definitions and,
for display only, whether each editor still owns the project.

Tests hold these numbers (section 10). No flow takes a lock it did not take
before. A use takes none. A save takes the one change lock every change
takes.

## 8. The Proxy tab

The environment page (`packages/ui/src/pages/environment.tsx`) gets a
second tab, Proxy, as a search parameter (`?tab=proxy`) of its existing
route. No new file route, so the page needs nothing from `coffre update`.

**Only where the proxy is.** The definitions are served by the
`credentialProxy` plugin, so the tab and its API exist only beside it. A
plugin takes one prefix (`/use`), so the API stays coffre's, and answers
`GET` and `PATCH /proxy/…` only when the deployment's plugins
(`runtime.plugins`) include `credentialProxy`; the page shows the tab on
the same condition. Without it, there is no tab and `/proxy/…` is a 404,
so nobody saves a
definition that nothing serves. The vault takes a `proxy.save` either way,
which only the app asks. `examples/workers` has no `credentialProxy` today
(`dev/deployment` has one); Q8 asks whether `coffre init` should write
`credentialProxy({})`, with no code definitions, so that every new
deployment has the tab. The conformance check of section 10 needs it in
the example either way.

```
market / dev                                         Keys   Proxy
────────────────────────────────────────────────────────────────────────────
Proxy definitions                              [Copy from…]   [+ Add]

NAME       KIND     SENDS                              TO                        SAVED
schumann   route    SCHUMANN_API_KEY  in x-api-key     api.schumann.example/v1   in code        🔒
openai     route    OPENAI_API_KEY    in authorization api.openai.com/v1         ada, 3 days ago
                    allows POST /chat/completions, GET /models/**
stripe     route    STRIPE_SECRET_KEY in authorization api.stripe.com            from market/dev
                    sensitive                                                    (inherited)
maps       route    MAPS_API_KEY      in ?key          maps.googleapis.com/…     in code        🔒
                    ↳ shadows a saved maps (bo, 2 months ago) → maps.oldvendor.example   [Delete]
dfns-key   signer   DFNS_PRIVATE_KEY                                             lin, 1 month ago
                    not served: lin no longer owns market. Save it again to send as you.

                                        2 changes   [Discard]   [Review and save]
```

- **Who sees what.** Anyone who may see the environment reads the tab:
  names, kinds, upstreams, rules and key names are no secret. Only an Owner
  of the project sees Add, Copy, Edit and Delete; everyone else reads "Only
  an Owner of market can change these."
- **Editing** opens a panel: name, kind, upstream, how it sends (header,
  query, Basic, path, and later form, JSON, SigV4), the template with its
  `{KEY}` names checked against the environment's keys as you type (a key
  not there yet is allowed, and marked), the rules as a list of rows
  (allow or deny, methods, pattern), and the placeholder. The browser runs
  `definitionProblem` too, so errors show before Save. Each route shows the
  URL its callers use, `/use/market/dev/openai`.
- **Pending edits** collect at the foot, as the Keys tab's do, and one save
  sends them all.
- **Review** names, for each item, where it will send which key, in words:
  "openai will send market/dev's OPENAI_API_KEY to api.openai.com", for a
  copy where it came from, and for a name code defines that it is saved
  shadowed, with what code's has that it lacks. The confirmation says:
  "Requests follow the new definition within 2 seconds: one the vault
  answered from its memory in that time may still go by the old one, and
  one already answered finishes where it was going." With `outageSeconds`
  set, it adds: "Through a database outage, requests may follow the last
  definition read for up to N seconds."
- **Copy from…** picks another environment the Owner can see, reads its
  definitions (one page read), and fills the pending edits with every
  field, upstream included. Saving them is an ordinary save in the target.
  This can send prod's keys to a sandbox host: copy `schuman` from
  `market/dev` (`https://sandbox.schuman.example`) into `market/prod` and
  save, and prod's `SCHUMAN_API_KEY` goes there. The review step says it in
  those words, with each full upstream URL (0.15's decision 2; section 6
  for why the URL is shown whole).
- **Code's definitions** are listed from the app's config, locked, with
  their rules as code matches them.
- **"Not served"** marks come from the tab's own read and are a display: the
  use decides again, on rows under the MAC. That read knows whether the
  editor still owns the definition's project ("not served: lin no longer
  owns market"), whether a code name shadows it, and whether the project's
  slug is a code name (section 5); it does not resolve references, so it
  never says whether the editor owns the project a reference reaches.
- **The audit page** shows a `proxy.save` as a diff:
  `openai: upstream api.openai.com → eu.api.openai.com`, with the keys each
  changed item sends.

The API: `GET /proxy/:project/:environment` (`caller` and one statement)
and `PATCH /proxy/:project/:environment` with `{ items }` (one `change`).
Both join the UI's parity map (`packages/ui/src/parity.ts`) and the CLI's,
where they read "no CLI command yet" until one exists.

## 9. 0.15's decisions, kept and dropped

| 0.15 | 0.16 | Why |
|---|---|---|
| Definitions sealed in the vault's log, one object per environment, refused `stale` unless the newest change | One row per definition under the row MAC, mirrored by the signer | 0.16 detects a row put back within the minute and does not refuse it (D215). The per-use probe of the log's newest change is what 0.16 removed everywhere |
| An index of digests under the seal, so one item could be read alone | A row per definition, read by its unique key | The same effect with no index to keep |
| The app's isolate keeps a copy of each item; digests, provisional checks, `moved`, the send-by time, kept values bound to their item | Gone; a request answered goes where its answer says (section 5) | 0.16's app keeps no values. Each answer carries its values and its definition, so there is nothing to keep in step |
| A use is one or two vault calls (`useRoute`, a map miss), with both URL readings sent and `proxyItem` beforehand | One `use` at the named URL; no stable URL for UI names (Q7) | The app tells code's names from the rest; any other name at the named URL is the place's |
| One version: every round of a use re-reads the seals | One statement reads the route and every key in one snapshot | Nothing to re-read |
| `proxy.edit`, a place permission, with "a role that edits the proxy reads values" | Owners of the project only (Q1) | A route taps traffic as well as keys. Owner-only needs no new permission and no change to the Lean model |
| Frozen holdings at save, intersected with the editor's standing at each use | The editor's standing now: owns the definition's project and the value's | Freezing guarded against a role widened later. An Owner already holds everything a wider role could give; gaining a project later is accepted (section 4) |
| Reserved names, the per-isolate gate, `proxy.code`, `proxy.release` | Code shadows by name, the UI definition kept and marked; a save under a code name is saved shadowed (Q2) | Section 6 |
| A release gate on every vault call (`deploying`) | An opening answer without its route, or a plan without its routes, is a 503; a definition above the app's `serves` is refused before it opens; the save ships one release after the table | An older vault ignores the fields and an older app the names; failing closed on that is enough (section 5, "Two releases at once") |
| A tunnel's group by its item's digest | By the revision its admission was answered with | The same protection, against 0.16's `stands` |
| `limit` on UI items | Not in the first release (Q4) | The gate counts before the use; the definition comes with it |
| `publicFetch` and `publicConnect` on Node | A condition on Node's return, in its checklist | 0.16.0 serves Workers only |
| The vault answers the tab, with clearance marks and the offboarding preview | The tab is a page read; marks are a display | Pages read the app's tables in 0.16; the use decides. The copy edge this opens is section 6's |
| `Routing.tla`, 14 protections | No new model; `Tunnel.tla` gains revisions (section 10) | Most of its protections guarded the copy, the gate and the seal, which are gone |
| Owners route sensitive keys (decision 1) | Kept | |
| A copy keeps every field, the review names each destination (decision 2) | Kept, with the full URL | |
| UI names unique across kinds and against code (decision 3) | Unique across kinds; a code name shadows | Section 6 |
| A window after an edit (decision 4), R, 60 seconds by default | Kept, now the vault's memory, 2 seconds | 0.16 has one memory |
| An editor who leaves or is demoted stops routing (decision 5) | Kept | |
| Forks inherit definitions (decision 6) | Kept (Q3) | |
| Personal configs refused (decision 7) | No definition saved at `@me`; a use there follows the rule of section 4 | It falls out of the editor rule, with no special case |
| HTTPS to public names only; no egress or network from the UI | Kept | |
| Matching, injection and redaction as code's | Kept, by moving code's functions to core | One matcher, one validator |

## 10. Tests, models and the PR split

### Tests

- **Vault** (`packages/vault/test`): a use of a UI route sends what its
  editor clears and refuses the rest. Ada removed, let back in a new
  generation, her `market` grant expired or taken while she keeps
  `billing`'s, an instance Owner out of scope; a reference into a project
  she does not own, then does; a sensitive key; a personal config's own
  value; a fork's dismissed key never sent from its parent; inheritance
  nearest first, a fork's own definition winning, a deleted fork row
  falling back; a forged row as no row; a narrowed session that lists the
  route and one that does not; `rule`, `not_<kind>` and `frozen`, each
  refused before anything opens and with no entry; the entry's host from
  the definition; `routes` answered, empty included; `route_unsupported`
  for a level above `serves`, before anything opens; a plan's `peek` and a
  workload's `expose` with `routes` reading every key and dismissal as
  without, both with no UI definition and with one beside an unrelated key
  and a recipe. `proxy.save`:
  Owner-only, session-only, `stale` with each item's revision, a forged row
  replaced by `was: null`, 64 at most, 8 keys at most, an override inject
  refused, a no-op save writing nothing, and `weigh` answering as the save
  would.
- **Core**: `definitionProblem` and the matcher, moved, with the plugin's
  existing tests passing unchanged against them; property tests that code
  and UI definitions of the same data validate and match alike.
- **Server**: each row of section 5's URL table for each caller (handle,
  workload session, bound Worker), with code's computation and plan paths
  answering as today beside UI names, and a project whose slug is a code
  name (handles served, workloads reaching code's stable URL); the handle
  found by shape and then held to its slot; code winning and a shadowed
  definition never served; 405 on an override; a workload's
  `constraintsAllow` and narrowed override on the request that leaves;
  each row of the body-line table, buffered and streamed, through a SigV4
  and a header definition: a wrong `Content-Digest`, a wrong
  `x-amz-content-sha256`, the two disagreeing, `UNSIGNED-PAYLOAD` with and
  without `unsignedUploads`, a stream over its cap; an opening answer
  without its route as 503, a refusal from an older vault as its refusal,
  a plan without `routes` as 503; the plan with UI definitions, cleared or
  not and of a level the app does not serve, their keys covered; a save
  between the plan's two calls; a workload's plan handing its `reads`
  whatever a definition uses; redaction; sign, verify, presign; tunnel
  sessions of two revisions in two groups, and a recheck that sees another
  revision ending its group.
- **Cost**: `packages/server/test/request-cost.test.ts` holds every row of
  section 7's table as a budget, beside code's existing ones, which do not
  move; a vault test that counts the use's statements and rows with
  1 and with 64 definitions, a chain of 4, and an editor holding owner
  grants on 400 unrelated projects.
- **Schema**: `pnpm test:schema` (the backup login reads the table, the app's
  login only reads it), `pnpm test:upgrade` (migration and `schema.ts`
  agree), and the signer's minute check over the new table: a row saved, a
  row put back, a row deleted.
- **Two releases**: D's app against C's vault (503s, refusals as
  refusals), C's app against D's vault (UI names 404, plans hand only what
  the caller reads), and D's app against a definition of level 2.
- **Conformance**: the Workers example with `credentialProxy` (Q8): the tab's
  API 404 without the plugin; one UI route saved through the API and used
  through a handle; a row edited behind the vault that is never served.
- **Pages**: the tab for an Owner and for a Developer, a save, a stale save,
  a shadowed save's review, a copy's review wording.

### Models

No new model. `Routing.tla` checked a protocol with moving parts: an
isolate's copy, kept values, a fence between edits and uses, reservations
that outlive deploys. 0.16 has none of those. What is left is that each send
uses the definition read in the same statement as its keys, which is a
property of one function and its tests. `formal/Coffre.tla` already models
changes under the change lock, and `proxy.save` is one more change.

One addition, in the tunnel PR: `formal/Tunnel.tla` gains revisions. An
edit moves a tunnel's revision; sessions are admitted on one, with
admissions that answer late; two revisions' sessions overlap. Its
property: no byte flows on a session whose revision is not the one its
group last checked within the bound. Each protection of section 5 (the
revision in the group key, in the pre-login check, in the recheck, the
watchdog armed from the admission) gets a constant whose removal fails a
run, as the model's other protections do. `formal/lean` does not change:
the editor rule calls `ownsProject`, which it models.

### The PR split

| PR | What | Depends on |
|---|---|---|
| A | This note, and 0.16.md's Pages row and Node checklist | |
| B | `@coffre/core/proxy` (the shapes, `definitionProblem`, the matcher, `routeRevision`) moved out of the plugin, with no change in behaviour | A |
| C | `proxy_routes` and its migration, which the signer then scans; `GET /proxy/…` (code's definitions, and any rows) with its budget and parity entry. No save yet, so every signer has scanned the table before the first one (section 5) | B |
| D | `proxy.save` and its entry, `PATCH /proxy/…`; the use: `route` and `routes` on `use`, `peek` and `expose`, `serves` and `level`, the editor rule, the vault's rules check; the app's URL table and routing for routes that send in a header, the query, Basic or the path, with a `prefix` placeholder or none, for handles, sessions and bound Workers; both plans; the body-line table. A save and its use ship together | C, released |
| E | The Proxy tab and the audit page's wording of `proxy.save` | C (D to try a route end to end) |
| F | The other kinds: form and JSON, SigV4 and presign, `jwt` placeholders with their plan cost, signers, verifiers, ciphers | D |
| G | Tunnels, and `Tunnel.tla`'s revisions | D |

C is one release and D one after it, for the signer; E can ride with D.
Then an Owner writes a header, query, Basic or path route in the browser
and every caller uses it. F and G follow, each one release, each raising
`serves`. Each PR adds its `CHANGELOG.md` lines, C's and D's with the
rollback rule of section 5.

## 11. Open questions for Erwin

Each comes with the recommendation the design above takes.

- **Q1. Who saves a definition?** (a) Owners of the project, as people
  (recommended). (b) A new `proxy.write` permission any role may hold, with
  a use-time rule that the editor reads each key. (b) lets a Maintainer
  route what they read, but costs a permission, the role editor's row, the
  Lean model's change, and a subtler rule. A route taps a service's traffic
  as well as its keys, which reads as Owner's business.
- **Q2. A shadowed UI definition when code drops its name.** (a) It serves
  again (recommended): it was shown all along, its editor must still own the
  project, and it is the one-save, one-deploy path from code to UI. The cost:
  during that deploy, callers reach either definition, and the UI one has
  no `limit`. (b) Code's names are reserved for good, as 0.15 did: a list
  under the MAC that every isolate extends before its first proxy request,
  one statement per isolate and one change per new name, an instance
  Owner's release, and no save under a code name; moving to the UI is then
  deploy, release, save, with the route down between the deploy and the
  save.
- **Q3. Do forks inherit UI definitions?** (a) Yes, nearest first, as keys
  (recommended), with the database writer's edges of section 6 accepted.
  (b) No: each environment's definitions are its own, a fork starts with
  none, and a personal config uses its environment's alone. (b) closes
  those edges and makes every fork copy its routes.
- **Q4. Limits on UI definitions.** (a) Not in the first release
  (recommended): workloads that need a limit use a code credential. (b) The
  app reads the limit from its own row for the gate, a throttle on the app's
  word that the vault does not check, and one statement per gated request.
- **Q5. The first kinds.** (a) Routes that send in a header, the query,
  Basic or the path, with a `prefix` placeholder or none, first; the rest
  in F and G (recommended). (b) All kinds at once, in a larger PR D.
- **Q6. A token saving definitions,** for the Terraform provider. (a) Not
  now (recommended): the editor rule is about a person, and a service
  account's standing is its token's scope, which needs its own rule. (b)
  Let a service account that owns the project save, cleared by its token's
  scope at each use.
- **Q7. A stable URL for UI definitions.** (a) None (recommended): UI names
  have the named URL alone, which `coffre run` already hands out, and every
  path the app serves today keeps its cost. (b) `/use/<name>/…` for UI
  names too, at one app statement for every three-segment request, code's
  named ones included, to read the handle's row and choose the reading.
- **Q8. Does `coffre init` write the proxy?** (a) Yes (recommended):
  `credentialProxy({})`, with no code definitions, so a new deployment has
  the Proxy tab, and `examples/workers` (which `init` writes, and a test
  diffs) has it for conformance. Until a definition exists it costs a
  request to an unknown name one `use`, which answers 404. (b) No: a deployment adds the
  plugin to get the tab, and conformance runs the UI case against a
  fixture of its own.
