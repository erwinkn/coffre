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
use({ token, project: 'market', environment: 'dev', mine: false, keys: [], purpose: 'use',
      route: { name: 'openai', does: 'fetch', method: 'POST', path: '/chat/completions' } })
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
  id               uuid PRIMARY KEY,
  environment_id   uuid NOT NULL REFERENCES environments(id) ON DELETE RESTRICT,
  name             text NOT NULL CHECK (name ~ '^[a-z][a-z0-9-]{0,31}$'),
  definition       text NOT NULL,      -- canonical JSON, kind included
  keys             text[] NOT NULL,    -- the keys it reads, worked out by the vault at save
  saved_by         text NOT NULL REFERENCES principals(id) ON DELETE RESTRICT,
  saved_generation integer NOT NULL,   -- the editor's generation at the save
  saved_at         timestamptz(3) NOT NULL,
  mac              bytea NOT NULL,
  CONSTRAINT proxy_routes_name_key UNIQUE (environment_id, name)
);
GRANT SELECT ON proxy_routes TO coffre_app, coffre_vault, coffre_backup;
GRANT INSERT, UPDATE, DELETE ON proxy_routes TO coffre_vault;
```

The migration is this and nothing else: a new table, its index, its grants.
It is expand-only, and the release before it never reads the table. No
deployment ran 0.15, so nothing comes from 0.15's `proxy_definitions`.

- **One row per definition, not one per environment.** A use reads one
  route by name through the unique index, so its rows stay the same whether
  the environment has one definition or 64. A save of several is one change
  that writes several rows. 0.15 put an environment's definitions in one
  sealed object because its seal had to be checked against the log's newest
  change; 0.16's row MAC needs no such thing (section 9).
- **Under the vault's MAC, and in the signer's mirror.** It is a starred
  table like `grants`: the MAC covers the table, the id and every column,
  `keys` and the editor included, and the signer keeps each row's MAC and
  checks the rows every minute. So a database writer cannot forge one or
  edit one, and a genuine old row put back, or a row deleted, alerts within
  the minute (D215, D216). The signer's and the adoption's lists of starred
  tables gain it (`packages/vault/src/signer.ts`).
- **`keys` is a column, not a field of the JSON,** so that the use's
  statement can read the keys by `= ANY(keys)` without parsing anything
  before the MAC is checked. A row someone wrote with broken JSON is a row
  whose MAC fails, never a statement that fails.
- **`saved_generation`** makes a route its editor's in the generation they
  saved it in, as a grant is its member's. Removed and let back in, Ada is a
  new member, and her old routes are cleared by nobody until saved again.
- **A save writes by name.** An item is an upsert on `(environment_id,
  name)`, a removal a delete by name, both in the change's locked write. The
  decision has already held each item to the row it read, so a row of that
  name the vault did not count (one whose MAC fails) is replaced, never a
  unique-key failure.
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
signer has alerted by then.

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
again and have the same, and until then the tab marks it "not served: ada
does not own billing".

## 5. A use, step by step

### The contract

`UseInput` gains two optional fields, and what comes back gains two:

```ts
/** A use of the place's UI definition `name`, for what the app is about to do with it. */
route?: { name: string; does: 'fetch' | 'presign' | 'sign' | 'verify' | 'encrypt' | 'decrypt' | 'dial'; method?: string; path?: string; revision?: string };
/** On a `peek` or an `expose`: every UI definition the place serves, for a plan. */
routes?: true;

// Used, Peeked:
route?: { name: string; revision: string; in: string; definition: ProxyDefinition };
routes?: { name: string; revision: string; in: string; definition: ProxyDefinition; cleared: boolean }[];
```

`method` and `path` are the request's, the path below the route as the app
sent it, for `fetch` and `presign`. `revision` is a tunnel's, on its
rechecks (below). `in` is the environment that defines it, `market/dev`, so
the tab and the log can say where an inherited definition lives. With
`route`, `keys` is empty and the app sends no `upstream`: the keys are the
definition's, and the vault names the upstream itself,
`{ credential: route.name, host }` from the definition. That is the name a
narrowed session's `credentials` list is held to, as code's credential name
is today (`within(…, ask.upstream?.credential)` in `use.ts` reads it).

A vault of this release answers `routes` whenever it was asked, an empty
list included.

### In the vault

`read` in `packages/vault/src/use.ts` is one prepared statement. With a
route it gains four parts and two conditions, and stays one statement:

```sql
r AS (SELECT t.* FROM proxy_routes t WHERE t.environment_id IN (SELECT id FROM chain) AND t.name = $route),
wanted AS (SELECT unnest($keys::text[]) AS key UNION SELECT unnest(t.keys) FROM r t),
keyed AS (SELECT s.* FROM secrets s WHERE … AND s.key IN (SELECT key FROM wanted)),
…
UNION ALL SELECT 'dismissed', to_jsonb(t) FROM dismissed_keys t WHERE … AND t.key IN (SELECT key FROM wanted)
UNION ALL SELECT 'route', to_jsonb(t) FROM r t
UNION ALL SELECT 'editor', to_jsonb(t) FROM principals t WHERE t.id IN (SELECT saved_by FROM r)
UNION ALL SELECT 'editorGrant', to_jsonb(t) FROM grants t
  WHERE t.principal IN (SELECT saved_by FROM r) AND t.role = 'owner'
    AND t.project_id IN (SELECT id FROM p UNION SELECT project_id FROM held)
```

`wanted` is the one key selection: the secrets and the fork's dismissed
keys both read by it, so a fork that dismissed `OPENAI_API_KEY` sends none
of its parent's. The editors' grants are their owner grants on the place's
project and on the projects the keys' references reach, and no others, so
an editor with owner grants on 400 projects adds at most one row per
project the use touches. For a plan (`routes: true`) the part `r` takes
every definition of the chain, 64 a layer at most, and `wanted` all their
keys.

The statement's text is one of four today, by whether the ask names keys
and whether it comes over a service binding. A route, or `routes`, makes
it one of twelve. Each is still prepared once per connection.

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
   route's `rules` decide `method` and `path` with the matcher code uses:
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

**The URL.** A UI definition has the named URL alone. The app reads a path
as today, and a UI name where today it answers 404:

| Path | Read as |
|---|---|
| `/use/<a>/…`, `<a>` a code name | code's stable URL, as today, whose handle row decides when `<a>/<b>` is the handle's place instead |
| `/use/<a>/<b>` | the plan (`GET`) or a computation (`POST`), as today, a UI signer's included |
| `/use/<a>/<b>/<c>/…`, `<c>` a code name | code's named URL, as today |
| `/use/<a>/<b>/<c>/…`, otherwise | UI definition `<c>` of `<a>/<b>`: one use, no statement |

So a code name always means code, the stable URL keeps the statement it
costs today (`routed` reads the handle's row at each request, keeping it
only for an outage), and a UI route at its named URL costs what code's
does there: no statement. A project whose slug is a code name reaches its
UI definitions through the stable URL's handle row, which says that
`<a>/<b>` is a place: one statement, as code's named URL costs that project
today. A name that is neither code's nor the place's is the vault's
`unknown_route`, a 404.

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
request's proof. Code's SigV4 credential takes the body's line from
`x-amz-content-sha256` when the proof does not bind a `content-digest`;
the app knows the kind before the gate. For a UI route it does not, so it
reads the body's line the same way for every UI request that carries
`x-amz-content-sha256`, holds that header to the proof's `hdr`, and hands
the gate that line. A SigV4 definition in the answer is then signed with
the line the gate authenticated, and nothing else. After the answer, as
for code: `constraintsAllow` against the route's name, the final target and
the method; the narrowed session's own override check on the headers that
leave; the unsigned-upload refusal.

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

- **`coffre run`'s plan** (`GET /use/<p>/<e>`) is a `peek` and an `expose`
  today. The peek asks `routes: true` and answers every definition the
  place serves (nearest layer first, 64 a layer at most), each with
  `cleared`, from rows its one statement reads beside the keys. The plan
  shapes UI definitions as it shapes code's: a key a route covers becomes
  the handle, the route's URL is its named one, and two routes reading one
  key with different placeholders are a 409, as for code. A definition that
  is not cleared still covers its keys, as a code credential with no
  upstream for the environment does: the app holds the handle, never the
  value, its uses are refused `route_not_cleared`, and `coffre run` says
  so. A UI definition code shadows is left out. Still two calls, no
  statement.
- **A peek asked for `routes` that answers none** is a vault of an older
  release, and the plan is a 503: never a plan built on a list the app did
  not get.
- **A workload's plan** is one `expose` after its gate, and stays one: the
  `expose` asks `routes: true`, and the plan lists the UI definitions its
  values cover beside code's.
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

An app and a vault of different releases meet during a deploy, and an
older app meets a newer vault until its isolates go. The rule: an older
component can fail to use a UI definition, never send by one, and a plan
never hands a value its caller does not read.

- A newer app and an older vault: a route use is a 503 (no `route` in the
  answer), a plan a 503 (no `routes`). An older vault refuses
  `proxy.save` as an unknown change.
- An older app and a newer vault: the older app does not know UI names, so
  their URLs are its 404, and its plans leave UI definitions out. A key a UI
  route covers is then handed only if it is plain, or a secret its caller
  reads: what the caller would get from `coffre read`. A sensitive key never
  is.

So a save takes effect as soon as the vault takes it, and the release notes
say to finish the deploy before the first save.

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
  own name. Copy's review shows each item's full upstream URL and the keys
  it will send, so what the Owner authorizes is what they read, and the
  source's forged row alerts within the minute. 0.15's tab, which the vault
  answered, did not have this edge; 0.16's pages read the app's tables
  (section 9).

## 7. What each flow costs

"Vault calls" are calls from the app to the vault. "App statements" are the
app's own. "Vault round trips" are the vault's trips to the database, as
0.16.md counts them: 0 when the vault's memory answers, then one read, then
one write the first time in a minute a credential is logged for a key.
`bounded` pipelines a write's statements, so a trip may carry several.

| Flow | Vault calls | App statements | Vault round trips |
|---|---|---|---|
| A code credential, any URL | unchanged | unchanged | unchanged |
| A UI route through a handle, at its named URL | 1 `use` | 0 | 0 to 2 |
| The same, for a project whose slug is a code name | 1 `use` | 1, `routedCredential`, as code's today | 0 to 2 |
| A UI route through a workload's session | the gate, then 1 `use` | as for a code credential at its named URL | 0 to 2 |
| A UI route through a bound Worker | 1 `use` | as for a code credential | 0 to 2 |
| Sign, verify, encrypt, decrypt, presign by a UI definition | 1 `use` | 0 | 0 to 2 |
| A UI tunnel's connection | 1 `use` | as for a code tunnel (the handle's row, for its end) | 0 to 2 |
| A UI tunnel's recheck | 1 `stands` | 0 | 1 |
| `coffre run`'s plan | 1 `peek` (`routes`), 1 `expose` | 0 | as today: 2 reads, 1 write a minute |
| A workload's plan | the gate, then 1 `expose` (`routes`) | as today | as today |
| The Proxy tab, read | 1 `caller` | 1 | 1, and the caller's last-use write at most every five minutes |
| A save | 1 `change` | 0 | 2 |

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
route. No new file route, so a deployment gets the tab by upgrading its
packages, with nothing for `coffre init` or `coffre update` to write.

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
  shadowed, with what code's has that it lacks. The confirmation says: "New
  requests follow within 2 seconds (the vault's memory). A request already
  sent finishes where it was going. Through a database outage, requests may
  follow the last definition read for up to N seconds" when the deployment
  set `outageSeconds`.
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
  use decides again, on rows under the MAC.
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
| A release gate on every vault call (`deploying`) | A route answer without its route, or a plan without its routes, is a 503 | An older vault ignores the fields; failing closed on that is enough (section 5, "Two releases at once") |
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
  the definition; `routes` answered, empty included. `proxy.save`:
  Owner-only, session-only, `stale` with each item's revision, a forged row
  replaced by `was: null`, 64 at most, 8 keys at most, an override inject
  refused, a no-op save writing nothing, and `weigh` answering as the save
  would.
- **Core**: `definitionProblem` and the matcher, moved, with the plugin's
  existing tests passing unchanged against them; property tests that code
  and UI definitions of the same data validate and match alike.
- **Server**: each row of section 5's URL table, a project whose slug is a
  code name included; the handle found by shape and then held to its slot;
  sessions and bound Workers; code winning and a shadowed definition never
  served; 405 on an override; a workload's `constraintsAllow` and
  narrowed override on the request that leaves; a route answer without its
  route as 503, a plan without `routes` as 503; the plan with UI
  definitions, cleared or not, an uncleared one's keys never handed;
  redaction; sign, verify, presign; tunnel sessions of two revisions in two
  groups, and a recheck that sees another revision ending its group.
- **Cost**: `packages/server/test/request-cost.test.ts` budgets for `GET`
  and `PATCH /proxy/…`, a UI route at its named URL (0 statements, 1
  `use`), the same for a project whose slug is a code name (1 statement),
  through a workload's session and a bound Worker, and both plans with UI
  definitions; a vault test that counts the use's statements and rows with
  1 and with 64 definitions, a chain of 4, and an editor holding owner
  grants on 400 unrelated projects.
- **Schema**: `pnpm test:schema` (the backup login reads the table, the app's
  login only reads it), `pnpm test:upgrade` (migration and `schema.ts`
  agree), and the signer's minute check over the new table.
- **Conformance**: one UI route through the Workers example, saved through
  the API and used through a handle, and a row edited behind the vault that
  is never served.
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
| C | `proxy_routes`, its migration, the signer's lists; `proxy.save` and its entry; `GET` and `PATCH /proxy/…` with their budgets and parity entries | B |
| D | The use: `route` and `routes` on `use`, `peek` and `expose`, the editor rule, the vault's rules check; the app's URL table and routing for routes that send in a header, the query, Basic or the path, with a `prefix` placeholder or none, for handles, sessions and bound Workers; both plans | C |
| E | The Proxy tab and the audit page's wording of `proxy.save` | C (D to try a route end to end) |
| F | The other kinds: form and JSON, SigV4 and presign, `jwt` placeholders with their plan cost, signers, verifiers, ciphers | D |
| G | Tunnels, and `Tunnel.tla`'s revisions | D |

B to E make a release worth shipping: an Owner writes a header, query, Basic
or path route in the browser and every caller uses it. F and G follow, each
one release. Each PR adds its `CHANGELOG.md` lines.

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
