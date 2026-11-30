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
   the project that holds it. No new permission, no frozen holdings.
4. **A use of a UI route is one vault call, as a code route's.** The vault's
   one read statement takes the route by name with the caller and the keys,
   in one snapshot. The vault decides the route's rules, opens the keys, and
   answers the definition with the values. The app sends by that definition
   and no other. No extra statement on a warm isolate, no lock.
5. **Code wins, by name.** A UI definition named as code names one is
   shadowed: shown in the tab, never served. No reserved names, no gate.
6. **An edit takes effect within the vault's memory,** 2 seconds by default,
   as a revocation does (D218).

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
`proxy.save` entry naming the route whole. Two database calls.

Bo runs `coffre run market/dev -- pnpm dev`. The plan now lists `openai`
beside the code credentials, and Bo's app holds the handle in place of
`OPENAI_API_KEY`. His app calls
`https://secrets.acme.example/use/openai/chat/completions`. The app finds
the handle in the `authorization` header by its shape, reads the handle's
row (once an hour per isolate, as for any stable URL today) to learn it was
made for `market/dev`, and makes one `use`:

```ts
use({ token, project: 'market', environment: 'dev', mine: false, keys: [], purpose: 'use', upstream: null,
      route: { name: 'openai', does: 'fetch', method: 'POST', path: '/chat/completions' } })
```

The vault's one read finds Bo's handle, his grants, `market/dev` and its
parents, `openai`'s row, Ada's principal row and her owner grants, and
`OPENAI_API_KEY`'s current version. It decides that Bo may use the place,
that `POST /chat/completions` passes the route's rules, and that Ada still
owns `market`. It opens the key, logs one entry (`openai`, host
`api.openai.com`) and answers the value with the definition. The app puts
`Bearer sk-…` in the header and sends the request to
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
| Route | `upstream` (one URL), `inject` (one rule, as code), `rules` (an ordered `allow` and `deny` list, no body checks), `placeholder` |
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
- **An upstream per environment** (`upstream: { prod, dev }`) has no reason
  to exist: a UI definition belongs to one environment already.
- **`methods` and `paths`** are two ways of writing what `rules` says. The
  tab writes `rules` only, so the stored definition has one form.

A definition's canonical JSON is at most 8 KiB, and an environment holds at
most 64 of its own (`MAX_ROUTES`). Its name follows code's,
`^[a-z][a-z0-9-]{0,31}$`, and is unique in the environment across the five
kinds, since routes and tunnels share `/use/<name>` and the others are named
in the same `credential(name)` space. Code keeps its per-kind rule.

**The upstream.** `https://` to a DNS name of at least two labels, with no
user, password, query or fragment. Not `localhost`, not an IP literal in a
loopback, private, link-local or metadata range (`169.254.169.254`). The
same goes for a tunnel's `hosts`. A deployment with `insecureUpstreams` (its
local fakes) lifts this for its own sends. The app checks it at save, as a
courtesy that names the problem early, and again before each send, with its
own config: the send is what holds. On Workers a `fetch` and a `connect()`
leave from Cloudflare's network and reach no private address, so a name
that resolves to `10.0.0.5` gets nowhere. 0.16.0 ships for Workers only;
when Node returns, a UI definition's send and dial must resolve through a
lookup that refuses private addresses as the connection opens (`publicFetch`
and `publicConnect` in 0.15's terms). That is a condition on Node's return,
listed in its section of 0.16.md, not work for this design.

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
- **Deleting a definition deletes its row.** The `proxy.save` entry holds
  it whole, so the audit page can show what was removed and an Owner can
  put it back.

0.16.md's tables, its "In short" and its Pages row already name
`proxy_routes`; this note fixes its shape. The Pages row said "the
environment's `proxy_routes` row", in the singular; it becomes rows.

## 4. Who saves, and what a route may send

### Saving

`proxy.save` is a change like any other (`packages/vault/src/change.ts`):
one read, one decision, one write under the change lock, two database
calls. Its input is the environment and a list of items:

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

The app checks one thing the vault cannot see, the deployment's code: a
name code defines is refused at save, 409 `defined_in_code`. An app isolate
of the previous deployment may let one through during a deploy; the new
code shadows it (section 6), so nothing serves that the code does not say.

The entry, `proxy.save`, names the environment and each item added, changed
or removed, with its definition before and after, whole, and its keys.

A row whose MAC fails is no row to the vault. A page that read a forged row
sends its revision, the vault holds none, and the save is `stale` with
"none". The page then shows that item as "not written by coffre" and offers
to replace it, which sends `was: null`. The signer has alerted by then.

### What a route may send, at each use

A use of a UI definition decides each key twice: for the caller, as every
proxied use is decided today (purpose `use`, which takes `secret.use`), and
for the definition's editor, as they stand now:

> A UI definition sends a value only while its editor owns the project that
> holds the value, in the generation they saved it in; and a value of a
> personal config only if the editor is that config's person.

That is one function in the vault (`routeCleared`), built on
`ownsProject`, which formal/lean already models. No rule of
`@coffre/core/access` changes, so the Lean model does not either.

| Case | Outcome |
|---|---|
| Ada, an Owner of `market`, routes `{OPENAI_API_KEY}` of `market/dev` | sent |
| The same key is marked sensitive later | sent: an Owner may already make it a secret and read it (0.15's decision 1) |
| Ada routes `{API_KEY}` of `market/dev`, a reference into `billing/prod` | sent only if Ada owns `billing` too, where the value is held |
| Ada leaves, or loses her owner grant on `market` | refused `route_not_cleared` (403), until an Owner saves it again |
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

## 5. A use, step by step

### The contract

`UseInput` gains one optional field, and so does what comes back:

```ts
/** A use of the place's UI definition `name`, for what the app is about to do with it. */
route?: { name: string; does: 'fetch' | 'presign' | 'sign' | 'verify' | 'encrypt' | 'decrypt' | 'dial'; method?: string; path?: string };

// Used, Peeked:
route?: { name: string; revision: string; in: string; definition: ProxyDefinition };
```

`method` and `path` are the request's, the path below the route as the app
sent it, for `fetch` and `presign`. `in` is the environment that defines it,
`market/dev`, so the tab and the log can say where an inherited definition
lives. A `peek` may also ask `routes: true`, every definition the place
serves, for the plan (below). With `route`, `keys` is empty and `upstream`
null: the keys are the definition's and the vault names the upstream
itself.

### In the vault

`read` in `packages/vault/src/use.ts` is one prepared statement. With a
route it gains three parts and one condition, and stays one statement:

```sql
r AS (SELECT t.* FROM proxy_routes t WHERE t.environment_id IN (SELECT id FROM chain) AND t.name = $route),
keyed AS (SELECT s.* FROM secrets s WHERE … AND (s.key = ANY($keys) OR s.key IN (SELECT unnest(keys) FROM r))),
…
UNION ALL SELECT 'route', to_jsonb(t) FROM r t
UNION ALL SELECT 'editor', to_jsonb(t) FROM principals t WHERE t.id IN (SELECT saved_by FROM r)
UNION ALL SELECT 'editorGrant', to_jsonb(t) FROM grants t WHERE t.principal IN (SELECT saved_by FROM r) AND t.role = 'owner'
```

The statement's text is one of four today, by whether the ask names keys
and whether it comes over a service binding. A route makes it one of eight.
Each is still prepared once per connection.

Then `decide`, in this order, with nothing opened until the last step:

1. The caller, as today. A refusal here says nothing about the route.
2. The place and its chain, as today: `no_access`, `broken_chain`.
3. **The route.** The nearest layer of the chain (the personal config, the
   environment, then its parents) with a genuine row by that name. None:
   `unknown_route`. A row whose MAC fails is not there, as any row.
4. **Its kind and rules.** `does` must suit the kind (`fetch` and `presign`
   a route, `presign` one whose inject is `sigv4`, `sign` a signer, `verify`
   a verifier or a signer as code's does, `encrypt` and `decrypt` a cipher, `dial` a
   tunnel), else `not_<kind>`, which the app words as 404. A route's
   `rules` decide `method` and `path` with the matcher code uses: none
   matching, or a deny, is `rule` (403). So a UI route, like a code one,
   refuses a request before any value opens, and the log never says a key
   was used for a request that was not sent.
5. **The freeze.** `frozenCredentials` of the environment names the route:
   `frozen`, as for a code credential of that name.
6. **The keys,** the serving row's `keys`, each resolved and decided for the
   caller as `decide` does now, and then for the editor (`routeCleared`,
   section 4). Every key must pass, or the use is refused as a whole: a
   SigV4 route never goes out with one key of its two.
7. Opened, logged, answered with the route.

The use's entry is today's, with `upstream: { credential: 'openai', host:
'api.openai.com' }` filled by the vault from the definition, not on the
app's word, and the route's `revision` and `in` in its detail, so the log
says which definition sent the value. The once-a-minute mark already keys
on the credential and the host; it adds the revision, so an edit writes a
new entry at the next use.

The vault's memory keys a read by its ask, which now includes the route's
name, so a route's rows are remembered for `memorySeconds` with the
caller's and decided again as of now at each use. That is the whole window
an edit has: an answer from memory may carry the definition read up to 2
seconds earlier, and its values go to that definition's host, never
another. Through an outage (`outageSeconds`, D238) a UI route is answered
from the rows it was last answered from, definition included, as any
proxied use.

### In the app

The app's job is the request: find the caller's token, pick the reading of
the URL, make the one use, and send by what comes back.

**Which name is code's.** The app knows code's names. If the URL's route
name is one, the request is code's and nothing in this note applies. Any
other name may be a UI definition.

**The token.** A workload or a bound Worker presents its session as today.
For a person's handle, the slot is unknown before the answer, so the app
finds the handle by its shape (`coffre_use_` and 43 characters) in
`x-coffre-handle`, the bearer, any header (Basic decoded, SigV4's
`Credential=` included), the query, or a path segment. Two different
handles is a 400. The body is not searched in the first kinds (section 10);
`form` and `json` routes, when they come, read a small body once to find it,
as code's do today. After the answer, the handle must be where the
definition takes its key, or in `x-coffre-handle`, else 400 and nothing is
sent. A handle anywhere else in the request after filling is refused, never
sent, as today.

**Which reading.** The rule is the one the stable URL has
(credential-proxy.md, section 4, "Which route"), now for UI names too:
`/use/<a>/<b>/<c>/…` is definition `<c>` of `<a>/<b>` when that is one of
the places the caller's row names, and otherwise definition `<a>` of the
caller's one place, with `/<b>/<c>/…` as its path. A caller of several
places on the stable form gets today's 409 naming each place's URL. The
places come from `routedCredential`
(`packages/server/src/db/queries/sessions.ts`), the statement code's stable
URLs already make, unchecked and kept an hour per token
(`packages/server/src/plugins.ts`). A bound Worker's place comes from
`routedBinding`, as today. The vault decides on its own rows whether the
caller reaches the place.

**A method override** (`X-HTTP-Method-Override`, `?_method=` and the rest
of today's list) is refused 405 on every UI route, before the use. Code
refuses one only where `methods` or `rules` are set, which the app cannot
know of a UI route before the answer. A UI route that needs an override
does not exist.

**The send.** The app takes the definition from the answer and nowhere else:
the target is rebuilt from its `upstream`, the climb check and the inject
run as for a code credential, and redaction takes every value the use
opened but plain ones, as today. An answer to a route use that does not
carry its route (a vault of an older release, which ignores the field) is a
503, never a send by anything the app read itself. That one rule is what
replaces 0.15's release gate.

### The plan, signers, tunnels

- **`coffre run`'s plan** (`GET /use/<p>/<e>`) is a `peek` and a `use` today.
  The peek asks `routes: true` and answers every definition the place
  serves (nearest layer first, 64 a layer at most), each with its
  clearance, from rows its one statement reads beside the keys. The plan
  shapes UI definitions as it shapes code's: a key a route covers becomes the
  handle, a definition that is not cleared covers nothing and its keys are
  `left`, and two routes reading one key with different placeholders are a
  409, as for code. A UI definition code shadows is left out. Still two
  calls, no statement. A workload's plan does the same.
- **Sign, verify, encrypt, decrypt and presign** (`POST /use/<p>/<e>` with
  `{ sign: { credential: 'dfns-key', … } }`) make one use with `does` set, as
  code's make one use now. The definition in the answer says the encoding,
  the prefix and `maxBytes`. A presign rebuilds its URL from the answer's
  upstream.
- **A tunnel** admits each connection with one use, `does: 'dial'`, and
  dials the answer's `hosts`. Its rechecks are today's `peek` with `fresh`,
  plus the route: a recheck whose route has another revision, or none, ends
  the session's group. So an Owner who narrows `hosts` ends the sessions
  within one recheck. An edit of another definition of the environment
  changes nothing here.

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
- Moving a route from code to the UI becomes one save and one deploy: save
  the UI `maps`, shadowed, then drop code's. Back the other way is the same.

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

One edge follows, which 0.16.md's rule ("a decision takes nothing from a
missing row") would otherwise forbid: a database writer who deletes
`market/dev-eu`'s `openai` row makes its uses take `market/dev`'s. The value
then goes to an upstream that an Owner of the same project wrote, and the
signer alerts within the minute, as for any deleted row. It is the same
edge a deleted `dismissed_keys` row has today. Proposed as accepted, with
the decisions D234 and D241.

## 7. What each flow costs

"Vault calls" are calls from the app to the vault. "Statements" are the
app's own. "Vault reads" are the vault's database calls, as 0.16.md counts
them: 0 when the vault's memory answers, then one read, then one write the
first time in a minute a credential is logged for a key.

| Flow | Vault calls | App statements | Vault reads and writes |
|---|---|---|---|
| A code credential, any URL | unchanged | unchanged | unchanged |
| A UI route through a handle, warm isolate | 1 `use` | 0 | 0 to 2 |
| The same, the handle's first request in this isolate within its hour | 1 `use` | 1, `routedCredential`, kept an hour | 0 to 2 |
| A UI route through a workload's session | the gate, then 1 `use` | as for a code credential | 0 to 2 |
| A UI route through a bound Worker | 1 `use` | as for a code credential | 0 to 2 |
| Sign, verify, encrypt, decrypt, presign by a UI definition | 1 `use` | 0 | 0 to 2 |
| A UI tunnel's connection | 1 `use` | as for a code tunnel | 0 to 2 |
| A UI tunnel's recheck | 1 `peek`, fresh | 0 | 1 |
| `coffre run`'s plan | 1 `peek` (`routes`), 1 `use` | 0 | as today |
| The Proxy tab, read | 1 `caller` | 1 | 1 |
| A save | 1 `change` | 0 | 2 |

The use's one read reads, beside what it reads today, at most one route row
per layer of the chain (4), one principal row per such row's editor (4),
and those editors' `owner` grants. None of that grows with the number of
definitions an environment has, with the log, or with the instance's
members. The tab's statement reads the chain's definitions (64 a layer at
most) and, for display only, whether each editor still owns the project.

Tests hold these numbers (section 10): `request-cost.test.ts` for the API's
two routes and the plan, and a proxy test that counts the use's statements
and rows with one definition and with 64.

No flow takes a lock it did not take before. A use takes none. A save takes
the one change lock every change takes.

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
  `definitionProblem` too, so errors show before Save.
- **Pending edits** collect at the foot, as the Keys tab's do, and one save
  sends them all.
- **Review** names, for each item, where it will send which key, in words:
  "openai will send market/dev's OPENAI_API_KEY to api.openai.com", and for
  a copy, where it came from. The confirmation says that uses follow within
  the vault's memory, 2 seconds unless the deployment set it longer.
- **Copy from…** picks another environment the Owner can see, reads its
  definitions (one page read), and fills the pending edits with every
  field, upstream included. Saving them is an ordinary save in the target.
  This can send prod's keys to a sandbox host: copy `schuman` from
  `market/dev` (`https://sandbox.schuman.example`) into `market/prod` and
  save, and prod's `SCHUMAN_API_KEY` goes there. The review step says it in
  those words (0.15's decision 2).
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
| The app's isolate keeps a copy of each item; digests, provisional checks, `moved`, the send-by time, kept values bound to their item | Gone | 0.16's app keeps no values. Each answer carries its values and its definition, so there is nothing to keep in step |
| A use is one or two vault calls (`useRoute`, a map miss), with both URL readings sent and `proxyItem` beforehand | One `use`, the reading picked by the app from the caller's row | The stable URL already does this for code; UI names take the same rule |
| One version: every round of a use re-reads the seals | One statement reads the route and every key in one snapshot | Nothing to re-read |
| `proxy.edit`, a place permission, with "a role that edits the proxy reads values" | Owners of the project only (Q1) | A route taps traffic as well as keys. Owner-only needs no new permission and no change to the Lean model |
| Frozen holdings at save, intersected with the editor's standing at each use | The editor's standing now: owns the project that holds the value | Freezing guarded against a role widened later. An Owner already holds everything a wider role could give |
| Reserved names, the per-isolate gate, `proxy.code`, `proxy.release` | Code shadows by name, the UI definition kept and marked (Q2) | Section 6 |
| A release gate on every vault call (`deploying`) | A route answer without its route is a 503 | An older vault ignores the field; failing closed on that is enough |
| `limit` on UI items | Not in the first release (Q4) | The gate counts before the use; the definition comes with it |
| `publicFetch` and `publicConnect` on Node | A condition on Node's return | 0.16.0 serves Workers only |
| The vault answers the tab, with clearance marks and the offboarding preview | The tab is a page read; marks are a display | Pages read the app's tables in 0.16; the use decides |
| `Routing.tla`, 14 protections | No new model (section 10) | Most of its protections guarded the copy, the gate and the seal, which are gone |
| Owners route sensitive keys (decision 1) | Kept | |
| A copy keeps every field, the review names each destination (decision 2) | Kept | |
| UI names unique across kinds and against code (decision 3) | Kept | |
| A window after an edit (decision 4), R, 60 seconds by default | Kept, now the vault's memory, 2 seconds | 0.16 has one memory |
| An editor who leaves or is demoted stops routing (decision 5) | Kept | |
| Forks inherit definitions (decision 6) | Kept (Q3) | |
| Personal configs refused (decision 7) | No definition saved at `@me`; a use there follows the rule of section 4 | It falls out of the editor rule, with no special case |
| HTTPS to public names only; no egress or network from the UI | Kept | |
| Matching, injection and redaction as code's | Kept, by moving code's functions to core | One matcher, one validator |

## 10. Tests, models and the PR split

### Tests

- **Vault** (`packages/vault/test`): a use of a UI route sends what its
  editor clears and refuses the rest. Ada removed, demoted, or let back in a
  new generation; a reference into a project she does not own; a sensitive
  key; a personal config's own value; inheritance nearest first, a fork's
  own definition winning, a deleted fork row falling back; a forged row as
  no row; `rule`, `not_<kind>` and `frozen`, each refused before anything
  opens and with no entry; the entry's host from the definition. `proxy.save`:
  Owner-only, session-only, `stale` with each item's revision, a forged row
  replaced by `was: null`, 64 at most, a no-op save writing nothing, and
  `weigh` answering as the save would.
- **Core**: `definitionProblem` and the matcher, moved, with the plugin's
  existing tests passing unchanged against them; property tests that code
  and UI definitions of the same data validate and match alike.
- **Server**: the handle found by shape and then held to its slot; the
  reading of the URL for handles, sessions and bound Workers; code winning
  and a shadowed definition never served; 405 on an override; a route
  answer without its route as 503; the plan with UI definitions, cleared or
  not; redaction; sign, verify, presign; a tunnel ended by a recheck that
  sees another revision.
- **Cost**: `packages/server/test/request-cost.test.ts` budgets for `GET`
  and `PATCH /proxy/…` and the plan with UI definitions; a proxy test that
  counts the use's statements and rows with 1 and with 64 definitions, and
  with a chain of 4.
- **Schema**: `pnpm test:schema` (the backup login reads the table, the app's
  login only reads it), `pnpm test:upgrade` (migration and `schema.ts`
  agree), and the signer's minute check over the new table.
- **Conformance**: one UI route through the Workers example, saved through
  the API and used through a handle, and a row edited behind the vault that
  is never served.
- **Pages**: the tab for an Owner and for a Developer, a save, a stale save,
  a copy's review wording.

### Models

No new model. `Routing.tla` checked a protocol with moving parts: an
isolate's copy, kept values, a fence between edits and uses, reservations
that outlive deploys. 0.16 has none of those. What is left is that each send
uses the definition read in the same statement as its keys, which is a
property of one function and its tests. `formal/Coffre.tla` already models
changes under the change lock, and `proxy.save` is one more change.

One addition, in the tunnel PR: `formal/Tunnel.tla` gets a constant for the
recheck that compares the route's revision, so that a recheck which ignores
an edit fails a run, as its other protections do. `formal/lean` does not
change: the editor rule calls `ownsProject`, which it models.

### The PR split

| PR | What | Depends on |
|---|---|---|
| A | This note, and 0.16.md's Pages row | |
| B | `@coffre/core/proxy` (the shapes, `definitionProblem`, the matcher, `routeRevision`) moved out of the plugin, with no change in behaviour | A |
| C | `proxy_routes`, its migration, the signer's lists; `proxy.save` and its entry; `GET` and `PATCH /proxy/…` with their budgets and parity entries | B |
| D | The use: `route` on `use` and `peek`, the editor rule, the vault's rules check; the app's routing for routes that send in a header, the query, Basic or the path, for handles, sessions and bound Workers; the plan | C |
| E | The Proxy tab and the audit page's wording of `proxy.save` | C (D to try a route end to end) |
| F | The other kinds: form and JSON, SigV4 and presign, signers, verifiers, ciphers | D |
| G | Tunnels, and `Tunnel.tla`'s constant | D |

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
  project, and it is the path from code to UI. (b) Code's names are
  reserved for good, as 0.15 did: a list under the MAC that every isolate
  extends before its first proxy request, one statement per isolate and
  one change per new name, and an instance Owner's release.
- **Q3. Do forks inherit UI definitions?** (a) Yes, nearest first, as keys
  (recommended), with the deleted-row edge of section 6 accepted. (b) No:
  each environment's definitions are its own, a fork starts with none, and
  a personal config uses its environment's alone. (b) closes the edge and
  makes every fork copy its routes.
- **Q4. Limits on UI definitions.** (a) Not in the first release
  (recommended): workloads that need a limit use a code credential. (b) The
  app reads the limit from its own row for the gate, a throttle on the app's
  word that the vault does not check.
- **Q5. The first kinds.** (a) Routes that send in a header, the query,
  Basic or the path first, the rest in F and G (recommended). (b) All kinds
  at once, in a larger PR D.
- **Q6. A token saving definitions,** for the Terraform provider. (a) Not
  now (recommended): the editor rule is about a person, and a service
  account's standing is its token's scope, which needs its own rule. (b)
  Let a service account that owns the project save, cleared by its token's
  scope at each use.
