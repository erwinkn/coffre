# Passkeys on 0.16: a second factor at sign-in, and a fresh touch for risky acts

The design for passkeys on 0.16, written on 2026-11-30 before any of its
code. The 0.15 line had a design and an implementation
(`git show origin/0.15-archive:docs/design/passkeys.md`); neither reached
0.16, and none of that code is ported. This one is built on 0.16's tables,
its contract between app and vault (`packages/core/src/vault.ts`) and its
sign-in ([0.16.md](0.16.md#operations), "Signing in"). [What 0.15 decided,
kept and dropped](#what-015-decided-kept-and-dropped) says what changed and
why.

A passkey (WebAuthn: a platform or synced passkey, a security key) is a
second factor that coffre holds, on top of the sign-in provider (GitHub,
Google, Entra, any OIDC). It never signs anyone in alone, so removing
someone at the provider still cuts them off. There is no TOTP and no SMS.
The deployment's configuration sets the policy: `off`, `optional` or
`required` (D170). A fresh touch, a passkey touched in the last five
minutes, guards the acts that widen someone's reach or make a service's
credential. Reading values is never guarded, and nothing changes for
`/use`, CI or a workload's sign-in.

## In one page

| | `off` | `optional` | `required` |
|---|---|---|---|
| Sign-in, no passkey yet | provider only | provider only; an Owner adds one first | provider, then add one before any session exists |
| Sign-in, has a passkey | provider only | provider, then a touch | provider, then a touch |
| Roles, Owners, members, service credentials ([the list](#what-needs-a-fresh-touch)) | no check | a touch in the last 5 minutes; no passkey yet: add one first | a touch in the last 5 minutes |
| Linking another account | no check | a touch for that act; no passkey yet: add one first | a touch for that act |
| Approving a terminal, connecting an MCP client, approving its change, adding or removing a passkey | no check | a touch for that act, if you have a passkey | a touch for that act |
| Reading values | no check | no check | no check |
| `/use`, CI and workload sign-in, services | untouched | untouched | untouched |

Four rules carry it:

1. **The vault checks every touch.** It verifies the signature against a
   passkey row whose MAC it checked, and decides. The app relays the
   browser's answer and holds no rule. This is what 0.16 already says of
   passkeys ("A passkey, once ported, is checked by the vault itself: only
   it can trust the passkey's row").
2. **A touch that opens a window issues a new session.** At sign-in, at a
   step-up and at a removal, the vault ends the session the browser came
   in on and issues one dated by the touch (`confirmed_at`). A copy of the
   old cookie is left behind, ended, and never becomes fresh.
3. **A person's row counts their live passkeys.** `principals.passkeys`,
   under the row's MAC, is what every decision reads to know whether
   someone has a passkey. No decision infers "no passkey" from rows it did
   not find.
4. **Signing someone out everywhere is one number on their row.**
   `principals.epoch`, under the row's MAC, moves on when a first passkey is
   added and when one is removed or reset; every credential of theirs copies
   it when issued, and stands only while the two agree. One row written,
   however many sessions the person holds, and nothing revoked comes back:
   the number only grows.

The pieces: one table, `passkeys`, and six nullable columns,
`principals.passkeys` and `principals.epoch`, `credentials.confirmed_at`
and `credentials.epoch`, `device_logins.confirmed_at` and
`device_logins.epoch`, in one migration that only adds. Four operations of
the vault (`passkey.confirm`, `passkey.add`, `passkey.rename`,
`passkey.remove`), a touch on five existing ones (`signin`, `device.decide`,
`mcp.connect`, `account.link`, an MCP-approved change), and a table that says, for every
operation, whether it needs a fresh touch. The contract keeps its five
calls. The verifier is coffre's own, about 150 lines with no dependency and
no CBOR: the browser hands over the public key already as SPKI, and
WebCrypto checks the signature.

## What it stops, and what it does not

The cast: Ada is an Owner, `admin@acme.example`; Bob is a Developer,
`bob@acme.example`; coffre runs at `https://secrets.acme.example` and signs
people in with GitHub.

- **A stolen provider account.** Someone phishes Bob's GitHub. They pass
  GitHub, land on "Confirm it's you", and stop: the vault wrote nothing, and
  their browser holds a sealed cookie that is good for five minutes.
- **A real-time phishing proxy.** `secrets-acme.example` relays Bob's
  sign-in and asks for his passkey. The browser refuses: a passkey for
  `secrets.acme.example` answers only that site, and the vault holds the
  answer's origin to coffre's own. TOTP cannot give this.
- **A stolen session cookie.** Malware lifts Ada's cookie at 09:00. It reads
  what Ada reads, but cannot promote anyone, add a member, link an account
  of its own or make a service token. When Ada next touches her passkey,
  her browser gets a new session; the stolen one stays unconfirmed.
- **A database writer** (coffre's adversary, [What it
  promises](0.16.md#what-it-promises)). They cannot add a passkey, swap a
  public key, vouch a touch for an old session, lower someone's count of
  passkeys or wind their epoch back: each is a row under the vault's MAC.
  Deleting Ada's passkey rows does not let GitHub alone sign her in: her
  row still counts them, the sign-in asks for a touch it can then never
  get, and the signer alerts on the missing rows within the minute.

What it does not stop:

- **The first passkey is trust on first use.** Whoever passes the provider
  first, when a passkey must be added, adds it. A first passkey is added
  only in a sign-in, right after the provider vouched, and a session cannot
  link another account while the policy is on and its person has no
  passkey, so a stolen cookie alone cannot get one added.
- **A stolen provider account before its person has a passkey.** Under
  `optional`, an attacker with Bob's GitHub signs in and, through the enrollment
  sign-in (`?enroll=1`), adds a passkey of their own. Bob is signed out everywhere then (rule 4),
  so it is loud, and an Owner resets it. Owners add theirs at their next
  sign-in, which shortens this window for them. An account linked while the
  policy was `off` is one more provider account in the same position:
  turning the policy on does not vet it.
- **An app taken over** signs in as anyone, as on 0.16 without passkeys,
  where the app's word is the provider's account. It cannot make a risky
  change without a touch the vault verifies, but it serves the page that
  asks for the touch, so it can relay one meant for something else. A
  vault that shows the person what they approve would be needed, and
  coffre has none.
- **A cookie stolen right after a touch** gets the rest of that five-minute
  window: the price of not asking a touch for every act. What would last
  beyond it (another passkey, a removal, a terminal, an MCP client) takes a
  touch of its own.
- **Device-code phishing.** A code phished from Ada and approved, with a
  touch, in her browser, gives the attacker a 30-day CLI session. The touch
  binds the approval to the code, not to the terminal.
- **Malware that stays** reads every new cookie. A passkey proves a touch,
  not a clean device.
- **Reads**, in a protected environment too, and deployments behind
  **Cloudflare Access** ([below](#the-policy)).

**What the vault takes on trust**, beside 0.16's own list
([Decisions](0.16.md#decisions): D237, D240, D241, D244):

- The app's public origin, which the vault holds each answer's origin to.
  The app says it with each touch, as it says its public URL to an exchange;
  an app taken over is the case above.
- That a challenge is spent once rests on `spent_id_tokens` keeping its
  rows, which carry no MAC and no mirror in the signer, as for an
  exchange's ID token. A database writer who deletes a spent challenge can
  replay its answer within the challenge's five minutes, for the same act
  only: a writer who can already write any row gains little.

## The policy

The policy is the vault's configuration, since the vault decides:

```ts
// vault/src/index.ts, as coffre init writes it
export default vault((env: Env) => ({
  database: postgres(env.VAULT_HYPERDRIVE),
  kek: { id: env.VAULT_KEY_ID, key: env.VAULT_KEY },
  owners: env.OWNERS.split(',').map((email) => email.trim()),
  workloads: {},
  passkeys: env.PASSKEYS, // 'off' | 'optional' | 'required'
}));
```

`coffre init` writes it read from the vault's `PASSKEYS` variable, set to
`optional` in `vault/wrangler.jsonc`, so turning passkeys off for recovery
is a variable and a deploy of the vault. Any other value fails the vault's
start. Left out, it is `off` ([question 3](#open-questions-for-erwin)). The
app does not repeat it: it learns the policy from the vault's answers, as
`caller` answers it to `GET /me` and a sign-in refuses for want of a touch.
So there is one place to set it, unlike `workloads`, which the app's
`signin()` also says.

**Owners under `optional`** (D170, 2). Every act that changes access needs a
fresh touch, so whoever manages access ends up with a passkey. That would
leave an Owner who has changed nothing since unprotected. So under
`optional`, an Owner of the whole instance, and an Owner the configuration
names, sign in as under `required`: they add a passkey at their next
sign-in.

**The relying party** is the host of the app's public URL, and nothing
else: no option names a parent domain. The browser's answer must come from
the app's origin exactly (`https://secrets.acme.example`). Moving coffre to
another host orphans its passkeys: under `required` the way back is `off`,
then everyone adds one again. An IP address is no relying party a browser
accepts, so the dev stack and conformance serve browsers at
`http://localhost:<port>` ([Tests](#tests)).

**Behind Cloudflare Access** (D170, 6), Access keeps the browser's session
and its own policies, MFA among them, cover sign-in. The vault's policy
there is `off`. A sign-in through Access that the vault answers with a
request for a touch is a configuration error, which the app answers 500 and
says once in its log: "passkeys must be off behind Cloudflare Access".

## Storage

### `passkeys`

| Column | What |
|---|---|
| `id` | uuid |
| `principal`, `generation` | whose, `user:<email>` (FK `principals` on `principal` alone), and the membership it was added in: the person's generation moves on in place, and a passkey keeps the one it was added in |
| `credential_id` | bytea, 16 to 1023 bytes, unique across the instance |
| `public_key`, `algorithm` | bytea, the key as SPKI, as the browser gave it (`getPublicKey()`), 600 bytes at most; integer, -8 Ed25519, -7 ES256 or -257 RS256 |
| `name` | 1 to 64 characters |
| `created_at`, `created_by` | the person, or `system:signin` for one added as they signed in |
| `last_touched_at` | the last touch |
| `removed_at`, `removed_by` | both or neither: the person, or the Owner who reset it |
| `mac` | the row's MAC |

Every column is of a kind the vault's row codec carries (`KIND_OF` in
`packages/vault/src/rows.ts`: integer, not smallint). One index,
`passkeys_principal_idx` on (principal, generation) where `removed_at IS
NULL`, for the Passkeys tab and a removal; a touch reads its passkey by
`credential_id`'s unique index.

**Everything is under the MAC**, as for every starred table
([Tables](0.16.md#tables)): a database writer cannot add a passkey, swap a
key, rename one or forge a removal. The last touch is under it too, which
is why it is not named `last_used_at`: the codec leaves every column of that
name out of the MAC and out of a change's writes (`LAST_SEEN`), since a use
moves it with no change. A touch is a change, which writes the row anyway.
The signer mirrors the table like every starred one.

**Rows are never deleted.** A removed passkey keeps its row, so log entries
name it and the Passkeys tab can say "Ada reset your passkeys on 31 Oct".
The vault's login gets `SELECT, INSERT, UPDATE` on it and no `DELETE`. A
member's removal moves their generation on, past their passkeys: someone
removed and added back starts with none.

**Left out, on purpose:** a user handle (it is not signed, and coffre
always knows whose passkey it asks for before the touch: the page draws a
random one for each `create()` and nothing stores it), the authenticator's
counter and a replay mark (each challenge is spent once instead, [A
touch](#a-touch)), transports, AAGUID and the backup flags (display only:
the name is chosen from the AAGUID when the passkey is added).

### Six columns

| Column | What | Written by |
|---|---|---|
| `principals.passkeys` | integer, 1 to 10, null for none: the person's live passkeys in this generation | every change that adds or removes one; a member's removal and return set it null |
| `principals.epoch` | integer, null for 0: how many times the person was signed out everywhere | a first passkey added, a passkey removed, a reset: each adds one |
| `credentials.confirmed_at` | when a touch confirmed the person behind this credential; null for none | a touch's session (sign-in, step-up, removal), the CLI session of a touched approval, an MCP connection made with a touch; and a copy of the maker's on what a credential makes (a personal token, a handle) |
| `credentials.epoch` | integer, null for 0: the person's epoch when it was issued | every change that issues a person's credential |
| `device_logins.confirmed_at`, `device_logins.epoch` | when the approval was touched, and the approver's epoch; only on an approved row | `device.decide` |

Each is under its row's MAC, which leaves out a column that holds null, so
every row written before the migration keeps a good MAC. **A session's
binding to its passkey is its `confirmed_at`, under the session's MAC:** a
writer cannot make an old session fresh or give one made under `off` a
second factor. A touch never updates a credential: it issues a new one, so
no MAC is re-signed on a check.

Why a count on the person's row, beside the rows it counts: every decision
reads the person's row already (`callerOf`, a sign-in), and a count there
is under a MAC. Asking "has this person a live passkey?" of the passkey rows
instead takes something from rows that are not there, the one thing 0.16's
decisions never do ([What it promises](0.16.md#what-it-promises)): a
writer who deletes Ada's passkey rows would make GitHub alone enough. A
change that adds or removes a passkey reads the person's live rows too, and
is refused `tampered` when their number is not the count.

Why an epoch, and not a write of every credential revoked: a person holds
as many sessions as they sign in, each up to 30 days for a CLI, so a write
of each would be a removal of unbounded size, inside a change whose run is
capped (`bounded`, `packages/vault/src/change.ts`). The epoch is one row. It
is what 0.16's `generation` does for a member's removal, but a generation
moving on also unbinds the person's accounts and passkeys; the epoch ends
credentials alone. It only grows, so a person's row never comes back to an
earlier content, and a change that read it before a removal compares
unequal after.

Why one timestamp and not a passkey id on each credential: the factor rule
needs "was this person confirmed, and when", and the log says which passkey
(each touch's entry names it). The sessions list says "Confirmed at 10:02",
not "with YubiKey 5C". A `passkey_id` is one more nullable column the day a
page wants it.

### The migration

`0023_passkeys` adds the table, the six columns and their checks:
`principals.passkeys` between 1 and 10; each epoch at least 1;
`credentials.confirmed_at` and `credentials.epoch` only on a person's
credential (`principal LIKE 'user:%'`); `device_logins.confirmed_at` and
`device_logins.epoch` only on an approval. `SELECT` on `passkeys` to
`coffre_app`, `coffre_vault` and `coffre_backup` (`pnpm test:schema` fails
on a table the backup cannot read), `INSERT, UPDATE` to `coffre_vault`. It
removes and tightens nothing, so 0.16's previous release serves on it
during the deploy, as every migration must ([AGENTS.md](../../AGENTS.md),
"Migrations: expand, then contract").

**Rolling it out.** The two Workers deploy one after the other, so for a
minute either may run beside the other's previous release. Both orders
work while the policy is `off`, because under `off` the new vault writes
none of the new columns (a removal, the one write `off` allows, needs a
passkey, and there is none yet):

- **New vault, previous app.** The vault takes everything the previous app
  sends: each new field (`touch`, `expect`, `replaces`) is optional, and
  absent means what it meant before. Under `off` nothing it asks owes a
  touch.
- **New app, previous vault.** The previous vault's `caller` answers no
  `passkeys`. The new app reads that absence as "this vault has no
  passkeys", which is not `off`: `GET /me` says `passkeys: null`, the
  Passkeys tab is absent, the passkey routes answer `404
  passkeys_unsupported`, and the app sends no `coffre-caller`, since that
  reply has no `generation` either.
- **The passkey routes that ask no `caller`.** `POST /api/auth/challenge`
  asks the vault nothing, and draws a challenge whatever the vault: alone
  it grants nothing. `POST /api/auth/confirm` and the passkey changes ask
  `change` for an operation the previous vault does not know, which it
  refuses before reading anything by throwing `TypeError: a change names an
  operation the contract has` (`packages/vault/src/vault.ts`; Workers RPC
  brings back a built-in error's type and message). The app maps that, for
  its new operations alone, to `404 passkeys_unsupported`, not a fault. No
  call is added to learn what the vault can do: the window is a deploy's
  minute, and a request in it costs what it costs and answers 404. `POST
  /api/auth/passkey` follows only a callback the new vault refused, which
  the previous one never does. An upgraded
  vault under `off` answers `passkeys: { policy: 'off', … }`, and there the
  tab lists, renames and removes, which is what
  [recovery](#recovery) needs.

So `Called.passkeys` is optional in the contract, and the new app's
behaviour on its absence is tested (Tests). The previous release does not
know the new columns: a change it makes to a person's row (a role, a
grant's member) writes the row with a MAC that leaves them out, and the
new release then reads that row as not the vault's. So the release notes
say: turn passkeys on once both Workers run the new release.

**Rolling back** below it stops working once a non-null value is written:
an older vault computes those rows' MACs without the new columns, so it
reads a person with a passkey, or a session a touch confirmed, as
tampered, and refuses them. Setting the policy `off` does not clear the
values. The way back is forward, and the release notes say so.

## A touch

### The challenge

A challenge is 57 bytes that carry what they are for and when they were
drawn, so the vault needs nothing stored, and no key, to judge one:

```
0x01 ‖ drawn at (8 bytes, ms since the epoch, big-endian) ‖ 16 random bytes ‖ SHA-256(the act)
```

The act is canonical JSON of the operation, the credential that asks and
what it acts on, the same function on both sides (`actOf`,
`@coffre/core/passkeys`). `session` is the SHA-256 of the token the request
presents:

| Touch for | The act |
|---|---|
| a sign-in, or a first passkey added in one | `{ op: 'signin', step, provider, issuer, subject, principal, generation, epoch }`: `step` `touch` or `add`, and the person, membership and epoch the vault's first answer resolved ([below](#signing-in-with-a-passkey)) |
| a step-up | `{ op: 'passkey.confirm', session }` |
| linking an account | `{ op: 'account.link', session, provider }` |
| adding another passkey | `{ op: 'passkey.add', session }` |
| removing one of one's own | `{ op: 'passkey.remove', session, passkey }` |
| approving a terminal | `{ op: 'device.decide', session, userCode }` |
| connecting an MCP client | `{ op: 'mcp.connect', session, client, redirect, scopes, challenge }`, `challenge` the client's PKCE challenge |
| approving an MCP client's change | `{ op: 'mcp.decide', session, approval, digest }` |

The app draws a challenge, at no cost (no vault call, no statement): for a
sign-in in the callback, into the sealed cookie of the sign-in's second
step; for anything else from `POST /api/auth/challenge { act }`, which
fills in `session` from the cookie it came with. The page sends what it
rendered: the consent page the authorization request it showed, PKCE
challenge included. The vault, given the challenge and the browser's
answer, requires:

- the answer's `clientDataJSON.challenge` to be these bytes;
- the drawing time within the last five minutes (`CHALLENGE_MS`) and at
  most a minute ahead of its clock;
- the act's digest to be the one it computes from the change it is asked
  and the token its request presented. So a touch drawn to approve
  `BCDF-GHJK` approves no other code, one for a consent no other client,
  redirect, scope or PKCE challenge, and none answers from another session;
- the challenge never spent: the change's write spends `SHA-256(challenge)`
  in `spent_id_tokens`, in the same statement, as an exchange spends an ID
  token (`Plan.once`, `packages/vault/src/change.ts`). Of two answers to one
  challenge, the primary key keeps one; the other is refused `replayed`.
  The upkeep deletes spent rows after two hours, past a challenge's five
  minutes and its minute of skew.

**Why nothing is sealed.** Only coffre's own pages can get an answer for a
challenge: the browser asks a passkey only for its own site, and the vault
holds the answer's origin to coffre's exactly, so a page on
`evil.acme.example`, or on `x.secrets.acme.example`, gets nothing that
counts. Choosing a challenge is no help without the authenticator. The one
thing a self-chosen challenge could do is be answered now and used later,
and the drawing time bounds that at five minutes; the digest binds it to one
act on one session. 0.15 sealed a state per purpose under keys of its own;
with the act and the time inside the challenge, there is nothing left to
seal.

### What the vault checks

The W3C's relying-party steps, [registering a
credential](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
and [verifying an
assertion](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion), are
the list; each has a line in the verifier and a negative test. For a touch:

1. The passkey: found by its credential ID in the change's own read, live,
   under the vault's MAC, of the person the change is for and of their
   generation.
2. `clientDataJSON`: `type` `webauthn.get`, the challenge as above, `origin`
   the app's exactly, `crossOrigin` false or absent, no `topOrigin`.
3. `authenticatorData`: at least 37 bytes, `rpIdHash` the SHA-256 of the
   host, UP and UV set, AT clear.
4. The signature over `authenticatorData ‖ SHA-256(clientDataJSON)`, by
   WebCrypto under the row's key (ES256's DER signature turned raw).
5. Spent once, in the write.

**A passkey added is taken on the browser's word, by choice.** With
attestation `none`, the W3C's registration steps verify no signature: the
attestation object carries none, and the browser alone says which key the
authenticator made. coffre holds the rest of those steps: 2 with
`webauthn.create`; 3 with AT set, on the raw authenticator data
(`getAuthenticatorData()`), whose credential ID must be the answer's
`rawId`, 16 to 1023 bytes, and no passkey's already (the unique index
decides a race); the key, as SPKI (`getPublicKey()`), Ed25519, P-256 or RSA
of 2048 to 4096 bits under the algorithm the answer names, imported into
WebCrypto to prove it well formed. The attestation object is not even sent,
so nothing on the server decodes CBOR or COSE.

A proof of possession (a `get()` right after the `create()`, signed by the
new key) was weighed and left out. What it would catch is a key the page
made up, which only the person, or an app taken over, sends: the first
locks the person out of their own sign-in, and the second can sign in as
anyone already. It would cost every enrollment a second prompt. The first
real touch proves the key, and a key that never answers is one the person
removes.

**The sizes**, held by the app before it asks and by the vault again:
`clientDataJSON` 1 KiB at most, the authenticator data 2 KiB (an attested
credential ID of 1023 bytes and an RSA-4096 key fit), the SPKI 600 bytes,
the signature 512 (RSA-4096's; ES256's DER is 72 at most, Ed25519's 64),
the name 64 characters, and the request's body 16 KiB.

Steps 2 to 4 run in the operation's `check`, between the read and the
decision, with no transaction open: the slot 0.16 made for a signature, as
an exchange verifies an ID token under keys a binding carries. 0.15's
verifier measured 0.25 to 0.3 ms of CPU for one assertion on Node; PR 1
measures this one in workerd, against the 10 ms a Free plan invocation has.
A refusal names the check that failed (`origin`, `rp_id`,
`user_verification`, `signature`, …) to the server's log, and the caller
hears `touch_failed`.

**User verification is required** (D170, 5, still open: [question
2](#open-questions-for-erwin)): a PIN, a fingerprint or a face, never a tap
alone. With it, residentKey is required too (`create()` asks
`residentKey: 'required'`), and a touch asks with an empty
`allowCredentials`: the browser offers the passkeys it holds for the site,
so no page reads the person's credential IDs before the touch, and every
authenticator that does user verification makes discoverable passkeys.

### The library: none

| | coffre's own | `@simplewebauthn/server` 14.1.0 | `@passwordless-id/webauthn` 2.4.1 | `@oslojs/webauthn` 1.0.0 |
|---|---|---|---|---|
| Published | | 2026-11-06 | 2026-10-06 (2.5.0, 2026-11-29, is under seven days) | 2024-09-19 |
| Dependencies | none | 10, ranges: `@peculiar/*` X.509 and ASN.1, `reflect-metadata` (patches a global), a CBOR decoder | none | 5 |
| Unpacked | about 150 lines | 870 KB | 253 KB, 400 lines of it a table of AAGUID names | 31 KB, and 190 KB of dependencies |
| What it checks | the list above | the whole ceremony, attestation certificate chains included | origin, challenge, relying party, UV, signature; not `crossOrigin` or `topOrigin`, not UP at registration; refuses Ed25519 | parses only |
| On npm | | | | marked "no longer supported" by npm since 2026-07-29, with each of its dependencies: out |

No library ([question 6](#open-questions-for-erwin)). With attestation
`none`, the hard part of WebAuthn disappears: the browser gives the key as
SPKI and the authenticator data as raw bytes, so no CBOR, COSE or X.509 is
left to parse, and what remains is a fixed layout, `JSON.parse`, a DER
signature turned raw for ES256, and `crypto.subtle.verify`, which workerd
and Node both have for all three algorithms. `@passwordless-id/webauthn`
takes the same approach and is a fair fallback, but coffre would check
again what it leaves out, and carry its name table into every cold isolate
of the vault. `@simplewebauthn/server` passes the age rule too, and brings
ten dependencies and a global patch for two functions. Should Erwin want a
library anyway, `@passwordless-id/webauthn` at exactly `2.4.1`, through
`pnpm run add:dep`, is the one.

The verifier is `packages/vault/src/passkeys.ts`, a dependency of nothing
but the vault: the only one that checks an answer. It is short enough to
read against the W3C's list, and each step has a negative test.

The browser needs no library either. The page sends `rawId`,
`clientDataJSON`, `authenticatorData` and `signature` for a touch, and
`getPublicKey()`, `getPublicKeyAlgorithm()` and `getAuthenticatorData()`
for a new passkey, each encoded to base64url by twenty lines of its own,
rather than lean on `toJSON()` and `parseRequestOptionsFromJSON`, which not
every browser coffre supports has.

## The flows

### Signing in with a passkey

Ada has two passkeys, "YubiKey 5C" and "iCloud Keychain".

1. `/login` → Continue with GitHub → `GET /auth/callback/github`. The app
   verifies GitHub's answer and asks `signin` as today, with `passkey:
   null`. The vault decides who she is, as today, then reads her row's
   count: 2, so it refuses `touch_required` and writes nothing. The refusal
   carries what it resolved, `standing: { principal:
   'user:admin@acme.example', generation: 0, epoch: 3 }`, a typed field
   that reaches the app through the vault's public `change` ([the
   contract](#the-vaults-part-in-short)). A refusal of a
   change nobody asks is not logged.
2. The app sets the passkey cookie, sealed with its own key for five
   minutes: the account GitHub vouched for, the provider, where to land, the
   session the browser showed, and a challenge whose act is the account and
   that `standing`. The cookie is named as the provider's pending cookie is
   (`pendingCookieName`, `packages/server/src/signin.ts`):
   `__Host-coffre_passkey` on HTTPS, `coffre_passkey` on the dev stack's
   and conformance's `http://localhost`, where a browser refuses a
   `__Host-` cookie without `Secure`; setting and clearing it go through
   the same helper. It clears the provider's pending cookie, as every
   callback does, and redirects to `/auth/passkey`.
3. The page renders from that cookie, asks nothing, and its button calls
   `navigator.credentials.get` (a touch must follow a click).
4. `POST /api/auth/passkey` sends the answer. The app holds it to the same
   origin (`isSameOrigin`, as a change on a browser session), opens the
   cookie, checks its age, and clears it whatever comes next. It requires
   the browser's session now to be the one the cookie recorded at the
   callback, or none if it showed none, and answers `signin_changed`
   otherwise: a tab that signed in while the prompt was open keeps its
   session, which this step would end. It asks `signin` again, the same
   account, with `passkey: { touch }` and `replaces` that session. The
   vault decides from the start, computes the act from the principal,
   generation and epoch it resolves now, verifies the touch against the
   challenge sealed in that same cookie and her YubiKey's row,
   and writes her session with `confirmed_at` now and her epoch, the
   YubiKey's `last_touched_at`, the challenge spent and the session the
   browser showed ended, in one write.

Rules this keeps:

- **The second step finishes what the first decided, or nothing.** The
  act binds the person, their membership and their epoch as step 1 found
  them, so step 4 computes another digest, and is refused
  `signin_changed`, if any of them moved in between: the person removed
  and added back (a new generation), their passkeys reset or one removed
  (a new epoch), or, for an Owner the configuration names, a row made for
  them meanwhile (`generation: null` at step 1). The page says to sign in
  again, which is a new provider round trip. Example: Mallory, with Bob's
  GitHub, starts the enrollment sign-in at 10:00 while Bob has none (epoch 0), and
  waits. Bob adds his passkey at 10:01 (epoch 1); seeing the "signed out
  everywhere" he did not expect, an Owner resets him at 10:03 (epoch 2,
  count none again). Mallory's `create()` answer at 10:04 was drawn for
  epoch 0, and adds nothing.
- **Someone who passed GitHub and not the passkey leaves no row.** Step 1
  writes nothing, the vault included: an Owner the configuration names, with
  no row yet, is made one at step 4, with their passkey.
- **One provider round trip, one sign-in.** The challenge is drawn once, at
  the callback, and spent at step 4, and the cookie is cleared at step 4
  whatever its outcome, so it completes at most one sign-in. An answer lost
  after the commit, sent again, is refused `replayed`: the page says to sign
  in again.
- **It fits.** The cookie carries the account's emails (20 at most, as the
  vault takes them). One whose sealed cookie would pass the 4,096 bytes a
  browser keeps ends the sign-in with `profile_too_long`, rather than set a
  cookie the browser drops silently.
- There is no way past the passkey: the page says "Lost your passkeys? An
  Owner can reset them."

### The first sign-in under `required`

Bob was invited and signs in for the first time. The vault finds his member,
no account yet, and a count of none, and refuses `passkey_needed`, with
its `standing` as above (the challenge's `step` is `add`). The page
says "Add a passkey to finish signing in" and calls
`navigator.credentials.create` with Ed25519, ES256 and RS256, `residentKey:
'required'`, `userVerification: 'required'`, `attestation: 'none'`, and a
`user.id` of 16 random bytes drawn for that call. `POST /api/auth/passkey`,
held as above, asks `signin` with `passkey: { add }`, and the vault, in one
change, binds his GitHub account, adds the passkey (`created_by:
system:signin`), sets his count to 1, moves his epoch on and issues a
confirmed session at the new epoch: one `sign_in` entry, which names the
passkey and is kept, as a sign-in that binds an account is.

**A first passkey is added once.** The change requires the count to be none
and no live row, read under the change lock: two tabs that both enroll Bob
add one passkey, and the second, whose act names the epoch the first moved
on, is told `signin_changed`. The page never
calls `create()` twice for one `user.id`: an authenticator keeps one
discoverable passkey per site and user handle, and a second `create()` with
the same one would replace the passkey coffre just stored with one it never
saw.

### `optional`: adding a first passkey

Bob, with none under `optional`, signs in with GitHub alone. Projects shows
"Add a passkey. Signing in will then take GitHub and a touch of your
passkey, so a stolen GitHub account is not enough. It signs you out
everywhere else, and ends your personal tokens." Not now hides it in this
browser for 30 days. Add sends him through a sign-in that starts from his session,
`GET /auth/signin/github?enroll=1&next=/projects`, the provider's own
start, as linking's is today: `/login` would not do, since its loader sends
anyone signed in to Projects. The start seals `enroll` beside `next` in the
round trip's pending cookie; the callback asks `signin` with `addPasskey:
true`, which the vault answers `passkey_needed`, and the rest is the first
sign-in above. His epoch moves
on, so everything he held from before stops at its next use: his sessions,
his personal tokens and the handles and MCP connections made on them
(D170, 7; [question 7](#open-questions-for-erwin)).

A first passkey is never added from a session: the provider has always
vouched for the person a moment before, and one path adds a first passkey.

### A fresh touch in the browser

Ada promotes Bob to Owner at 10:02; her session was confirmed at 08:15. The
page was rendered for her: its `GET /me` said `admin@acme.example`.

1. Save sends `PUT /api/members/user:bob@acme.example { role: 'owner' }`,
   `member.put`, with `coffre-caller: user:admin@acme.example 0`, the
   person and membership generation the page was rendered for. The vault
   holds the session to them first (`caller_changed` otherwise), then
   reads and decides as always: Ada may do this.
   Only then does it look at her credential, confirmed 08:15, and refuse
   `fresh_check_required`, writing nothing. A Developer who may not promote
   anyone is told `no_access`, and asked no touch.
2. The page's API client hears it for every page at once and opens
   "Confirm it's you". It asks `POST /api/auth/challenge { act: 'confirm' }`
   and calls `navigator.credentials.get`.
3. `POST /api/auth/confirm` asks `passkey.confirm`, with the same
   `coffre-caller`: the vault refuses `caller_changed` if the session is
   anyone else's, or the same person's in another membership, verifies the
   touch, ends the session it came in on, and issues a new one confirmed at
   10:02, with the old one's account, epoch and expiry (a touch never puts
   off signing in to GitHub again). The app sets the new cookie.
4. The page sends Save again, once, with `coffre-caller` again, which the
   vault holds the same way. At 10:05 Ada makes a service token: no
   prompt. At 10:09, prompted again.

**The person stays the same throughout.** Say Ada's other tab signs in as
Cy, and touches, before Save: Save itself is refused `caller_changed`,
though Cy's session is fresh. Or Cy signs in between 1 and 2: the challenge
is drawn for Cy's session, and step 3 is refused; or between 3 and 4, and
the retry is. Each time the page reloads, and nothing is done as Cy that
was asked as Ada. `coffre-caller` reaches the vault as `Presented.expect`,
`{ principal, generation }`, which every operation holds the caller to,
before it decides, when it is set. The page's API client sends it on every
change it asks, the first try included, from what `GET /me` answered
(`Called` gains the caller's `generation`); the CLI, a token and an MCP
client send none, and are held to nothing more than today.

Acts refused together share one dialog and one touch. Two tabs that confirm
one session at once: the first ends it, so the second's caller no longer
stands, and it reloads with the new cookie.

**No passkey yet, under `optional`.** The refusal is `add_passkey`; the
dialog offers the enrollment sign-in (`?enroll=1`, with the page as
`next`), and lands back on it.

### Approving a terminal

`coffre login` is a device login. Approve, `POST /api/device-logins/:code {
approve: true, touch }`, takes a touch of its own when Ada has a passkey
and the policy is not `off` (D170, 1): `device.decide` verifies it, bound to
that user code and her session, and writes the row approved with
`confirmed_at` and her epoch. Her browser's session is left as it was. The
CLI's poll (`device.redeem`) issues a CLI session with the approval's
`confirmed_at` and epoch, so a new terminal is fresh for five minutes.
Without a touch the approval is refused `touch_required`, and the page asks
for one. A CLI session cannot approve another's code while its person has a
passkey: only a browser can touch.

`device.redeem` holds the approval as a credential is held ([the check at
every request](#the-check-at-every-request)): an approval from before its
approver's epoch moved on collects nothing (`denied`), and neither does one
the factor rule would refuse now. Example: approved under `off` at 10:00,
with no touch; the deployment turns `required` at 10:03; the CLI's poll at
10:04 is `denied`, rather than collecting a session that is `401` at once.

Why the act takes its own touch and not the window: one touch approves one
code, so a copy of the cookie has nothing to ride, and a browser left open
on a fresh session approves no terminal by itself.

### The CLI

A CLI session is fresh for five minutes after a touched approval. After
that:

```console
$ coffre access set bob@acme.example --role owner
This change needs a touch of your passkey. Approve it in your browser:

  https://secrets.acme.example/auth/device?code=QJXM-4WTP

Waiting for approval... approved.
bob@acme.example is now an Owner.
```

On `403 fresh_check_required`, a session `coffre login` saved runs
`coffre login`'s own device login, labelled `coffre CLI: <the command>` (a
secret is never an argument, so the label holds none), waits for the
touched approval, and redeems it with `replaces`: the session it came in
on. `device.redeem` requires that session to stand: a CLI session, not
ended, of the approver, in their generation and at their current epoch.
Otherwise it refuses `caller_changed` and issues nothing: Bob's command,
approved in a browser signed in as Ada, runs as nobody, and so does a
second command that stepped up on the same old session, which the first
redeem has ended. The redeem consumes the approval and ends the replaced
session in the one checked write that issues the new one, so of two
approved redeems that replace one session, the change lock lets one
through.

On the CLI's side:

- **The retry runs where the command ran.** The command resolved its
  target (instance and session) once. It reruns the refused request once,
  against that target, with the session the redeem returned, held in
  memory: never through a `target()` resolved again from the store or the
  directory, so a `coffre use <other>` meanwhile redirects nothing.
- **Every write of the store goes through one helper**, `updateStore(edit)`
  (`packages/cli/src/main.ts`): it creates `<store>.lock` beside the
  sessions file (`wx`, exclusive), reads the file afresh, applies `edit`,
  renames as `writePrivate` does, and removes the lock. The lock holds its
  owner's PID: one whose process no longer runs is a crashed command's and
  is taken over; a live one is waited for, up to 10 seconds, after which the
  command fails naming that process. Age proves nothing: a slow command is
  alive. `keepSession`, `logout`, `use` and the step-up all write through
  it, and each edit compares with what it acted on. The step-up saves its
  session only if the saved one is still the one it replaced, else ends its
  new session and says so, and runs nothing; `keepSession` writes back only
  if the saved session is still the one its `/me` checked, so it never puts
  back one a step-up ended meanwhile; `logout` removes the session it
  ended, not whatever is saved by then. With `add_passkey` it says to add one
in the browser. It adds no command and no flag ([question
5](#open-questions-for-erwin)). A service token or a CI run's credential is
never asked ([who is asked](#what-needs-a-fresh-touch)).

### MCP clients

Connecting an MCP client (`POST /api/oauth/authorizations`, `mcp.connect`)
and approving a change it asked for (`POST /api/approvals/:id`, the change
made on the person's session with its `via`) each take a touch of their own
when the person has a passkey (D170, 9), for the same reason as a terminal:
an agent driving the browser right after the person's own touch would ride
a window.

- **A connection's touch** is bound to the session and to the request the
  consent page rendered, its PKCE challenge included: a second
  authorization for the same client, redirect and scopes, with another
  challenge, gets nothing from it. The connection carries its
  `confirmed_at` and the person's epoch; its access tokens stand on it.
- **A change's touch** is bound to the session, the approval and the digest
  the page showed. `via`'s checks stand as they are (the approval waiting,
  of that connection and digest, the connection standing for the caller),
  and the touch is spent in the same write that marks the approval
  approved. It counts as fresh for the change it approves, which may be one
  that needs a fresh touch.
- **Approving a read** (`mcp.decide` on a tool that only shows) takes none:
  reads are never guarded.

`mcp.token` and `via` hold the connection as a credential is held: a
connection from before its person's epoch moved on, or one the factor rule
would refuse now, redeems no code, rotates no refresh token and carries no
change.

**What counts toward the 20, and what the lists show.** `mcp.connect`
caps a person at `MAX_CONNECTIONS` (20) connections not revoked and not
expired (`packages/vault/src/ops/mcp.ts`). An epoch moving on revokes no
row, so every read of a person's connections, the vault's and the app's,
joins the person's row and keeps, in SQL, only what `stands`: the
connection's generation and epoch the person's (`coalesce(c.epoch, 0) =
coalesce(p.epoch, 0)`), and a `confirmed_at` when the person has a passkey
and the policy is on. Those reads are the quota's and its checked write's
(`ops/mcp.ts`); Connected apps and the consent page's preview of what a
new connection supersedes (`redeemed`, `packages/server/src/db/queries/mcp.ts`);
the member report (`packages/server/src/db/queries/members.ts`); and
Account → Sessions (`liveSessions`,
`packages/server/src/db/queries/signin.ts`). So Bob at 20 connections whose
passkeys are reset connects again at once, and however many resets came
before, each read returns at most the 20 that stand: rows an earlier epoch
left are never read again, and expire. What a removal says it will end
counts the same way.

### Linking an account

Ada, who signs in with GitHub, links her Google account. The link's last
step is the provider's callback (`GET /auth/callback/google`), which spends
Google's code, checks that the browser still shows the session that left,
clears the pending cookie, and asks `account.link`. No dialog can open
there, and a step-up there would replace the very session the callback
checks. So the touch comes first, before leaving, and travels with the
round trip:

1. Account → Link Google asks `POST /api/auth/challenge { act: 'link',
   provider: 'google' }` and calls `navigator.credentials.get`.
2. The page sends the answer with `POST /api/auth/link { provider:
   'google', touch }`, an API request on the same origin carrying
   `coffre-caller`, as every change the page asks. The app seals the touch
   and that caller into the pending cookie beside the session's hash, as it
   seals the round trip's state today, and answers `{ url }`, Google's
   authorization URL, to which the page navigates itself: the consent
   page's pattern (`packages/ui/src/pages/oauth-authorize.tsx`). A form
   whose response redirects to Google would be stopped: the sign-in pages'
   CSP says `form-action 'self'` (`packages/server/src/app.ts`), and
   Chromium holds a form's redirects to it.
3. Back at the callback, the app asks `account.link` with the account, the
   touch, and the sealed caller as `Presented.expect`. The vault holds the
   session to that caller (`caller_changed` otherwise), verifies the touch,
   bound to that session and that provider, and links in one write that
   spends the challenge.

The caller is pinned when the link starts. The callback's check that the
browser still shows the session that left covers a switch during the round
trip; `expect` covers a tab already stale before it: Ada's Account page,
left open while another tab signed in as Cy, links nothing for Cy with
Cy's touch.

**It fits, mostly.** A touch whose sealed cookie would pass 4,096 bytes is
refused `touch_too_long` before leaving. A platform passkey's touch is
about 600 bytes, but one at the verifier's limits (a 1,023-byte credential
ID, a 512-byte RSA signature) seals to about 3,800 bytes at a short origin
and over 4,500 at a long one: a passkey that signs in can be too large to
link with, and the page then says to touch another.

The touch is good for five minutes from step 1. A round trip that takes
longer, or a touch that fails, ends at the callback with the page "Linking
took too long: start again", having linked nothing; the provider's code is
spent, as on any failed callback. Under `optional`, a person with no
passkey is told `add_passkey` before leaving, from what `GET /me` says, and
the vault refuses the same at the callback. Under `off` the same `POST
/api/auth/link` starts it, with no touch, and still seals the caller when
`GET /me` named a `generation`; `GET /auth/signin/:provider?link=1` goes.

### Adding, renaming and removing passkeys

Account → Passkeys (`/account/passkeys`) lists one's own: name, added, last
touched.

- **Add another**: a touch of one of one's passkeys, bound to the act, then
  `create()` and `POST /api/passkeys`, `passkey.add` carrying both. At most
  10 (`MAX_PASSKEYS`). It ends nothing: the person had a passkey already.
  Browser sessions only, never under `off`, and never a first one. Its own
  touch, not the window: another passkey outlives any window, and a cookie
  stolen in one would otherwise keep a factor of its own.
- **Rename**: `PATCH /api/passkeys/:id { name }`, 1 to 64 characters, no
  touch: a name grants nothing.
- **Remove**: a touch of a passkey other than the one removed, while
  another remains, bound to the act; then `DELETE /api/passkeys/:id`,
  `passkey.remove`. Under `required` the last one is refused
  `last_passkey`. It moves the person's epoch on, which ends every
  credential of theirs, the session that asked included, and their approved
  terminal codes not yet collected; and, as a step-up, it issues the browser
  a new session at the new epoch, with the old one's account and expiry. Its
  `confirmed_at` is the touch's; removing the last one, under `optional`,
  is touched with that one, and the new session's `confirmed_at` is null:
  no passkey stands behind it any more. The dialog says what ends:
  "Removing YubiKey 5C signs you out of 3 other sessions and ends 1
  personal token. You keep iCloud Keychain."
- **Names**: the passkey provider's, from the AAGUID the page reads in the
  answer and a list the UI ships, else "Passkey <n>", `n` one more than the
  person's rows. Security keys publish theirs only in FIDO's metadata
  service, which coffre does not read, so a YubiKey is "Passkey 3" until
  renamed.

Why the session that asks ends too: handles and personal tokens made on it
would stay otherwise, and it may have been confirmed by the very passkey
removed. Why a touch of another: it proves, at the removal, a passkey that
stays. Who holds two passkeys holds the race too: a thief with Ada's
YubiKey and her GitHub can remove her iCloud Keychain as she can remove the
YubiKey, and whoever goes first signs the other out. The reset below ends
that.

### Recovery

**One of two lost.** Ada signs in with iCloud Keychain and removes the
YubiKey, touching iCloud Keychain: every other session of hers ends, and her
browser holds a new one.

**All lost.** Bob asks an Owner, who opens Users → Bob → Reset passkeys…,
`DELETE /api/members/user:bob@acme.example/passkeys`, `passkey.remove` with
no passkey named:

- only an Owner of the whole instance, on a fresh session, resets, and only
  someone else, who holds a passkey (`no_passkeys` otherwise). A project's
  Owner resets nobody: passkeys belong to the instance;
- it removes every live passkey of Bob's, sets his count to none and moves
  his epoch on, which ends everything he is signed in with, in one change:
  `passkey.reset`. Ada's own sessions are untouched.

Bob's next sign-in asks for a new passkey under `required`; under
`optional`, GitHub alone signs him in, and his Passkeys tab says "Ada reset
your passkeys on 31 Oct", read from the rows (`removed_by`).

**The last Owner, every passkey lost** (D170, 3). Keep two Owners of the
whole instance. With no other, the deployer sets the vault's `PASSKEYS` to
`off` and deploys; Ada signs in with GitHub alone, removes the lost
passkeys (no touch under `off`; each removal ends her other credentials and
gives her browser a new session, whose `confirmed_at` is null), and the
deployer sets it back. There is no command and no exemption. While `off`
lasts, a provider account is enough for everyone, so it should last
minutes. What it leaves behind closes itself when the policy comes back:
every session made meanwhile names no touch, and is refused for anyone who
has a passkey ([the check at every request](#the-check-at-every-request)).
What such a session did stays, so `docs/deployment-auth.md`'s recovery ends
with reading the log for the window.

## What needs a fresh touch

A fresh touch is a credential of kind `browser` or `cli` whose
`confirmed_at` is within five minutes (`FRESH_MS`), or a change that
carries its own touch. **It guards what widens someone's reach, mints a
credential that outlives the session, or cannot be undone.** Removing
access, revoking, freezing and protecting never need one: in an incident
they must be quick.

The vault holds it, on each operation, after the operation has decided the
caller may do it and before anything is written. A table typed over every
operation (`FRESH`, `packages/vault/src/ops/fresh.ts`) says which, so an
operation added without saying fails the typecheck. It covers every route,
the CLI and MCP at once: there is no route list to keep beside it. Some
answers are a function of what the operation decided, not of its name: a
batch of grants, a write of secrets. Five answers:

- **always**: a fresh touch; no passkey yet under `optional`, `add_passkey`.
- **touch**: a touch of its own on the change, if the caller has a passkey.
- **touch, else add**: a touch of its own on the change; no passkey yet
  under `optional`, `add_passkey`.
- **holder**: a fresh touch if the caller has a passkey; nothing otherwise.
- **never**.

Under `off` nothing is asked.

**Who is asked: people.** The rule is about a person's own credentials,
since only a person can touch. A service's token, a CI run's credential and
a workload's session are never asked: what they may do is their grants, made
by a person with a fresh touch, and the supported way to automate access
(a service holding `grant.manage`, say for the Terraform provider's
`coffre_grant`) keeps working under `required`. A person's personal token,
a handle and an MCP connection are a person's but never fresh, so they are
refused `fresh_check_required` on an **always** operation while the policy
is on: they do what a session may do, without the touch, and a personal
token that could promote anyone would be the way around this table.

| Operation | Answer | Why |
|---|---|---|
| `member.put` (`PUT /members/:member`) | always | admits someone, gives or changes a role in the instance, makes or unmakes an Owner |
| `member.remove` of an Owner | always | removing an Owner is the other way to demote one; anyone else: never |
| `access.grant` with a role in it | always | a role on a project or an environment; a batch that also removes is asked as a whole |
| `access.grant` that admits or brings back a service account (`admit`, from `PUT /members/:member { access }`) | always, whatever its roles | a membership made or restored, even with every role `null` |
| `access.grant` that only removes, from a member already active (every change `role: null`, logged `access.revoke`) | never | removing access must be quick |
| `policy.change` | always | what every holder of a role may do |
| `settings.change` | always | where people may set up service accounts |
| `token.create`, a service's | always | a service's token |
| `token.bind` | always | what a CI run or a workload signs in with |
| `account.link` | touch, else add | another account that signs in as you; the touch is taken before leaving for the provider ([Linking an account](#linking-an-account)) |
| `passkey.add`, `passkey.remove` of one's own | touch | another factor, or every other session ended |
| `passkey.remove`, a reset | always | someone else's factor |
| `device.decide` approving | touch | a 30-day CLI session |
| `mcp.connect` | touch | an MCP client's refresh token |
| a change an MCP client asked for, approved | touch | the change, on the person's session |
| `environment.unprotect`, `workload.unfreeze`, `upstream.thaw`, `project.delete`, `environment.delete`, a `secret.write` that loosens a sensitive key | always, if Erwin agrees ([question 4](#open-questions-for-erwin)) | each widens reads or cannot be undone |
| `token.create`, a personal token from a browser session | holder, if Erwin agrees | it outlives the browser's session; from a CLI session, never, since a CLI session outlives it |
| everything else, `token.unbind`, `credential.end`, freezes, `mcp.decide`, every use | never | |

Erwin's scope so far: roles and Owners, members, service credentials. The
rows marked "if Erwin agrees" are 0.15's rule carried over, and wait for
his answer. `account.link` is new to the scope, and is why a stolen cookie
cannot enroll a first passkey through an account of its own:

> Bob has no passkey under `optional`. A thief with his cookie links their
> own GitHub to Bob (0.16's `account.link` takes any verified account),
> signs in as Bob through it, and adds a passkey of theirs. With
> `account.link` **touch, else add**, Bob's session is told `add_passkey`,
> so a person without a passkey links nothing while the policy is on, and
> one with a passkey links only with a touch of its own.

Notes:

- **A dry run answers as the change would**, `fresh_check_required`
  included: `weigh` is the same decision ([A change
  weighed](0.16.md#operations)), so `coffre trust` asks the touch before
  its preview. One rule, no exception for `?dryRun=1`.
- **An entry is made at an instant**: a change decided at 4 minutes 59 and
  written up to 7 seconds later lands, as a credential that expires in
  between does not stop a change in 0.16 ([A change](0.16.md#operations)).
- **The prompts are not logged.** `fresh_check_required`, `add_passkey`,
  `touch_required` and `passkey_needed` ask for a touch; a script on a
  stolen cookie meets one at every try, so D236's logging leaves these four
  out. `touch_failed`, an answer that does not verify, and
  `caller_changed`, are logged as any refused change.

## The check at every request

`callerOf` (`packages/vault/src/caller.ts`) decides, for every use, change
and `caller`, whether the credential stands. For a person's credential it
adds two rules, from values it reads already, the credential's
`confirmed_at` and `epoch` and the person's count and epoch:

- **The epoch.** The credential's must be the person's, under every policy:
  a removal under `off` signs the person out too.
- **The factor**:

| Policy | Confirmed by a touch | Not confirmed |
|---|---|---|
| `off` | stands | stands |
| `optional` | stands | stands while the person has no passkey |
| `required` | stands | refused |

1. It reads nothing more: no statement, no row, on any path, `/use` and
   every proxied use included. A handle stands on the session or personal
   token it was made on, so the two rules on its maker decide it; a
   personal token carries its maker's `confirmed_at` and epoch.
2. The epoch ends what a passkey change ends: everything from before a
   first passkey, a removal or a reset. Ada adds her first passkey at
   09:00; her CLI session from Monday, at epoch 0, is refused from 09:00
   on, and stays refused if her passkeys are reset later.
3. The factor rule ends what no change marks: sessions from before
   `required` was set, and from an `off` window.
4. A refused credential is `unauthenticated`, the one answer for every
   credential that does not stand: the browser goes to sign in, which asks
   the touch, and the CLI says to `coffre login`. There is no separate
   `passkey_required`.

The same function, `stands` in `@coffre/core/passkeys`, holds what issues
from a person's credential without going through `callerOf`: an approved
terminal at `device.redeem` (by the approval's `confirmed_at` and epoch),
and an MCP connection at `mcp.token` and in `via` (`liveConnection`). So no
path issues a credential that the next request would refuse.

**What stops when**, for a proxy or an integration that runs on a person's
handle: it stops when its maker stops, at the maker's person's next epoch
or under `required` if its maker names no touch. A use answered from the
vault's memory of its rows may lag that by the memory's length
(`memorySeconds`, 2 seconds unless set, 600 at most), and, while the
database cannot be reached, by `outageSeconds` (0 unless set, an hour at
most), as for every revocation in 0.16 ([0.16.md](0.16.md#operations), "A
use"). Integrations meant to outlive a person's sessions run on a service's
token, which no passkey change touches. That is the compatibility promise:
`/use` itself changes nothing, and what a person's credential carries ends
with that person's sign-out, as it does when they sign out today.

Services' credentials and workloads' sessions are not a person's, and
neither rule applies to them.

## Ending credentials when a passkey goes

D170, 7: adding a first passkey ends every session no passkey confirmed;
removing one signs the person out everywhere. Both are the epoch moving on,
in the change that adds or removes ([the check at every
request](#the-check-at-every-request)):

- every credential of the person's: browser and CLI sessions, personal
  tokens, MCP connections and the codes of connections not yet redeemed,
  and what stands on them (handles, MCP access tokens), the session that
  asked a removal included, which a new one replaces;
- their approved terminal codes not yet collected, which `device.redeem`
  then refuses.

**No race lets one through.** Every operation that issues a person's
credential reads the person's row: `signin` and `device.redeem` the person
they issue for, `token.create`, `mcp.connect` and `passkey.confirm` the
caller's, `mcp.token` the connection's. Its write, under the change lock,
compares that row with what it read ([A change](0.16.md#operations)). So a
session issued while a removal is decided either commits first, at the old
epoch, and is ended by it, or reads the row again after it, and is issued
at the new epoch only if its own decision still stands: an approval or a
connection at the old epoch then refuses. The epoch only grows, so the row
never compares equal to a content from before.

**Its cost is one row.** A removal writes the person's row and the passkey
rows it removes (10 at most), however many sessions the person holds.

Why everything and not only what that passkey confirmed: any session may
have been confirmed by any of the person's passkeys, and "everywhere" is a
rule a person can predict.

## The vault's part, in short

- **It checks:** every touch (the signature, the origin, the relying party,
  user verification, the challenge's time, act and single use), against
  passkey rows under its MAC; at a registration, the form of what the
  browser answered ([what it checks](#what-the-vault-checks)); the epoch
  and the factor rule on every person's credential, and on what issues
  from one; the fresh rule on every operation of `FRESH`; the caller the
  page expected, when it names one.
- **It seals:** nothing new. The passkey rows, the count, the epochs and the
  `confirmed_at` columns are rows and columns under the MACs it already
  writes. The challenge carries no seal ([why](#the-challenge)). The app
  seals the cookie of a sign-in's second step with its own key, as it seals
  the provider's round trip today.
- **The contract keeps its five calls.** It gains, in
  `packages/core/src/changes/passkeys.ts` and the existing files:

```ts
/** A touch, as the page sends it: the challenge the app drew, and the browser's answer, base64url. */
export type Touch = { origin: string; challenge: string; credential: string; clientData: string; authenticatorData: string; signature: string };
/** A passkey made by `create()`: its key as SPKI and its algorithm, and the name the page chose. */
export type NewPasskey = { origin: string; challenge: string; credential: string; clientData: string; authenticatorData: string; publicKey: string; algorithm: -8 | -7 | -257; name: string };

type Signin = { op: 'signin'; account; session; replaces; passkey: { touch: Touch } | { add: NewPasskey } | null; addPasskey?: true };
// Its refusals `touch_required` and `passkey_needed` carry `standing`, what the second step is bound to; `signin_changed` when it moved.
// So `Refusal` gains `standing?: Standing`, which `signin` alone sets, and the engine keeps it through the two places that
// rebuild a refusal today (`refuse` in `decided`, and `refused`, `packages/vault/src/change.ts`), which return a bare `{ refused }`.
type Standing = { principal: string; generation: number | null; epoch: number };
type PasskeyConfirm = { op: 'passkey.confirm'; touch: Touch; session: NewCredential };
type PasskeyAdd = { op: 'passkey.add'; touch: Touch; passkey: NewPasskey };
type PasskeyRename = { op: 'passkey.rename'; passkey: string; name: string };
// Of one's own: a touch (none under `off`) and the session that replaces the caller's. Null passkey: an Owner's reset, neither.
type PasskeyRemove = { op: 'passkey.remove'; member: string; passkey: string | null; touch: Touch | null; session: NewCredential | null };
// And: `touch?: Touch` on `device.decide`, `mcp.connect`, `account.link` and `ForConnection.via`;
// `replaces?: string` on `device.redeem`, a standing CLI session of the approver, ended in the same write;
// `expect?: { principal: string; generation: number }` on `Presented`, whom the page was rendered for.

// Both absent from the previous release's vault. No `passkeys` is not `off`; no `generation`, no `coffre-caller` sent.
type Called = { /* … */ generation?: number; passkeys?: { policy: 'off' | 'optional' | 'required'; enrolled: boolean; confirmedAt: string | null } };
```

- **The rules live outside `@coffre/core/access`**, in
  `@coffre/core/passkeys` (the challenge, the act, `FRESH_MS`, `stands`) and
  `packages/vault/src/ops/fresh.ts`. `allows` is unchanged, so
  `formal/lean`, which holds its model to `@coffre/core/access`, is too.

## What a request costs

Two budgets, each in the suite that already holds it.
`packages/server/test/request-cost.test.ts` holds each request's vault
calls, by name, and the app's own statements, and fails on a route it does
not price. The vault's tests (`packages/vault/test/`) hold each operation's
round trips: a change two (read, then write under the lock), a refused one
one, and a refusal that is logged one more, at most once a minute (D236);
`caller` one.

**Per request** (`request-cost.test.ts`):

| Request | Vault calls | App statements |
|---|---|---|
| `GET /auth/callback/:provider`, any policy | 1 `change` (`signin`), refused `touch_required` or `passkey_needed` when a touch is owed | 0, as today |
| `GET /auth/passkey`, `POST /api/auth/challenge` | 0 | 0 |
| `POST /api/auth/passkey` | 1 `change` (`signin`) | 0 |
| `POST /api/auth/confirm` | 1 `change` (`passkey.confirm`) | 0 |
| `POST /device-logins/:code` with a touch | 1 `change`, as today | 0, as today |
| `POST /api/auth/link`, with a touch or, under `off`, without | 0, as today's `GET` start | 0 |
| `GET /auth/callback/:provider`, linking | 1 `change` (`account.link`), as today | 0, as today |
| `POST /api/oauth/authorizations`, `POST /api/approvals/:id` with a touch | as today | as today |
| `GET /api/passkeys` | 1 `caller` | 1: the person's passkeys, and what a removal would end, counted |
| `POST /api/passkeys`, `PATCH` and `DELETE /api/passkeys/:id`, `DELETE /api/members/:member/passkeys` | 1 `change` | 0 |
| `GET /me` | 1 `caller`, as today, which now answers `passkeys` | 1, as today |
| every other request, `/use`, a CI exchange, a workload's sign-in | as today | as today, and no row more |

**Per flow**, adding up the requests above:

| Flow | Requests | Vault calls | App statements |
|---|---|---|---|
| Sign-in with a touch, or adding a first passkey | callback, `GET /auth/passkey`, `POST /api/auth/passkey` | 2 `change` (the first refused) | 0 |
| A browser step-up | the act refused, `POST /api/auth/challenge`, `POST /api/auth/confirm`, the act again | the act's twice, and `passkey.confirm` | the act's twice |
| A terminal approved with a touch | the `/auth/device` render (its loader asks `GET /me`, `/projects` and `GET /api/device-logins/:code`, which share one `caller`), `POST /api/auth/challenge`, `POST /device-logins/:code` | 1 `caller`, 1 `change` | the render's, as today (four for a person with projects), and none more |
| Linking an account, with a touch | `POST /api/auth/challenge`, `POST /api/auth/link`, the provider, the callback | 1 `change` | 0 |
| The CLI's step-up | the act refused; `POST /api/auth/device`; in the browser the `/auth/device` render, a challenge and Approve; the CLI's polls; its `GET /me`; the act again | the act's twice; 1 `change` for the start, 1 `caller` for the render, 1 `change` for Approve; 1 `change` a poll; 1 `caller` | the act's twice; 1 (the device cap); the render's, as above; 1 (`/me`) |

Inside the vault, a `caller` is one read, and, at most once per five
minutes per credential, a statement of its own that moves the credential's
`last_used_at` (`touch`, `packages/vault/src/caller.ts`), as today; the
vault's tests price it there, apart from the request's.

Rows: a touch's change reads one passkey row more, by its unique key; a
passkey change reads the person's live passkeys (10 at most); a removal
writes the person's row and those passkeys, and nothing else. A fresh
touch is paid at most once per five minutes per person. Every other
request runs the same statements and the same rows as before.

## API and pages

| Route | Who | Vault call | Does |
|---|---|---|---|
| `GET /auth/passkey` | the sign-in's second step | none | the page: "Confirm it's you" or "Add a passkey to finish signing in", from `__Host-coffre_passkey` |
| `POST /api/auth/passkey` | the same, same origin, with the cookie | `signin` | the touch or the new passkey; clears the cookie; sets the session's |
| `POST /api/auth/challenge` | a browser session, same origin | none | a challenge for one act, bound to the session |
| `POST /api/auth/confirm` | a browser session, same origin | `passkey.confirm` | the step-up; sets the new session's cookie |
| `POST /api/auth/link` | a browser session, same origin, with `coffre-caller` and, unless `off`, a touch | none | seals the touch and the caller into the round trip's cookie and answers the provider's URL, which the page navigates to; replaces `GET /auth/signin/:provider?link=1` |
| `GET /auth/signin/:provider?enroll=1` | a person's browser session, under `optional` with no passkey | none | the provider's start, with `enroll` sealed beside `next` |
| `GET /api/passkeys` | a person's session | `caller` | their passkeys, the reset notice, and what a removal would end |
| `POST /api/passkeys` | a browser session, with a touch | `passkey.add` | |
| `PATCH /api/passkeys/:id` | a person's session | `passkey.rename` | |
| `DELETE /api/passkeys/:id` | a browser session, with a touch | `passkey.remove` | sets the new session's cookie |
| `DELETE /api/members/:member/passkeys` | an Owner of the instance, fresh | `passkey.remove` | the reset |

Every route above that takes a browser session takes it on the same origin
(`isSameOrigin`), as every change on one does today, and bodies of 16 KiB at
most. `GET /me` answers `passkeys: { policy, enrolled, confirmedAt }`, or
`null` from a vault that has none, and `generation`, from `caller`, at no
cost; every passkey route answers `404 passkeys_unsupported` while the
vault answers no `passkeys`. `GET /members/:member` answers the member's count,
read from their row. The refusals: `fresh_check_required`, `add_passkey`,
`touch_required` and `touch_failed` are 403; `caller_changed`,
`last_passkey`, `no_passkeys`, `too_many_passkeys`, `signin_changed` and
`replayed` are 409;
`passkey_needed` and `touch_required` at sign-in are the second step's
page.

Pages (`packages/ui`), as the 0.15 mock drew them
(`git show origin/0.15-archive:docs/design/passkeys-mock/index.html`):

- **`/auth/passkey`**, in the sign-in pages' frame: one button, the passkey
  prompt, and on failure what to do.
- **"Confirm it's you"**, a dialog of the app's shell that the API client
  opens on `fresh_check_required` from any call: "Touch one of your
  passkeys to make this change. One touch covers changes like it for the
  next 5 minutes." On `add_passkey`: "Add a passkey to change roles", with
  the sign-in that adds one. On `caller_changed`, it reloads.
- **The approvals' Approve**: the device login, the OAuth consent and the
  MCP approval pages ask the touch on Approve when `GET /me` says the
  person has a passkey, so the act goes once.
- **Account → Passkeys**, a tab beside Sessions: the list, Add, Rename,
  Remove and its dialog. Under `off` it lists and removes only, which is
  what recovery needs; behind Access it is absent.
- **Account → Sessions** says when a touch confirmed each session.
- **Users → a person**: their count of passkeys, and for an Owner of the
  instance, Reset passkeys… with what it ends.
- **Projects**, under `optional` with no passkey: the prompt, which says
  that adding one signs out everywhere else.

## Audit

| Action | When | Kept | Detail |
|---|---|---|---|
| `sign_in` | as today; a touch's names the passkey, and one that adds a passkey names it as added | a sign-in that adds a passkey, binds an account or makes an Owner; otherwise it ages out (D231) | passkey id |
| `passkey.confirm` | a step-up | ages out, as a sign-in | passkey id, the session ended and the one issued |
| `passkey.add` | another passkey | kept | passkey id, name, the passkey touched |
| `passkey.rename` | | kept | passkey id, name |
| `passkey.remove` | its person removes one | kept | passkey id, the passkey touched, the new epoch, the session issued |
| `passkey.reset` | an Owner resets someone's | kept | target, passkey ids, the new epoch |

`device.approve`, `mcp.connect` and an approved MCP change name the passkey
their touch used. An act let through on a fresh session needs nothing
more: its entry names its credential, whose `passkey.confirm` entry names
the touch. Each new action gets its sentence in the UI's `TEMPLATES`, which
`LOG_ACTIONS` holds it to, in the pull request that adds the action. A
touch that fails at sign-in writes no entry (nobody who stands asked); the
reason goes to the server's log.

## Tests

- **The verifier** (`packages/vault/test/passkeys.test.ts`): the W3C's
  examples and answers made by a software authenticator of the tests' own
  (Node's crypto: Ed25519, P-256, RSA, and the authenticator data's fixed
  layout: it needs no CBOR either), one negative case for each check of
  [What the vault checks](#what-the-vault-checks), each size one byte over,
  and properties (`@hegeldev/hegel`, as the repo's other property tests):
  any flipped bit of what is signed, another origin, another relying party,
  a challenge drawn too early or for another act, all fail.
- **The operations** (`packages/vault/test/`): each decision of `signin`'s
  two steps and the four new operations; both rules over every policy,
  count, epoch and `confirmed_at`; every row of `FRESH`, refused and then
  let through by a touch, and a service holding `grant.manage` let through
  under `required`; the count held to the rows (`tampered`); `stands` at
  `device.redeem`, `mcp.token` and `via`, with the policy changed between
  an approval and its collection; `caller_changed` at `passkey.confirm`, on
  a retried act, and at `device.redeem` approved by another person; a
  removal racing an issue (a session committed between its read and its
  write is ended; one decided before and written after starts over); a
  sign-in's second step after a reset, a removal, a readmission or a row
  made for a configured Owner, each `signin_changed`; `expect` held on a
  first try as on a retry, generation included; two redeems replacing one
  CLI session, one issued; `access.grant` admitting a service account with
  every role `null`, asked a touch; a person at 20 MCP connections, reset,
  connecting again, and one reset three times at 20 each, whose quota read
  returns 20 rows; `standing` of `touch_required` and `passkey_needed` read
  through the public `vault.change`, as the app gets it; an Owner added to
  the configuration after adoption, so with no row (`generation: null`),
  adding a first passkey with one principal write, and the same second
  step, held while a row is made for them, `signin_changed`; the challenge
  spent once; each operation's round trips.
- **The second step and linking in the server** (`packages/server/test/`):
  the second step `signin_changed` when the browser's session is not the
  one the callback saw (another tab signed in; none then and one now); the
  link start sealing the caller, and `account.link` refused
  `caller_changed` for a tab rendered for someone else; a link touch whose
  serialized cookie is 4,096 bytes set, one byte more `touch_too_long`.
- **Mixed versions**: the new app against a vault double that answers the
  previous contract (`Called` without `passkeys` or `generation`): no
  `coffre-caller` sent, the passkey routes `404 passkeys_unsupported`,
  `POST /api/auth/confirm` included, whose `change` that vault throws on,
  sign-in as today; and the new vault fed the previous app's requests, with
  none of the new fields, under `off`, writing none of the new columns.
  `pnpm test:compat` already runs a whole previous deployment on this
  schema once a 0.16 release is on npm.
- **The CLI's store** (`packages/cli/test/`): two step-ups on one saved
  session, and a `coffre login` racing one, leave one session saved and end
  the other; a `keepSession` whose `/me` is in flight while a step-up
  replaces the session leaves the new one saved; a `coffre use` during a
  step-up does not move its retry; a lock held by a live process is waited
  for, one whose process is gone is taken over.
- **Costs**: every new route in `request-cost.test.ts`, with its rows fixed;
  `app-workers.test.ts` runs a sign-in with a touch in workerd, so
  WebCrypto's verify is the platform's.
- **Schema**: `pnpm test:schema` (the grants, the backup's read) and
  `pnpm test:upgrade` (migrated from 0.14, from nothing and from
  `schema.ts`, the same).
- **Conformance** (`packages/conformance/src/checks/passkeys.ts`), against
  each deployment: the dev IdP plays GitHub and OIDC, and conformance's own
  headless Chrome (`packages/conformance/src/chrome.ts`) gets a virtual
  authenticator over the DevTools protocol (`WebAuthn.enable`,
  `WebAuthn.addVirtualAuthenticator` with resident keys and user
  verification), so the real pages sign in, enroll, confirm and remove. The
  harness's public origin moves from `http://127.0.0.1:<port>` to
  `http://localhost:<port>` (`packages/conformance/src/harness.ts`; the
  processes still listen on 127.0.0.1), since an IP address is no relying
  party. The checks that need a forged answer use the software
  authenticator over the API. What it holds, each a check:
  1. An answer for another origin, or another relying party, is refused.
  2. One answer sent twice signs in once.
  3. Another member's passkey answers no sign-in or touch of this member's.
  4. A touch for one act does nothing for another: a sign-in's no step-up,
     an approval's no other code or digest, a consent's no other PKCE
     challenge, and none from another session.
  5. An answer without UV is refused.
  6. A sign-in that stops before the passkey leaves no session, identity,
     passkey or member.
  7. Under `required`, a session that names no touch is `401`; signing out
     works.
  8. Every **always** operation refuses a session confirmed over five
     minutes ago, `403 fresh_check_required`, and changes nothing; so does
     a personal token.
  9. After a step-up, the session it came in on is `401`; two step-ups on
     one session make one session; a step-up from a tab whose cookie
     became another person's is `caller_changed`.
  10. A fresh session approves no terminal, connects no MCP client, approves
      no MCP change, adds no passkey and removes none without that act's
      own touch.
  11. A terminal approved, then its approver's passkey removed, collects
      nothing; a terminal approved by another person collects nothing for
      a CLI's step-up.
  12. A removed passkey signs nobody in, and every credential of its person
      is `401` after the removal, the session that asked and its handles
      included; the new session stands.
  13. A CLI session from before a first passkey stays `401` after that
      passkey is reset.
  14. Under `optional`, a person with no passkey cannot link an account
      (`add_passkey`); one with a passkey links with a touch taken before
      leaving, through `POST /api/auth/link` and the page's own navigation
      to the provider under the deployment's CSP, and a touch older than
      five minutes at the callback links nothing.
  15. Under `required`, on an empty database, the configured Owner signs
      in, adds a passkey and lands; then signs in again with it.
  16. Under `optional`, an Owner of the instance with no passkey adds one at
      sign-in; a Developer does not.
  17. `/use` answers as before through handles of a confirmed session;
      services, CI, a service granting under `grant.manage`, and workload
      sign-in work under `required`.
  18. A session made under `off` is `401` once the policy is back, for
      anyone with a passkey.
  19. A sign-in's second step, held past a reset of its person's passkeys,
      adds no passkey and issues no session (`signin_changed`).
  20. A Save from a tab rendered for one person, sent after another tab
      signed in as someone else and touched, is `409 caller_changed`.
  21. Under `optional`, from a standing session, the Projects prompt's Add
      and the step-up dialog's `add_passkey` both reach the provider and
      come back with a passkey and a confirmed session.
- **The dev loop**: `pnpm dev` serves browsers at `http://localhost:<port>`
  (a relying party; `127.0.0.1` is not), and `COFFRE_DEV_PASSKEYS` sets the
  dev deployment's policy, `optional` unless said. The seed signs its Owner
  in with the software authenticator. In a real browser, a passkey on one's
  own device works on `localhost`, or Chrome's DevTools → WebAuthn panel
  makes a virtual one.

## `formal/`

One model more, `formal/quint/passkeys.qnt`, beside `change.qnt`. Passkeys
add no lock and no protocol of their own, but they add conditions that an
issue must see again under the lock, and `change.qnt` holds only the ones
it models (the set of Owners). The engine re-reads what an operation names;
the model checks that the operations name the right rows.

- **What it models**: one person with a count, a generation and an epoch,
  sessions and approvals with their epoch and `confirmed_at`, a policy, and
  five kinds of step: a sign-in's first step, which records its `standing`,
  and its second, which completes it (a touch or a first passkey); an issue
  from a step-up or a removal's replacement; an approval and its collection,
  with a replaced CLI session; a removal, a reset or a readmission; a policy
  change. Each change reads, decides and writes as `change.qnt`'s do,
  comparing what it read.
- **What must hold**: no issue commits from a snapshot of the person's row
  that is not the row at its commit (`fromCurrent`), which is stronger than
  "what it issued does not stand": a success the next request refuses is a
  failure too; no credential at an old epoch stands after the epoch moves
  on; no approval decided at an old epoch is collected; no sign-in's second
  step completes across a reset, a removal or a readmission after its
  first; no CLI session is replaced twice; under `required`, nothing that
  names no touch stands.
- **What must fail**, each with one protection off, as the repo's models
  require: an issue that does not compare the person's row
  (`noPersonRead`, on `fromCurrent`); a collection that ignores the
  approval's epoch (`noApprovalEpoch`); an epoch that a reset sets back
  instead of moving on (`epochReset`); a second step not bound to its
  first's standing (`unboundPending`); a redeem that does not require its
  replaced session to stand (`replaceEnded`).
- **How it runs**: by hand, as `formal/quint/README.md` says of 0.16's
  models until `pnpm formal` takes them over, with the README's pinned
  Quint and its TLC config: `quint verify passkeys.qnt --main
  passkeysSound --invariant safe --backend tlc --tlc-config tlc.json` must
  pass, and the same with `--main` set to each module above must fail. PR
  2 adds the model and its line in that README, with its state count.

The rest needs no model: a challenge spent once is the `once` an exchange
already spends, decided by a primary key, and the fresh rule is a decision
on a credential's own row and the time, inside one decision.

0.15 needed `Factor.tla` and `Probing.tla` for its per-person lock beside
the log's head, its handles issued under that lock and its named reveal's
pre-check. None of the three exists in 0.16. `formal/lean` does not change,
since `@coffre/core/access` does not ([above](#the-vaults-part-in-short)).

## What 0.15 decided, kept and dropped

Kept, since each still holds: a second factor only, never a sign-in alone;
no TOTP or SMS; the three policies, and Owners enrolling under `optional`
(D170, 2); one five-minute window, with terminals and MCP taking a touch of
their own (D170, 1 and 9); a touch that opens a window issues a new
session that keeps the old one's expiry; a removal that replaces the
session that asked, touched by a passkey that stays; a first passkey only
in a sign-in; signing out everywhere on a removal (D170, 7); the caller the
page expected (`coffre-caller`, `caller_changed`), now held on every change
a page asks and not only on a retry;
the reset, by an Owner of the instance, of someone else; recovery by `off`
and a deploy, with no command (D170, 3); nothing behind Access (D170, 6);
reads never guarded; services, CI, workloads and handles never asked;
attestation `none`; Ed25519, ES256 and RS256 with RSA of 2048 to 4096 bits;
the origin exact; user verification required (D170, 5, open); at most 10
passkeys; rows never deleted; names from AAGUIDs; never `create()` twice for
one user handle.

Dropped or changed, and why:

| 0.15 | 0.16 | Why |
|---|---|---|
| The app decides; the vault carries the passkey (D170, 8: option A) | The vault decides | 0.16's app has no permission check, and only the vault can trust a passkey's row. It costs nothing: the vault reads the caller's rows for every decision anyway. This replaces D170, 8 ([question 1](#open-questions-for-erwin)) |
| `FRESH_ROUTES`, typed over the routes, with `handler` and `ceremony` answers and the sign-in routes outside the table | `FRESH`, typed over the vault's operations | One table covers every route, the CLI and MCP; an operation's own read decides the cases 0.15 left to a handler (an Owner removed, a key loosened, a batch that only removes) |
| A per-person advisory lock, taken before the log's head, by the vault's `issue_token` and every passkey change (`Factor.tla`) | The change engine, as for every change, and an epoch on the person's row | 0.16 changes compare what they read under one change lock; a removal and an issue are two changes that both write or read the person's row |
| Revoking each credential at a removal | One epoch on the person's row | A removal of one row, whatever the person holds |
| Sealed states per purpose under keys of their own, and a replay mark (`last_challenge_at`) and counter on the row | A challenge that carries its time and its act, spent once in `spent_id_tokens` | Nothing to seal or store; no write of the passkey row to detect a replay; synced passkeys keep their counter at 0 anyway |
| `passkey_id` on `credentials`, `device_logins` and `mcp_connections`, signed as `confirmed_<table>` | `confirmed_at` on `credentials` and `device_logins` | One column answers both questions the rules ask; MCP connections are credentials in 0.16, and every column is under the row's MAC already |
| The per-request check reading the person's passkey rows, and a statement more for someone readmitted (`passkeyStands`, `passkeyHistory`) | The count and the epoch on the person's row, and the credential's `confirmed_at` and epoch | No statement and no row on any request, and no "no passkey" read from rows not found |
| `401 passkey_required`, and a step-up from any page | `unauthenticated`, then sign-in | Only a policy change or an `off` window makes such a session; signing in again asks the touch |
| `user_handle`, `sign_count`, `last_challenge_at`, `transports`, `aaguid`, `synced` columns | Gone | Unsigned, replaced by the spent challenge, or display only |
| Its own verifier, with a CBOR decoder and COSE keys (`packages/core/src/identity/webauthn.ts`) | Its own verifier again, written anew, with no CBOR: the key as SPKI from the browser | With attestation `none`, nothing needs CBOR; what is left is about 150 lines, and no library checks all of it |
| Handles checked at issue under the lock, with `p_passkey` | Handles stand on their maker, whose epoch and `confirmed_at` decide | 0.16's handles already stand with their session |
| The named reveal's passkey pre-check (`NamedUseInput.accepts.passkeys`, `Probing.tla`) | `callerOf`'s rules | The vault decides every use, before it reads a key, by one rule |
| `?dryRun=1` skipping the check | A dry run answers as the act | `weigh` is the same decision |
| `holder` on linking an account | A touch of its own, taken before leaving for the provider; no passkey yet: add one first | 0.16's `account.link` binds any verified account, so for a person without a passkey a link is a way to enroll one; and the callback, which ends the round trip, can open no dialog |
| Adding another passkey on a fresh session | A touch of its own | Another factor outlives the window that a stolen cookie rides |
| Lost answers sent again, page deadlines (`passkeyAnswer`, `withinDeadline`) | One challenge, spent once; a lost answer starts over | Less code; the authenticator's own timeout is the deadline |
| A choice of relying party (`rpId: 'acme.example'`) | The public URL's host | Rare need, and an option a deployment cannot change later without orphaning passkeys anyway: it can come back as one field |
| `passkey.check` for every touch | `passkey.confirm` for a step-up; an act's touch is named in its own entry | One entry per change |

## Build: the pull requests

Each merges alone, with its tests, and changes nothing anyone sees: the
vault's `passkeys` option is not part of its public configuration until
the last one, so no deployment can turn the policy on before every piece
that it asks for is there. Until then the tests set it through the vault's
test harness. Each pull request that adds a log action adds its sentence to
`TEMPLATES` with it.

1. **Storage and the verifier.** `0023_passkeys`, `schema.ts`, the grants
   and the backup's read; `packages/vault/src/passkeys.ts` (the checks),
   `@coffre/core/passkeys` (the challenge, the act, `stands`); the software
   authenticator; the verifier's tests and its CPU in workerd. No operation
   reads any of it yet, and no column is written.
2. **Sign-in, the two rules and the step-up.** `stands` in `callerOf`,
   `device.redeem`, `mcp.token` and `via`; the epochs copied by every
   issuing operation; `Called.passkeys`; `Presented.expect`; `signin`'s two
   steps, `passkey.confirm`, `device.decide`'s touch and `device.redeem`'s
   `replaces`; `signin`'s `standing` and `signin_changed`; `expect` on
   every change a page asks, and `Called.generation`; the app's handling of
   a vault without `passkeys`, and the mixed-version tests; the server's
   `/auth/passkey`, `POST /api/auth/passkey`, `/api/auth/challenge` and
   `/api/auth/confirm`, with the passkey cookie named by scheme; the
   actions `sign_in`'s new details and `passkey.confirm` with their
   sentences; their budgets; `passkeys.qnt`.
3. **Fresh touches and managing passkeys.** `FRESH` and its check in every
   operation it names; `passkey.add`, `passkey.rename`, `passkey.remove`
   with the epoch and the replacement session; the MCP touches and the
   connection cap and lists counting only what stands; linking's touch
   and `POST /api/auth/link`; the `?enroll=1` start; the passkeys routes and the
   member's reset; the new log actions and their
   sentences; budgets; `pnpm --filter @coffre/client generate`.
4. **The pages.** `/auth/passkey`, "Confirm it's you", Account → Passkeys,
   the approvals' touch, Users' reset, the prompt; the dev stack and
   conformance's harness on `localhost`, and the seed; `pnpm
   check:contrast`.
5. **The CLI, conformance and the switch.** The CLI's step-up through
   `coffre login`'s device login, and its store's locked compare and save;
   `checks/passkeys.ts` with the virtual
   authenticator; the `passkeys` option made public, and `coffre init`
   writing `PASSKEYS`; `docs/deployment-auth.md` (the policy, the rollout,
   the rollback limit, recovery), `docs/architecture.md`, 0.16.md's table
   count and its "Still to design", and `CHANGELOG.md`.

PRs 2 and 3 are the security-heavy ones, and each wants its own review
rounds. 4 can start once 3 is in; 5 needs 4's pages for conformance.

## Open questions for Erwin

1. **The vault, not the app, enforces passkeys.** D170, 8 chose the app (0.15's
   option A), with a vault-enforced check "designed with the vault's next
   model". 0.16 is that model: its app decides nothing, and only the vault
   can trust a passkey's row. *Recommendation: the vault, as designed
   here.*
2. **User verification required** (D170, 5, which you asked about). A
   passkey proves two things: the device is there (presence: a tap), and
   its owner unlocked it (verification: a PIN, a fingerprint, a face).
   `required` asks for both at each touch. Example: Ada leaves her laptop
   unlocked with her YubiKey plugged in. With `required`, someone at her
   desk cannot touch to make themselves an Owner without her PIN; with
   `preferred`, a tap of the key is enough. The cost: a security key without
   a PIN asks to set one the first time; phones and laptops ask a
   fingerprint or a face they ask anyway. *Recommendation: required.*
3. **The policy when a deployment leaves it out.** `off`, with `coffre init`
   writing `optional` for new deployments; or `optional` for everyone.
   `optional` by default would, on upgrade, have every Owner add a passkey
   at their next sign-in and every manager at their next grant or service
   token, with nothing in their config saying so, and would meet the
   rollout caveat of [the migration](#the-migration). *Recommendation:
   `off` when left out; `init` writes `optional`; the release notes say how
   to turn it on.*
4. **What else a fresh touch guards.** Your scope: roles, Owners, members,
   service credentials; this design adds linking an account, which closes a
   way for a stolen cookie to enroll a first passkey. 0.15 also guarded
   unprotecting an environment, lifting a freeze, deleting a project or an
   environment, loosening a sensitive key, and a personal token made from
   a browser (only for whoever has a passkey). Each widens reads, outlives
   the session or cannot be undone, and costs a touch at most every five
   minutes. *Recommendation: guard them all.*
5. **The CLI's step-up.** On a change that needs a fresh touch, the CLI runs
   `coffre login`'s own device login, waits for the touched approval and
   retries, as sketched above; or it only says "run `coffre login` again,
   then retry". Neither adds a command or a flag. *Recommendation: the
   first; it is the same code as `coffre login`.*
6. **No WebAuthn library.** About 150 lines of coffre's own, with no CBOR
   (the browser gives the key as SPKI), over `@passwordless-id/webauthn`
   2.4.1 (no dependencies, the same approach, looser checks) or
   `@simplewebauthn/server` 14.1.0 (ten dependencies, a global patch).
   `@oslojs/webauthn` is out: npm marks it and its dependencies "no longer
   supported". *Recommendation: our own; `@passwordless-id/webauthn` at
   exactly 2.4.1 if you want a library.*
7. **A first passkey ends personal tokens.** Adding one signs its person
   out everywhere, personal tokens and the handles on them included (D170,
   7 says sessions). Example: Bob's personal token feeds a local proxy
   through handles; he adds his first passkey, and the proxy gets `401`
   until he makes a new token from his confirmed session. The other way,
   personal tokens survive the enrollment, keeps that proxy running and
   keeps a token an attacker made with Bob's stolen GitHub running too, for
   up to its week. Turning `required` on ends unconfirmed ones the same
   way. *Recommendation: end them, as designed; integrations meant to
   outlast a person's sign-out run on a service's token.*

## Decisions

To be numbered when Erwin answers the questions above. D170 stands, but
for its 8, which question 1 replaces, and its 5, which question 2 asks
again.
