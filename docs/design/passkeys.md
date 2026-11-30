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
| Approving a terminal, connecting an MCP client, approving its change | no check | a touch for that act, if you have a passkey | a touch for that act |
| Reading values | no check | no check | no check |
| `/use`, CI and workload sign-in, services | untouched | untouched | untouched |

Four rules carry it:

1. **The vault checks every touch.** It verifies the signature against a
   passkey row whose MAC it checked, and decides. The app relays the
   browser's answer and holds no rule. This is what 0.16 already says of
   passkeys ("A passkey, once ported, is checked by the vault itself: only
   it can trust the passkey's row").
2. **A touch that opens a window issues a new session.** At sign-in and at
   a step-up the vault ends the session the browser came in on and issues
   one dated by the touch (`confirmed_at`). A copy of the old cookie is
   left behind, ended, and never becomes fresh.
3. **A person's row counts their live passkeys.** `principals.passkeys`,
   under the row's MAC, is what every decision reads to know whether
   someone has a passkey. No decision infers "no passkey" from rows it did
   not find.
4. **Removing a passkey ends every other credential of its person, by
   writing them revoked**, in the same change. Nothing is inferred from
   timestamps, so nothing revoked comes back.

The pieces: one table, `passkeys`, and three nullable columns,
`principals.passkeys`, `credentials.confirmed_at` and
`device_logins.confirmed_at`, in one migration that only adds. Four
operations of the vault (`passkey.confirm`, `passkey.add`,
`passkey.rename`, `passkey.remove`), a touch on four existing ones
(`signin`, `device.decide`, `mcp.connect`, an MCP-approved change), and a
table that says, for every operation, whether it needs a fresh touch. The
contract keeps its five calls. The verifier is coffre's own, about 150
lines with no dependency and no CBOR: the browser hands over the public key
already as SPKI, and WebCrypto checks the signature.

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
  what Ada reads, but cannot promote anyone, add a member or make a service
  token. When Ada next touches her passkey, her browser gets a new session;
  the stolen one stays unconfirmed.
- **A database writer** (coffre's adversary, [What it
  promises](0.16.md#what-it-promises)). They cannot add a passkey, swap a
  public key, vouch a touch for an old session or lower someone's count of
  passkeys: each is a row under the vault's MAC. Deleting Ada's passkey rows
  does not let GitHub alone sign her in: her row still counts them, and the
  sign-in asks for a touch it can then never get, and the signer alerts on
  the missing rows within the minute.

What it does not stop:

- **The first passkey is trust on first use.** Whoever passes the provider
  first, when a passkey must be added, adds it. A first passkey is added
  only in a sign-in, right after the provider vouched, so a stolen cookie
  alone cannot add one.
- **A stolen provider account before its person has a passkey.** Under
  `optional`, an attacker with Bob's GitHub signs in and, on `?passkey=add`,
  adds a passkey of their own. Bob's existing sessions then stop ([the
  check at every request](#the-check-at-every-request)), so it is loud, and
  an Owner resets it. Owners add theirs at their next sign-in, which
  shortens this window for them.
- **An app taken over** signs in as anyone, as on 0.16 without passkeys,
  where the app's word is the provider's account. It cannot make a risky
  change without a touch the vault verifies, but it serves the page that
  asks for the touch, so it can relay one meant for something else. A
  vault that shows the person what they approve would be needed, and
  coffre has none.
- **A cookie stolen right after a touch** gets the rest of that five-minute
  window: the price of not asking a touch for every act.
- **Device-code phishing.** A code phished from Ada and approved, with a
  touch, in her browser, gives the attacker a 30-day CLI session. The touch
  binds the approval to the code, not to the terminal.
- **Malware that stays** reads every new cookie. A passkey proves a touch,
  not a clean device.
- **Reads**, in a protected environment too, and deployments behind
  **Cloudflare Access** ([below](#the-policy)).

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
start. Left out, it is `off` ([question 3](#open-questions-for-erwin)). The app
does not repeat it: it learns the policy from the vault's answers, as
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
the app's origin exactly (`https://secrets.acme.example`), and the app says
that origin with each touch, as it says its public URL to an exchange
(`token.exchange`). Moving coffre to another host orphans its passkeys:
under `required` the way back is `off`, then everyone adds one again. An IP
address is no relying party a browser accepts, so the dev stack serves
browsers at `http://localhost:<port>` ([Tests](#tests)).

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
| `principal`, `generation` | whose, `user:<email>`, and the membership it was added in (FK `principals`) |
| `credential_id` | bytea, 16 to 1023 bytes, unique across the instance |
| `public_key`, `algorithm` | bytea, the key as SPKI, as the browser gave it (`getPublicKey()`); smallint, -8 Ed25519, -7 ES256 or -257 RS256 |
| `name` | 1 to 64 characters |
| `created_at`, `created_by` | the person, or `system:signin` for one added as they signed in |
| `last_used_at` | the last touch |
| `removed_at`, `removed_by` | both or neither: the person, or the Owner who reset it |
| `mac` | the row's MAC |

One index, `passkeys_principal_idx` on (principal, generation) where
`removed_at IS NULL`, for the Passkeys tab and a removal; the touch reads
its passkey by `credential_id`'s unique index.

**Everything is under the MAC**, as for every starred table
([Tables](0.16.md#tables)): a database writer cannot add a passkey, swap a
key, rename one or forge a removal. `last_used_at` is under it too: only a
change moves it, the touch's own, which writes the row anyway (below). The
signer mirrors the table like every starred one.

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

### Three columns

| Column | What | Written by |
|---|---|---|
| `principals.passkeys` | smallint, 1 to 10, null for none: the person's live passkeys in this generation | every change that adds or removes one; a member's removal and return set it null |
| `credentials.confirmed_at` | when a touch confirmed the person behind this credential; null for none | a touch's session (sign-in, step-up), the CLI session of a touched approval, an MCP connection made with a touch; and a copy of the maker's on what a credential makes (a personal token, a handle, an MCP access token) |
| `device_logins.confirmed_at` | when the approval was touched; only on an approved row | `device.decide` with a touch |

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

Why one timestamp and not a passkey id on each credential: the factor rule
needs "was this person confirmed, and when", and the log says which passkey
(each touch's entry names it). The sessions list says "Confirmed at 10:02",
not "with YubiKey 5C". A `passkey_id` is one more nullable column the day a
page wants it.

### The migration

`0023_passkeys` adds the table, the three columns and their checks:
`principals.passkeys` between 1 and 10; `credentials.confirmed_at` only on a
person's credential (`principal LIKE 'user:%'`); `device_logins.confirmed_at`
only on an approval. `SELECT` on `passkeys` to `coffre_app`, `coffre_vault`
and `coffre_backup` (`pnpm test:schema` fails on a table the backup cannot
read), `INSERT, UPDATE` to `coffre_vault`. It removes and tightens nothing,
so 0.16's previous release serves on it during the deploy, as every
migration must ([AGENTS.md](../../AGENTS.md), "Migrations: expand, then
contract").

One caveat for the rollout. The previous release does not know
`principals.passkeys`: a change it makes to a person's row (a role, a
grant's member) writes the row with a MAC that leaves the column out, and
the new release then reads that row as not the vault's. That needs a
passkey to exist while the previous release still serves, so the release
notes say: turn passkeys on once the deploy has finished. Left out, the
policy is `off`.

## A touch

### The challenge

A challenge is 57 bytes that carry what they are for and when they were
drawn, so the vault needs nothing stored, and no key, to judge one:

```
0x01 ‖ drawn at (8 bytes, ms since the epoch, big-endian) ‖ 16 random bytes ‖ SHA-256(the act)
```

The act is canonical JSON of the operation and what it acts on, the same
function on both sides (`actOf`, `@coffre/core/passkeys`):

| Touch for | The act |
|---|---|
| a sign-in | `{ op: 'signin', provider, issuer, subject }` |
| a step-up | `{ op: 'passkey.confirm', session: <SHA-256 of the session token> }` |
| adding another passkey | `{ op: 'passkey.add', session }` |
| approving a terminal | `{ op: 'device.decide', userCode }` |
| connecting an MCP client | `{ op: 'mcp.connect', client, redirect, scopes }` |
| approving an MCP client's change | `{ op: 'mcp.decide', approval, digest }` |

The app draws a challenge, at no cost (no vault call, no statement): for a
sign-in in the callback, into the sealed cookie of the sign-in's second
step; for anything else from `POST /api/auth/challenge { act }`, which binds
the act to the session cookie it came with. The vault, given the challenge
and the browser's answer, requires:

- the answer's `clientDataJSON.challenge` to be these bytes;
- the drawing time within the last five minutes (`CHALLENGE_MS`) and at
  most a minute ahead of its clock;
- the act's digest to be the one it computes from the change it is asked,
  and the token its request presented. So a touch drawn to approve
  `BCDF-GHJK` approves no other code, and one for an MCP approval no other
  approval or digest;
- the challenge never spent: the change's write spends `SHA-256(challenge)`
  in `spent_id_tokens`, in the same statement, as an exchange spends an ID
  token (`Plan.once`, `packages/vault/src/change.ts`). Of two answers to one
  challenge, the primary key keeps one; the other is refused `replayed`.
  The upkeep deletes spent rows after two hours, long after a challenge's
  five minutes.

**Why nothing is sealed.** Only coffre's own pages can get an answer for a
challenge: the browser asks a passkey only for its own site, and the vault
holds the answer's origin to coffre's exactly, so a page on
`evil.acme.example`, or on `x.secrets.acme.example`, gets nothing that
counts. Choosing a challenge is no help without the authenticator. The one
thing a self-chosen challenge could do is be answered now and used later,
and the drawing time bounds that at five minutes; the digest binds it to one
act. 0.15 sealed a state per purpose under keys of its own; with the act and
the time inside the challenge, there is nothing left to seal.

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

For a passkey added: 2 with `webauthn.create`; 3 with AT set, on the raw
authenticator data (`getAuthenticatorData()`), whose credential ID must be
the answer's `rawId`, 16 to 1023 bytes, and no passkey's already (the
unique index decides a race); the key, as SPKI (`getPublicKey()`), Ed25519,
P-256 or RSA of 2048 to 4096 bits under the algorithm the answer names,
imported into WebCrypto to prove it well formed. Attestation is `none`, and
the attestation object is not even sent: coffre trusts the browser for
which key was made, and the browser gives that key as SPKI, so nothing on
the server decodes CBOR or COSE.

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
   count: 2, so it refuses `touch_required` and writes nothing. A refusal of
   a change nobody asks is not logged.
2. The app sets `__Host-coffre_passkey`, sealed with its own key for five
   minutes: the account GitHub vouched for, where to land, the session the
   browser showed, and a challenge bound to the account. It redirects to
   `/auth/passkey`.
3. The page renders from that cookie, asks nothing, and its button calls
   `navigator.credentials.get` (a touch must follow a click).
4. `POST /api/auth/passkey` sends the answer. The app asks `signin` again,
   the same account, with `passkey: { touch }`. The vault decides from the
   start, verifies the touch against her YubiKey's row, and writes her
   session with `confirmed_at` now, the YubiKey's `last_used_at`, the
   challenge spent and the session the browser showed ended, in one write.

Rules this keeps:

- **Someone who passed GitHub and not the passkey leaves no row.** Step 1
  writes nothing, the vault included: an Owner the configuration names, with
  no row yet, is made one at step 4, with their passkey.
- **One provider round trip, one sign-in.** The challenge is drawn once, at
  the callback, and spent at step 4, so the cookie completes at most one
  sign-in. An answer lost after the commit, sent again, is refused
  `replayed`: the page says to sign in again.
- **It fits.** The cookie carries the account's emails (20 at most, as the
  vault takes them). One whose sealed cookie would pass the 4,096 bytes a
  browser keeps ends the sign-in with `profile_too_long`, rather than set a
  cookie the browser drops silently.
- There is no way past the passkey: the page says "Lost your passkeys? An
  Owner can reset them."

### The first sign-in under `required`

Bob was invited and signs in for the first time. The vault finds his member,
no account yet, and a count of none, and refuses `passkey_needed`. The page
says "Add a passkey to finish signing in" and calls
`navigator.credentials.create` with Ed25519, ES256 and RS256, `residentKey:
'required'`, `userVerification: 'required'`, `attestation: 'none'`, and a
`user.id` of 16 random bytes drawn for that call. `POST /api/auth/passkey`
asks `signin` with `passkey: { add }`, and the vault, in one change, binds
his GitHub account, adds the passkey (`created_by: system:signin`), sets his
count to 1 and issues a confirmed session: one `sign_in` entry, which names
the passkey and is kept, as a sign-in that binds an account is.

**A first passkey is added once.** The change requires the count to be none
and no live row, read under the change lock: two tabs that both enroll Bob
add one passkey, and the second is told `touch_required`. The page never
calls `create()` twice for one `user.id`: an authenticator keeps one
discoverable passkey per site and user handle, and a second `create()` with
the same one would replace the passkey coffre just stored with one it never
saw.

### `optional`: adding a first passkey

Bob, with none under `optional`, signs in with GitHub alone. Projects shows
"Add a passkey. Signing in will then take GitHub and a touch of your
passkey, so a stolen GitHub account is not enough." Not now hides it in
this browser for 30 days. Add sends him through a sign-in,
`/login?passkey=add`: the callback asks `signin` with `addPasskey: true`,
which the vault answers `passkey_needed`, and the rest is the first sign-in
above. His sessions from before stop at their next request: he has a
passkey now, and they name no touch ([the check at every
request](#the-check-at-every-request)).

A first passkey is never added from a session: the provider has always
vouched for the person a moment before, and one path adds a first passkey.

### A fresh touch in the browser

Ada promotes Bob to Owner at 10:02; her session was confirmed at 08:15.

1. Save sends `PATCH /api/access/user:bob@acme.example`. The vault reads
   and decides as always: Ada may do this. Only then does it look at her
   credential, confirmed 08:15, and refuse `fresh_check_required`, writing
   nothing. A Developer who may not promote anyone is told `no_access`, and
   asked no touch.
2. The page's API client hears it for every page at once and opens
   "Confirm it's you". It asks `POST /api/auth/challenge { act: 'confirm' }`
   and calls `navigator.credentials.get`.
3. `POST /api/auth/confirm` asks `passkey.confirm`: the vault verifies the
   touch, ends the session it came in on, and issues a new one confirmed at
   10:02, with the old one's account and expiry (a touch never puts off
   signing in to GitHub again). The app sets the new cookie.
4. The page sends Save again, once. At 10:05 Ada makes a service token: no
   prompt. At 10:09, prompted again.

Acts refused together share one dialog and one touch. Two tabs that confirm
one session at once: the first ends it, so the second's caller no longer
stands, and it reloads with the new cookie.

**No passkey yet, under `optional`.** The refusal is `add_passkey`; the
dialog offers the sign-in with `?passkey=add`, and lands back on the page.

### Approving a terminal

`coffre login` is a device login. Approve, `POST /api/device-logins/:code {
approve: true, touch }`, takes a touch of its own when Ada has a passkey
and the policy is not `off` (D170, 1): `device.decide` verifies it, bound to
that user code, and writes the row approved with `confirmed_at`. Her
browser's session is left as it was. The CLI's poll (`device.redeem`) issues
a CLI session whose `confirmed_at` is the approval's, so a new terminal is
fresh for five minutes. Without a touch the approval is refused
`touch_required`, and the page asks for one. A CLI session cannot approve
another's code while its person has a passkey: only a browser can touch.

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
on, which `device.redeem` ends in the same change, as `signin` ends the
browser's. It saves the new session and runs the command again. With
`add_passkey` it says to add one in the browser. It adds no command and no
flag ([question 5](#open-questions-for-erwin)). A service token or a CI
run's credential is never asked.

### MCP clients

Connecting an MCP client (`POST /api/oauth/authorizations`, `mcp.connect`)
and approving a change it asked for (`POST /api/approvals/:id`, the change
made on the person's session with its `via`) each take a touch of their own
when the person has a passkey (D170, 9), for the same reason as a terminal:
an agent driving the browser right after the person's own touch would ride
a window. The approval's touch is bound to the approval and the digest the
page showed, and counts as fresh for the change it approves, which may be
one that needs a fresh touch. A connection made with a touch carries its
`confirmed_at`, and its access tokens a copy.

### Adding, renaming and removing passkeys

Account → Passkeys (`/account/passkeys`) lists one's own: name, added, last
used.

- **Add another**: a fresh touch, then `create()` and `POST /api/passkeys`,
  `passkey.add`. At most 10 (`MAX_PASSKEYS`). It ends nothing: the person
  had a passkey already. Browser sessions only, never under `off`, and never
  a first one.
- **Rename**: `PATCH /api/passkeys/:id { name }`, 1 to 64 characters, no
  touch: a name grants nothing.
- **Remove**: a fresh touch, then `DELETE /api/passkeys/:id`,
  `passkey.remove`. Under `required` the last one is refused
  `last_passkey`. It ends every other credential of the person, and their
  approved terminal codes not yet collected ([Ending
  credentials](#ending-credentials-when-a-passkey-goes)); the session that
  asked stays. The dialog says what ends: "Removing YubiKey 5C signs you out
  of 3 other sessions and ends 1 personal token. You keep iCloud Keychain."
- **Names**: the passkey provider's, from the AAGUID the page reads in the
  answer and a list the UI ships, else "Passkey <n>", `n` one more than the
  person's rows. Security keys publish theirs only in FIDO's metadata
  service, which coffre does not read, so a YubiKey is "Passkey 3" until
  renamed.

Why removal takes a fresh touch: a stolen cookie that could remove Ada's
passkeys would sign out every other session of hers and keep its own.

### Recovery

**One of two lost.** Ada signs in with iCloud Keychain and removes the
YubiKey, which ends her other sessions.

**All lost.** Bob asks an Owner, who opens Users → Bob → Reset passkeys…,
`DELETE /api/members/user:bob@acme.example/passkeys`, `passkey.remove` with
no passkey named:

- only an Owner of the whole instance, on a fresh session, resets, and only
  someone else, who holds a passkey (`no_passkeys` otherwise). A project's
  Owner resets nobody: passkeys belong to the instance;
- it removes every live passkey of Bob's, sets his count to none and ends
  everything he is signed in with, in one change: `passkey.reset`.

Bob's next sign-in asks for a new passkey under `required`; under
`optional`, GitHub alone signs him in, and his Passkeys tab says "Ada reset
your passkeys on 31 Oct", read from the rows (`removed_by`).

**The last Owner, every passkey lost** (D170, 3). Keep two Owners of the
whole instance. With no other, the deployer sets the vault's `PASSKEYS` to
`off` and deploys; Ada signs in with GitHub alone, removes the lost
passkeys (no touch under `off`; that ends her other credentials), and the
deployer sets it back. There is no command and no exemption. While `off`
lasts, a provider account is enough for everyone, so it should last
minutes. What it leaves behind closes itself when the policy comes back:
every session made meanwhile names no touch, and is refused for anyone who
has a passkey ([the check at every request](#the-check-at-every-request)). What such a session
did stays, so `docs/deployment-auth.md`'s recovery ends with reading the
log for the window.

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
the CLI and MCP at once: there is no route list to keep beside it. Four
answers:

- **always**: a fresh touch; no passkey yet under `optional`, `add_passkey`.
- **holder**: a fresh touch if the caller has a passkey; nothing otherwise.
- **touch**: a touch of its own on the change, if the caller has a passkey.
- **never**.

Under `off` nothing is asked. A service, a workload, a personal token and
an MCP connection are never fresh: only a person's browser or CLI session
is.

| Operation | Answer | Why |
|---|---|---|
| `member.put` | always | admits someone, gives a role in the instance, makes an Owner |
| `member.remove` of an Owner | always | removing an Owner is the other way to demote one; anyone else: never |
| `access.grant` | always | a role on a project or an environment |
| `policy.change` | always | what every holder of a role may do |
| `settings.change` | always | where people may set up service accounts |
| `token.create`, a service's | always | a service's token |
| `token.bind` | always | what a CI run or a workload signs in with |
| `passkey.add`, `passkey.remove` | always | another factor, or every other session ended |
| `device.decide` approving | touch | a 30-day CLI session |
| `mcp.connect` | touch | an MCP client's refresh token |
| a change an MCP client asked for, approved | touch | the change, on the person's session |
| `environment.unprotect`, `workload.unfreeze`, `upstream.thaw`, `project.delete`, `environment.delete`, a write that loosens a sensitive key (`secret.loosen`) | always, if Erwin agrees ([question 4](#open-questions-for-erwin)) | each widens reads or cannot be undone |
| `token.create`, a personal token from a browser session | holder, if Erwin agrees | it outlives the browser's session; from a CLI session, never, since a CLI session outlives it |
| everything else, `access.revoke`, `token.unbind`, `credential.end`, freezes, every use | never | |

Erwin's scope so far: roles and Owners, members, service credentials. The
rows marked "if Erwin agrees" are 0.15's rule carried over, and wait for
his answer.

Notes:

- **`account.link` needs none**, where 0.15 asked one. Another account that
  signs in as you still meets your passkey at each sign-in, so linking one
  gets nobody past it.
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
  out. `touch_failed`, an answer that does not verify, is logged as any
  refused change.

## The check at every request

`callerOf` (`packages/vault/src/caller.ts`) decides, for every use, change
and `caller`, whether the credential stands. For a person's credential it
adds one rule, from two values it reads already, the credential's
`confirmed_at` and the person's count:

| Policy | Confirmed by a touch | Not confirmed |
|---|---|---|
| `off` | stands | stands |
| `optional` | stands | stands while the person has no passkey |
| `required` | stands | refused |

1. It reads nothing more: no statement, no row, on any path, `/use` and
   every proxied use included. A handle, a personal token and an MCP access
   token carry their maker's `confirmed_at`, so one made from a confirmed
   session stands.
2. It ends what no change marks: sessions from before `required` was set,
   from an `off` window, and a person's sessions from before their first
   passkey under `optional`. Ada adds her first passkey at 09:00; her CLI
   session from Monday, which names no touch, is refused from 09:00 on.
3. A refused credential is `unauthenticated`, the one answer for every
   credential that does not stand: the browser goes to sign in, which asks
   the touch, and the CLI says to `coffre login`. There is no separate
   `passkey_required`.

Services' credentials and workloads' sessions are not a person's, and the
rule does not apply to them.

## Ending credentials when a passkey goes

D170, 7: adding a first passkey ends every session no passkey confirmed
([the check at every request](#the-check-at-every-request), with no
write); removing one signs the person out everywhere
else. A removal, by its person or by an Owner's reset, writes revoked, in
the same change:

- every live credential of the person's that stands on its own row: browser
  and CLI sessions, personal tokens, MCP connections (and the codes of
  connections not yet redeemed), handles of earlier releases that name no
  maker. Not the session that asked a removal of one's own;
- their approved terminal codes not yet collected, marked consumed, so the
  poll collects nothing.

What stands on another credential ends with it, with no write: a handle
with its session or personal token, an MCP access token with its
connection ([0.16.md](0.16.md#operations), "Who a request is").

**No race lets one through.** The removal reads those rows by a condition
("the person's live credentials", on `credentials_live_idx`), and its write,
under the change lock, reads the same condition again and requires the same
rows with the same MACs, no more and no fewer ([A
change](0.16.md#operations)). A session issued between the read and the
write is one row more, and the removal starts over and ends it too. An
issue that commits after the removal reads the person's row, whose count
the removal changed, and decides again: its source credential is revoked.

Why a write and not a counter on the person's row that each credential
copies, as a removal's generation works: a counter is O(1), but it is two
more columns (on the person and on each credential, and a third on device
logins), and every issuing operation must copy it. A removal is rare, and
what it writes is bounded by what a person holds live: sessions expire in 12
hours or 30 days, personal tokens in a week.

Why everything and not only what that passkey confirmed: any session may
have been confirmed by any of the person's passkeys, and "everywhere else"
is a rule a person can predict.

## The vault's part, in short

- **It checks:** every touch and every registration (the signature, the
  origin, the relying party, user verification, the challenge's time, act
  and single use), against passkey rows under its MAC; the factor rule on
  every credential; the fresh rule on every operation of `FRESH`.
- **It seals:** nothing new. The passkey rows, the count and the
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
type PasskeyConfirm = { op: 'passkey.confirm'; touch: Touch; session: NewCredential };
type PasskeyAdd = { op: 'passkey.add'; passkey: NewPasskey };
type PasskeyRename = { op: 'passkey.rename'; passkey: string; name: string };
type PasskeyRemove = { op: 'passkey.remove'; member: string; passkey: string | null }; // null: an Owner's reset
// and a `touch?: Touch` on `device.decide`, `mcp.connect` and `ForConnection.via`; `replaces` on `device.redeem`.

type Called = { /* … */ passkeys: { policy: 'off' | 'optional' | 'required'; enrolled: boolean; confirmedAt: string | null } };
```

- **The rules live outside `@coffre/core/access`**, in
  `@coffre/core/passkeys` (the challenge, the act, `FRESH_MS`, the factor
  rule) and `packages/vault/src/ops/fresh.ts`. `allows` is unchanged, so
  `formal/lean`, which holds its model to `@coffre/core/access`, is too.

## What a request costs

A change is two database round trips in the vault (read, then write under
the lock), a refused one one, and `caller` one. Each row below is a budget
in `packages/server/test/request-cost.test.ts`, which fails on a route it
does not price.

| Flow | Requests | Vault calls | App statements | Vault round trips |
|---|---|---|---|---|
| Sign-in, no touch (`off`; `optional` without a passkey) | callback | 1 `change` | 0 | 2, as today |
| Sign-in with a touch | callback, `GET /auth/passkey`, `POST /api/auth/passkey` | 2 `change` (the first refused) | 0 | 3 |
| First sign-in, adding a passkey | the same | 2 `change` | 0 | 3 |
| A fresh touch | the act refused, `POST /api/auth/challenge`, `POST /api/auth/confirm`, the act again | 2 more than the act: the refusal, `passkey.confirm` | 0 | 3 more |
| A terminal approved with a touch | `POST /api/auth/challenge`, `POST /device-logins/:code` | 1 `change`, as today | 0 | 2 |
| The CLI's step-up | the act refused, then `coffre login`'s three, then the act again | 4 more: the refusal, `device.start`, `device.decide`, `device.redeem` | 1 (the device cap, as `coffre login`) | 7 more, and 1 for each poll while the code waits |
| An MCP connection or approval with a touch | as today, and `POST /api/auth/challenge` | as today | as today | as today |
| `GET /api/passkeys` | | 1 `caller` | 1: the rows, and what a removal would end | 1 |
| `POST /api/passkeys`, `PATCH`, `DELETE /api/passkeys/:id`, `DELETE /api/members/:member/passkeys` | | 1 `change` | 0 | 2 |
| `POST /api/auth/challenge`, `GET /auth/passkey` | | 0 | 0 | 0 |
| Every other request | | as today | as today | as today, and no row more |
| `/use`, a CI exchange, a workload's sign-in | | as today | as today | as today |

Rows: a touch's change reads one passkey row more, by its unique key; a
passkey change reads the person's live passkeys (10 at most); a removal
reads and writes the person's live credentials. A fresh touch is paid at
most once per five minutes per person. Every other request runs the same
statements and the same rows as before.

## API and pages

| Route | Who | Vault call | Does |
|---|---|---|---|
| `GET /auth/passkey` | the sign-in's second step | none | the page: "Confirm it's you" or "Add a passkey to finish signing in", from `__Host-coffre_passkey` |
| `POST /api/auth/passkey` | the same | `signin` | the touch or the new passkey; sets the session's cookie |
| `POST /api/auth/challenge` | a browser session | none | a challenge for one act |
| `POST /api/auth/confirm` | a browser session | `passkey.confirm` | the step-up; sets the new session's cookie |
| `GET /api/passkeys` | a person's session | `caller` | their passkeys, the reset notice, and what a removal would end |
| `POST /api/passkeys` | a fresh browser session | `passkey.add` | |
| `PATCH /api/passkeys/:id` | a person's session | `passkey.rename` | |
| `DELETE /api/passkeys/:id` | a fresh session | `passkey.remove` | |
| `DELETE /api/members/:member/passkeys` | an Owner of the instance, fresh | `passkey.remove` | the reset |

`GET /me` answers `passkeys: { policy, enrolled, confirmedAt }` from
`caller`, at no cost; `GET /members/:member` answers the member's count,
read from their row. The refusals: `fresh_check_required`, `add_passkey`,
`touch_required` and `touch_failed` are 403; `last_passkey`, `no_passkeys`,
`too_many_passkeys` and `replayed` are 409; `passkey_needed` and
`touch_required` at sign-in are the second step's page.

Pages (`packages/ui`), as the 0.15 mock drew them
(`git show origin/0.15-archive:docs/design/passkeys-mock/index.html`):

- **`/auth/passkey`**, in the sign-in pages' frame: one button, the passkey
  prompt, and on failure what to do.
- **"Confirm it's you"**, a dialog of the app's shell that the API client
  opens on `fresh_check_required` from any call: "Touch one of your
  passkeys to make this change. One touch covers changes like it for the
  next 5 minutes." On `add_passkey`: "Add a passkey to change roles", with
  the sign-in that adds one.
- **The approvals' Approve**: the device login, the OAuth consent and the
  MCP approval pages ask the touch on Approve when `GET /me` says the
  person has a passkey, so the act goes once.
- **Account → Passkeys**, a tab beside Sessions: the list, Add, Rename,
  Remove and its dialog. Under `off` it lists and removes only, which is
  what recovery needs; behind Access it is absent.
- **Account → Sessions** says when a touch confirmed each session.
- **Users → a person**: their count of passkeys, and for an Owner of the
  instance, Reset passkeys… with what it ends.
- **Projects**, under `optional` with no passkey: the prompt.

## Audit

| Action | When | Kept | Detail |
|---|---|---|---|
| `sign_in` | as today; a touch's names the passkey, and one that adds a passkey names it as added | a sign-in that adds a passkey, binds an account or makes an Owner; otherwise it ages out (D231) | passkey id |
| `passkey.confirm` | a step-up | ages out, as a sign-in | passkey id, the session ended and the one issued |
| `passkey.add` | another passkey | kept | passkey id, name |
| `passkey.rename` | | kept | passkey id, name |
| `passkey.remove` | its person removes one | kept | passkey id, what ended, by kind |
| `passkey.reset` | an Owner resets someone's | kept | target, passkey ids, what ended |

`device.approve`, `mcp.connect` and an approved MCP change name the passkey
their touch used. An act let through on a fresh session needs nothing
more: its entry names its credential, whose `passkey.confirm` entry names
the touch. Each new action gets its sentence in the UI's `TEMPLATES`, which
`LOG_ACTIONS` holds it to. A touch that fails at sign-in writes no entry
(nobody who stands asked); the reason goes to the server's log.

## Tests

- **The verifier** (`packages/vault/test/passkeys.test.ts`): the W3C's
  examples and answers made by a software authenticator of the tests' own
  (Node's crypto: Ed25519, P-256, RSA, and the authenticator data's fixed
  layout: it needs no CBOR either), one negative
  case for each check of [What the vault checks](#what-the-vault-checks),
  and properties (`@hegeldev/hegel`, as the repo's other property tests):
  any flipped bit of what is signed, another origin, another relying party,
  a challenge drawn too early or for another act, all fail.
- **The operations** (`packages/vault/test/`): each decision of `signin`'s
  two steps and the four new operations; the factor rule over every policy,
  count and `confirmed_at`; every row of `FRESH`, refused and then let
  through by a touch; the count held to the rows (`tampered`); a removal
  racing an issue (a session committed between its read and its write
  starts it over, and ends); the challenge spent once.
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
  checks that need a forged answer use the software authenticator over the
  API. What it holds, each a check:
  1. An answer for another origin, or another relying party, is refused.
  2. One answer sent twice signs in once.
  3. Another member's passkey answers no sign-in or touch of this member's.
  4. A touch for one act does nothing for another: a sign-in's no step-up,
     an approval's no other code or digest.
  5. An answer without UV is refused.
  6. A sign-in that stops before the passkey leaves no session, identity,
     passkey or member.
  7. Under `required`, a session that names no touch is `401`; signing out
     works.
  8. Every **always** operation refuses a session confirmed over five
     minutes ago, `403 fresh_check_required`, and changes nothing.
  9. After a step-up, the session it came in on is `401`; two step-ups on
     one session make one session.
  10. A fresh session approves no terminal, connects no MCP client and
      approves no MCP change without that act's own touch.
  11. A terminal approved, then its approver's passkey removed, collects
      nothing.
  12. A removed passkey signs nobody in, and every other credential of its
      person is `401` after the removal, handles included.
  13. A CLI session from before a first passkey stays `401` after that
      passkey is reset.
  14. Under `required`, on an empty database, the configured Owner signs
      in, adds a passkey and lands; then signs in again with it.
  15. Under `optional`, an Owner of the instance with no passkey adds one at
      sign-in; a Developer does not.
  16. `/use` answers as before through handles; services, CI and workload
      sign-in work under `required`.
  17. A session made under `off` is `401` once the policy is back, for
      anyone with a passkey.
- **The dev loop**: `pnpm dev` serves browsers at `http://localhost:<port>`
  (a relying party; `127.0.0.1` is not), and `COFFRE_DEV_PASSKEYS` sets the
  dev deployment's policy, `optional` unless said. The seed signs its Owner
  in with the software authenticator. In a real browser, a passkey on one's
  own device works on `localhost`, or Chrome's DevTools → WebAuthn panel
  makes a virtual one.

## `formal/`

No model changes. Passkeys add no lock and no protocol of their own:

- every passkey change is an ordinary change, whose write compares every
  row its decision read, those it only counted included. A removal counting
  the person's live credentials while a session is issued is the case
  `change.qnt` already holds for a role change counting every Owner while
  another is promoted;
- a challenge spent once is the `once` an exchange already spends, decided
  by a primary key;
- the factor and fresh rules are decisions on a credential's own row and
  the time, inside one decision, with nothing between read and write.

0.15 needed `Factor.tla` and `Probing.tla` for its per-person lock beside
the log's head, its handles issued under that lock and its named reveal's
pre-check. None of the three exists in 0.16. `formal/lean` does not change,
since `@coffre/core/access` does not ([above](#the-vaults-part-in-short)).

## What 0.15 decided, kept and dropped

Kept, since each still holds: a second factor only, never a sign-in alone;
no TOTP or SMS; the three policies, and Owners enrolling under `optional`
(D170, 2); one five-minute window, with terminals and MCP taking a touch of
their own (D170, 1 and 9); a touch that opens a window issues a new
session that keeps the old one's expiry; a first passkey only in a sign-in;
"everywhere else" on a removal (D170, 7); the reset, by an Owner of the
instance, of someone else; recovery by `off` and a deploy, with no command
(D170, 3); nothing behind Access (D170, 6); reads never guarded; services,
CI, workloads and handles never asked; attestation `none`; Ed25519, ES256
and RS256 with RSA of 2048 to 4096 bits; the origin exact; user
verification required (D170, 5, open); at most 10 passkeys; rows never
deleted; names from AAGUIDs; never `create()` twice for one user handle.

Dropped or changed, and why:

| 0.15 | 0.16 | Why |
|---|---|---|
| The app decides; the vault carries the passkey (D170, 8: option A) | The vault decides | 0.16's app has no permission check, and only the vault can trust a passkey's row. It costs nothing: the vault reads the caller's rows for every decision anyway. This replaces D170, 8 ([question 1](#open-questions-for-erwin)) |
| `FRESH_ROUTES`, typed over the routes, with `handler` and `ceremony` answers and the sign-in routes outside the table | `FRESH`, typed over the vault's operations | One table covers every route, the CLI and MCP; an operation's own read decides the cases 0.15 left to a handler (an Owner removed, a key loosened) |
| A per-person advisory lock, taken before the log's head, by the vault's `issue_token` and every passkey change (`Factor.tla`) | The change engine, as for every change | 0.16 changes compare what they read under one change lock; a removal and an issue are two changes |
| Sealed states per purpose under keys of their own, and a replay mark (`last_challenge_at`) and counter on the row | A challenge that carries its time and its act, spent once in `spent_id_tokens` | Nothing to seal or store; no write of the passkey row to detect a replay; synced passkeys keep their counter at 0 anyway |
| `passkey_id` on `credentials`, `device_logins` and `mcp_connections`, signed as `confirmed_<table>` | `confirmed_at` on `credentials` and `device_logins` | One column answers both questions the rules ask; MCP connections are credentials in 0.16, and every column is under the row's MAC already |
| The per-request check reading the person's passkey rows, and a statement more for someone readmitted (`passkeyStands`, `passkeyHistory`) | The count on the person's row and the credential's `confirmed_at` | No statement and no row on any request, and no "no passkey" read from rows not found |
| `401 passkey_required`, and a step-up from any page | `unauthenticated`, then sign-in | Only a policy change or an `off` window makes such a session; signing in again asks the touch |
| `user_handle`, `sign_count`, `last_challenge_at`, `transports`, `aaguid`, `synced` columns | Gone | Unsigned, replaced by the spent challenge, or display only |
| Its own verifier, with a CBOR decoder and COSE keys (`packages/core/src/identity/webauthn.ts`) | Its own verifier again, written anew, with no CBOR: the key as SPKI from the browser | With attestation `none`, nothing needs CBOR; what is left is about 150 lines, and no library checks all of it |
| Handles checked at issue under the lock, with `p_passkey` | Handles carry their maker's `confirmed_at` and end with their maker | 0.16's handles already stand with their session |
| The named reveal's passkey pre-check (`NamedUseInput.accepts.passkeys`, `Probing.tla`) | `callerOf`'s rule | The vault decides every use, before it reads a key, by one rule |
| `coffre-caller` on a retried act, `caller_changed` | Gone | A touch on another person's session does not verify, so the dialog never retries on it |
| `?dryRun=1` skipping the check | A dry run answers as the act | `weigh` is the same decision |
| `holder` on linking an account | None | Every sign-in with the linked account meets the passkey |
| Lost answers sent again, page deadlines (`passkeyAnswer`, `withinDeadline`) | One challenge, spent once; a lost answer starts over | Less code; the authenticator's own timeout is the deadline |
| A choice of relying party (`rpId: 'acme.example'`) | The public URL's host | Rare need, and an option a deployment cannot change later without orphaning passkeys anyway: it can come back as one field |
| `passkey.check` for every touch | `passkey.confirm` for a step-up; an act's touch is named in its own entry | One entry per change |

## Build: the pull requests

Each merges alone, with its tests, and changes nothing anyone sees while
the policy is `off`, its default.

1. **Storage and the verifier.** `0023_passkeys`, `schema.ts`, the grants
   and the backup's read; `packages/vault/src/passkeys.ts` (the checks),
   `@coffre/core/passkeys` (the challenge, the act, the rules); the
   software authenticator; the verifier's tests and its CPU in workerd. No
   operation reads any of it yet.
2. **Sign-in and the factor rule.** The vault's `passkeys` config, the rule
   in `callerOf`, `Called.passkeys`, `signin`'s two steps, `passkey.confirm`,
   `device.decide`'s touch and `device.redeem`'s `confirmed_at` and
   `replaces`; the server's `/auth/passkey`, `POST /api/auth/passkey`,
   `/api/auth/challenge` and `/api/auth/confirm`; their budgets.
3. **Fresh touches and managing passkeys.** `FRESH` and its check in every
   operation it names; `passkey.add`, `passkey.rename`, `passkey.remove`
   with the removal's revocations; the MCP touches; the passkeys routes and
   the member's reset; the new log actions; budgets; `pnpm --filter
   @coffre/client generate`.
4. **The pages.** `/auth/passkey`, "Confirm it's you", Account → Passkeys,
   the approvals' touch, Users' reset, the prompt, the sentences; the dev
   stack on `localhost` and its seed; `pnpm check:contrast`.
5. **The CLI and conformance.** The CLI's step-up through `coffre login`'s
   device login; `checks/passkeys.ts` with the virtual authenticator;
   `coffre init` writing `PASSKEYS`; `docs/deployment-auth.md` (the policy,
   recovery), `docs/architecture.md`, 0.16.md's table count and its "Still
   to design", and `CHANGELOG.md`.

PRs 2 and 3 are the security-heavy ones, and each wants its own review
rounds. 4 and 5 can go side by side once 3 is in.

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
   service credentials. 0.15 also guarded unprotecting an environment,
   lifting a freeze, deleting a project or an environment, loosening a
   sensitive key, and a personal token made from a browser (only for whoever
   has a passkey). Each widens reads, outlives the session or cannot be
   undone, and costs a touch at most every five minutes. *Recommendation:
   guard them all.*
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

## Decisions

To be numbered when Erwin answers the questions above. D170 stands, but
for its 8, which question 1 replaces, and its 5, which question 2 asks
again.
