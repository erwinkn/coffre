# Passkeys on 0.16: a second factor in the web app

The design for passkeys on 0.16, written before any of its code. 0.15 had
a design and an implementation (`git show
origin/0.15-archive:docs/design/passkeys.md`); none of that code is ported.
This one sits on 0.16's tables, its contract between app and vault
(`packages/core/src/vault.ts`) and its sign-in ([0.16.md](0.16.md#operations),
"Signing in"). [What 0.15 decided](#what-015-decided-kept-and-dropped) says
what changed.

A passkey (a platform or synced passkey, a security key) is a second factor
coffre holds on top of the sign-in provider (GitHub, Google, Entra, any
OIDC). It never signs anyone in alone, so removing someone at the provider
still cuts them off. No TOTP, no SMS.

**Passkeys are a web app thing.** They guard what a person does in a
browser: signing in, and the risky changes made there. The CLI, MCP
clients, services, CI and workloads gain no passkey flow. A CLI session
never becomes fresh, so a change that needs a fresh touch, asked from the
CLI, is refused `403 fresh_check_required`, and the CLI says to make it in
the web app.

## In one page

The deployment sets the policy: `off`, `optional` or `required` (D170).

| | `off` | `optional` | `required` |
|---|---|---|---|
| Browser sign-in, no passkey yet | provider only | provider only; an Owner adds one first | provider, then add one before any session exists |
| Browser sign-in, has a passkey | provider only | provider, then a touch | provider, then a touch |
| Risky changes ([the list](#what-needs-a-fresh-touch)) | no check | a browser session touched in the last 5 minutes; no passkey yet: add one first | a browser session touched in the last 5 minutes |
| Linking another account; adding or removing a passkey | no check; no adding | a touch for that act | a touch for that act |
| The same risky changes from the CLI or a personal token | allowed | `fresh_check_required`: make it in the web app | the same |
| Reading values, `/use`, CI, workloads, services, MCP | unchanged | unchanged | unchanged |

Four rules carry it:

1. **The vault checks every touch**, against a passkey row under its MAC,
   and decides. The app relays the browser's answer and holds no rule.
2. **A touch that opens a window issues a new browser session**, whose
   `confirmed_at` is when the touch's challenge was drawn. The session the
   browser came in on ends, so a copy of the old cookie never becomes fresh.
3. **A person's row counts their passkeys** (`principals.passkeys`, under
   the row's MAC). No decision infers "no passkey" from rows it did not
   find.
4. **Signing someone out everywhere is one number on their row**
   (`principals.epoch`). A first passkey, a removal and a reset move it on;
   each browser session, CLI session and personal token copies it when
   issued and stands only while the two agree.

The pieces: one table, `passkeys`; five nullable columns
(`principals.passkeys`, `principals.epoch`, `credentials.confirmed_at`,
`credentials.epoch`, `device_logins.epoch`); four vault operations
(`passkey.confirm`, `passkey.add`, `passkey.rename`, `passkey.remove`); a
touch on two existing ones (`signin`, `account.link`); and `FRESH`, a table
saying for every operation whether it needs a fresh touch. The contract
keeps its five calls. The verifier is coffre's own, about 150 lines, with no
dependency and no CBOR.

## What it stops, and what it does not

Ada is an Owner, `admin@acme.example`; Bob is a Developer; coffre runs at
`https://secrets.acme.example` and signs people in with GitHub.

- **A stolen provider account.** Someone phishes Bob's GitHub. They pass
  GitHub, reach "Confirm it's you", and stop: no session exists.
- **A real-time phishing proxy.** `secrets-acme.example` relays Bob's
  sign-in and asks for his passkey. The browser refuses: a passkey for
  `secrets.acme.example` answers only that site, and the vault holds the
  answer's origin to coffre's exactly.
- **A stolen session cookie.** Malware lifts Ada's cookie. It reads what
  Ada reads, but cannot promote anyone, add a member, link an account or
  make a service token: each needs a touch in the last five minutes, which
  only Ada's next touch gives, to a new session.
- **A database writer** (coffre's adversary, [What it
  promises](0.16.md#what-it-promises)) cannot add a passkey, swap a key,
  make an old session fresh, or forge a lower count or epoch: each is under
  the vault's MAC. Deleting Ada's passkey rows does not let GitHub alone
  sign her in: her row still counts them. A writer can restore a genuine
  older row (an epoch before a removal, say), which works until the signer
  detects it, as for every row in 0.16.

What it does not stop:

- **The first passkey is trust on first use.** Under `optional`, someone
  with Bob's GitHub, before Bob has a passkey, can sign in and add one of
  their own. Bob is then signed out everywhere (rule 4), so it is loud, and
  an Owner resets it. Owners add theirs at their next sign-in, which
  shortens the window for them.
- **A cookie stolen right after a touch** gets the rest of that five-minute
  window. What outlives the window (another passkey, a removal, a linked
  account) takes a touch of its own.
- **What the browser hands on.** A CLI session approved from a confirmed
  browser session, an MCP connection and a personal token carry no second
  factor of their own. A removal or reset ends CLI sessions and personal
  tokens; MCP connections are left as they are in this release, and are
  disconnected under Account → Connected apps.
- **An app taken over** signs in as anyone, as on 0.16 without passkeys. It
  serves the page that asks for a touch, so it can relay one meant for
  something else.
- **Malware that stays** reads every new cookie. A passkey proves a touch,
  not a clean device.
- **Reads**, and deployments behind **Cloudflare Access**
  ([below](#the-policy)).

What the vault takes on trust, beside 0.16's own list
([Decisions](0.16.md#decisions)): the app's public origin and its word that
it drew a challenge (the app checks the challenge's tag, [below](#the-challenge));
and `spent_id_tokens` keeping its rows, as for a workload's ID token, so a
writer who deletes one can replay that answer for the same act within its
five minutes.

## The policy

The vault decides, so the policy is the vault's configuration:

```ts
// vault/src/index.ts, as coffre init writes it
export default vault((env: Env) => ({
  // …
  passkeys: env.PASSKEYS, // 'off' | 'optional' | 'required'
}));
```

`coffre init` sets `PASSKEYS` to `optional` in `vault/wrangler.jsonc`, so
turning passkeys off for recovery is a variable and a vault deploy. Any
other value fails the vault's start; left out, it is `off` ([question
3](#open-questions-for-erwin)). The app does not repeat it: `caller` answers
it to `GET /me`.

**Owners under `optional`** (D170, 2) sign in as under `required`: an Owner
of the instance, or one the configuration names, adds a passkey at their
next sign-in. Whoever manages access needs one anyway; this covers an Owner
who has changed nothing lately.

**The relying party** is the host of the app's public URL, and the answer's
origin must be the app's exactly. Moving coffre to another host orphans its
passkeys, and nobody can add one while `off`, so the way back has an order:
the deployer sets `off`; an Owner signs in with GitHub alone and removes
their own old passkeys; the deployer restores the policy; that Owner signs
in at the new host, adds a passkey, and on that fresh session resets
everyone else's (Users → Reset passkeys…). Under `required`, each person
adds one at their next sign-in, and the second factor is back for all from
there. Under `optional`, Owners do the same, but everyone else signs in with
the provider alone until they add one from Projects: for them the second
factor is back only once they have. A browser accepts no IP address as a relying party,
so the dev stack and conformance serve browsers at `http://localhost:<port>`.

**Behind Cloudflare Access** (D170, 6), Access owns the browser's session
and its MFA. The policy there is `off`; a sign-in through Access that the
vault answers with a request for a touch is a configuration error, answered
500 and logged once.

## Storage

### `passkeys`

| Column | What |
|---|---|
| `id` | uuid |
| `principal`, `generation` | whose (`user:<email>`, FK `principals`), and the membership it was added in |
| `credential_id` | bytea, 16 to 1023 bytes, unique |
| `public_key`, `algorithm` | the key as SPKI, as the browser gave it, 600 bytes at most; -8 Ed25519, -7 ES256 or -257 RS256 |
| `name` | 1 to 64 characters |
| `created_at`, `created_by` | the person, or `system:signin` for one added while signing in |
| `last_touched_at` | the last touch |
| `removed_at`, `removed_by` | both or neither: the person, or the Owner who reset it |
| `mac` | the row's MAC |

Every column is under the MAC, as for every starred table
([Tables](0.16.md#tables)), and the signer mirrors it. `last_touched_at` is
not called `last_used_at` because the row codec leaves that name out of the
MAC (`LAST_SEEN`, `packages/vault/src/rows.ts`). Rows are never deleted: the
vault's login gets `SELECT, INSERT, UPDATE`, so a log entry can always name
a passkey and the Passkeys tab can say "Ada reset your passkeys on 31 Oct".
A member removed and added back starts with none: their generation moved on,
and the write that moves it clears `principals.passkeys`.
One index, on (principal, generation) where `removed_at IS NULL`.

Left out: a user handle (coffre always knows whose passkey it asks for), the
signature counter (each challenge is spent once instead; [What the vault
checks](#what-the-vault-checks)), transports, AAGUID and backup flags
(display only).

### Five columns

| Column | What | Written by |
|---|---|---|
| `principals.passkeys` | 1 to 10, null for none: live passkeys in this generation | every change that adds or removes one; set to null by the write that moves `generation` on (a member's removal), which keeps `epoch` |
| `principals.epoch` | null for 0; only grows | a first passkey, a removal, a reset: each adds one |
| `credentials.confirmed_at` | on a browser session only: when the challenge of the touch that confirmed it was drawn | `signin` with a touch, `passkey.confirm`, `passkey.remove` |
| `credentials.epoch` | on a browser session, CLI session or personal token: the person's epoch when issued | every operation that issues one |
| `device_logins.epoch` | on an approved row: the approver's epoch | `device.decide` |

Each is under its row's MAC, which leaves out a null column, so rows
written before the migration keep good MACs. A touch never updates a
credential; it issues a new one.

Why a count on the person's row: every decision reads that row already,
under its MAC. Asking the passkey rows instead would read "no passkey" from
rows that are not there, which 0.16's decisions never do.

Why an epoch rather than revoking each credential: a person can hold any
number of sessions, and a change's run is capped (`bounded`,
`packages/vault/src/change.ts`). The epoch is one row written, and since it
only grows, a change that read the person before a removal compares unequal
after it. It is a finer `generation`: it ends credentials without unbinding
accounts and passkeys.

Why `device_logins.epoch`: an approval is collected by a separate
operation, up to 10 minutes later. Without it, a code approved at 10:00 by a
thief on Ada's session, and redeemed at 10:05 after an Owner reset Ada at
10:03, would get a 30-day CLI session at the new epoch. With it,
`device.redeem` refuses an approval from an older epoch (`denied`). No
`device_logins.confirmed_at`: a CLI session is never fresh.

### The migration

`0023_passkeys` adds the table, the five columns and their checks
(`confirmed_at` only on `kind = 'browser'`; `credentials.epoch` only on
`browser`, `cli` and `personal`; `device_logins.epoch` only on an approval),
`SELECT` on `passkeys` to `coffre_app`, `coffre_vault` and `coffre_backup`,
and `INSERT, UPDATE` to `coffre_vault`. It only adds ([AGENTS.md](../../AGENTS.md),
"Migrations: expand, then contract").

**Rolling out.** The two Workers deploy one after the other. Under `off`,
the new vault writes none of the new columns (nobody has a passkey to
remove), so both orders work:

- **New vault, previous app**: each new field (`touch`, `expect`) is
  optional and absent means what it did.
- **New app, previous vault**: `caller` answers no `passkeys`, which the app
  reads as "this vault has no passkeys", not `off`. `GET /me` says
  `passkeys: null`, the Passkeys tab is absent, and the app sends no
  `coffre-caller`. The routes that ask the vault for a new operation get a
  `TypeError` from the old vault's dispatch, which the app maps to `404
  passkeys_unsupported`. `POST /api/auth/challenge` asks the vault nothing
  and draws a challenge anyway; alone it grants nothing.

A previous vault that writes a person's row (a role change) computes its MAC
without the new columns, which the new vault then reads as tampered. So the
release notes say: turn passkeys on once both Workers run the new release.
For the same reason, rolling back below this release breaks once any new
column is set; the way back is forward.

## A touch

### The challenge

A challenge carries what it is for and when it was drawn, and a tag that
proves the app drew it:

```
0x01 ‖ drawn at (8 bytes, ms, big-endian) ‖ 16 random bytes ‖ SHA-256(act) ‖ tag (16 bytes)
tag = HMAC-SHA-256(challengeKey, the 57 bytes before it), first 16 bytes
```

`challengeKey` is derived from the app's key as its sign-in cookies' is
(`deriveKey(config.auditChainKey, 'passkey-challenge/v1')`,
`packages/server/src/runtime.ts`). The act is canonical JSON, computed by one
function on both sides (`actOf`, `@coffre/core/passkeys`); `session` is the
SHA-256 of the presented token:

| Touch for | The act |
|---|---|
| a sign-in, or a first passkey added in one | `{ op: 'signin', step, provider, issuer, subject, principal, generation, epoch, email, replacing }`: `step` is `assert` (a touch) or `enroll` (a first passkey), then the account and the vault's first answer's `standing` ([below](#signing-in)) |
| a step-up | `{ op: 'passkey.confirm', session }` |
| linking an account | `{ op: 'account.link', session, provider }` |
| adding another passkey | `{ op: 'passkey.add', session }` |
| removing one of one's own | `{ op: 'passkey.remove', session, passkey }` |

The app draws a challenge at no cost: for a sign-in in the callback, into
the sealed cookie of the second step; otherwise from `POST
/api/auth/challenge { act }`, which fills in `session` from the cookie.

**The app**, before it relays any answer, checks the tag. So the drawing
time is the app's clock, not a page's choice: a page cannot mint a
challenge dated a minute ahead and stretch a window.

**The vault** then requires:

- `clientDataJSON.challenge` to be these bytes;
- the drawing time within the last five minutes and at most a minute ahead,
  judged against the decision's `at`, on every try (below);
- the act's digest to be the one it computes from the change asked and the
  token presented, so a touch drawn for one act on one session does
  nothing else;
- the challenge never spent: the change's write spends `SHA-256(challenge)`
  in `spent_id_tokens`, as an exchange spends an ID token (`Plan.once`). Of
  two answers to one challenge, at most one succeeds. The other is
  `replayed` when it reaches the spend; a sign-in whose first completion
  has already moved what it stood on (revoked its predecessor, moved the
  epoch) stops earlier, at `signin_changed`.

A session's `confirmed_at` is the drawing time, never the time of the
write. A touch answered at 4:59 into its challenge's life opens a window
that ends a second later, not five minutes later.

The vault cannot check the tag (it holds no app key), and takes the app's
word that it drew the challenge, as it takes its word for the origin. An app
taken over can relay touches anyway.

### What the vault checks

The W3C's relying-party steps for [registering a
credential](https://www.w3.org/TR/webauthn-3/#sctn-registering-a-new-credential)
and [verifying an
assertion](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) are
the list, less three steps (below): coffre verifies a profile of WebAuthn,
not all of it. Each step kept has a line in the verifier and a negative
test. For a touch:

1. The passkey: found by credential ID in the change's own read, live, under
   the MAC, of the person and generation the change is for.
2. `clientDataJSON`: `type` `webauthn.get`, the challenge as above, `origin`
   the app's exactly, `crossOrigin` false or absent, no `topOrigin`.
3. `authenticatorData`: `rpIdHash` the host's SHA-256; UP and UV set; BS
   (backed up) not set unless BE (backup eligible) is.
4. The signature over `authenticatorData ‖ SHA-256(clientDataJSON)`, by
   WebCrypto under the row's key.
5. The challenge spent, in the write.

Three steps are left out on purpose.

- **The answer's `userHandle`.** coffre keeps no account handle. `user.id` at enrolment is random and thrown away, and
the person is known before every touch (the provider account at sign-in,
the session otherwise). The W3C step it skips exists to tie the credential
to that person; step 1 does it instead, by credential ID, which is unique
(`passkeys_credential`) and whose row names the person under the MAC. The
verifier ignores `userHandle` and says so in a comment, and a test sends
one that names nobody and passes.
- **The signature counter.** The W3C uses it to notice a cloned
  authenticator. coffre stores none: a challenge is spent once, which stops
  replay, and synced passkeys report 0 anyway. A cloned hardware key goes
  unnoticed.
- **The attestation object.** coffre asks for attestation `none` and never
  reads the object: a new passkey's key and authenticator data come from
  the browser's own accessors ([below](#what-the-vault-checks)), so nothing
  vouches for the authenticator's make.

The BE/BS check is kept: a passkey that says it is backed up must say it
may be.

**A new passkey** is taken on the browser's word: with attestation `none`
there is no signature to check, and coffre processes no attestation
object. The vault holds steps 2 and 3 (with
`webauthn.create`, AT set, the credential ID the answer's `rawId` and no
passkey's already, BS only with BE) and imports the SPKI key into
WebCrypto to prove it well formed. The browser hands the key over as SPKI (`getPublicKey()`) and the
authenticator data raw (`getAuthenticatorData()`), so the attestation object
is never sent and nothing decodes CBOR or COSE.

Sizes, held by the app and again by the vault: `clientDataJSON` 1 KiB, the
authenticator data 2 KiB, the SPKI 600 bytes, the signature 512, a body 16
KiB.

Steps 2 to 4 run in the operation's `check`, between the read and the
decision, with no transaction open: the slot 0.16 made for a signature.
`check` proves the challenge's drawing time; it does not judge its age,
since the engine takes the decision's `at` only after `check` returns.
`decide` compares that drawing time with `at`, on the first try and on
every retry, so a challenge that expires while its signature is being
verified is refused, not accepted a moment late. A refusal names the
failed check in the server's log; the caller hears `touch_failed`.

**User verification is required** (D170, 5; [question
2](#open-questions-for-erwin)): a PIN, a fingerprint or a face. With it, a
passkey is discoverable (`residentKey: 'required'`), and a touch asks with
an empty `allowCredentials`, so no page reads the person's credential IDs
first.

### No library

With attestation `none` and the key handed over as SPKI, what is left is a
fixed byte layout, `JSON.parse`, a DER signature turned raw for ES256, and
`crypto.subtle.verify`, which workerd and Node have for all three
algorithms: about 150 lines, `packages/vault/src/passkeys.ts`.

| | Dependencies | What it checks |
|---|---|---|
| coffre's own | none | the list above |
| `@passwordless-id/webauthn` 2.4.1 | none (253 KB) | not `crossOrigin`, `topOrigin` or UP at registration; no Ed25519 |
| `@simplewebauthn/server` 14.1.0 | 10, `reflect-metadata` among them, which patches a global (870 KB) | everything, attestation chains included |
| `@oslojs/webauthn` 1.0.0 | 5 | parses only; npm marks it "no longer supported" |

If a library is wanted, `@passwordless-id/webauthn` at exactly 2.4.1
([question 5](#open-questions-for-erwin)). The browser side needs none:
twenty lines encode the answer's fields to base64url.

## The flows

### Signing in

Ada has two passkeys, "YubiKey 5C" and "iCloud Keychain".

1. `/login` → GitHub → `GET /auth/callback/github`. The app asks `signin`
   as today. The vault resolves Ada, reads her count (2), and refuses
   `touch_required`, writing nothing. The refusal carries what it resolved,
   `standing: { principal, generation, epoch, email, replacing }`, a typed
   field the engine keeps through to the app. `email` is the address that
   would bind the account (one of its verified emails matching a member or
   a configured Owner), `null` when it is bound already. `replacing` says
   whether the session the browser showed is a browser session not yet
   revoked, expired or not; no cookie, or one whose session was revoked
   elsewhere, is `false`.
2. The app sets the passkey cookie, sealed with its sign-in key for five
   minutes: `step`, `assert` here; the GitHub account with `standing.email`
   as its only address; where to land; the session the browser showed (if
   any); and the challenge, whose act binds `step`, the account and the
   whole `standing`. One address, not the provider's twenty, keeps the
   cookie small. The second step's `signin` gets that one address and finds
   the same member by it, and the act's digest holds it to that. It is
   `__Host-coffre_passkey` on HTTPS and `coffre_passkey` on
   `http://localhost`, as `pendingCookieName` does today. Redirect to
   `/auth/passkey`.
3. The page, rendered on the server from the cookie (it is `HttpOnly`),
   gets `step` and calls `navigator.credentials.get` for `assert`, `create`
   for `enroll`.
4. `POST /api/auth/passkey` sends the answer. The app requires the same
   origin, opens the cookie and clears it whatever comes next, and requires
   the browser's session to be the one the cookie recorded (or still none);
   otherwise `signin_changed`. It requires the answer's kind to be the
   cookie's `step` (an assertion for `assert`, a new credential for
   `enroll`), else `touch_failed`; the vault computes `step` from the kind
   it is given, so a mismatch fails the act's digest too. When the digest
   fails, the vault tries it once more with the other `step` and the
   standing it read now: a match means the wrong kind of answer,
   `touch_failed`; no match means the standing moved, `signin_changed`. It asks `signin`
   again with `passkey: { touch }` and `replaces` that session. The touch's `challenge` is the
   cookie's, never the request's, so the vault requires the answer to be for
   this round trip's challenge: two pending sign-ins of Ada's, in two
   browsers, have the same act, and an answer to one does nothing for the
   other. The vault decides from the start,
   verifies the touch, and in one write issues Ada's session (confirmed at
   the challenge's drawing time, at her epoch), ends the replaced one,
   stamps the YubiKey's `last_touched_at` and spends the challenge.

**Every sealed cookie fits.** One guard, in the helper that seals a
cookie and writes its `Set-Cookie` header: a header that would pass 4,096
UTF-8 bytes, the most a browser keeps, is never sent. The route asking
refuses instead (`cookie_too_long` at the provider's start or the
callback, `touch_too_long` at the link's start), so a cookie is never
silently dropped and the round trip never fails later at
`state_mismatch`. A custom provider whose `start()` returns a long
`state`, `codeVerifier` or `nonce` meets the guard too.

Sign-in keeps well inside it. The provider's start (`startSignin`) caps
where to land right after `safeNext`: a `next` whose JSON form passes 512
UTF-8 bytes becomes `/projects`. Bytes of JSON, not characters, because
`safeNext`'s URL keeps a backslash in a query or a fragment, which JSON
doubles. With today's `seal` and every other field at its largest (a
255-character subject of characters JSON escapes to six bytes, a
256-character address, the most the vault accepts, `next` at its cap,
`enroll`, a session), the passkey cookie's header is 3,704 bytes and the
built-in providers' round trip 1,236. A deep link longer than the cap
lands on Projects, once.

What this guarantees:

- **The second step finishes what the first decided, or nothing.** If Ada
  was removed and readmitted, or her passkeys were reset, between steps 1
  and 4, the act's digest differs and the vault refuses `signin_changed`.
  So does a second step that can no longer resolve the account at all:
  Ada, bound at step 1 (so the cookie holds no address), removed before
  step 4, her identity revoked. Today's resolver would answer
  `not_registered`; with a non-null `passkey`, losing the standing step 1
  recorded is `signin_changed`. The page says to sign in again.
- **It never overwrites a session another sign-in took.** If the session the browser
  showed was unrevoked at step 1 (`replacing`, bound into the act), the
  vault requires it, at the checked write, to be unrevoked still. Not
  "live": a session that merely expires while Ada touches her key was not
  taken by another sign-in, and expiry moves no row the engine would see
  again under its lock. Revocation does: every sign-in that replaces a
  session revokes it, expired or not, as `signin` does today, so the
  engine's reread catches it. Say a second tab signs Ada in
  as Cy while the prompt is open, ending the session step 1 saw. Either the
  app sees the new cookie and refuses, or, if the two race inside the
  vault, the lock makes step 4 reread the replaced session, find it ended,
  and refuse `signin_changed` instead of issuing (today's `signin` treats a
  revoked `replaces` as nothing to end; the second step does not). With no
  session to replace, there is nothing to compare: the later sign-in's
  cookie wins, as two sign-ins in two tabs do today, and every page
  rendered for the other person refuses its next change (`caller_changed`,
  [below](#a-fresh-touch)). A cookie whose session was already revoked at
  step 1, say one Ada ended from her phone, is pinned (the browser must
  still show it) but not required unrevoked: it is ended already, and her
  sign-in goes through. Such a predecessor does not serialize two
  completions that both carry it: if both succeed, the last response's
  cookie wins, the case with no session above. They can still meet on
  another row: the first to bind the account or add the first passkey
  moves the other's standing, and that one is `signin_changed`.
- **Nothing is written until the touch.** Someone who passed GitHub and not
  the passkey leaves no row, the configured-Owner row included.
- **Once.** The challenge is spent at step 4 and the cookie cleared, so one
  provider round trip makes at most one sign-in. A second post of the same
  answer is `replayed`, or `signin_changed` if the first moved its
  standing before the spend was reached.
- There is no way past the passkey: "Lost your passkeys? An Owner can reset
  them."

**The first passkey.** Under `required` with no passkey, or `optional` for
an Owner, the vault refuses step 1 `passkey_needed` instead, and the
cookie's `step` is `enroll`. The page says
"Add a passkey to finish signing in" and calls `navigator.credentials.create`
(Ed25519, ES256, RS256; `residentKey` and `userVerification` required;
attestation `none`; a fresh random `user.id`). Step 4 asks `signin` with
`passkey: { add }`, and the vault, in one change, binds the account, adds
the passkey, sets the count to 1, moves the epoch on and issues a confirmed
session. The change requires the count to be none under the lock, so two
tabs enrolling at once add one passkey; the second is `signin_changed`.

**Adding a first passkey under `optional`.** Bob, signed in with GitHub
alone, sees on Projects: "Add a passkey. Signing in will then take GitHub
and a touch, so a stolen GitHub account is not enough. It signs you out
everywhere else." Add sends him through `GET
/auth/signin/github?enroll=1&next=/projects`, the provider's start with
`enroll` sealed into the round trip; the callback asks `signin` with
`addPasskey: true`, answered `passkey_needed`, and the rest is the first
passkey above. A first passkey is only ever added right after the provider
vouched.

### A fresh touch

Ada promotes Bob to Owner at 10:02. Her session was confirmed at 08:15.

1. Save sends `PUT /api/members/user:bob@acme.example { role: 'owner' }`
   with `coffre-caller: user:admin@acme.example 0`, the person and
   generation `GET /me` rendered the page for. The vault holds the session
   to that caller (`caller_changed` otherwise), decides Ada may do this,
   then sees `confirmed_at` 08:15 and refuses `fresh_check_required`,
   writing nothing. Someone who may not promote anyone hears `no_access`
   and is asked no touch.
2. The page's API client opens "Confirm it's you", asks `POST
   /api/auth/challenge { act: 'confirm' }` and calls
   `navigator.credentials.get`.
3. `POST /api/auth/confirm`, with the same `coffre-caller`, asks
   `passkey.confirm`. The vault verifies the touch, ends the session, and
   issues a new one confirmed at the challenge's drawing time, with the old
   one's account, epoch and expiry. The app sets the cookie.
4. The page sends Save again, once. At 10:05 Ada makes a service token: no
   prompt. At 10:09, prompted again.

`coffre-caller` reaches the vault as `Presented.expect`, `{ principal,
generation }`, which every operation holds the caller to before deciding,
when it is set. The page sends it on every change, the first try included.
So if another tab signs in as Cy at any point, Save, the step-up or the
retry is refused `caller_changed`, and the page reloads: nothing asked as
Ada is done as Cy. The CLI, tokens and MCP clients send none.

Acts refused together share one dialog and one touch. Under `optional` with
no passkey, the refusal is `add_passkey`, and the dialog offers the
enrollment sign-in with the page as `next`.

An MCP client's change is approved on the person's browser session, so it
meets the same rule as the person's own change, with nothing MCP-specific.

### Linking an account

Ada links her Google account. The link ends at the provider's callback,
which can open no dialog, so the touch is taken before leaving and travels
with the round trip:

1. Account → Link Google asks `POST /api/auth/challenge { act: 'link',
   provider: 'google' }` and calls `navigator.credentials.get`.
2. `POST /api/auth/link { provider, touch }`, same origin, with
   `coffre-caller`. The app seals the touch, when there is one, and the
   caller, when it was sent, into the round trip's pending cookie, and
   answers `{ url }`; the page navigates there itself, as the OAuth consent
   page does (a form whose response redirects off-site breaks the sign-in
   pages' `form-action 'self'`). The start looks up no policy.
3. The callback asks `account.link` with the account, the sealed touch and
   the sealed caller as `Presented.expect`. The vault enforces the policy:
   a touch bound to that session and provider when Ada has a passkey;
   `add_passkey` under `optional` or `required` when she has none; nothing
   under `off`.

The pinned caller covers a tab already stale when the link started: Ada's
Account page, left open while another tab signed in as Cy, links nothing
for Cy. The callback's existing check (the browser still shows the session
that left) covers a switch during the round trip.

A touch is good for five minutes from its drawing; a slower round trip, or
a touch that fails, ends at the callback with "Linking took too long: start
again", having linked nothing. A touch's fields vary too much to bound
by construction, so here the sealing guard above does the work: a sealed
touch whose `Set-Cookie` header would pass 4,096 bytes is refused
`touch_too_long` before leaving: possible with a 1,023-byte credential ID and an RSA-4096 signature,
never with a platform passkey (about 600 bytes).

**The old start goes.** `GET /auth/signin/:provider?link=1`, which an
Account page left open across the deploy still navigates to, answers a page
saying to reload, and never falls through to an ordinary sign-in, which
would replace the browser's session.

Linking is guarded because 0.16's `account.link` binds any verified
account: a thief with Bob's cookie, Bob having no passkey, could otherwise
link their own GitHub, sign in as Bob through it, and enroll a passkey of
theirs.

### Adding, renaming and removing passkeys

Account → Passkeys lists one's own: name, added, last touched.

- **Add another**: a touch of an existing passkey bound to the act, then
  `create()` and `POST /api/passkeys` (`passkey.add`). At most 10. Its own
  touch, not the window: another factor outlives any window.
- **Rename**: `PATCH /api/passkeys/:id`, no touch.
- **Remove**: a touch of a passkey that stays, then `DELETE
  /api/passkeys/:id` (`passkey.remove`). Under `required` the last one is
  refused `last_passkey`; under `optional` it is removed with its own touch.
  It moves the epoch on, which ends every session, CLI session and personal
  token of the person, the asking one included, and their approved terminal
  codes not yet collected; the browser gets a new session at the new epoch,
  confirmed by the touch (or unconfirmed, when none remains). The dialog
  says what ends: "Removing YubiKey 5C signs you out of 3 other sessions
  and ends 1 personal token."
- **Names** come from the AAGUID and a list the UI ships, else "Passkey
  <n>".

The lists and counts follow [the check at every
request](#the-check-at-every-request). Today `liveSessions`
(`packages/server/src/db/queries/signin.ts`) keeps a session of the
person's generation, unrevoked and unexpired, but an epoch move changes
neither column. So it, the personal tokens' list and the removal's counts
add `coalesce(c.epoch, 0) = coalesce(m.epoch, 0)` and the factor rule on
`confirmed_at`, the count and the policy `GET /me` answered: a session a
reset ended is neither listed nor counted again by the next removal. The
predicates apply to the credential that carries them. A handle has no
epoch or `confirmed_at` of its own: `memberTokens` keeps it while its
maker passes them, and a maker-less handle from an earlier release is
judged as an unconfirmed browser session at epoch 0.

Whoever holds two of Ada's factors can race her: a thief with her YubiKey
and her GitHub can remove her iCloud Keychain as she can remove the
YubiKey. An Owner's reset ends that.

### Recovery

- **One passkey lost**: sign in with another and remove it.
- **All lost**: an Owner of the instance, on a fresh session, opens Users →
  Bob → Reset passkeys… (`DELETE /api/members/:member/passkeys`,
  `passkey.remove` with no passkey named). It removes all of Bob's
  passkeys, sets his count to none and moves his epoch on. Only someone
  else's, and only by an Owner who holds a passkey. Bob's next sign-in asks
  for a new one under `required`; under `optional`, he signs in with
  GitHub alone until he adds one from Projects.
- **The last Owner, every passkey lost** (D170, 3): keep two Owners. Failing
  that, the deployer sets `PASSKEYS` to `off` and deploys; Ada signs in
  with GitHub alone, removes the lost passkeys, and the deployer sets it
  back. No command, no exemption. Browser sessions made meanwhile name no
  touch, and stop standing for anyone with a passkey when the policy
  returns; `docs/deployment-auth.md` ends the recovery with reading the log
  for the window.

## What needs a fresh touch

A **fresh session** is a browser session whose `confirmed_at` is within the
last five minutes. Nothing else is fresh: not a CLI session, a personal
token, a handle or an MCP connection.

The vault holds the rule in each operation, after deciding the caller may
do it and before writing. `FRESH` (`packages/vault/src/ops/fresh.ts`) is
typed over every operation, so a new operation that does not say fails the
typecheck. Some answers depend on what the operation decided (a batch of
grants), not just its name. The answers:

- **always**: a fresh session. No passkey yet under `optional`:
  `add_passkey`.
- **holder**: a fresh session if the caller has a passkey.
- **touch**: a touch of its own, bound to the act.
- **touch, else add**: a touch of its own; no passkey yet: `add_passkey`.
- **never**.

Under `off` nothing is asked. Services, CI runs and workloads are never
asked: what they may do is their grants, made by a person with a fresh
touch, so a service holding `grant.manage` (the Terraform provider) keeps
working under `required`.

| Operation | Answer | Why |
|---|---|---|
| `member.put` | always | admits someone, changes a role, makes or unmakes an Owner |
| `member.remove` of an Owner | always | the other way to demote one; anyone else: never |
| `access.grant` giving a role, or admitting or restoring a service account | always | widens reach; a batch that also removes is asked as a whole |
| `access.grant` that only removes from an active member | never | removing access must be quick |
| `policy.change`, `settings.change` | always | what every role holder may do; where service accounts may be set up |
| `token.create` for a service, `token.bind` | always | a service's credential; what CI or a workload signs in with |
| `device.decide` approving | a browser session, then holder | a 30-day CLI session: a CLI session approving another would renew itself without the browser; denying is never |
| `account.link` | touch, else add | another account that signs in as you |
| `passkey.add`, `passkey.remove` of one's own | touch | another factor; everything else signed out |
| `passkey.remove`, a reset | always | someone else's factor |
| `environment.unprotect`, `workload.unfreeze`, `upstream.thaw`, `project.restore`, `environment.restore`, `project.delete`, `environment.delete`, a `secret.write` loosening a sensitive key | always, if Erwin agrees ([question 4](#open-questions-for-erwin)) | each widens reads or cannot be undone |
| `token.create`, a personal token from a browser session | holder, if Erwin agrees | it outlives the browser session |
| everything else: revoking, freezing, every use | never | an incident must be quick |

**From the CLI** these refuse `403 fresh_check_required` under `optional`
and `required`, whether or not the person has a passkey: after the usual
authorization, the vault looks at the credential's kind before the
person's count, and keeps `add_passkey` for a browser session that can
enrol. The CLI says: "This change needs a
passkey touch. Make it in the web app: https://secrets.acme.example/…".
For instance `coffre trust --apply` (`token.bind`), and its preview too,
since `weigh` is the same decision. A personal token is
refused the same way: one that could promote anyone would be the way around
this table.

Notes:

- **A change decided at 4:59 and written seconds later lands**, as in 0.16 a
  credential expiring in between does not stop a change.
- **The prompts are not logged**: `fresh_check_required`, `add_passkey`,
  `touch_required` and `passkey_needed` meet a script on a stolen cookie at
  every try. `touch_failed` and `caller_changed` are logged as any refused
  change (D236).

## The check at every request

`callerOf` (`packages/vault/src/caller.ts`) decides whether a credential
stands. For a person's browser session, CLI session or personal token, it
adds two rules, from values it already reads:

- **The epoch.** The credential's must be the person's, under every policy:
  a removal under `off` signs the person out too.
- **The factor**:

| Policy | Browser session | CLI session, personal token |
|---|---|---|
| `off` | stands | stands |
| `optional` | stands if confirmed, or if the person has no passkey | stands |
| `required` | stands if confirmed | stands if the person has a passkey |

So it reads nothing more, on any request, `/use` included. A handle stands
on the session or token it was made on, so these rules on its maker decide
it. A handle an earlier release made names no maker and stands on its own
row (`callerOf`); it is held to these rules as a browser session at epoch 0
that no touch confirmed. So it stands under `off` and, for someone with no
passkey, under `optional`, until the person's epoch first moves. A refused credential is `unauthenticated`, as any credential that does
not stand: the browser goes to sign in, which asks the touch.

What each rule ends:

- The epoch ends everything from before a first passkey, a removal or a
  reset. Ada adds her first passkey at 09:00: her CLI session from Monday
  is refused from 09:00 on.
- The factor rule ends browser sessions no touch confirmed: those from
  before `required` or `optional` applied to someone, and those from an
  `off` window. Under `required`, a person who never enrolled keeps no CLI
  session or token; once enrolled, everything they hold was issued after
  the enrollment's epoch move.
- `device.redeem` holds the approval the same way: an approval from an older
  epoch collects nothing.

A use answered from the vault's memory of its rows may lag either rule by
`memorySeconds` (2 by default), and during an outage by `outageSeconds`, as
for every revocation in 0.16.

**No race lets a credential through.** Every operation that issues a
person's credential reads the person's row, and its write, under the change
lock, compares that row with what it read ([A change](0.16.md#operations)).
A session issued while a removal commits is either written first, at the
old epoch, and ended by it, or decided again after it.

## The vault's part, in short

- **It checks** every touch against passkey rows under its MAC; the form of
  a new passkey; the epoch and factor rules on every person's credential;
  `FRESH` on every operation; the caller the page expected, when named.
- **It seals** nothing new: the new rows and columns are under the MACs it
  already writes. The app tags challenges and seals the second step's
  cookie with keys derived from its own.
- **The contract keeps its five calls.** It gains, in
  `packages/core/src/changes/passkeys.ts` and the existing files:

```ts
/** The challenge the app drew, and the browser's answer, base64url. */
export type Touch = { origin: string; challenge: string; credential: string; clientData: string; authenticatorData: string; signature: string };
/** A passkey from `create()`: its key as SPKI, its algorithm, and its name. */
export type NewPasskey = { origin: string; challenge: string; credential: string; clientData: string; authenticatorData: string; publicKey: string; algorithm: -8 | -7 | -257; name: string };

// `passkey` absent (as the previous app sends it) or null: the first step.
type Signin = { op: 'signin'; account; session; replaces; passkey?: { touch: Touch } | { add: NewPasskey } | null; addPasskey?: true };
// `touch_required` and `passkey_needed` carry `standing`; the engine keeps it through `refuse` and `refused` (change.ts).
type Standing = { principal: string; generation: number | null; epoch: number; email: string | null; replacing: boolean };
type PasskeyConfirm = { op: 'passkey.confirm'; touch: Touch; session: NewCredential };
type PasskeyAdd = { op: 'passkey.add'; touch: Touch; passkey: NewPasskey };
type PasskeyRename = { op: 'passkey.rename'; passkey: string; name: string };
// One's own: a touch (none under `off`) and the replacing session. `passkey: null`: an Owner's reset, neither.
type PasskeyRemove = { op: 'passkey.remove'; member: string; passkey: string | null; touch: Touch | null; session: NewCredential | null };
// And `touch?: Touch` on `account.link`; `expect?: { principal: string; generation: number }` on `Presented`.

// Absent from the previous vault: no `passkeys` is not `off`.
type Called = { /* … */ generation?: number; passkeys?: { policy: 'off' | 'optional' | 'required'; enrolled: boolean; confirmedAt: string | null } };
```

The rules live in `@coffre/core/passkeys` (the challenge, the act,
`FRESH_MS`, `stands`) and `packages/vault/src/ops/fresh.ts`.
`@coffre/core/access` is unchanged, so `formal/lean` is too.

## What a request costs

`packages/server/test/request-cost.test.ts` holds each route's vault calls
and app statements; the vault's tests hold each operation's round trips (a
change two, a refused one one).

| Request | Vault calls | App statements |
|---|---|---|
| `GET /auth/callback/:provider`, sign-in or linking | 1 `change`, as today (refused when a touch is owed) | 0 |
| `GET /auth/passkey`, `POST /api/auth/challenge`, `POST /api/auth/link` | 0 | 0 |
| `POST /api/auth/passkey` | 1 `change` (`signin`) | 0 |
| `POST /api/auth/confirm` | 1 `change` (`passkey.confirm`) | 0 |
| `GET /api/passkeys` | 1 `caller` | 1 |
| `POST /api/passkeys`, `PATCH` and `DELETE /api/passkeys/:id`, `DELETE /api/members/:member/passkeys` | 1 `change` | 0 |
| `GET /me` | 1 `caller`, as today | 1, as today |
| everything else, `/use` included | as today | as today, and no row more |

| Flow | Vault calls |
|---|---|
| Sign-in with a touch, or with a first passkey | 2 `change` (the first refused) |
| A step-up | the act's twice, plus `passkey.confirm` |
| Linking with a touch | 1 `change`, as today |

Rows: a touch reads one passkey row more, by its unique key; a passkey
change reads the person's live passkeys (10 at most); a removal writes the
person's row and those passkeys, however many sessions they hold.

## API and pages

| Route | Who | Does |
|---|---|---|
| `GET /auth/passkey` | the sign-in's second step | the page, from the passkey cookie |
| `POST /api/auth/passkey` | the same, same origin | the touch or the new passkey; sets the session cookie |
| `POST /api/auth/challenge` | a browser session | a tagged challenge for one act on this session |
| `POST /api/auth/confirm` | a browser session | the step-up; sets the new session cookie |
| `POST /api/auth/link` | a browser session | seals touch and caller, answers the provider's URL |
| `GET /auth/signin/:provider?enroll=1` | a browser session, `optional`, no passkey | the provider's start, enrolling |
| `GET /api/passkeys` | a person's session | their passkeys, the reset notice, what a removal would end |
| `POST /api/passkeys`, `PATCH`/`DELETE /api/passkeys/:id` | a browser session (rename: any person's) | add, rename, remove |
| `DELETE /api/members/:member/passkeys` | an Owner of the instance, fresh | the reset |

Every route taking a browser session requires the same origin, as every
change on one does today. `GET /me` answers `generation` and `passkeys: {
policy, enrolled, confirmedAt }` (or `null` from an old vault). Refusals:
`fresh_check_required`, `add_passkey`, `touch_required`, `touch_failed`
403; `caller_changed`, `signin_changed`, `last_passkey`, `no_passkeys`,
`too_many_passkeys`, `replayed` 409; `cookie_too_long`, `touch_too_long`
400; `passkeys_unsupported` 404 on the routes that ask the vault.

Pages (`packages/ui`), as the 0.15 mock drew them (`git show
origin/0.15-archive:docs/design/passkeys-mock/index.html`):

- **`/auth/passkey`**: one button, the prompt, and what to do on failure.
- **"Confirm it's you"**: a dialog the API client opens on
  `fresh_check_required` from any call. "Touch one of your passkeys to make
  this change. One touch covers changes like it for the next 5 minutes."
  On `add_passkey`, the enrollment sign-in; on `caller_changed`, a reload.
- **Account → Passkeys**: list, Add, Rename, Remove. Under `off`, list and
  remove only, which recovery needs; absent behind Access.
- **Account → Sessions**: when a touch confirmed each session.
- **Users → a person**: their passkey count, and Reset passkeys… for an
  Owner of the instance.
- **Projects**, under `optional` with no passkey: the prompt to add one.

## Audit

| Action | When | Kept |
|---|---|---|
| `sign_in` | as today; names the passkey touched or added | when it adds a passkey, binds an account or makes an Owner (D231) |
| `passkey.confirm` | a step-up | ages out, as a sign-in |
| `passkey.add`, `passkey.rename` | | kept |
| `passkey.remove` | its person removes one | kept, with the new epoch |
| `passkey.reset` | an Owner resets someone's | kept, with the passkeys and the new epoch |

`account.link` names the passkey its touch used. An act let through on a
fresh session needs nothing more: its entry names its credential, whose
`passkey.confirm` names the touch. Each action gets its sentence in the
UI's `TEMPLATES` in the pull request that adds it.

## Tests

- **The verifier** (`packages/vault/test/passkeys.test.ts`): the W3C's
  examples and a software authenticator of the tests' own (Node's crypto
  and the fixed byte layout, no CBOR), one negative case per check, each
  size one byte over, and properties (`@hegeldev/hegel`): any flipped bit
  in the signed bytes (authenticator data, client data, signature),
  another origin or relying party, a challenge for another act or too old,
  all fail.
- **The operations** (`packages/vault/test/`): both steps of `signin`, the
  four new operations, both rules over every policy, count and epoch; every
  row of `FRESH`, refused then let through, and refused for a CLI session
  and a personal token; a service with `grant.manage` let through under
  `required`; the count held to the rows (`tampered`); the second step
  after a reset or readmission (`signin_changed`); the second step whose
  replaced session, unrevoked at step 1, another sign-in revoked between
  the read and the write, `signin_changed` with no session issued; the same
  session expiring between the read and the write instead, issued; a
  member bound at step 1 and removed (or removed and readmitted) before
  step 4, `signin_changed`, not `not_registered`; a
  sign-in whose cookie's session was revoked from another browser before
  step 1, issued; a second step whose `replacing` or `email` differs from
  the first's, `signin_changed`; a member with passkeys removed and readmitted, asked to add one,
  not to touch one; a `device.decide` approval from a CLI session refused
  under `optional` and `required`, its denial let through; a maker-less
  handle on `/use` refused after a first passkey and under `required`; `confirmed_at` equal to the
  challenge's drawing time; `expect` held on a first try and a retry; a
  removal racing an issue; a code approved before a reset and redeemed
  after, `denied`; `standing` read through the public `vault.change`; a
  second step whose answer's kind is not the first's `step` (`touch_failed`
  from the digest's other-step retry), tested apart from a reset or another
  tab binding the account between the steps (`signin_changed`); a
  challenge that passes `check` and expires before `decide`, refused, on a
  first try and on a retry; a duplicate completion after the first moved
  the epoch, `signin_changed`, and one that reaches the spend, `replayed`.
- **The server** (`packages/server/test/`): a challenge with a bad tag, or
  one drawn by hand a minute ahead, refused before the vault is asked; the
  second step `signin_changed` when the browser's session changed; two
  pending sign-ins of the same person, each answer posted to
  `POST /api/auth/passkey` with the other's cookie, neither setting a
  session cookie (the app sends the cookie's challenge, not the
  request's); an assertion posted to an `enroll` cookie and a new
  credential to an `assert` one, `touch_failed` with no vault call; the
  cap's boundary, through the whole provider round trip: a `next` whose
  JSON is 512 bytes kept, 513 (a backslash more) landing on `/projects`,
  and at the cap, with a 255-character subject of characters JSON escapes
  (and again of multibyte ones), a 256-character address and `enroll`,
  both cookies' headers under 4,096 bytes and the callback past
  `state_mismatch`; a custom provider whose `state` pushes the header to
  4,097 bytes, `cookie_too_long` at the start with no redirect; a userHandle naming nobody, ignored; the link start
  sealing touch and caller without a policy lookup; a sealed touch over
  4,096 bytes, `touch_too_long`; `account.link` `caller_changed` for a
  stale tab; `?link=1` answering the reload page and never signing in;
  Account → Sessions and a removal's counts after a reset, leaving out the
  sessions it ended; a handle made after enrollment listed while its maker
  stands and dropped once its maker is ended.
- **Mixed versions**: the new app against a double of the previous vault
  (no `passkeys`, no `generation`): no `coffre-caller`, the vault-backed
  passkey routes `404`, linking and sign-in as today; the new vault fed the
  previous app's requests under `off` (its `signin` exactly as today's
  callback sends it, with no `passkey` field), writing no new column.
- **The CLI**: `403 fresh_check_required` and `add_passkey` print the web
  app's address.
- **Costs**: every new route in `request-cost.test.ts`; a sign-in with a
  touch in workerd (`app-workers.test.ts`), so the platform's WebCrypto
  verifies.
- **Schema**: `pnpm test:schema` and `pnpm test:upgrade`.
- **Conformance** (`packages/conformance/src/checks/passkeys.ts`): the
  harness's headless Chrome gets a virtual authenticator over DevTools
  (`WebAuthn.addVirtualAuthenticator`, resident keys and UV), and the
  harness's public origin moves to `http://localhost:<port>`. Each a check:
  1. An answer for another origin or relying party is refused; one sent
     twice signs in once; another member's passkey answers nothing.
  2. A touch for one act does nothing for another, or from another session.
  3. An answer without UV is refused.
  4. A sign-in stopped before the passkey leaves no session, identity,
     passkey or member.
  5. Under `required`, an unconfirmed browser session is `401`; the
     configured Owner on an empty database signs in, enrolls, and signs in
     again.
  6. Every **always** operation refuses a session confirmed over five
     minutes ago, a CLI session and a personal token, and changes nothing.
  7. After a step-up the old session is `401`; a step-up from a tab whose
     cookie became another person's is `caller_changed`.
  8. A removed passkey signs nobody in; after a removal every credential of
     its person but the new browser session is `401`; a terminal approved
     before it collects nothing.
  9. Under `optional`, a person with no passkey cannot link; one with a
     passkey links with a touch through the page's own navigation under the
     deployment's CSP.
  10. Under `optional`, an Owner with no passkey enrolls at sign-in; a
      Developer does not; the Projects prompt enrolls.
  11. `/use`, services, CI, `grant.manage` and workload sign-in work under
      `required`.
  12. A browser session made under `off` is `401` once the policy is back,
      for anyone with a passkey.
- **The dev loop**: `pnpm dev` serves `http://localhost:<port>`;
  `COFFRE_DEV_PASSKEYS` sets the policy (`optional` unless said), and the
  seed signs its Owner in with the software authenticator.

## `formal/`

One model, `formal/quint/passkeys.qnt`, beside `change.qnt`. Passkeys add
no lock, but they add conditions an issue must see again under the lock.

- **It models** one person (count, generation, epoch), browser sessions
  with their epoch and `confirmed_at`, approvals with their epoch, a
  policy, and these steps: a sign-in's first step and its second; a
  step-up; an approval and its collection; a removal, a reset, a
  readmission; another tab's sign-in; a policy change.
- **It must hold**: no issue commits from a snapshot of the person's row
  that is not the row at its commit; no credential at an old epoch stands;
  no approval from an old epoch is collected; no second step completes
  across a reset, a readmission or the revocation of the session it
  replaces;
  under `required`, no unconfirmed browser session stands; a second step
  whose predecessor was revoked at its first step, or expires after it, is
  not refused for that predecessor (it may still be for a standing another
  completion moved).
- **It must fail**, each with one protection off: an issue that does not
  compare the person's row; a collection that ignores the approval's
  epoch; an epoch a reset sets back; a second step not bound to its first;
  a second step that tolerates a revoked `replaces`.
- **It runs** by hand, as `formal/quint/README.md` says of 0.16's models
  until `pnpm formal` takes them: `quint verify passkeys.qnt --main
  passkeysSound --invariant safe --backend tlc` passes, each failing module
  fails.

A challenge spent once is the `once` an exchange already relies on, and the
fresh rule is a decision on one row and the time: neither needs a model.

## What 0.15 decided, kept and dropped

Kept: a second factor only; no TOTP or SMS; the three policies and Owners
enrolling under `optional`; one five-minute window; a step-up issuing a new
session with the old one's expiry; a removal touched by a passkey that
stays; a first passkey only in a sign-in; signing out everywhere on a
removal (D170, 7); `coffre-caller`, now on every change a page asks;
the Owner's reset; recovery by `off` and a deploy (D170, 3); nothing behind
Access; reads never guarded; attestation `none`; Ed25519, ES256, RS256; UV
required; 10 passkeys at most; rows never deleted.

| 0.15 | 0.16 | Why |
|---|---|---|
| The app decides (D170, 8) | The vault decides | 0.16's app decides no access, and only the vault can trust a passkey's row ([question 1](#open-questions-for-erwin)) |
| `FRESH_ROUTES`, over routes | `FRESH`, over vault operations | one table covers every route, and an operation's own read decides the batch cases |
| A per-person advisory lock (`Factor.tla`) | The change engine and an epoch | 0.16 changes already compare what they read under one lock |
| Revoking each credential on removal | One epoch | one row written, whatever the person holds |
| Sealed states per purpose, a replay mark and a counter | A tagged challenge carrying its time and act, spent once | nothing stored per passkey; synced passkeys keep their counter at 0 anyway |
| `passkey_id` on credentials, device logins, MCP connections | `confirmed_at` on browser sessions | one column answers what the rules ask |
| A CBOR/COSE verifier | A verifier with no CBOR | the browser hands over SPKI |
| Terminal and MCP approvals with a touch of their own; a CLI step-up | Web app only: approving a terminal takes a fresh session; the CLI is refused and pointed at the web app | Erwin, 2026-12-01: passkeys are a web app thing; the CLI and MCP machinery cost more than it bought |
| A choice of relying party | The public URL's host | rare, and it can come back as one field |

## Build: the pull requests

Each merges alone with its tests and changes nothing anyone sees: the
`passkeys` option stays out of the vault's public configuration until the
last one.

1. **Storage and the verifier.** `0023_passkeys`, `schema.ts`, the grants;
   every full-row write of `principals`, `credentials` and `device_logins`
   setting the new columns to `null` (`Fresh<T>` in
   `packages/vault/src/rows.ts` names every nullable column), so the PR
   builds alone; PR 2 writes their values;
   `packages/vault/src/passkeys.ts`; `@coffre/core/passkeys` (challenge,
   act, `stands`); the software authenticator; the verifier's tests and its
   CPU in workerd.
2. **Sign-in and the rules.** `stands` in `callerOf` and `device.redeem`;
   the epochs copied on issue; `Called.passkeys` and `generation`;
   `Presented.expect`; `signin`'s two steps with `standing` and the strict
   `replaces`; `passkey.confirm`; the challenge's tag; the sign-in routes;
   the old-vault handling; `passkeys.qnt`.
3. **Fresh touches and managing passkeys.** `FRESH` in every operation;
   `passkey.add`, `rename`, `remove`, the reset; linking's touch and `POST
   /api/auth/link`; `?enroll=1`; the CLI's message on
   `fresh_check_required`; the log actions.
4. **Pages, conformance and the switch.** The pages; the dev stack and
   conformance on `localhost`; `checks/passkeys.ts`; the `passkeys` option
   made public and `coffre init` writing it; `docs/deployment-auth.md`
   (policy, rollout, rollback limit, recovery), `docs/architecture.md`,
   0.16.md's tables, `CHANGELOG.md`.

PRs 2 and 3 carry the security and want their own review rounds.

## Open questions for Erwin

1. **The vault enforces passkeys, not the app.** D170, 8 chose the app,
   pending "the vault's next model"; 0.16 is that model. *Recommendation:
   the vault.*
2. **User verification required** (D170, 5). Ada leaves her laptop unlocked
   with her YubiKey in: with `required`, someone at her desk needs her PIN
   to touch; with `preferred`, a tap is enough. Cost: a key without a PIN
   asks to set one once. *Recommendation: required.*
3. **The policy when a deployment leaves it out.** `optional` by default
   would, on upgrade, have every Owner enroll at their next sign-in with
   nothing in their config saying so. *Recommendation: `off` when left out;
   `coffre init` writes `optional`.*
4. **What else a fresh touch guards.** Your scope is roles, Owners, members
   and service credentials; this design adds linking an account (it closes
   a way for a stolen cookie to enroll a passkey) and approving a terminal.
   0.15 also guarded unprotecting an environment, lifting a freeze,
   deleting a project or an environment, loosening a sensitive key, and a
   personal token made in the browser; restoring an archived project or
   environment reopens its values to existing grants the same way. *Recommendation: guard them all; it
   costs a touch at most every five minutes, and from the CLI it means
   using the web app for them.*
5. **No WebAuthn library.** About 150 lines of coffre's own over
   `@passwordless-id/webauthn` 2.4.1 or `@simplewebauthn/server`.
   *Recommendation: our own.*
6. **A first passkey ends CLI sessions and personal tokens**, not only
   browser sessions (D170, 7 says sessions). Bob's personal token feeding a
   local proxy stops when he enrolls; keeping it would also keep a token an
   attacker made with his stolen GitHub, for up to a week.
   *Recommendation: end them; integrations meant to outlive a person's
   sign-out run on a service's token.*

## Decisions

To be numbered when Erwin answers the questions above. D170 stands, but for
its 8, which question 1 replaces, its 5, which question 2 asks again, and
its 1 and 9 (terminal and MCP touches): passkeys are a web app thing
(Erwin, 2026-12-01).
