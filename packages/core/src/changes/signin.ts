import type { NewPasskey, Touch } from '../passkeys.ts';
/**
 * The changes of sign-in and of credentials (`packages/vault/src/ops/signin.ts`).
 */
export type SigninChanges = Signin | CredentialEnd | AccountLink | AccountUnlink | TokenCreate | DeviceStart | DeviceDecide | DeviceRedeem;

export type SigninAnswers = {
  signin: Issued;
  /** The credential ended. */
  'credential.end': { credential: string };
  /** The identity the account is bound by. */
  'account.link': { identity: string };
  'account.unlink': { identity: string };
  /**
   * The token made, and what it reaches, each place by its path and the
   * role there; a service's, the places of those whose sensitive values it
   * will not read (`withheld`, R32), as `token.bind` answers them.
   */
  'token.create': Issued & { scope: Record<string, string>; withheld?: string[] };
  /** The device login, and when its codes stop being good, ISO 8601. */
  'device.start': { deviceLogin: string; expiresAt: string };
  /** The device login decided. */
  'device.decide': { deviceLogin: string };
  /** The CLI's session. */
  'device.redeem': Issued;
};

/**
 * The operations nobody asks: no credential comes with them, only where
 * their request came from (`Trace`). Each rests on what the app verified,
 * or on a secret of its own (a device code).
 */
export type Unasked = 'signin' | 'device.start' | 'device.redeem';

/**
 * An account at a sign-in provider, as the app verified it with the
 * provider: the vault takes it on the app's word, and its entry says so.
 * `issuer` is the hash the app keeps a provider's issuer by; `emails` are
 * the addresses the provider verified, lowercase, its primary one first, 20
 * at most.
 */
export type Account = { provider: string; issuer: string; subject: string; emails: string[] };

/**
 * A credential to make. The app draws its token and sends the SHA-256,
 * lowercase hex: the vault never sees a token. `minutes` is how long it
 * lasts, within what its kind may.
 */
export type NewCredential = { token: string; minutes: number; label: string | null };

/** A credential made: whose it is, its id, and when it ends, ISO 8601. */
export type Issued = { principal: string; credential: string; expiresAt: string };

/**
 * A person signs in to a browser with an account the app verified.
 *
 * - The account is bound, its identity not revoked: its member signs in,
 *   if they are active and of the generation it was bound in
 *   (`deactivated` otherwise).
 * - The account is new: the first of its emails that names a member names
 *   who it is (`not_registered` for none). They must be active
 *   (`deactivated`) and have no account yet (`account_mismatch`: they sign
 *   in with the one they have, and link this one). It is bound to them.
 * - An email the vault's configuration names an Owner is a member whatever
 *   the rows say: made one, or made an active Owner of the whole instance
 *   again, in the same change.
 * - Before the vault has adopted the database nobody signs in
 *   (`adopting`, for the app to answer 503). A row the decision would read
 *   that is there and not the vault's refuses it (`tampered`).
 *
 * `replaces` is the SHA-256 of the session token the browser showed, if it
 * showed one: that session ends in the same change, whoever's it was.
 */
export type Signin = { op: 'signin'; passkey?: { origin: string; touch: Touch } | { origin: string; add: NewPasskey }; account: Account; session: NewCredential; replaces: string | null };

/**
 * End a credential: write its row revoked. Ending one that is already
 * ended, expired, not there or not the caller's to end is one refusal,
 * `unknown_credential`, which does not say which.
 *
 * - `credential` null: the one the request came in on, signing out
 *   (`sign_out`). Any credential that stands signs itself out but a
 *   handle, which is the proxy's; one that does not is told
 *   `unauthenticated`, which the app answers as signed out all the same.
 * - `credential` an id (`token.revoke`), by what the route named it as
 *   (`of`), and by the callers 0.14.7's route reached: no personal token
 *   but on the handles route. A credential with a scope holds nothing of
 *   the instance's own (`runsInstance` in @coffre/core/access), so a
 *   service's token ends its own service's alone, or one of a service it
 *   manages:
 *   - `of` null: one of the caller's own, any kind, or anyone's for whoever
 *     runs the instance (`DELETE /sessions/:id`, which a workload's session
 *     does not reach);
 *   - `of` `'handle'`: a handle of the caller's own, and nothing else, on
 *     a personal token too (`DELETE /handles/:id`, `coffre run` ending its
 *     own);
 *   - `of` a member: a token or a workload's session of that member
 *     (`DELETE /members/:member/tokens/:id`): theirs, for a person who
 *     manages the service account (`managesService`), or for whoever runs
 *     the instance.
 */
export type CredentialEnd = { op: 'credential.end' } & ({ credential: null; of: null } | { credential: string; of: null | 'handle' | { member: string } });

/**
 * A person, on a browser session, binds a second account the app verified
 * to themselves. Refused `already_linked` if the account is bound to
 * anyone, themselves included.
 */
export type AccountLink = { op: 'account.link'; account: Account };

/**
 * The caller revokes one of their own accounts, by its identity's id
 * (`unknown_identity` for one that is not theirs, or not bound). The
 * sessions it opened end with it, with no write: the rule that reads them
 * refuses a session whose account is revoked. Their last account too: they
 * sign in again with any account a verified email of theirs names, as the
 * first time.
 */
export type AccountUnlink = { op: 'account.unlink'; identity: string };

/**
 * Make a token (`token.create`), one of three kinds. The app draws it and
 * sends its SHA-256 (`credential`), and its hint as the token's list shows it,
 * its kind's prefix and its last four characters (`coffre_pat_…x7Qd`). Its
 * scope is sealed on its row, each place by id with what its role held
 * there as it was made, and never changes after: a request made with it
 * holds what both that and its member hold then. A credential with a
 * scope never makes one, but a personal token a handle; a personal token
 * asking for a personal token is told what it is (`personal_token`), whoever
 * it names; a workload's session makes none (`workload_cannot_issue`).
 *
 * - `personal`: a person, on a session, for themselves (`member`, the route's
 *   `user:<email>`: anyone else's is `no_access`, as 0.14.7 refused a person
 *   making another's); a label, a week at most, and a scope by path (`{ "market/dev": "viewer" }`), each role one
 *   that manages no access and that they hold all of at its place now, in
 *   a project's protected environments too (0.14.7's `personalScope`).
 * - `handle`: a person, on a session or a personal token of theirs, for
 *   the proxy; a label, a week at most
 *   and never past the token it is made on, and the environments it stands
 *   in for by path, `@me` for the person's personal config of one. It
 *   reaches each, and each parent it inherits from that they read or use,
 *   reading where they read and using where they only use.
 * - `service`: a token of the service account `member`, for whoever
 *   manages it (`issuesCredential`); a label or none, 366 days at most, and
 *   the scope asked or, `scope` null, every grant it holds. Each place
 *   reads the sensitive values there only if the caller is an Owner of its
 *   project (`ownsProject`, R32). Refused `use_only` on an instance whose
 *   services sign in with a key only.
 *
 * A place that is not there and one beyond the caller are one refusal,
 * `no_access`; a role there is not, or one its place does not take,
 * `invalid`; a service's token with nothing to reach, `no_grants`.
 */
export type TokenCreate = { op: 'token.create'; credential: NewCredential; hint: string } & (
  | { kind: 'personal'; member: string; scope: Record<string, string> }
  | { kind: 'handle'; paths: string[] }
  | { kind: 'service'; member: string; scope: Record<string, string> | null }
);

/**
 * A CLI asks to be signed in from a browser (RFC 8628, `coffre login`).
 * The app draws both codes: the device code, which only the CLI holds and
 * the vault has by its SHA-256 (`code`, lowercase hex), and the user code
 * a person types in their browser (`USER_CODE` in @coffre/core/access).
 * `label` is what the CLI calls itself, as the person approving it sees
 * it. It waits 10 minutes for a decision (`DEVICE_TTL_SECONDS`).
 *
 * Refused `taken` when a row holds either code already, expired or not:
 * the app draws again. Before the vault has adopted the database,
 * `adopting`; with an instance's row that is not the vault's, `tampered`.
 * How many wait at once is the app's to cap, before it asks.
 */
export type DeviceStart = { op: 'device.start'; code: string; userCode: string; label: string | null };

/**
 * A person, on a session of theirs, approves or denies a device login by
 * the user code it shows (`device.approve`, `device.deny`): approved, the
 * CLI that holds its device code collects a session of theirs. One that is
 * not there, decided, or past its 10 minutes is refused `unknown_code`;
 * a token, a service account's or a person's, `no_access`.
 */
export type DeviceDecide = { op: 'device.decide'; userCode: string; approve: boolean };

/**
 * The CLI collects its session, by its device code's SHA-256 (`code`): once
 * a person approved its device login, within its 10 minutes, and once. The
 * session is the approver's, of the generation they approved it in, for
 * `minutes` (365 days at most), labelled as the CLI called itself.
 *
 * The CLI polls until then. Refused, writing nothing (RFC 8628's errors):
 * `pending` while nobody has decided; `denied` once someone denied it, or
 * when its approver is no longer an active member of the generation they
 * approved it in; `expired` for one that is past its 10 minutes, collected
 * already, or not there. `adopting` and `tampered` as for a sign-in, and
 * `tampered` for a device login or its approver written behind the vault.
 */
export type DeviceRedeem = { op: 'device.redeem'; code: string; session: { token: string; minutes: number } };
