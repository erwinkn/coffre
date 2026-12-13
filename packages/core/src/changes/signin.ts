import type { ScopeByPath } from '../schemas.ts';
import type { NewPasskey, Touch } from '../passkeys.ts';
export type SigninChanges = Signin | CredentialEnd | AccountLink | AccountUnlink | TokenCreate | DeviceStart | DeviceDecide | DeviceRedeem;

export type SigninAnswers = {
  signin: Issued;
  'credential.end': { credential: string };
  'account.link': { identity: string };
  'account.unlink': { identity: string };
  'token.create': Issued & { scope: ScopeByPath; withheld?: string[] };
  'device.start': { deviceLogin: string; expiresAt: string };
  'device.decide': { deviceLogin: string };
  'device.redeem': Issued;
};

export type Unasked = 'signin' | 'device.start' | 'device.redeem';

export type Account = { provider: string; issuer: string; subject: string; emails: string[] };

export type NewCredential = { token: string; minutes: number; label: string | null };

export type Issued = { principal: string; credential: string; expiresAt: string };

export type Signin = { op: 'signin'; passkey?: { origin: string; touch: Touch } | { origin: string; add: NewPasskey }; account: Account; session: NewCredential; replaces: string | null };

export type CredentialEnd = { op: 'credential.end' } & ({ credential: null; of: null } | { credential: string; of: null | 'handle' | { member: string } });

export type AccountLink = { op: 'account.link'; account: Account };

export type AccountUnlink = { op: 'account.unlink'; identity: string };

export type TokenCreate = { op: 'token.create'; credential: NewCredential; hint: string } & (
  | { kind: 'personal'; member: string; scope: ScopeByPath }
  | { kind: 'handle'; paths: string[] }
  | { kind: 'service'; member: string; scope: ScopeByPath | null }
);

export type DeviceStart = { op: 'device.start'; code: string; userCode: string; label: string | null };

export type DeviceDecide = { op: 'device.decide'; userCode: string; approve: boolean };

export type DeviceRedeem = { op: 'device.redeem'; code: string; session: { token: string; minutes: number } };
