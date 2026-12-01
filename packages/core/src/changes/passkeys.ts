import type { NewPasskey, Touch } from '../passkeys.ts';
import type { NewCredential } from './signin.ts';

export type PasskeyChanges =
  | { op: 'passkey.confirm'; origin: string; touch: Touch }
  | { op: 'passkey.extend' }
  | { op: 'passkey.add'; origin: string; passkey: NewPasskey }
  | { op: 'passkey.rename'; passkey: string; name: string }
  | { op: 'passkey.remove'; member: string; passkey: string | null; session?: NewCredential | null };

export type PasskeyAnswers = {
  'passkey.confirm': { confirmedAt: string };
  'passkey.extend': { extended: boolean; confirmedAt: string | null };
  'passkey.add': { id: string; name: string; createdAt: string };
  'passkey.rename': { id: string; name: string };
  'passkey.remove': { remaining: number };
};
