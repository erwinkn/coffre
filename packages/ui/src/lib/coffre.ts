import { CoffreError, type CoffreClient } from '@coffre/client';
import { useRouter } from '@tanstack/react-router';

import type { CoffreContext } from '../options';

export function useCoffre(): CoffreClient {
  return (useRouter().options.context as CoffreContext).coffre;
}

export class Refusal extends Error {}

type Failure = { ok: false; error: string; signedOut: boolean };

export function statusOf(error: unknown): number | undefined {
  return error instanceof CoffreError ? error.status : undefined;
}

const PASSKEY_REFUSALS: Record<string, string> = {
  fresh_check_required: 'This change needs a recent passkey check. Confirm it’s you with your passkey, then retry.',
  add_passkey: 'This change needs a passkey. Add one in Account › Passkeys, then retry.',
  touch_failed: 'The passkey could not be verified. Nothing was changed; try again.',
  last_passkey: 'This instance requires a passkey, so your last one stays. Add another before you remove it.',
  no_passkeys: 'There is no passkey to remove.',
  too_many_passkeys: 'coffre keeps at most ten passkeys a person. Remove one before you add another.',
  touch_required: 'You already have a passkey here: sign in again, and use it.',
  passkey_needed: 'This coffre needs a passkey to sign you in. Sign in again to add one.',
  unknown_credential: 'This passkey is not one of yours on this coffre. Use another, or sign in again.',
  replayed: 'This passkey answer was already used. Sign in again.',
};

export function failureMessage(error: unknown): string {
  if (error instanceof Refusal) return error.message;
  if (!(error instanceof CoffreError)) return 'The request could not be sent. Nothing was changed.';
  if (error.status === 401) return 'Your session has ended. Sign in again, then retry.';
  if (error.code === 'cross_origin') return 'coffre refused a change that did not come from this page. Reload, then retry.';
  if (error.code === 'vault_refused' && error.reason === 'not_allowed') return error.message;
  const passkey = error.reason === undefined ? undefined : PASSKEY_REFUSALS[error.reason];
  if (passkey !== undefined) return passkey;
  if (error.status === 403) {
    return 'You hold no grant that covers this. Someone with grant.manage on the project can add one.';
  }
  if (error.status === 404) return 'Not found. It may have been renamed or archived.';
  if (error.status === 400 || error.status === 409) return error.message;
  return 'coffre is unavailable. Nothing was read or written.';
}

export function uiFailure(error: unknown): Failure {
  return { ok: false, error: failureMessage(error), signedOut: statusOf(error) === 401 };
}

export async function uiResult<T extends object>(
  operation: () => Promise<T>,
): Promise<({ ok: true } & T) | Failure> {
  try {
    return { ok: true, ...(await operation()) };
  } catch (error) {
    return uiFailure(error);
  }
}

export function memberRef(principalType: 'user' | 'service', principalId: string): string {
  return `${principalType === 'user' ? 'user' : 'token'}:${principalId}`;
}
