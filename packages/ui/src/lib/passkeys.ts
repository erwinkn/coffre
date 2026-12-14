import type { CoffreClient } from '@coffre/client';
import { useSyncExternalStore } from 'react';

import { assertPasskey, createPasskey, isWebAuthnSupported } from './webauthn';

export async function confirmSession(client: CoffreClient): Promise<void> {
  const options = await client.passkeys.challenge('confirm');
  await client.passkeys.confirm(await assertPasskey(options));
}

export async function addPasskey(client: CoffreClient, { name, index }: { name?: string; index?: number } = {}) {
  const options = await client.passkeys.challenge('add');
  return client.passkeys.add(await createPasskey({
    ...options,
    ...(name === undefined ? {} : { name }),
    ...(index === undefined ? {} : { index }),
  }));
}

const unchanging = () => () => {};
const assumed = () => true;

export function useWebAuthnSupported(): boolean {
  return useSyncExternalStore(unchanging, isWebAuthnSupported, assumed);
}
