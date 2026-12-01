// The ceremonies the pages run against the API: a challenge from the
// server, the device's answer (`webauthn.ts`), and the API's verdict.
import type { CoffreClient } from '@coffre/client';
import { useSyncExternalStore } from 'react';

import { assertPasskey, createPasskey, isWebAuthnSupported } from './webauthn';

/** Touch a passkey to confirm this browser session: sensitive changes then go ahead for 30 minutes, renewed while you stay active. */
export async function confirmSession(client: CoffreClient): Promise<void> {
  const options = await client.passkeys.challenge('confirm');
  await client.passkeys.confirm(await assertPasskey(options));
}

/** Make a passkey on this device and add it to your account. A first passkey also confirms this session. */
export async function addPasskey(client: CoffreClient, { name, index }: { name?: string; index?: number } = {}) {
  const options = await client.passkeys.challenge('add');
  return client.passkeys.add(await createPasskey({ ...options, name, index }));
}

const unchanging = () => () => {};
const assumed = () => true;

/** Whether this browser can use passkeys here: assumed on the server, so the page hydrates as it rendered, then asked. */
export function useWebAuthnSupported(): boolean {
  return useSyncExternalStore(unchanging, isWebAuthnSupported, assumed);
}
