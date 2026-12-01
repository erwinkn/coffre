import { z } from 'zod';
import { ApiError } from './api/errors.ts';

const ceremony = z.object({
  origin: z.string(), challenge: z.string(), credential: z.string(), clientData: z.string(), authenticatorData: z.string(),
});
export const touchBody = z.object({ touch: ceremony.extend({ signature: z.string() }) }).strict();
export const registrationBody = z.object({ passkey: ceremony.extend({
  publicKey: z.string(), algorithm: z.union([z.literal(-8), z.literal(-7), z.literal(-257)]), name: z.string(),
}) }).strict();

export const unsupported = () => new ApiError('not_found', 'this vault does not support passkeys', 'passkeys_unsupported');

export function challengeOptions(publicUrl: string, userName: string) {
  const { hostname: rpId, origin } = new URL(publicUrl);
  return { rpId, origin, userName };
}
