// The data a deployment or stored row supplies. Each object is closed so a
// misspelled restriction (or a field that only code can supply) fails here.
import { z } from 'zod';

export const keyReference = /^\{[A-Za-z_][A-Za-z0-9_]{0,127}\}$/;

const text = z.string();
const strings = z.array(text);
const methods = z.array(text.transform((method) => method.toUpperCase()));
const limit = z.strictObject({ perMinute: z.number().optional(), perDay: z.number().optional() }).optional();
const key = { key: text, limit };
const encoding = z.enum(['hex', 'base64', 'base64url']);
const hmacHash = z.enum(['sha256', 'sha512']);
const hmac = z.strictObject({
  kind: z.literal('hmac'), ...key, encoding, keyEncoding: encoding.optional(), hash: hmacHash.optional(), prefix: text.optional(), maxBytes: z.number().optional(), hkdf: z.boolean().optional(), multiVersion: z.boolean().optional(),
});
const inject = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('header'), name: text.transform((name) => name.toLowerCase()), template: text }),
  z.strictObject({ kind: z.enum(['form', 'json', 'query']), name: text, template: text }),
  z.strictObject({ kind: z.literal('path'), template: text }),
  z.strictObject({ kind: z.literal('basic'), user: text, password: text }),
  z.strictObject({ kind: z.literal('sigv4'), accessKeyId: text, secretAccessKey: text, sessionToken: text.optional(), region: text, service: text }),
]);
const placeholder = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('jwt'), claims: strings }),
  z.strictObject({ kind: z.literal('prefix'), prefix: text }),
]);
const rule = z.strictObject({ verdict: z.enum(['allow', 'deny']), methods: z.union([z.literal('*'), methods]), path: text });
export const definitionSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('credential'), name: text, upstream: z.union([text, z.record(text, text)]), inject, placeholder: placeholder.optional(), methods: methods.optional(), paths: strings.optional(), rules: z.array(rule).optional(), limit }),
  z.strictObject({ kind: z.literal('tunnel'), name: text, key: text, hosts: strings.optional() }),
  z.strictObject({ kind: z.literal('signer'), name: text, signer: z.discriminatedUnion('kind', [hmac, z.strictObject({ kind: z.literal('private-key'), ...key })]) }),
  z.strictObject({ kind: z.literal('verifier'), name: text, verifier: hmac }),
  z.strictObject({ kind: z.literal('cipher'), name: text, cipher: z.strictObject({ kind: z.literal('aes-gcm'), ...key, keyEncoding: encoding, maxBytes: z.number().optional(), hkdf: z.boolean().optional() }) }),
]);

export type Definition = z.infer<typeof definitionSchema>;

export function parseDefinition(input: unknown): Definition {
  const parsed = definitionSchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0]!;
    const name = input && typeof input === 'object' && 'name' in input && typeof input.name === 'string' ? input.name : 'definition';
    throw new Error(`credentialProxy: ${name} ${issue.path.join('.')}: ${issue.message}`);
  }
  const definition = parsed.data;
  // Sort dynamic keys too (per-environment upstreams). Leave arrays in order.
  return JSON.parse(JSON.stringify(definition, (_, value: unknown) =>
    value && typeof value === 'object' && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
      : value));
}
