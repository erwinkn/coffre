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
export type HmacDefinition = z.infer<typeof hmac>;
export type CipherDefinition = Extract<Definition, { kind: 'cipher' }>['cipher'];

type LimitDef = NonNullable<HmacDefinition['limit']>;
const sortLimit = (value: LimitDef | undefined): LimitDef | undefined =>
  value === undefined ? undefined : {
    ...(value.perDay === undefined ? {} : { perDay: value.perDay }),
    ...(value.perMinute === undefined ? {} : { perMinute: value.perMinute }),
  };

const sortHmac = (h: HmacDefinition): HmacDefinition => {
  const lim = sortLimit(h.limit);
  return {
    encoding: h.encoding,
    ...(h.hash === undefined ? {} : { hash: h.hash }),
    ...(h.hkdf === undefined ? {} : { hkdf: h.hkdf }),
    key: h.key,
    ...(h.keyEncoding === undefined ? {} : { keyEncoding: h.keyEncoding }),
    kind: h.kind,
    ...(lim === undefined ? {} : { limit: lim }),
    ...(h.maxBytes === undefined ? {} : { maxBytes: h.maxBytes }),
    ...(h.multiVersion === undefined ? {} : { multiVersion: h.multiVersion }),
    ...(h.prefix === undefined ? {} : { prefix: h.prefix }),
  };
};

const sortInject = (i: z.infer<typeof inject>): z.infer<typeof inject> => {
  switch (i.kind) {
    case 'header':
    case 'form':
    case 'json':
    case 'query':
      return { kind: i.kind, name: i.name, template: i.template };
    case 'path':
      return { kind: i.kind, template: i.template };
    case 'basic':
      return { kind: i.kind, password: i.password, user: i.user };
    case 'sigv4':
      return {
        accessKeyId: i.accessKeyId,
        kind: i.kind,
        region: i.region,
        secretAccessKey: i.secretAccessKey,
        service: i.service,
        ...(i.sessionToken === undefined ? {} : { sessionToken: i.sessionToken }),
      };
  }
};

const sortPlaceholder = (p: z.infer<typeof placeholder>): z.infer<typeof placeholder> =>
  p.kind === 'jwt' ? { claims: [...p.claims], kind: p.kind } : { kind: p.kind, prefix: p.prefix };

function canonicalizeDefinition(def: Definition): Definition {
  switch (def.kind) {
    case 'credential': {
      const lim = sortLimit(def.limit);
      const upstream = typeof def.upstream === 'string'
        ? def.upstream
        : Object.fromEntries(Object.entries(def.upstream).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
      return {
        inject: sortInject(def.inject),
        kind: def.kind,
        ...(lim === undefined ? {} : { limit: lim }),
        ...(def.methods === undefined ? {} : { methods: [...def.methods] }),
        name: def.name,
        ...(def.paths === undefined ? {} : { paths: [...def.paths] }),
        ...(def.placeholder === undefined ? {} : { placeholder: sortPlaceholder(def.placeholder) }),
        ...(def.rules === undefined ? {} : { rules: def.rules.map((r) => ({ methods: r.methods === '*' ? '*' : [...r.methods], path: r.path, verdict: r.verdict })) }),
        upstream,
      };
    }
    case 'tunnel':
      return {
        ...(def.hosts === undefined ? {} : { hosts: [...def.hosts] }),
        key: def.key,
        kind: def.kind,
        name: def.name,
      };
    case 'signer': {
      const signer = def.signer.kind === 'hmac'
        ? sortHmac(def.signer)
        : (() => {
            const lim = sortLimit(def.signer.limit);
            return { key: def.signer.key, kind: def.signer.kind, ...(lim === undefined ? {} : { limit: lim }) };
          })();
      return { kind: def.kind, name: def.name, signer };
    }
    case 'verifier':
      return { kind: def.kind, name: def.name, verifier: sortHmac(def.verifier) };
    case 'cipher': {
      const lim = sortLimit(def.cipher.limit);
      return {
        cipher: {
          ...(def.cipher.hkdf === undefined ? {} : { hkdf: def.cipher.hkdf }),
          key: def.cipher.key,
          keyEncoding: def.cipher.keyEncoding,
          kind: def.cipher.kind,
          ...(lim === undefined ? {} : { limit: lim }),
          ...(def.cipher.maxBytes === undefined ? {} : { maxBytes: def.cipher.maxBytes }),
        },
        kind: def.kind,
        name: def.name,
      };
    }
  }
}

export function parseDefinition(input: unknown): Definition {
  const parsed = definitionSchema.safeParse(input);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const name = input && typeof input === 'object' && 'name' in input && typeof input.name === 'string' ? input.name : 'definition';
    throw new Error(`credentialProxy: ${name} ${issue?.path.join('.') ?? ''}: ${issue?.message ?? 'invalid definition'}`);
  }
  return canonicalizeDefinition(parsed.data);
}
