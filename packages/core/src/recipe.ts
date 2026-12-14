export type Encoding = 'base62' | 'hex' | 'base64' | 'base64url';
export type AesSize = 128 | 256;
export type Curve = 'P-256' | 'P-384' | 'P-521';
export type PairAlgorithm = 'Ed25519' | 'ECDSA' | 'ECDH';
export type Pair =
  | { algorithm: 'Ed25519' }
  | { algorithm: 'ECDSA' | 'ECDH'; curve: Curve };

export type Recipe =
  | { kind: 'random'; encoding: Encoding; bytes: number }
  | { kind: 'aes'; size: AesSize }
  | { kind: 'pair'; algorithm: 'Ed25519' }
  | { kind: 'pair'; algorithm: 'ECDSA' | 'ECDH'; curve: Curve };

export type Generated = { value: string; publicKey?: string };

export type Generation = { recipe: string; pair?: KeyPairNames };
export type KeyPairNames = { private: string; public: string };

export const MIN_BYTES = 1;
export const MAX_BYTES = 256;
export const MAX_RECIPE_LENGTH = 32;
export const DEFAULT_RECIPE: Recipe = { kind: 'random', encoding: 'base62', bytes: 32 };

export const ENCODINGS: { id: Encoding; name: string }[] = [
  { id: 'base62', name: 'Letters and digits' },
  { id: 'hex', name: 'Hex' },
  { id: 'base64', name: 'Base64' },
  { id: 'base64url', name: 'Base64 URL' },
];

export const CURVES: readonly Curve[] = ['P-256', 'P-384', 'P-521'];

export const PAIRS: Pair[] = [
  { algorithm: 'Ed25519' },
  { algorithm: 'ECDSA', curve: 'P-521' },
  { algorithm: 'ECDSA', curve: 'P-384' },
  { algorithm: 'ECDSA', curve: 'P-256' },
  { algorithm: 'ECDH', curve: 'P-521' },
  { algorithm: 'ECDH', curve: 'P-384' },
  { algorithm: 'ECDH', curve: 'P-256' },
];

export const RECIPE_SYNTAX = 'bytes:<1-256>[:base62|hex|base64|base64url], aes:<128|256>, ed25519, ecdsa:<p-256|p-384|p-521> or ecdh:<curve>';

export function parseRecipe(text: string): Recipe {
  const parts = text.trim().toLowerCase().split(':');
  const [kind = '', size, encoding, ...rest] = parts;
  const wrong = (what: string) => new Error(`${what}: a recipe is ${RECIPE_SYNTAX}`);
  if (text.length > MAX_RECIPE_LENGTH) throw wrong(`"${text.slice(0, MAX_RECIPE_LENGTH)}…" is too long`);
  switch (kind) {
    case 'bytes': {
      if (rest.length > 0) break;
      const bytes = wholeNumber(size);
      if (bytes === null || bytes < MIN_BYTES || bytes > MAX_BYTES) {
        throw wrong(`bytes takes a length from ${MIN_BYTES} to ${MAX_BYTES}, not "${size ?? ''}"`);
      }
      const named = encoding ?? 'base62';
      if (!ENCODINGS.some((each) => each.id === named)) {
        throw wrong(`bytes are written as base62, hex, base64 or base64url, not "${named}"`);
      }
      return { kind: 'random', bytes, encoding: named as Encoding };
    }
    case 'aes': {
      if (encoding !== undefined) break;
      if (size !== '128' && size !== '256') throw wrong(`an AES key is 128 or 256 bits, not "${size ?? ''}"`);
      return { kind: 'aes', size: Number(size) as AesSize };
    }
    case 'ed25519': {
      if (size !== undefined) break;
      return { kind: 'pair', algorithm: 'Ed25519' };
    }
    case 'ecdsa':
    case 'ecdh': {
      if (encoding !== undefined) break;
      const curve = CURVES.find((each) => each.toLowerCase() === size);
      if (curve === undefined) throw wrong(`${kind} takes the curve p-256, p-384 or p-521, not "${size ?? ''}"`);
      return { kind: 'pair', algorithm: kind === 'ecdsa' ? 'ECDSA' : 'ECDH', curve };
    }
  }
  throw wrong(`"${text}" is no recipe`);
}

export function recipeProblem(text: string): string | null {
  try {
    parseRecipe(text);
    return null;
  } catch (error) {
    return (error as Error).message;
  }
}

export function formatRecipe(recipe: Recipe): string {
  switch (recipe.kind) {
    case 'random':
      return `bytes:${recipe.bytes}:${recipe.encoding}`;
    case 'aes':
      return `aes:${recipe.size}`;
    case 'pair':
      return recipe.algorithm === 'Ed25519'
        ? 'ed25519'
        : `${recipe.algorithm.toLowerCase()}:${recipe.curve.toLowerCase()}`;
  }
}

export function describeRecipe(recipe: Recipe): string {
  switch (recipe.kind) {
    case 'random': {
      const characters = { base62: 'letters and digits', hex: 'hex characters', base64: 'base64 characters', base64url: 'base64 URL characters' };
      const bytes = `${recipe.bytes} random ${recipe.bytes === 1 ? 'byte' : 'bytes'}`;
      return `${bytes} as ${encodedLength(recipe.encoding, recipe.bytes)} ${characters[recipe.encoding]}`;
    }
    case 'aes':
      return `a ${recipe.size}-bit AES-GCM key, raw, base64`;
    case 'pair': {
      const name = recipe.algorithm === 'Ed25519' ? recipe.algorithm : `${recipe.algorithm} ${recipe.curve}`;
      return `an ${name} key pair: the private key PKCS #8, the public key SPKI, both base64`;
    }
  }
}

export function encodedLength(encoding: Encoding, bytes: number): number {
  switch (encoding) {
    case 'hex':
      return bytes * 2;
    case 'base64':
      return Math.ceil(bytes / 3) * 4;
    case 'base64url':
      return Math.ceil((bytes * 8) / 6);
    case 'base62':
      return Math.ceil((bytes * 8) / Math.log2(62));
  }
}

const BASE62 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const BASE62_LIMIT = 256 - (256 % 62);

export type RandomBytes = (bytes: Uint8Array<ArrayBuffer>) => Uint8Array<ArrayBuffer>;
const randomBytes: RandomBytes = (bytes) => webCrypto().getRandomValues(bytes);

export function base62(length: number, random: RandomBytes = randomBytes): string {
  let out = '';
  while (out.length < length) {
    for (const byte of random(new Uint8Array(length - out.length + 8))) {
      if (byte >= BASE62_LIMIT) continue;
      out += BASE62[byte % 62];
      if (out.length === length) break;
    }
  }
  return out;
}

export function randomValue(encoding: Encoding, bytes: number, random: RandomBytes = randomBytes): string {
  if (encoding === 'base62') return base62(encodedLength('base62', bytes), random);
  const drawn = random(new Uint8Array(bytes));
  if (encoding === 'hex') return [...drawn].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  const base64 = toBase64(drawn);
  return encoding === 'base64'
    ? base64
    : base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export async function generate(recipe: Recipe): Promise<Generated> {
  switch (recipe.kind) {
    case 'random':
      return { value: randomValue(recipe.encoding, recipe.bytes) };
    case 'aes': {
      const key = await subtle().generateKey({ name: 'AES-GCM', length: recipe.size }, true, [
        'encrypt',
        'decrypt',
      ]);
      return { value: toBase64(await subtle().exportKey('raw', key)) };
    }
    case 'pair': {
      const pair =
        recipe.algorithm === 'Ed25519'
          ? await subtle().generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
          : await subtle().generateKey(
              { name: recipe.algorithm, namedCurve: recipe.curve },
              true,
              recipe.algorithm === 'ECDSA' ? ['sign', 'verify'] : ['deriveBits'],
            );
      return {
        value: toBase64(await subtle().exportKey('pkcs8', pair.privateKey)),
        publicKey: toBase64(await subtle().exportKey('spki', pair.publicKey)),
      };
    }
  }
}

export type GeneratedWrite = Record<string, { value: string; generated: Generation; replaces?: string | null; sensitivity?: 'secret' | 'sensitive' }>;

export async function generateWrite(key: string, recipe: Recipe, publicKey?: string): Promise<GeneratedWrite> {
  const text = formatRecipe(recipe);
  const made = await generate(recipe);
  if (recipe.kind !== 'pair') return { [key]: { value: made.value, generated: { recipe: text } } };
  const pair = { private: key, public: publicKey ?? publicKeyName(key) };
  return {
    [pair.private]: { value: made.value, generated: { recipe: text, pair } },
    [pair.public]: { value: made.publicKey!, generated: { recipe: text, pair } },
  };
}

export async function regenerateWrite(
  key: string,
  generated: Generation,
  versionIdOf: (key: string) => string | null,
): Promise<GeneratedWrite> {
  const recipe = parseRecipe(generated.recipe);
  if (recipe.kind === 'pair' && generated.pair === undefined) {
    throw new Error(`${key}: ${generated.recipe} makes a key pair, and no pair is named`);
  }
  const write = recipe.kind === 'pair' ? await generateWrite(generated.pair!.private, recipe, generated.pair!.public) : await generateWrite(key, recipe);
  for (const [name, entry] of Object.entries(write)) {
    const version = versionIdOf(name);
    if (version === null) throw new Error(`${name} is not listed with a version to regenerate`);
    entry.replaces = version;
  }
  return write;
}

export function publicKeyName(privateName: string): string {
  const name = privateName.trim();
  if (name === '') return '';
  if (/PRIVATE/.test(name)) return name.replace(/PRIVATE/g, 'PUBLIC');
  if (/private/.test(name)) return name.replace(/private/g, 'public');
  return `${name}_PUBLIC`;
}

function wholeNumber(text: string | undefined): number | null {
  return text !== undefined && /^\d{1,4}$/.test(text) ? Number(text) : null;
}

function subtle(): SubtleCrypto {
  if (globalThis.crypto?.subtle === undefined) {
    throw new Error('This page is not served over HTTPS, so the browser makes no keys here.');
  }
  return globalThis.crypto.subtle;
}

function webCrypto(): Crypto {
  if (globalThis.crypto?.getRandomValues === undefined) throw new Error('This runtime has no Web Crypto to draw random bytes from.');
  return globalThis.crypto;
}

function toBase64(bytes: ArrayBuffer | Uint8Array): string {
  let binary = '';
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary);
}
