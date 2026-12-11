/**
 * Domain-separated HKDF-SHA256 subkey derivation for opt-in `aesGcm` and `hmac`
 * credentials, using WebCrypto alone so Node and Cloudflare Workers derive
 * identical keys.
 *
 * Each derived 32-byte key is bound to the deployment place and credential name
 * through its salt, and to the caller's declared `purpose` through HKDF info:
 *
 *   salt = SHA-256(utf8("coffre:hkdf:v1\0" + project + "\0" + environment + "\0" + credentialName))
 *   info = utf8(purpose)
 *
 * Copying the same raw key across environments or credentials therefore still
 * produces independent subkeys.
 */

const ENCODER = new TextEncoder();

/** 1 to 128 printable ASCII characters: no control characters, NUL, or non-ASCII. */
const PURPOSE = /^[\x20-\x7e]{1,128}$/;

/** A valid HKDF purpose string, or null when missing or malformed. */
export function parsePurpose(given: unknown): string | null {
  return typeof given === 'string' && PURPOSE.test(given) ? given : null;
}

function saltOf(project: string, environment: string, name: string) {
  return crypto.subtle.digest('SHA-256', ENCODER.encode(`coffre:hkdf:v1\0${project}\0${environment}\0${name}`));
}

function baseOf(root: Uint8Array<ArrayBuffer>) {
  return crypto.subtle.importKey('raw', root, 'HKDF', false, ['deriveBits']);
}

async function derive(salt: ArrayBuffer, base: CryptoKey, purpose: string) {
  const info = ENCODER.encode(purpose);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 256));
}

/** Derive a 32-byte subkey with HKDF-SHA256 domain-separated by project, environment, credential name, and purpose. */
export async function deriveHkdfKey(
  rootKey: Uint8Array<ArrayBuffer>,
  project: string,
  environment: string,
  credentialName: string,
  purpose: string,
): Promise<Uint8Array<ArrayBuffer>> {
  return derive(await saltOf(project, environment, credentialName), await baseOf(rootKey), purpose);
}

/** One vault use processes its items in order. Only that use owns the salt and its versions' bases. */
export function hkdfDeriver({ project, environment }: { project: string; environment: string }, name: string) {
  let salt: ArrayBuffer | undefined;
  const bases = new Map<number, CryptoKey>();
  return async (version: number, root: Uint8Array<ArrayBuffer>, purpose: string) => {
    salt ??= await saltOf(project, environment, name);
    let base = bases.get(version);
    if (base === undefined) {
      base = await baseOf(root);
      bases.set(version, base);
    }
    return derive(salt, base, purpose);
  };
}
