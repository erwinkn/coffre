const ENCODER = new TextEncoder();

const PURPOSE = /^[\x20-\x7e]{1,128}$/;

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

export async function deriveHkdfKey(
  rootKey: Uint8Array<ArrayBuffer>,
  project: string,
  environment: string,
  credentialName: string,
  purpose: string,
): Promise<Uint8Array<ArrayBuffer>> {
  return derive(await saltOf(project, environment, credentialName), await baseOf(rootKey), purpose);
}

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
