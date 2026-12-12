const ENCODER = new TextEncoder();

const PURPOSE = /^[\x20-\x7e]{1,128}$/;

export function parsePurpose(given: unknown): string | null {
  return typeof given === 'string' && PURPOSE.test(given) ? given : null;
}

export function hkdfDeriver({ project, environment }: { project: string; environment: string }, name: string) {
  let salt: ArrayBuffer | undefined;
  const bases = new Map<number, CryptoKey>();
  return async (version: number, root: Uint8Array<ArrayBuffer>, purpose: string) => {
    salt ??= await crypto.subtle.digest('SHA-256', ENCODER.encode(`coffre:hkdf:v1\0${project}\0${environment}\0${name}`));
    let base = bases.get(version);
    if (base === undefined) {
      base = await crypto.subtle.importKey('raw', root, 'HKDF', false, ['deriveBits']);
      bases.set(version, base);
    }
    const info = ENCODER.encode(purpose);
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, base, 256));
  };
}
