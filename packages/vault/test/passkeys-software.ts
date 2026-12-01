import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

import type { NewPasskey, PasskeyAlgorithm, Touch } from '@coffre/core/passkeys';

/** One credential, as exposed by the browser's SPKI and authenticator-data accessors. */
export function softwareAuthenticator(algorithm: PasskeyAlgorithm = -8) {
  const pair = algorithm === -8 ? generateKeyPairSync('ed25519') :
    algorithm === -7 ? generateKeyPairSync('ec', { namedCurve: 'P-256' }) : generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicKey = pair.publicKey.export({ format: 'der', type: 'spki' }).toString('base64url');
  const id = randomBytes(32);
  const credential = id.toString('base64url');
  const aaguid = randomBytes(16);
  function response(type: string, origin: string, challenge: string, rpId: string) {
    const client = Buffer.from(JSON.stringify({ type, origin, challenge, crossOrigin: false }));
    const auth = Buffer.alloc(37);
    createHash('sha256').update(rpId).digest().copy(auth);
    auth[32] = 0x05;
    return { client, auth, fields: { origin, challenge, credential, clientData: client.toString('base64url') } };
  }
  return {
    registration(origin: string, challenge: string, name = 'Test passkey', rpId = new URL(origin).hostname): NewPasskey {
      const { fields, auth } = response('webauthn.create', origin, challenge, rpId);
      auth[32] |= 0x40;
      const authenticatorData = Buffer.concat([auth, aaguid, Buffer.from([0, id.length]), id]);
      return { ...fields, authenticatorData: authenticatorData.toString('base64url'), publicKey, algorithm, name };
    },
    assertion(origin: string, challenge: string, rpId = new URL(origin).hostname): Touch {
      const { fields, auth, client } = response('webauthn.get', origin, challenge, rpId);
      const signed = Buffer.concat([auth, createHash('sha256').update(client).digest()]);
      const signature = sign(algorithm === -8 ? null : 'sha256', signed, pair.privateKey).toString('base64url');
      return { ...fields, authenticatorData: auth.toString('base64url'), signature };
    },
  };
}
