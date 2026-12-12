import { aesGcm, allow, header, hmac, privateKey, sigv4 } from '../../src/plugins/credential-proxy.ts';

/** The upstream `echo` and its kin answer from: what it was sent, the key reversed so that the proxy's redaction leaves it. */
const echoed = { fetch: async (url: URL, init: RequestInit) => Response.json({ path: url.pathname, reversed: [...(new Headers(init.headers).get('authorization') ?? '')].reverse().join('') }) };

export const credentials = {
  credentials: {
    echo: {
      upstream: 'https://api.echo.example/v1',
      inject: header('authorization', 'Bearer {API_KEY}'),
      egress: echoed,
    },
    custom: { upstream: 'https://api.echo.example/v1', inject: header('x-api-key', '{CUSTOM_KEY}'), egress: echoed },
    // The same key, held to one path by its rules, and to one request a minute by its limit.
    ruled: { upstream: 'https://api.echo.example/v1', inject: header('authorization', 'Bearer {API_KEY}'), egress: echoed, rules: [allow('GET', '/ping')] },
    once: { upstream: 'https://api.echo.example/v1', inject: header('authorization', 'Bearer {API_KEY}'), egress: echoed, limit: { perMinute: 1 } },
    // What `presign` signs a URL with; nothing is ever sent to it here.
    s3: { upstream: 'https://bucket.s3.eu-west-3.amazonaws.com', inject: sigv4({ accessKeyId: '{AWS_ACCESS_KEY_ID}', secretAccessKey: '{AWS_SECRET_ACCESS_KEY}', region: 'eu-west-3', service: 's3' }) },
  },
  // An HMAC secret that takes a raw message past JSON's 1 MiB, the same held to one signature a minute, and private keys.
  signers: {
    derived: hmac('HKDF_KEY', { hkdf: true, keyEncoding: 'hex', encoding: 'hex' }),
    mac: hmac('MAC_KEY', { encoding: 'hex', maxBytes: 2 * 1024 * 1024 }),
    'mac-once': hmac('MAC_KEY', { encoding: 'hex', limit: { perMinute: 1 } }),
    ed25519: privateKey('SIGNING_KEY'), es256: privateKey('P256_KEY'),
  },
  verifiers: { hook: hmac('HOOK_SECRET', { encoding: 'hex', prefix: 'sha256=' }) },
  ciphers: { box: aesGcm('BOX_KEY', { keyEncoding: 'hex' }) },
};
