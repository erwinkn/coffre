// Inputs stay in memory. Report only fixed labels, timings and status codes, including on failure.
import { base64url, bodyDigest, createProof, type ProofKey } from '@coffre/client/dpop';

export type Fixture = { origin: string; publicUrl: string; handle: string; token: string };
type Row = Record<string, unknown>;
type Path = { name: string; prepare: () => Promise<() => Promise<Row>>; valid: (answer: Row) => boolean };
const place = 'market/keys';
const rpc = '/rpc/COFFRE_KEYS';

export async function hotPaths({ origin, publicUrl, handle, token }: Fixture, key: ProofKey, kind: 'workers' | 'node') {
  const paths: Path[] = [];
  let nonce: string | undefined;
  type Via = 'handle' | 'DPoP' | 'binding';

  // Fresh proof per sample. Sign before the clock starts and pick up the next nonce with the answer.
  function request(via: Via, path: string, input?: unknown) {
    const body = JSON.stringify(input);
    const method = body === undefined ? 'GET' : 'POST';
    return async () => {
      const headers = new Headers();
      if (body !== undefined) headers.set('content-type', 'application/json');
      if (via === 'handle') {
        if (path.endsWith('/custom/ping')) headers.set('x-api-key', handle);
        else headers.set('authorization', `Bearer ${handle}`);
      }
      const challenge = via === 'DPoP' && nonce === undefined;
      if (via === 'DPoP') {
        const content = { headers, body: await bodyDigest(body ?? '') };
        headers.set('dpop', await createProof(key, { method, url: publicUrl + path, token, nonce, content }));
        headers.set('authorization', `DPoP ${token}`);
      }
      return async () => {
        const response = await fetch(origin + path, { method, headers, body, redirect: 'error', signal: AbortSignal.timeout(20_000) });
        if (via === 'DPoP') nonce = response.headers.get('dpop-nonce') ?? nonce;
        if (response.status !== (challenge ? 401 : 200)) throw new Error(`${via} ${path} answered ${response.status}`);
        return response.json().catch(() => { throw new Error('expected JSON'); }) as Promise<Row>;
      };
    };
  }

  async function once(prepare: Path['prepare']) {
    const run = await prepare();
    return run();
  }
  const challenge = await once(request('DPoP', '/use/echo/ping'));
  if (!nonce || challenge.reason !== 'use_dpop_nonce') throw new Error('missing DPoP nonce');
  const transports: Via[] = kind === 'workers' ? ['handle', 'DPoP', 'binding'] : ['handle', 'DPoP'];
  for (const via of transports) {
    for (const explicit of [false, true]) {
      const prefix = (via === 'binding' ? '/as/COFFRE_KEYS' : '') + '/use' + (explicit ? '/' + place : '');
      const suffix = explicit ? 'explicit' : 'implicit';
      const valid = (row: Row) => row.path === '/v1/ping';
      paths.push({ name: `${via} GET ${suffix}`, prepare: request(via, prefix + '/echo/ping'), valid });
      paths.push({ name: `${via} POST ${suffix}`, prepare: request(via, prefix + '/custom/ping', {}), valid });
    }
  }

  // Generate valid pinned ciphertext and signatures once, outside measurement, under the same credential.
  const text = 'x'.repeat(32);
  const message = base64url(text);
  const seed = (input: Row) => once(request('handle', '/compute/' + place, input));
  const { iv, ciphertext, tag, version } = await seed({ encrypt: { credential: 'box', plaintext: message } });
  const sealed = { iv, ciphertext, tag, version };
  const bytes = (value: unknown) => ({ bytes: Buffer.from(value as string, 'base64url').toString('base64') });
  const encoded = bytes(message).bytes;
  const binary = { iv: bytes(iv), ciphertext: bytes(ciphertext), tag: bytes(tag), version };
  const repeat = (item: Row) => Array.from({ length: 256 }, () => item);

  function add(name: string, operation: string, credential: string, input: Row, args: unknown[]) {
    const batch = Array.isArray(input.items);
    const label = `${name} ×${batch ? 256 : 1}`;
    for (const explicit of [false, true]) {
      const suffix = explicit ? 'explicit' : 'implicit';
      const method = operation + (batch ? 'Batch' : '');
      const options = { ...(explicit ? { place } : {}), ...(input.purpose ? { purpose: input.purpose } : {}) };
      const valid = (answer: Row, binding: boolean) => {
        const result = binding ? answer.value : batch ? answer.items : answer;
        const items = batch ? result : [result];
        return Array.isArray(items) && items.length === (batch ? 256 : 1) && items.every(item => {
          if (operation === 'verify') return (binding && !batch ? item : item?.valid) === true;
          if (operation === 'sign') return typeof (binding && !batch ? item : item?.signature) === 'string';
          if (operation === 'decrypt') return binding ? item?.bytes === encoded : item?.plaintext === message;
          return item?.version === 1 && item?.ciphertext != null;
        });
      };
      paths.push({
        name: `DPoP ${label} ${suffix}`,
        prepare: request('DPoP', '/compute' + (explicit ? '/' + place : ''), { [operation]: { credential, ...input } }),
        valid: answer => valid(answer, false),
      });
      if (kind === 'workers') paths.push({
        name: `binding ${label} ${suffix}`,
        prepare: request('binding', rpc, { method, args: [credential, ...args, options] }),
        valid: answer => valid(answer, true),
      });
    }
  }
  add('AES encrypt', 'encrypt', 'box', { plaintext: message }, [text]);
  add('AES encrypt', 'encrypt', 'box', { items: repeat({ plaintext: message }) }, [repeat({ plaintext: text })]);
  for (const op of ['decrypt', 'rewrap']) {
    add('AES ' + op, op, 'box', sealed, [binary]);
    add('AES ' + op, op, 'box', { items: repeat(sealed) }, [repeat(binary)]);
  }
  for (const signer of ['ed25519', 'es256']) add(signer + ' sign', 'sign', signer, { message }, [text]);
  const purpose = 'shared';
  const { signature } = await seed({ sign: { credential: 'derived', message, purpose } });
  add('HKDF HMAC sign', 'sign', 'derived', { message, purpose }, [text]);
  add('HKDF HMAC verify', 'verify', 'derived', { message, signature, purpose }, [text, signature]);
  for (const distinct of [false, true]) {
    const name = distinct ? 'distinct' : 'shared';
    const items = Array.from({ length: 256 }, (_, i) => ({ message, purpose: distinct ? 'purpose-' + i : purpose }));
    const signed = await seed({ sign: { credential: 'derived', items } });
    const checks = items.map((item, i) => ({ ...item, signature: (signed.items as Row[])[i]!.signature }));
    add('HKDF HMAC sign ' + name, 'sign', 'derived', { items }, [items.map(item => ({ ...item, message: text }))]);
    add('HKDF HMAC verify ' + name, 'verify', 'derived', { items: checks }, [checks.map(item => ({ ...item, message: text }))]);
  }
  return paths;
}
