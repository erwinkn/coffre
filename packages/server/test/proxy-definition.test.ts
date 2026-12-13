import assert from 'node:assert/strict';
import test from 'node:test';
import { basic, credentialProxy, definitionOf, proxyOf, postgres, type Rule } from '../src/proxy.ts';

const row = { name: 'maps', kind: 'credential', upstream: 'https://maps.example', inject: { kind: 'header', name: 'X-Key', template: '{KEY}' } };
const parse = (input: unknown) => definitionOf(input, {});

test('definitions have canonical JSON, with header names and methods normalized before compilation', () => {
  const upstream = { prod: 'https://prod.example', dev: 'https://dev.example' };
  const rules = [{ path: '/**', methods: ['get'], verdict: 'allow' }];
  const a = parse({ ...row, upstream, rules, methods: ['post'] });
  const b = parse({ methods: ['POST'], rules: [{ verdict: 'allow', methods: ['GET'], path: '/**' }], upstream: { dev: upstream.dev, prod: upstream.prod }, name: row.name, kind: row.kind, inject: { template: '{KEY}', name: 'x-key', kind: 'header' } });
  assert.equal(JSON.stringify(a.definition), JSON.stringify(b.definition));
  assert.deepEqual(Object.keys(a.definition), ['inject', 'kind', 'methods', 'name', 'rules', 'upstream']);
  const entry = proxyOf([a]).entries.get(row.name)!;
  assert.equal(entry.kind, 'credential');
  const compiled = entry.value;
  assert.deepEqual(compiled.keys, ['KEY']);
  assert.deepEqual(compiled.methods, ['POST']);
  assert.deepEqual(compiled.ruled?.[0]?.methods, new Set(['GET']));
});

test('a row refuses unknown fields, executable fields and literal Basic passwords', () => {
  for (const input of [
    { ...row, path: '/' },
    { ...row, inject: { ...row.inject, extra: true } },
    { ...row, placeholder: { kind: 'prefix', prefix: 'k', extra: true } },
    { ...row, rules: [{ verdict: 'allow', methods: '*', path: '/**', body: 'code' }] },
    { ...row, egress: {} },
    { ...row, limit: () => ({ perMinute: 3 }) },
    { ...row, limit: { perHour: 3 } },
    { name: 'db', kind: 'tunnel', key: 'DB', connect: {} },
    { name: 's', kind: 'signer', signer: { kind: 'private-key', key: 'K', extra: true } },
    { name: 'v', kind: 'verifier', verifier: { kind: 'hmac', key: 'K', encoding: 'hex', extra: true } },
    { name: 'c', kind: 'cipher', cipher: { kind: 'aes-gcm', key: 'K', keyEncoding: 'hex', extra: true } },
  ]) assert.throws(() => parse(input));
  for (const password of ['literal', 'literal{KEY}']) {
    assert.throws(() => parse({ ...row, inject: basic('{USER}', password) }), (error: Error) => error.message.includes('{KEY} placeholder') && !error.message.includes(password));
    assert.doesNotThrow(() => credentialProxy({ credentials: { legacy: { upstream: row.upstream, inject: basic('{USER}', password) } } }));
  }
  assert.doesNotThrow(() => parse({ ...row, inject: basic('api', '{PASSWORD}') }));
});

test('conflicts between definitions are rejected in either order', () => {
  const credential = parse({ ...row, placeholder: { kind: 'prefix', prefix: 'k-' } });
  const signer = parse({ name: 'other', kind: 'signer', signer: { kind: 'private-key', key: 'KEY' } });
  for (const other of [signer, parse({ ...row, name: 'other' })]) {
    assert.throws(() => proxyOf([credential, other]), /different placeholders/);
    assert.throws(() => proxyOf([other, credential]), /different placeholders/);
  }
  assert.throws(() => proxyOf([credential, credential]), /maps names a credential and a credential/);
});

test('malformed deployment rules and misplaced definition fields fail at startup', () => {
  const credential = { upstream: row.upstream, inject: basic('api', '{PASSWORD}') };
  const malformed: unknown[] = [null, undefined, 'allow GET /'];
  for (const rule of malformed) {
    // Safety: These invalid rules must be refused at startup.
    assert.throws(() => credentialProxy({ credentials: { a: { ...credential, rules: [rule as Rule] } } }), /credentialProxy: a rules\.0: .*object/);
  }
  for (const extra of [{ name: 'b' }, { kind: 'credential' }]) {
    assert.throws(() => credentialProxy({ credentials: { a: { ...credential, ...extra } } }), /credentials\.a specifies its name and kind/);
  }
  const tunnel = { ...postgres('DATABASE_URL'), name: 'b' };
  assert.throws(() => credentialProxy({ credentials: {}, tunnels: { a: tunnel } }), /tunnels\.a specifies its name/);
});

test('hmac stored definitions accept boolean multiVersion and reject non-boolean values', () => {
  const signer = parse({ name: 'tok', kind: 'signer', signer: { kind: 'hmac', key: 'K', encoding: 'hex', multiVersion: true } });
  const verifier = parse({ name: 'hook', kind: 'verifier', verifier: { kind: 'hmac', key: 'K', encoding: 'base64', keyEncoding: 'base64', multiVersion: false } });
  const maps = proxyOf([signer, verifier]);
  const tok = maps.entries.get('tok');
  const hook = maps.entries.get('hook');
  assert.equal(tok?.kind === 'signer' && tok.value.kind === 'hmac' && tok.value.multiVersion, true);
  assert.equal(hook?.kind === 'verifier' && hook.value.multiVersion, false);
  assert.throws(() => parse({ name: 'bad', kind: 'verifier', verifier: { kind: 'hmac', key: 'K', encoding: 'hex', multiVersion: 'yes' } }), /verifier\.multiVersion/);
  assert.throws(() => parse({ name: 'bad', kind: 'signer', signer: { kind: 'hmac', key: 'K', encoding: 'hex', multiVersion: 1 } }), /signer\.multiVersion/);
});
