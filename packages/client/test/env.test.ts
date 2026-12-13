import assert from 'node:assert/strict';
import test from 'node:test';

import { defineEnv, EnvError } from '@coffre/client/env';
import { CoffreError, createClient } from '../src/index.ts';
import { parseJson } from '../src/json.ts';

const app = defineEnv({
  DATABASE_URL: { type: 'url', secret: true, description: 'Primary database' },
  PORT: { type: 'integer', default: 3000 },
  TRACE: { type: 'boolean', default: false },
  SAMPLE: { type: 'number', required: false },
  REGION: { type: 'string', required: true, secret: false },
});

test('the final environment of coffre run gives typed values for declared fields only', () => {
  const source = Object.freeze({ DATABASE_URL: 'postgres://localhost/app', REGION: 'eu', PATH: 'ignored' });
  const env = app.parse(source);
  const typed: { DATABASE_URL: string; PORT: number; TRACE: boolean; SAMPLE: number | undefined; REGION: string } = env;
  assert.deepEqual(typed, { DATABASE_URL: source.DATABASE_URL, PORT: 3000, TRACE: false, SAMPLE: undefined, REGION: 'eu' });
  assert.ok(Object.isFrozen(env));
  assert.equal(app.fields.DATABASE_URL.description, 'Primary database');
  assert.deepEqual(app.parse({ ...source, PORT: '0', SAMPLE: '2.5e-2', TRACE: 'true' }),
    { ...env, PORT: 0, SAMPLE: 0.025, TRACE: true });
  // @ts-expect-error
  assert.equal(env.PATH, undefined);
  // @ts-expect-error
  const mustBePresent: number = env.SAMPLE;
  assert.equal(mustBePresent, undefined);
});

test('only absence selects a default, and string data survives verbatim', () => {
  const schema = defineEnv({
    TEXT: { type: 'string', default: 'fallback' },
    COUNT: { type: 'number', required: false, default: 0 },
    ON: { type: 'boolean', default: true },
  });
  const count: number = schema.parse({}).COUNT;
  assert.equal(count, 0);
  assert.deepEqual(schema.parse({ TEXT: '', ON: 'false' }), { TEXT: '', COUNT: 0, ON: false });
  assert.equal(schema.parse({ TEXT: '  x\ny  ' }).TEXT, '  x\ny  ');
  assert.throws(() => schema.parse({ ON: '' }), /ON.*true.*false/);
});

test('one error names all missing and invalid fields without carrying their values', () => {
  const marker = 'private-input';
  assert.throws(() => app.parse({ DATABASE_URL: marker, TRACE: marker, SAMPLE: marker, PORT: '2.5' }), (error) => {
    assert.ok(error instanceof EnvError);
    assert.deepEqual(error.issues.map(({ name }) => name), ['DATABASE_URL', 'PORT', 'TRACE', 'SAMPLE', 'REGION']);
    assert.match(error.message, /DATABASE_URL.*absolute URL.*Primary database/);
    assert.match(error.message, /PORT.*integer/);
    assert.match(error.message, /REGION.*required/);
    assert.doesNotMatch([error.stack, JSON.stringify(error)].join(' '), /private-input/);
    return true;
  });
});

test('rejects ambiguous conversions and malformed environment text', () => {
  for (const raw of ['', ' ', ' 1', '0x10', '1e999', 'NaN', 'Infinity', '12ms']) {
    assert.throws(() => defineEnv({ N: { type: 'number' } }).parse({ N: raw }), /N.*number/);
  }
  assert.throws(() => app.parse({ PORT: '9007199254740993' }), /PORT.*integer/);
  assert.throws(() => app.parse({ TRACE: 'yes' }), /TRACE.*true.*false/);
  assert.throws(() => app.parse({ REGION: 'bad\0text' }), /REGION/);
});

test('schema mistakes fail at definition, even when called from JavaScript', () => {
  assert.throws(() => defineEnv({ 'bad-name': { type: 'string' } }), /bad-name/);
  assert.throws(() => defineEnv({ PORT: { type: 'integer', default: 1.5 } }), /PORT.*integer/);
  assert.throws(() => defineEnv({ URL: { type: 'url', default: '/relative' } }), /URL.*absolute URL/);
  // @ts-expect-error
  assert.throws(() => defineEnv({ N: { type: 'number', default: '1' } }), /N.*number/);
  // @ts-expect-error
  assert.throws(() => defineEnv({ TOKEN: { type: 'string', secret: true, default: 'unsafe' } }), /TOKEN.*secret/);
  // @ts-expect-error
  assert.throws(() => defineEnv({ MODE: { type: 'string', required: true, default: 'prod' } }), /MODE.*required/);
  // @ts-expect-error
  assert.throws(() => defineEnv({ KEY: { type: 'string', secert: true } }), /KEY.*secert/);
  // @ts-expect-error
  assert.throws(() => defineEnv({ FLAG: { type: 'bool' } }), /FLAG.*type/);
});

test('names that belong to Object are ordinary own keys', () => {
  assert.throws(() => defineEnv(Object.create({ INHERITED: { type: 'string' } })), /plain environment schema/);
  assert.throws(() => defineEnv({ [Symbol('key')]: { type: 'string' } }), /names must be strings/);
  const schema = defineEnv({ constructor: { type: 'string' }, ['__proto__']: { type: 'boolean' } });
  assert.throws(() => schema.parse({}), /constructor.*required/);
  assert.deepEqual(schema.parse({ constructor: 'own', ['__proto__']: 'false' }), { constructor: 'own', ['__proto__']: false });
});

test('load makes one selective reveal and isolates the local and remote sources', async () => {
  const calls: string[] = [];
  const coffre = createClient({
    url: 'https://coffre.example',
    transport: async (request) => {
      calls.push(request.method + ' ' + request.url);
      assert.deepEqual(parseJson(await request.text()), { path: 'market/prod', keys: ['TOKEN', 'LIMIT'] });
      return Response.json({ values: { TOKEN: 'remote', PORT: '9999', EXTRA: 'unused' }, sensitive: [], useOnly: [] });
    },
  });
  const schema = defineEnv({
    TOKEN: { type: 'string', secret: true },
    LIMIT: { type: 'number', secret: true, required: false },
    PORT: { type: 'integer' },
  });
  const env = await schema.load(coffre, 'market/prod', { PORT: '80', TOKEN: 'local', LIMIT: '1' });
  assert.deepEqual(env, { TOKEN: 'remote', LIMIT: undefined, PORT: 80 });
  assert.deepEqual(await defineEnv({ TRACE: { type: 'boolean', default: false } }).load(coffre, 'market/prod'), { TRACE: false });
  assert.deepEqual(calls, ['POST https://coffre.example/api/reveals']);
});

test('a withheld key is distinct from a missing key and neither takes a local value', async () => {
  const coffre = createClient({
    url: 'https://coffre.example',
    transport: async () => Response.json({ values: {}, sensitive: ['A'], useOnly: ['B'] }),
  });
  const schema = defineEnv({
    A: { type: 'string', secret: true },
    B: { type: 'string', secret: true, required: false },
    C: { type: 'string', secret: true },
  });
  await assert.rejects(schema.load(coffre, 'market/prod', { A: 'a', B: 'b', C: 'c' }), (error) => {
    assert.ok(error instanceof EnvError);
    assert.match(error.message, /A.*sensitive/);
    assert.match(error.message, /B.*use.only/);
    assert.match(error.message, /C.*required/);
    return true;
  });
});

test('a refused reveal stays a CoffreError', async () => {
  const coffre = createClient({
    url: 'https://coffre.example',
    transport: async () => Response.json({ error: 'forbidden' }, { status: 403 }),
  });
  await assert.rejects(app.load(coffre, 'market/prod'), CoffreError);
});
