import type { JsonObject } from '@coffre/client';
import test, { beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as signWith, type KeyObject } from 'node:crypto';

import { forgetKeys, IssuerUnavailable, keptFor, KEYS_COOLDOWN_MS, KEYS_FRESH_MS, KEYS_KEPT_MS, KEYS_UNREACHED_MS, verifyWithKeys } from '../src/workloads/keys.ts';
import { FetchRefused, type WorkloadTransport } from '../src/workloads/transport.ts';

const ISSUER = 'https://token.actions.githubusercontent.com';
const KEYS = `${ISSUER}/.well-known/jwks`;
const AUDIENCE = 'https://secrets.acme.example';
let start: number;

type Key = { kid: string; privateKey: KeyObject; jwk: JsonWebKey & { kid: string } };

function key(kid: string): Key {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return { kid, privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'RS256', use: 'sig' } };
}

const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');

function token(by: Key, at = 0): string {
  const seconds = Math.floor((start + at) / 1000);
  const input = `${part({ alg: 'RS256', kid: by.kid, typ: 'JWT' })}.${part({ iss: ISSUER, aud: AUDIENCE, sub: 'repo:acme/api', iat: seconds - 10, exp: seconds + 1800 })}`;
  return `${input}.${signWith('sha256', Buffer.from(input), by.privateKey).toString('base64url')}`;
}

const [known, rotated, unknown] = [key('known'), key('rotated'), key('unknown')];
let published: Key[];
let cacheControl: string | null;
let timeouts: number;
let answering: number | null;
let fetches: number;
let spent = 0;
mock.method(performance, 'now', () => spent);
let scripted: Array<(url: URL) => Promise<void>>;
const transport: WorkloadTransport = {
  json: async (url, seen) => {
    fetches++;
    await scripted.shift()?.(url);
    if (timeouts > 0) {
      timeouts--;
      throw FetchRefused.unreached(url, new DOMException('The operation was aborted due to timeout', 'TimeoutError'));
    }
    if (answering !== null) throw FetchRefused.answered(url, answering);
    if (url.href !== KEYS) throw FetchRefused.answered(url, 404);
    seen?.(cacheControl);
    return { keys: published.map((each) => each.jwk) };
  },
};

beforeEach(() => {
  start = Date.now();
  forgetKeys();
  published = [known];
  cacheControl = 'public, max-age=3600, must-revalidate';
  timeouts = 0;
  answering = null;
  fetches = 0;
  scripted = [];
  spent = 0;
});

const timedOut = (url: URL) => FetchRefused.unreached(url, new DOMException('The operation was aborted due to timeout', 'TimeoutError'));

async function started(count: number): Promise<void> {
  while (fetches < count) await new Promise((resolve) => setImmediate(resolve));
}

function held(then?: (url: URL) => never): { answer: (url: URL) => Promise<void>; release: () => void } {
  let release!: () => void;
  const released = new Promise<void>((resolve) => (release = resolve));
  return {
    answer: async (url) => {
      await released;
      then?.(url);
    },
    release,
  };
}

const hang = () =>
  held((url) => {
    throw timedOut(url);
  });

async function verify(by: Key, at = 0): Promise<{ outcome: string; fetches: number }> {
  const before = fetches;
  const outcome = await attempt(by, at).then(
    (claims) => `verified ${String(claims.sub)}`,
    (error: unknown) => (error instanceof IssuerUnavailable ? `unavailable ${error.retryAfter}` : `refused ${(error as Error).message}`),
  );
  return { outcome, fetches: fetches - before };
}

function attempt(by: Key, at = 0) {
  return verifyWithKeys(transport, KEYS, token(by, at), { issuer: ISSUER, audience: AUDIENCE, now: new Date(start + at) });
}

const VERIFIED = 'verified repo:acme/api';

test('cold: one fetch, and a key it lacks is unavailable without a second; during the cooldown no fetch, and known keys still verify', async () => {
  assert.deepEqual(await verify(unknown), { outcome: 'unavailable 60', fetches: 1 });
  assert.deepEqual(await verify(unknown, 1500), { outcome: 'unavailable 59', fetches: 0 });
  assert.deepEqual(await verify(known, 2000), { outcome: VERIFIED, fetches: 0 });
  assert.deepEqual(await verify(unknown, KEYS_COOLDOWN_MS + 1), { outcome: 'unavailable 60', fetches: 1 });
});

test('expired: one fetch, as cold', async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 1), { outcome: 'unavailable 60', fetches: 1 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 2), { outcome: VERIFIED, fetches: 0 });
});

test('warm: a key the cached set lacks is fetched for once, in case the issuer rotated, and is unavailable if it did not', async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  published = [known, rotated];
  assert.deepEqual(await verify(rotated, 1000), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, 2500), { outcome: 'unavailable 59', fetches: 0 });
  assert.deepEqual(await verify(unknown, KEYS_COOLDOWN_MS + 3000), { outcome: 'unavailable 60', fetches: 1 });
});

test('concurrent cold: each fetches once, never twice, and neither waits on the other', async () => {
  const unknowns = await Promise.all([verify(unknown), verify(unknown)]);
  assert.deepEqual(unknowns.map((each) => each.outcome), ['unavailable 60', 'unavailable 60']);
  assert.equal(fetches, 2);
  forgetKeys();
  fetches = 0;
  const knowns = await Promise.all([verify(known), verify(known)]);
  assert.deepEqual(knowns.map((each) => each.outcome), [VERIFIED, VERIFIED]);
  assert.equal(fetches, 2);
});

test("a set past fresh stands in while the issuer does not answer, as long as its Cache-Control allows; a key it lacks is never taken", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  timeouts = Infinity;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 2), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 0 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 3), { outcome: VERIFIED, fetches: 0 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + KEYS_UNREACHED_MS + 1000), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(known, KEYS_KEPT_MS), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 2 });
  assert.deepEqual(await verify(known, KEYS_KEPT_MS + 1500), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000 - 1}`, fetches: 0 });
  timeouts = 0;
  assert.deepEqual(await verify(known, KEYS_KEPT_MS + KEYS_UNREACHED_MS + 1000), { outcome: VERIFIED, fetches: 1 });
});

test('a set whose Cache-Control says less than ten minutes, or forbids keeping it, stands in for nothing past fresh', async () => {
  for (const said of ['max-age=300', 'no-store', 'private, no-cache']) {
    forgetKeys();
    cacheControl = said;
    timeouts = 0;
    assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 }, said);
    timeouts = Infinity;
    assert.deepEqual(await verify(known, KEYS_FRESH_MS), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 2 }, said);
  }
  assert.deepEqual(
    [null, 'public, max-age=3600, must-revalidate', 'max-age=86400', 'max-age="1200"', 'max-age=0', 's-maxage=60', 'no-cache="set-cookie"'].map(keptFor),
    [KEYS_KEPT_MS, KEYS_KEPT_MS, KEYS_KEPT_MS, 1_200_000, KEYS_FRESH_MS, KEYS_KEPT_MS, KEYS_FRESH_MS],
  );
});

test("Cache-Control is read as a list of directives, a quoted argument's commas and words its own; what it cannot read keeps nothing past fresh (review r1 of #565)", () => {
  const cases: Array<[string, number]> = [
    ['x-note="example, max-age=3600", max-age=600', KEYS_FRESH_MS],
    ['x-note="example, max-age=600", max-age=1800', 1_800_000],
    ['x-note="say \\"no-store\\"", MAX-AGE=1800', 1_800_000],
    [', public ,, max-age=1800 ,', 1_800_000],
    ['max-age=1800, max-age=3600', KEYS_FRESH_MS],
    ['max-age=abc', KEYS_FRESH_MS],
    ['max-age', KEYS_FRESH_MS],
    ['max-age=1800, x="unclosed', KEYS_FRESH_MS],
    ['max-age=1800 public', KEYS_FRESH_MS],
  ];
  assert.deepEqual(cases.map(([said]) => keptFor(said)), cases.map(([, ms]) => ms));
});

test("a set past fresh is fetched again during another call's fetch for a key it lacked, and that call's minute stays on (review r1 of #565, F1; r5)", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const refetch = held();
  scripted = [refetch.answer];
  const lacked = verify(unknown, KEYS_FRESH_MS - 1000);
  await started(2);
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1000), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 1500), { outcome: 'unavailable 58', fetches: 0 });
  refetch.release();
  assert.deepEqual(await lacked, { outcome: 'unavailable 60', fetches: 2 });
  assert.equal(fetches, 3);
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1500), { outcome: VERIFIED, fetches: 0 });

  forgetKeys();
  fetches = 0;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const slow = held();
  scripted = [
    slow.answer,
    async (url) => {
      throw timedOut(url);
    },
  ];
  const lacking = verify(unknown, KEYS_FRESH_MS - 1000);
  await started(2);
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1000), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 2000), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000 - 1}`, fetches: 0 });
  slow.release();
  assert.deepEqual(await lacking, { outcome: 'unavailable 60', fetches: 2 });
  assert.equal(fetches, 3);
});

test("a set stands in after a timeout only as the entry is once it failed: another call's definite answer, or the end of its hour, ends it (review r1 of #565, F2)", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const hung = held((url) => {
    throw timedOut(url);
  });
  scripted = [hung.answer];
  const a = verify(known, KEYS_FRESH_MS + 1);
  await started(2);
  answering = 404;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
  answering = null;
  hung.release();
  assert.deepEqual(await a, { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 2 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 4502), { outcome: 'unavailable 56', fetches: 0 });

  forgetKeys();
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  scripted = [
    async (url) => {
      spent += 200;
      throw timedOut(url);
    },
  ];
  assert.deepEqual(await verify(known, KEYS_KEPT_MS - 50), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 1 });
});

test("a fetch that fails after another call's was answered takes that call's set, whatever quiet stands, and asks no more (review r3 of #565)", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const hung = held((url) => {
    throw timedOut(url);
  });
  scripted = [hung.answer];
  const a = verify(known, KEYS_FRESH_MS + 1);
  await started(2);
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 2), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 3), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
  hung.release();
  assert.deepEqual(await a, { outcome: VERIFIED, fetches: 3 });
  assert.equal(fetches, 4);
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 4), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 0 });

  forgetKeys();
  fetches = 0;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const slow = held();
  const refetch = held((url) => {
    throw timedOut(url);
  });
  scripted = [slow.answer, async () => {}, refetch.answer];
  const old = verify(known, KEYS_FRESH_MS + 1);
  await started(2);
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 2), { outcome: VERIFIED, fetches: 1 });
  const lacked = verify(rotated, KEYS_FRESH_MS + 3);
  await started(4);
  published = [known, rotated];
  slow.release();
  assert.deepEqual((await old).outcome, VERIFIED);
  refetch.release();
  assert.deepEqual((await lacked).outcome, VERIFIED);
  assert.equal(fetches, 4);
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 4), { outcome: 'unavailable 60', fetches: 0 });
});

test('cold, a fetch that times out is asked again once, at once; failing twice, a 503 that names the issuer and says coffre failed', async () => {
  timeouts = 1;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 2 });
  forgetKeys();
  fetches = 0;
  timeouts = 2;
  await assert.rejects(attempt(known), (error: unknown) => {
    assert.ok(error instanceof IssuerUnavailable);
    assert.equal(error.retryAfter, KEYS_UNREACHED_MS / 1000);
    assert.equal(
      error.message,
      `coffre could not fetch the signing keys of the issuer ${ISSUER} (${KEYS}: timed out after 5 s): its own request to the issuer failed, ` +
        'not the token or the job that sent it; try again in 10 s',
    );
    return true;
  });
  assert.equal(fetches, 2);
  const quiet = (await attempt(known, 4500).then(() => assert.fail('verified while quiet'), (error: unknown) => error)) as IssuerUnavailable;
  assert.deepEqual([fetches, quiet.retryAfter, quiet.message.startsWith(`coffre could not fetch the signing keys of the issuer ${ISSUER}`)], [2, 6, true]);
  assert.deepEqual(await verify(known, KEYS_UNREACHED_MS + 1000), { outcome: VERIFIED, fetches: 1 });
});

test("a quiet one issuer's failure set on a URL another issuer shares tells that other's tokens of their own issuer (review r6 of #565)", async () => {
  timeouts = 2;
  assert.deepEqual(await verify(known), { outcome: 'unavailable 10', fetches: 2 });
  const other = 'https://issuer.acme.example';
  const quiet = (await verifyWithKeys(transport, KEYS, token(known, 1000), { issuer: other, audience: AUDIENCE, now: new Date(start + 1000) }).then(
    () => assert.fail('verified while quiet'),
    (error: unknown) => error,
  )) as IssuerUnavailable;
  assert.deepEqual([fetches, quiet.retryAfter], [2, 9]);
  assert.ok(quiet.message.startsWith(`coffre could not fetch the signing keys of the issuer ${other} (`), quiet.message);
});

test('a later failure keeps the pause another call already set, so that its Retry-After stays true (review r7 of #565)', async () => {
  const hangs = [hang(), hang(), hang(), hang()];
  scripted = hangs.map((each) => each.answer);
  const r1 = verify(known, 0);
  await started(1);
  spent = 3000;
  const r2 = verify(known, 3000);
  await started(2);
  spent = 5000;
  hangs[0]!.release();
  await started(3);
  spent = 8000;
  hangs[1]!.release();
  await started(4);
  spent = 10_000;
  hangs[2]!.release();
  assert.equal((await r1).outcome, `unavailable ${KEYS_UNREACHED_MS / 1000}`);
  spent = 13_000;
  hangs[3]!.release();
  assert.equal((await r2).outcome, 'unavailable 7');
  assert.equal(fetches, 4);
  spent = 0;
  assert.deepEqual(await verify(known, 20_000), { outcome: VERIFIED, fetches: 1 });
});

test("a fetch under way asks no second time once another call's failure has paused the URL (review r7 of #565)", async () => {
  const hangs = [hang(), hang(), hang()];
  scripted = hangs.map((each) => each.answer);
  const r1 = verify(known, 0);
  await started(1);
  spent = 5000;
  hangs[0]!.release();
  await started(2);
  spent = 8000;
  const r3 = verify(known, 8000);
  await started(3);
  spent = 10_000;
  hangs[1]!.release();
  assert.equal((await r1).outcome, `unavailable ${KEYS_UNREACHED_MS / 1000}`);
  spent = 13_000;
  hangs[2]!.release();
  assert.equal((await r3).outcome, 'unavailable 7');
  assert.equal(fetches, 3);
});

test("a stale set's refresh answered after another call's kid fetch leaves that call's minute on (review r7 of #565)", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const slow = held();
  scripted = [slow.answer];
  const r1 = verify(known, KEYS_FRESH_MS + 1);
  await started(2);
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 2), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
  slow.release();
  assert.deepEqual(await r1, { outcome: VERIFIED, fetches: 2 });
  assert.deepEqual(await verify(unknown, KEYS_FRESH_MS + 1002), { outcome: 'unavailable 59', fetches: 0 });
});

test('a 429 is not asked again at once, though the set stands in on it as on a timeout (review r7 of #565)', async () => {
  answering = 429;
  assert.deepEqual(await verify(known), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 1 });
  forgetKeys();
  answering = 503;
  assert.deepEqual(await verify(known), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 2 });
  forgetKeys();
  answering = null;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  answering = 429;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: VERIFIED, fetches: 1 });
});

test('what a fetch finds, and the quiet after one that failed, are dated once its seconds are spent, not when the exchange began (review r5 of #565)', async () => {
  scripted = [
    async () => {
      spent += 5000;
    },
  ];
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 4000), { outcome: VERIFIED, fetches: 0 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 5000), { outcome: VERIFIED, fetches: 1 });

  forgetKeys();
  fetches = 0;
  const slowTimeout = async (url: URL) => {
    spent += 5000;
    throw timedOut(url);
  };
  scripted = [slowTimeout, slowTimeout];
  assert.deepEqual(await verify(known), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 2 });
  assert.deepEqual(await verify(known, 12_000), { outcome: 'unavailable 8', fetches: 0 });
  assert.deepEqual(await verify(known, 19_500), { outcome: 'unavailable 1', fetches: 0 });
  assert.deepEqual(await verify(known, 20_000), { outcome: VERIFIED, fetches: 1 });
});

test('each failed fetch logs, the one a retry then answers included (review r2 of #565)', async (t) => {
  const logged: unknown[] = [];
  t.mock.method(console, 'error', (line: { event?: string }) => logged.push(line));
  timeouts = 1;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 2 });
  assert.deepEqual(
    logged.map((line) => {
      const { event, attempt, transient, retrying } = line as JsonObject;
      return { event, attempt, transient, retrying };
    }),
    [{ event: 'workload_keys_unfetched', attempt: 1, transient: true, retrying: true }],
  );
});

test('a key the fresh set lacks is fetched for with a retry, and a timeout leaves the set as it was', async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  published = [known, rotated];
  timeouts = 1;
  assert.deepEqual(await verify(rotated, 1000), { outcome: VERIFIED, fetches: 2 });
  timeouts = 2;
  assert.deepEqual(await verify(unknown, KEYS_COOLDOWN_MS + 2000), { outcome: `unavailable ${KEYS_UNREACHED_MS / 1000}`, fetches: 2 });
  assert.deepEqual(await verify(rotated, KEYS_COOLDOWN_MS + 3000), { outcome: VERIFIED, fetches: 0 });
  assert.deepEqual(await verify(unknown, KEYS_COOLDOWN_MS + 7000), { outcome: 'unavailable 5', fetches: 0 });
  assert.deepEqual(await verify(unknown, KEYS_COOLDOWN_MS + 2000 + KEYS_UNREACHED_MS), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
});

test("a failed kid fetch lifts its own minute, not one another call set since (review r8 of #565)", async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  const [a, c] = [hang(), held()];
  scripted = [a.answer, c.answer];
  const ra = verify(unknown, 1000);
  await started(2);
  const rc = verify(unknown, 62_000);
  await started(3);
  timeouts = 1;
  a.release();
  assert.equal((await ra).outcome, `unavailable ${KEYS_UNREACHED_MS / 1000}`);
  c.release();
  assert.equal((await rc).outcome, `unavailable ${KEYS_COOLDOWN_MS / 1000}`);
  assert.equal(fetches, 4);
  assert.deepEqual(await verify(unknown, 63_000), { outcome: 'unavailable 59', fetches: 0 });
});

test('an issuer that answers, but not with keys, is not asked again at once, and ends the stand-in of the set it published before', async () => {
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  answering = 404;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 2), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 0 });
  forgetKeys();
  answering = null;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  answering = 503;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: VERIFIED, fetches: 1 });
  forgetKeys();
  answering = null;
  assert.deepEqual(await verify(known), { outcome: VERIFIED, fetches: 1 });
  answering = 600;
  assert.deepEqual(await verify(known, KEYS_FRESH_MS + 1), { outcome: `unavailable ${KEYS_COOLDOWN_MS / 1000}`, fetches: 1 });
});
