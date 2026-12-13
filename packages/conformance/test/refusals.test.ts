import assert from 'node:assert/strict';
import test from 'node:test';

import { createClient } from '@coffre/client';

import { bulkLimit } from '../src/checks/access.ts';
import { noAuditNoValue } from '../src/checks/audit.ts';
import { DEV, type People } from '../src/checks/people.ts';
import { LOG_REFUSAL, logRefuses } from '../src/checks/storage.ts';
import { using } from '../src/database.ts';
import type { Deployment } from '../src/harness.ts';
import { scratch } from './scratch.ts';

for (const [error, reason, passes] of [
  ['forbidden', 'no_grant', false],
  ['forbidden', 'bulk_limit', false],
  ['bulk_limit', 'no_grant', false],
  ['bulk_limit', 'bulk_limit', true],
] as const) {
  test(`bulk conformance ${passes ? 'accepts' : 'refuses'} ${error} with reason ${reason}`, async () => {
    const api = createClient({ url: 'http://conformance.test', transport: async (request) => {
      if (request.method === 'PATCH') return Response.json({});
      const path = await request.json() as { path: string };
      return path.path.endsWith('/BULK_0') ? Response.json({ values: { BULK_0: 'bulk-0' } })
        : Response.json({ error, message: 'refused', reason }, { status: 403 });
    } });
    const people = { admin: { api }, bulk: { api } } as People;
    if (passes) await bulkLimit(people, 1);
    else await assert.rejects(bulkLimit(people, 1), /not refused as bulk_limit/);
  });
}

async function auditFixture(t: test.TestContext, status: number, error: string, down = false, leaks = false) {
  const database = await scratch(t);
  await using(database(), (sql) => sql.exec('CREATE TABLE log_pending (body TEXT)'));
  let output = '';
  const deployment = { database, output: () => output } as Deployment;
  const stored: Record<string, string> = { API_KEY: 'canary' };
  const admin: object = {
    browser: { send: async () => {
      if (!down) {
        await using(database(), async (sql) => {
          try {
            await sql.exec(`INSERT INTO log_pending VALUES ('{"action":"secret.read"}')`);
          } catch (cause) {
            output += String(cause);
          }
        });
      }
      return Response.json({ error, message: 'something went wrong; see the server log', ...(leaks ? { value: stored.NO_AUDIT_NO_VALUE } : {}) }, { status });
    } },
    api: { secrets: {
      set: async (_path: string, values: Record<string, string | null>) => {
        for (const [key, value] of Object.entries(values)) if (value === null) delete stored[key]; else stored[key] = value;
        return {};
      },
      reveal: async () => ({ values: { ...stored } }),
    } },
  };
  // Safety: The audit check exercises only the admin browser and secret APIs provided here.
  return { deployment, people: { admin: admin as People['admin'] } as People, canaries: { [`${DEV}/API_KEY`]: 'canary' } };
}

for (const [status, error] of [[403, 'forbidden'], [503, 'unavailable']] as const) {
  test(`an audit refusal answered as ${status} ${error} fails conformance`, async (t) => {
    const { deployment, people, canaries } = await auditFixture(t, status, error);
    await assert.rejects(noAuditNoValue(deployment, people, canaries), /not fail as internal_error/);
  });
}

test('a dead vault does not count as a refused audit append', async (t) => {
  const { deployment, people, canaries } = await auditFixture(t, 500, 'internal_error', true);
  await assert.rejects(noAuditNoValue(deployment, people, canaries), /injected audit refusal/);
});

test('a failed reveal that carries the value it could not log fails conformance', async (t) => {
  const { deployment, people, canaries } = await auditFixture(t, 500, 'internal_error', false, true);
  await assert.rejects(noAuditNoValue(deployment, people, canaries), /carried the value it could not log/);
});

test('the exact audit failure with its injected cause passes conformance', async (t) => {
  const { deployment, people, canaries } = await auditFixture(t, 500, 'internal_error');
  await noAuditNoValue(deployment, people, canaries);
});

test('the refusal identifies the failed append even when the API log omits Postgres messages', async (t) => {
  const database = await scratch(t);
  await using(database(), async (sql) => {
    await sql.exec('CREATE TABLE log_pending (body TEXT)');
    await logRefuses(sql, async () => {
      await assert.rejects(sql.exec(`INSERT INTO log_pending VALUES ('{"action":"secret.read"}')`), {
        message: LOG_REFUSAL, constraint_name: LOG_REFUSAL,
      });
    }, 'secret.read');
  });
});
