import assert from 'node:assert/strict';
import { test } from 'node:test';

import { commonCredentialScope, isCredentialScope, type ScopeGrant } from '@coffre/core/access';
import { enrollmentContended } from '@coffre/core/identity';

const minute = 60_000;
const root = (start: number, end: number, revoked?: number) => ({
  createdAt: new Date(start * minute), expiresAt: new Date(end * minute), revokedAt: revoked === undefined ? null : new Date(revoked * minute),
});
const trips = (roots: ReturnType<typeof root>[], at: number, since = -Infinity, replicas = 1) =>
  enrollmentContended(roots, replicas, 15, since * minute, at * minute);

test('ended roots accumulate excess across gaps, clipped to the hour and the newest lift', () => {
  const roots = [root(-100, 100), root(0, 100, 10), root(15, 25)];
  assert.equal(trips(roots, 20), false, 'exactly 15 session-minutes');
  assert.equal(trips(roots, 20.1), true);
  assert.equal(trips(roots, 20.1, 10), false);
  assert.equal(trips(roots, 80), false, 'only five minutes of overlap in this hour');
  assert.equal(trips([root(-3, 10), root(-3, 0), root(0, 11)], 10, 0), false);
});

test('each extra replica adds its own duration, and new roots count even when they end immediately', () => {
  const roots = Array.from({ length: 4 }, () => root(0, 50));
  assert.equal(trips(roots, 15, 0, 2), false);
  assert.equal(trips(roots, 15.1, 0, 2), true);
  const churn = Array.from({ length: 5 }, (_, i) => root(i, i));
  assert.equal(trips(churn, 3), false);
  assert.equal(trips(churn, 4), true);
  assert.equal(trips(churn, 61), false);
});

test('a child with an explicit scope must satisfy both its root and every intermediate scope', () => {
  const project: ScopeGrant = { projectId: 'p', environmentId: null, role: 'developer', sensitive: true };
  const env: ScopeGrant = { projectId: 'p', environmentId: 'prod', role: 'viewer', reads: ['A', 'B'], sensitive: true };
  const child: ScopeGrant = { ...env, role: 'developer', reads: ['B', 'C'], sensitive: false };
  const intersected = commonCredentialScope([[project, env], [child], [{ ...child, reads: '*' }]]);
  assert.ok(isCredentialScope(intersected));
  assert.deepEqual(intersected.map(g => [g.environmentId, g.permissions?.normal, g.sensitive, g.reads]), [['prod', ['secret.read', 'secret.use', 'secret.write'], false, ['B']]]);
  assert.deepEqual(commonCredentialScope([[env], [{ ...child, environmentId: 'qa' }]]), []);
});
