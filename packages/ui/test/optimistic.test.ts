import test from 'node:test';
import assert from 'node:assert/strict';

import { CoffreError, type CoffreClient } from '@coffre/client';
import { MutationObserver, QueryObserver, type QueryClient } from '@tanstack/react-query';

import { announcements } from '../src/lib/announce.ts';
import { failureMessage } from '../src/lib/coffre.ts';
import { grantAccess, grantId, invite, isGrantVars, isInviteVars, isSlugVars, revokeGrant, type GrantVars } from '../src/lib/changes.ts';
import {
  changeKey,
  changeOptions,
  failedAdds,
  fieldCollection,
  itemStatus,
  optimisticAdd,
  optimisticRemove,
  optimisticUpdate,
  revert,
  statusIndex,
  verb,
  type ChangeContext,
} from '../src/lib/optimistic.ts';
import { createQueryClient, keys, queries } from '../src/lib/queries.ts';
import type { GrantRow } from '../src/shared/models.ts';

const lead: GrantRow = {
  id: 'g-lead',
  principalType: 'user',
  principalId: 'lead@acme.example',
  role: 'owner',
  roleName: 'Owner',
  permissions: ['grant.manage'],
  scope: 'project',
  environmentSlug: null,
  expiresAt: null,
};

const dev: GrantVars = {
  principalType: 'user',
  principalId: 'dev@acme.example',
  role: 'viewer',
  roleName: 'Viewer',
  environmentSlug: 'prod',
  expiresAt: null,
};

function later<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((yes, no) => {
    resolve = yes;
    reject = no;
  });
  return { promise, resolve, reject };
}

function server(grants: GrantRow[]) {
  const held: ReturnType<typeof later<unknown>>[] = [];
  const client = {
    members: {
      list: async () => ({
        members: grants.map((grant) => ({
          principalType: grant.principalType,
          principalId: grant.principalId,
          grants: [
            {
              id: grant.id,
              role: grant.role,
              roleName: grant.roleName,
              permissions: grant.permissions,
              environment: grant.environmentSlug,
              expiresAt: grant.expiresAt,
            },
          ],
        })),
        removed: [],
      }),
    },
    access: {
      set: () => {
        const answer = later<unknown>();
        held.push(answer);
        return answer.promise;
      },
    },
    me: async () => null,
    projects: { list: async () => ({ projects: [] }) },
  } as CoffreClient;
  return { client, grants, held };
}

async function onScreen(queryClient: QueryClient, client: CoffreClient) {
  await queryClient.fetchQuery(queries.grants(client, 'market'));
  return new QueryObserver(queryClient, queries.grants(client, 'market')).subscribe(() => {});
}

function listed(queryClient: QueryClient): GrantRow[] {
  const data = queryClient.getQueryData(keys.grants('market')) as { ok: boolean; grants?: GrantRow[] };
  return data.grants ?? [];
}

function changes(queryClient: QueryClient) {
  return queryClient
    .getMutationCache()
    .findAll({ mutationKey: changeKey(keys.grants('market')) })
    .map((mutation) => ({
      mutationId: mutation.mutationId,
      state: mutation.state as typeof mutation.state & { context: ChangeContext | undefined },
    }));
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

test('an optimistic add shows at once as saving, then as confirmed', async () => {
  const { client, grants, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const add = new MutationObserver(queryClient, changeOptions(queryClient, grantAccess(client, 'market')));

  const done = add.mutate(dev);
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead), grantId(dev)]);
  assert.deepEqual(itemStatus(changes(queryClient), grantId(dev)), {
    state: 'pending',
    kind: 'saving',
    words: { pending: 'Saving…', done: 'saved', failed: 'Not saved.' },
  });
  assert.equal(announcements().polite?.text, 'Viewer: prod for dev@acme.example: Saving…');

  grants.push({ ...lead, id: 'g-dev', principalId: dev.principalId, role: 'viewer', roleName: 'Viewer', environmentSlug: 'prod', scope: 'environment' });
  held[0]!.resolve({ changes: { 'market/prod': 'granted' } });
  await done;
  await settle();
  assert.deepEqual(itemStatus(changes(queryClient), grantId(dev)), { state: 'idle' });
  assert.equal(listed(queryClient).find((grant) => grantId(grant) === grantId(dev))?.id, 'g-dev');
  assert.equal(announcements().polite?.text, 'Viewer: prod for dev@acme.example saved');
  stop();
});

test('a grant to a new service account makes it in the same call, and its refusal leaves none to show', async () => {
  const { client } = server([lead]);
  const sent: [string, unknown][] = [];
  const asked = later<Awaited<ReturnType<typeof client.members.add>>>();
  client.members.add = (member, input) => {
    sent.push([member, input]);
    return asked.promise;
  };
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const add = new MutationObserver(queryClient, changeOptions(queryClient, grantAccess(client, 'market')));
  const fresh: GrantVars = { principalType: 'service', principalId: 'ci-new', role: 'viewer', roleName: 'Viewer', environmentSlug: 'prod', expiresAt: '2999-12-31T23:59:59.000Z', admit: true };

  const done = assert.rejects(add.mutate(fresh), CoffreError);
  await settle();
  assert.deepEqual(sent, [['token:ci-new', { access: { 'market/prod': { role: 'viewer', until: '2999-12-31T23:59:59.000Z' } } }]], 'one call: no access.set');
  asked.reject(new CoffreError(403, 'vault_refused', 'user:admin@acme.example removed this service account: only they, or someone who runs the whole instance, may bring it back', 'not_allowed'));
  await done;
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead)]);
  const status = itemStatus(changes(queryClient), grantId(fresh));
  assert.equal(status.state === 'failed' && status.error, 'user:admin@acme.example removed this service account: only they, or someone who runs the whole instance, may bring it back', 'in the vault\'s words');
  assert.deepEqual(failedAdds(changes(queryClient), listed(queryClient).map(grantId)).map((entry) => entry.vars), [fresh]);
  stop();
});

test("an Admin's refused Owner change says the rule, not that a grant is missing", () => {
  const sentence = 'user:ada@acme.example: only an Owner of the whole instance makes someone an Owner, or changes or removes one';
  assert.equal(failureMessage(new CoffreError(403, 'vault_refused', sentence, 'not_allowed')), sentence);
  assert.match(failureMessage(new CoffreError(403, 'vault_refused', 'no such place, or nothing you may do this in', 'no_access')), /^You hold no grant/, 'any other 403 stays generic');
});

test('a refused add rolls back and says why, in the API’s words, on a row of its own', async () => {
  const { client, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const add = new MutationObserver(queryClient, changeOptions(queryClient, grantAccess(client, 'market')));

  const done = assert.rejects(add.mutate(dev), CoffreError);
  await settle();
  held[0]!.reject(new CoffreError(409, 'conflict', 'dev@acme.example was removed; add them back before granting access'));
  await done;
  await settle();

  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead)]);
  const status = itemStatus(changes(queryClient), grantId(dev));
  assert.equal(status.state, 'failed');
  assert.equal(status.state === 'failed' && status.error, 'dev@acme.example was removed; add them back before granting access');
  const refused = failedAdds(changes(queryClient), listed(queryClient).map(grantId));
  assert.deepEqual(refused.map((entry) => entry.vars), [dev]);
  assert.match(announcements().urgent?.text ?? '', /Not saved\. dev@acme\.example was removed/);
  stop();
});

test('a removal keeps its row, marked, until the server confirms it', async () => {
  const { client, grants, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const revoke = new MutationObserver(queryClient, changeOptions(queryClient, revokeGrant(client, 'market')));

  const done = revoke.mutate(lead);
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead)]);
  assert.deepEqual(itemStatus(changes(queryClient), grantId(lead)), {
    state: 'pending',
    kind: 'removing',
    words: { pending: 'Revoking…', done: 'revoked', failed: 'Not revoked.' },
  });

  grants.length = 0;
  held[0]!.resolve({ changes: { market: 'revoked' } });
  await done;
  await settle();
  assert.deepEqual(listed(queryClient), []);
  stop();
});

test('a failed revocation leaves the row as it was, flagged', async () => {
  const { client, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const revoke = new MutationObserver(queryClient, changeOptions(queryClient, revokeGrant(client, 'market')));

  const done = assert.rejects(revoke.mutate(lead), CoffreError);
  await settle();
  held[0]!.reject(new CoffreError(503, 'unavailable', 'the vault is unavailable'));
  await done;
  await settle();

  assert.deepEqual(listed(queryClient), [lead]);
  const status = itemStatus(changes(queryClient), grantId(lead));
  assert.equal(status.state, 'failed');
  assert.equal(status.state === 'failed' && status.words.failed, 'Not revoked.');
  assert.equal(status.state === 'failed' && status.error, 'coffre is unavailable. Nothing was read or written.');
  stop();
});

test('two changes in flight do not undo each other', async () => {
  const { client, grants, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const add = () => new MutationObserver(queryClient, changeOptions(queryClient, grantAccess(client, 'market')));
  const ops: GrantVars = { ...dev, principalId: 'ops@acme.example' };

  const first = assert.rejects(add().mutate(dev), CoffreError);
  const second = add().mutate(ops);
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead), grantId(dev), grantId(ops)]);

  held[0]!.reject(new CoffreError(409, 'conflict', 'no'));
  await first;
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead), grantId(ops)]);
  assert.equal(itemStatus(changes(queryClient), grantId(ops)).state, 'pending');

  grants.push({ ...lead, id: 'g-ops', principalId: ops.principalId, role: 'viewer', roleName: 'Viewer', environmentSlug: 'prod', scope: 'environment' });
  held[1]!.resolve({ changes: { 'market/prod': 'granted' } });
  await second;
  await settle();
  assert.deepEqual(listed(queryClient).map(grantId), [grantId(lead), grantId(ops)]);
  stop();
});

test('an add refused twice is listed once, as its latest refusal', async () => {
  const { client, held } = server([lead]);
  const queryClient = createQueryClient();
  const stop = await onScreen(queryClient, client);
  const add = () => new MutationObserver(queryClient, changeOptions(queryClient, grantAccess(client, 'market')));

  for (const [index, reason] of ['first', 'second'].entries()) {
    const done = assert.rejects(add().mutate(dev), CoffreError);
    await settle();
    held[index]!.reject(new CoffreError(409, 'conflict', reason));
    await done;
    await settle();
  }
  const refused = failedAdds(changes(queryClient), listed(queryClient).map(grantId));
  assert.deepEqual(refused.map((entry) => entry.status.error), ['second']);
  stop();
});

test('a service account added is read again once made: what was asked of it before is not kept', async () => {
  let made = false;
  const added = later<unknown>();
  const asked: string[] = [];
  const client = {
    members: {
      list: async () => ({ members: [], removed: [] }),
      add: () => added.promise.then(() => (made = true)),
    },
    bindings: {
      list: async (member: string) => {
        asked.push(member);
        if (!made) throw new CoffreError(404, 'not_found', 'Not found. It may have been renamed or archived.');
        return { bindings: [] };
      },
    },
  } as CoffreClient;
  const queryClient = createQueryClient();
  await queryClient.fetchQuery(queries.directory(client, true));
  const add = new MutationObserver(queryClient, changeOptions(queryClient, invite(client)));

  const done = add.mutate({ principalType: 'service', principalId: 'ci-new', role: 'member', scope: { projects: 'all', environments: 'all' } });
  await settle();
  const early = await queryClient.fetchQuery(queries.bindings(client, 'token:ci-new', true));
  assert.equal(early?.ok, false);

  added.resolve(undefined);
  await done;
  await settle();
  const after = await queryClient.fetchQuery(queries.bindings(client, 'token:ci-new', true));
  assert.deepEqual(after, { ok: true, bindings: [] });
  assert.deepEqual(asked, ['token:ci-new', 'token:ci-new']);
});

test('rollback preserves concurrent changes when a pending rename and a creation overlap', () => {
  const list = {
    queryKey: ['rows'],
    items: (rows: string[]) => rows,
    withItems: (_rows: string[], next: string[]) => next,
    id: (row: string) => row,
  };
  const before = ['A', 'B', 'C', 'D'];
  const current = ['B2', 'C', 'E'];
  assert.deepEqual(revert(list, current, before, ['D', 'B2', 'B']), ['B', 'C', 'D', 'E']);
  assert.deepEqual(revert(list, ['A', 'C'], ['A', 'A', 'B', 'C'], ['B']), ['A', 'B', 'C']);
});

test('optimistic combinators add, update, drop, and remove with stable idle status references', () => {
  type Row = { id: string; value: string };
  const list = {
    queryKey: ['items'],
    items: (rows: Row[]) => rows,
    withItems: (_rows: Row[], next: Row[]) => next,
    id: (row: Row) => row.id,
  };
  const add = optimisticAdd({
    list,
    id: (vars: Row) => vars.id,
    label: (vars) => vars.id,
    create: (vars, existing) => (existing ? { ...existing, value: vars.value } : vars),
    run: async (_vars: Row) => undefined,
    affects: [['other']],
  });
  assert.deepEqual(add.apply!([{ id: 'a', value: '1' }], { id: 'b', value: '2' }), [{ id: 'a', value: '1' }, { id: 'b', value: '2' }]);
  assert.deepEqual(add.apply!([{ id: 'a', value: '1' }], { id: 'a', value: '2' }), [{ id: 'a', value: '2' }]);
  assert.deepEqual(add.affects({ id: 'a', value: '1' }), [['other']]);

  const update = optimisticUpdate({
    list,
    id: (vars: { from: string; to: string; drop?: boolean }) => (vars.from === vars.to ? vars.from : [vars.from, vars.to]),
    match: (item, vars) => item.id === vars.from,
    label: (vars) => vars.from,
    patch: (item, vars) => (vars.drop ? null : { ...item, id: vars.to }),
    run: async (_vars: { from: string; to: string; drop?: boolean }) => undefined,
    affects: [],
  });
  assert.deepEqual(update.targets({ from: 'a', to: 'b' }).map((t) => t.id), ['a', 'b']);
  assert.deepEqual(update.apply!([{ id: 'a', value: '1' }, { id: 'b', value: '2' }], { from: 'a', to: 'b' }), [
    { id: 'b', value: '1' },
    { id: 'b', value: '2' },
  ]);
  assert.deepEqual(update.apply!([{ id: 'a', value: '1' }], { from: 'a', to: 'a', drop: true }), []);

  const removeByItem = optimisticRemove({
    list,
    label: (row) => row.id,
    run: async (_row: Row) => undefined,
    affects: [],
  });
  assert.deepEqual(removeByItem.targets({ id: 'a', value: '1' }), [{ id: 'a', kind: 'removing' }]);

  const removeById = optimisticRemove({
    list,
    id: (vars: { id: string }) => vars.id,
    label: (vars) => vars.id,
    run: async (_vars: { id: string }) => undefined,
    affects: [],
  });
  assert.deepEqual(removeById.targets({ id: 'z' }), [{ id: 'z', kind: 'removing' }]);

  const lookup = statusIndex([]);
  assert.strictEqual(lookup('ROW_1'), lookup('ROW_500'), 'untouched idle rows share one object reference for memoization');
});

test('fieldCollection binds list shape and default affects, and runtime guards reject mismatched vars', () => {
  type Item = { id: string; label: string };
  type Res = { ok: true; items: Item[] } | { ok: false; error: string } | null;
  const col = fieldCollection<Item, 'items', Res>(['items'], 'items', (row) => row.id, [['summary']]);
  assert.deepEqual(col.list.items(null), []);
  assert.deepEqual(col.list.items({ ok: false, error: 'nope' }), []);
  assert.deepEqual(col.list.withItems({ ok: true, items: [] }, [{ id: 'a', label: 'A' }]), { ok: true, items: [{ id: 'a', label: 'A' }] });

  const add = col.add({
    id: (v: Item) => v.id,
    label: (v) => v.label,
    create: (v) => v,
    run: async () => undefined,
  });
  assert.deepEqual(add.affects({ id: 'a', label: 'A' }), [['summary']]);

  const remove = col.remove({
    label: (row) => row.label,
    words: verb('Revoking', 'revoked'),
    run: async () => undefined,
    affects: [['custom']],
  });
  assert.deepEqual(remove.affects({ id: 'a', label: 'A' }), [['custom']]);
  assert.deepEqual(remove.removing, { pending: 'Revoking…', done: 'revoked', failed: 'Not revoked.' });

  assert.equal(isSlugVars({ slug: 'market' }), true);
  assert.equal(isSlugVars({ id: 'x' }), false);
  assert.equal(isInviteVars({ principalType: 'user', principalId: 'ada@acme.example' }), true);
  assert.equal(isInviteVars({ slug: 'market' }), false);
  assert.equal(isGrantVars(dev), true);
  assert.equal(isGrantVars({ principalType: 'user', principalId: 'ada@acme.example' }), false);
});
