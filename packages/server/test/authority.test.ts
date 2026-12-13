import assert from 'node:assert/strict';
import test from 'node:test';

import { EVERYWHERE, INSTANCE_ROLES, ROLES } from '@coffre/core/access';
import type { Called } from '@coffre/core/vault';
import { z } from 'zod';

import { checkManagesService } from '../src/api/authority.ts';
import type { ApiContext } from '../src/api/context.ts';
import { ApiError } from '../src/api/errors.ts';
import { approvedTool, readTool } from '../src/mcp/adapt.ts';

function caller(overrides: Partial<Called> & { role?: Called['holds']['role']; grants?: Called['holds']['grants']; credentialScope?: Called['holds']['credentialScope'] } = {}): Called {
  return {
    principal: overrides.principal ?? 'user:ada@acme.example',
    credential: overrides.credential ?? { id: '00000000-0000-4000-8000-000000000001', kind: 'browser', label: null, expiresAt: '2099-01-01T00:00:00.000Z' },
    passkeys: { policy: 'off', enrolled: false, confirmedAt: null },
    holds: {
      role: overrides.role ?? 'member',
      scope: EVERYWHERE,
      grants: overrides.grants ?? [],
      credentialScope: overrides.credentialScope ?? null,
      service: (overrides.principal ?? 'user:ada@acme.example').startsWith('token:'),
      policy: { roles: { ...ROLES }, instanceRoles: { ...INSTANCE_ROLES }, protected: [], protectedIn: {} },
    },
  };
}

const SETTING = JSON.stringify(EVERYWHERE);
const PROJECT_ID = '00000000-0000-4000-8000-000000000010';
const ENV_ID = '00000000-0000-4000-8000-000000000020';

test('checkManagesService enforces instance admin, own-session, active status, missing rows and tombstones', () => {
  const admin = caller({ role: 'admin' });
  assert.equal(checkManagesService(admin, null), true);

  const scoped = caller({ credentialScope: [{ projectId: PROJECT_ID, environmentId: null, role: 'owner', permissions: { normal: ['grant.manage'], protected: [] } }] });
  assert.equal(checkManagesService(scoped, { status: 'active', admittedBy: scoped.principal, setting: SETTING, grants: [] }), false);

  const manager = caller({ grants: [{ projectId: PROJECT_ID, environmentId: null, role: 'owner' }] });
  assert.equal(checkManagesService(manager, null), false);
  assert.equal(checkManagesService(manager, { status: 'removed', admittedBy: manager.principal, setting: SETTING, grants: [] }), false);
  assert.equal(checkManagesService(manager, { status: 'active', admittedBy: manager.principal, setting: 'not-json', grants: [] }), false);

  assert.equal(checkManagesService(manager, {
    status: 'active',
    admittedBy: 'user:other@acme.example',
    setting: SETTING,
    grants: [{ projectId: PROJECT_ID, environmentId: null, project: null, environment: null, role: 'viewer', definition: null }],
  }), false);

  assert.equal(checkManagesService(manager, {
    status: 'active',
    admittedBy: 'user:other@acme.example',
    setting: SETTING,
    grants: [{ projectId: PROJECT_ID, environmentId: ENV_ID, project: 'market', environment: null, role: 'viewer', definition: null }],
  }), false);

  assert.equal(checkManagesService(manager, {
    status: 'active',
    admittedBy: manager.principal,
    setting: SETTING,
    grants: [{ projectId: PROJECT_ID, environmentId: ENV_ID, project: 'market', environment: 'dev~deleted-2026-01-01', role: 'viewer', definition: null }],
  }), true);

  assert.equal(checkManagesService(manager, {
    status: 'active',
    admittedBy: 'user:other@acme.example',
    setting: SETTING,
    grants: [{ projectId: PROJECT_ID, environmentId: ENV_ID, project: 'market', environment: 'dev', role: 'viewer', definition: null }],
  }), true);
});

test('approvedTool defaults place/scope/flags and guards missing snapshot state', async () => {
  const tool = approvedTool({
    name: 'sample_change',
    needs: 'secret.write',
    title: 'Sample',
    description: 'Sample tool',
    input: z.object({ name: z.string() }).strict(),
    summary: ({ name }) => `change ${name}`,
    done: ({ name }) => ({ text: name, result: { name } }),
    snapshot: async () => ({ state: { version: 1 }, details: [{ label: 'Now', value: 'v1' }] }),
    preview: (_ctx, { name }, _viewing, replaced) => [{ label: 'Name', value: name }, ...replaced],
    apply: async (_ctx, _args, { state }) => {
      assert.equal(state.version, 1);
    },
  });

  assert.equal(tool.scope, 'write');
  assert.equal(tool.readOnly, false);
  assert.equal(tool.idempotent, false);
  assert.equal(tool.destructive, false);
  assert.equal(tool.change!.place({ name: 'a' }), null);

  const ctx = {} as ApiContext;
  await assert.rejects(
    () => tool.change!.apply(ctx, { name: 'a' }, {}),
    (error: unknown) => error instanceof ApiError && error.code === 'conflict',
  );
  assert.deepEqual(await tool.change!.apply(ctx, { name: 'a' }, { replaced: { state: { version: 1 }, details: [] } }), {});

  const reader = readTool({
    name: 'sample_read',
    needs: 'anyone',
    title: 'Read',
    description: 'Read tool',
    input: z.object({}).strict(),
    output: { type: 'object' },
    run: async () => ({ structured: { ok: true } }),
  });
  assert.equal(reader.scope, 'read');
  assert.equal(reader.readOnly, true);
  assert.equal(reader.idempotent, true);
  assert.equal(reader.destructive, false);
});
