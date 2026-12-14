import assert from 'node:assert/strict';
import test from 'node:test';

import { asUserPrincipalId } from '@coffre/core/brands';
import { resolveChain } from '../src/ops/chain.ts';
import { environment, project } from './world.ts';

const market = project('market');
const layer = (slug: string, parentId: string | null = null) => ({ ...environment(market, slug, { parentId }), mac: Buffer.alloc(36) });

test('an extension reserves a level while copying and restoring can reach the last parent', () => {
  const base = layer('base');
  const dev = layer('dev', base.id);
  const qa = layer('qa', dev.id);
  const demo = layer('demo', qa.id);
  const parents = [base, dev, qa];
  assert.deepEqual(resolveChain(demo, parents, 'extend'), { refused: 'too_deep' });
  assert.deepEqual(resolveChain(demo, parents, 'copy'), [demo, qa, dev, base]);
  assert.deepEqual(resolveChain(demo, parents, 'restore'), [demo, qa, dev, base]);
  assert.deepEqual(resolveChain(demo, [dev, qa], 'extend'), { refused: 'too_deep' });
  assert.deepEqual(resolveChain(demo, [dev, qa], 'copy'), { refused: 'broken_chain' });
});

test('restore distinguishes an archived parent from a broken link before following it', () => {
  const base = { ...layer('base'), archivedAt: new Date(0) };
  const child = layer('dev', base.id);
  assert.deepEqual(resolveChain(child, [base], 'restore'), { refused: 'parent_archived' });
  assert.deepEqual(resolveChain(child, [base], 'extend'), { refused: 'broken_chain' });
  assert.deepEqual(resolveChain(child, [base], 'copy'), { refused: 'broken_chain' });
  for (const parent of [{ ...base, owner: asUserPrincipalId('user:ada') }, { ...base, projectId: project('other').id }]) {
    assert.deepEqual(resolveChain(child, [parent], 'restore'), { refused: 'broken_chain' });
  }
});
