import test from 'node:test';
import assert from 'node:assert/strict';

import { review } from '../src/lib/review.ts';

const draft = { role: 'viewer', name: 'first' };
const initial = { stage: 'editing' as const, draft, preview: null };
const preview = { request: { ...draft, ids: ['123'] }, revision: 3 };
const reduce = review<typeof draft, typeof preview>;

test('the exact request and revision travel together and every edit clears them', () => {
  const accepted = reduce(initial, { type: 'review', source: initial, preview });
  assert.equal(accepted.stage, 'reviewed');
  assert.equal(accepted.preview, preview);
  const changed = reduce(accepted, { type: 'edit', patch: { role: 'owner' } });
  assert.equal(changed.stage, 'editing');
  assert.equal(changed.preview, null);
  assert.equal(accepted.draft.role, 'viewer');
});

test('editing back to identical text or reopening the dialog still invalidates outstanding work', () => {
  const typed = reduce(initial, { type: 'edit', patch: { name: 'second' } });
  const back = reduce(typed, { type: 'edit', patch: draft });
  const reopened = reduce(initial, { type: 'reset', draft });
  for (const state of [typed, back, reopened]) {
    assert.equal(reduce(state, { type: 'review', source: initial, preview }), state);
    assert.equal(reduce(state, { type: 'lookup', source: initial, patch: { name: 'late' } }), state);
  }
  const found = reduce(initial, { type: 'lookup', source: initial, patch: { name: 'resolved' } });
  assert.equal(found.draft.name, 'resolved');
  assert.equal(reduce(found, { type: 'review', source: initial, preview }), found);
});
