import test from 'node:test';
import assert from 'node:assert/strict';

import { editor, emptyEditor } from '../src/lib/editor.ts';
import { secretChangeFor, type SecretDraft } from '../src/lib/secret-edit-batch.ts';

const draft: SecretDraft = { id: 1, key: '', value: '', sensitivity: 'secret' };

test('renaming a draft keeps its identity and opening history replaces only the active surface', () => {
  const first = editor(emptyEditor, { type: 'add', draft });
  const second = editor(first, { type: 'add', draft: { ...draft, id: 2 } });
  const open = editor(second, { type: 'surface', surface: { kind: 'generate', row: draft.id } });
  const renamed = editor(open, { type: 'draft', id: 1, patch: { key: 'PRIVATE' } });
  const history = editor(renamed, { type: 'surface', surface: { kind: 'history', row: 'OLD' } });
  assert.deepEqual(history.surface, { kind: 'history', row: 'OLD' });
  assert.deepEqual(history.drafts.map(({ id, key }) => [id, key]), [[1, 'PRIVATE'], [2, '']]);
  assert.deepEqual(editor(history, { type: 'discard', row: 2 }).drafts, [{ ...draft, key: 'PRIVATE' }]);
  assert.equal(first.drafts[0]?.key, '');
});

test('returning to the original name stays in edit mode until cancelled, including object prototype names', () => {
  const key = '__proto__';
  const open = editor(emptyEditor, { type: 'edit', key });
  const renamed = editor(open, { type: 'patch', key, patch: { key: 'NEXT' } });
  assert.equal(secretChangeFor(renamed.changes, key)?.key, 'NEXT');
  const clean = editor(renamed, { type: 'patch', key, patch: { key } });
  assert.equal(clean.editing.has(key), true);
  assert.equal(secretChangeFor(clean.changes, key), undefined);
  const leaving = editor(renamed, { type: 'archive', key });
  assert.deepEqual(secretChangeFor(leaving.changes, key), { key, archived: true, value: null });
  assert.deepEqual(editor(leaving, { type: 'discard', row: key }), emptyEditor);
});

test('a late partial failure restores only unsaved work beside newer edits and concurrent failures', () => {
  const initial = editor(emptyEditor, { type: 'add', draft });
  const sent = editor(initial, { type: 'discard' });
  const started = editor(sent, { type: 'add', draft: { ...draft, id: 2 } });
  const newer = editor(started, { type: 'patch', key: 'A', patch: { value: 'later' } });
  const retry = editor(newer, {
    type: 'recover', error: 'rename stopped',
    left: { drafts: [draft], changes: { B: { key: 'C', value: null, archived: false } } },
  });
  const final = editor(retry, {
    type: 'recover', error: 'another failure',
    left: { drafts: [], changes: { A: { key: 'A', value: 'earlier', archived: false } } },
  });
  assert.deepEqual(final.drafts.map((item) => item.id), [1, 2]);
  assert.equal(final.changes.A?.value, 'later');
  assert.equal(final.changes.B?.key, 'C');
  assert.equal(final.saveError, 'another failure');
  assert.deepEqual(editor(final, { type: 'discard' }), emptyEditor);
});

test('typing in a draft or opening a surface preserves untouched row edit state references', () => {
  const withDraft = editor(emptyEditor, { type: 'add', draft });
  const typed = editor(withDraft, { type: 'draft', id: draft.id, patch: { value: 'hello' } });
  assert.strictEqual(typed.changes, withDraft.changes);
  assert.strictEqual(typed.editing, withDraft.editing);

  const modal = editor(typed, { type: 'surface', surface: { kind: 'move', row: 'SECRET_001' } });
  assert.strictEqual(modal.drafts, typed.drafts);
  assert.strictEqual(modal.changes, typed.changes);
  assert.strictEqual(modal.editing, typed.editing);

  const editingOne = editor(modal, { type: 'patch', key: 'SECRET_001', patch: { value: 'next' } });
  assert.equal(secretChangeFor(editingOne.changes, 'SECRET_001')?.value, 'next');
  assert.equal(secretChangeFor(editingOne.changes, 'SECRET_999'), undefined);
});
