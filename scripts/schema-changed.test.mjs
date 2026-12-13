import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

import { schemaChanged } from './schema-changed.mjs';

function fixture(t) {
    const dir = mkdtempSync(join(tmpdir(), 'coffre-schema-'));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const git = (...args) => execFileSync('git', ['-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null',
        '-c', 'user.name=Schema test', '-c', 'user.email=schema@example.test', ...args], { cwd: dir, encoding: 'utf8' }).trim();
    const write = (path) => {
        mkdirSync(dirname(join(dir, path)), { recursive: true });
        writeFileSync(join(dir, path), path);
    };
    const commit = () => {
        git('commit', '-qm', 'fixture');
        return git('rev-parse', 'HEAD');
    };
    git('init', '-q');
    write('packages/db/src/migrate.ts');
    const save = () => { git('add', '-A'); return commit(); };
    return { dir, write, commit: save, commitIndex: commit, base: save() };
}

test('only a PR with a readable, nonempty diff against its base may skip compatibility', (t) => {
    const { dir, base, write, commit } = fixture(t);
    const pr = (ref) => schemaChanged('pull_request', ref, dir);
    assert.equal(pr(base), true);
    write('packages/ui/src/page.ts');
    write('docs/schema\nnotes.md');
    write('packages/server/src/app.ts');
    const head = commit();
    assert.equal(pr(base), false);
    for (const ref of [undefined, '', 'HEAD', '0'.repeat(40), head]) assert.equal(pr(ref), true);
    for (const event of [undefined, 'push', 'workflow_dispatch', 'pull_request_target']) {
        assert.equal(schemaChanged(event, base, dir), true);
    }
    assert.equal(schemaChanged('pull_request', base, join(dir, 'missing')), true);
    write('docs/another.md');
    commit();
    assert.equal(pr(base), true, 'stale base');
    assert.equal(pr(head), false);
});

test('each migration, runtime input or change to the compatibility check requires it', (t) => {
    const { dir, write, commit, base } = fixture(t);
    let previous = base;
    for (const path of [
        'packages/db/src/schema.ts', 'packages/db/migrations/next.sql', 'packages/db/test/nested/file.ts',
        'other/migration.sql', 'packages/client/src/index.ts', 'packages/core/src/schemas.ts', 'packages/cli/package.json',
        'scripts/compat-check.sh', 'scripts/compat-migrate.mjs', 'scripts/compat/destructive.postgres.sql',
        'scripts/test-upgrade.sh', 'scripts/schema-changed.mjs', 'scripts/ensure-database.mjs', 'scripts/ensure-postgres.sh',
        '.github/workflows/validate.yml', '.github/actions/prepare/action.yml', 'docker-compose.yml',
        'package.json', 'pnpm-workspace.yaml', '.npmrc', 'pnpm-lock.yaml',
    ]) {
        write(path);
        const head = commit();
        assert.equal(schemaChanged('pull_request', previous, dir), true, path);
        previous = head;
    }
});

test('mode changes and renames out of the database package count even with an unrelated destination', (t) => {
    const { dir, base, commit } = fixture(t);
    const file = join(dir, 'packages/db/src/migrate.ts');
    chmodSync(file, 0o755);
    const changed = commit();
    assert.equal(schemaChanged('pull_request', base, dir), true);
    renameSync(file, join(dir, 'unrelated.ts'));
    commit();
    assert.equal(schemaChanged('pull_request', changed, dir), true);
});

test('the Actions output requires compatibility when the base is unavailable or a path is undecodable', (t) => {
    const { dir, base, write, commit, commitIndex } = fixture(t);
    const output = join(dir, '.git', 'output');
    const run = (ref) => execFileSync(process.execPath, [join(import.meta.dirname, 'schema-changed.mjs'), ref], {
        cwd: dir, env: { ...process.env, GITHUB_EVENT_NAME: 'pull_request', GITHUB_OUTPUT: output },
    });
    write('README.md');
    const next = commit();
    run(base);
    run('');
    // Feed Git the raw bytes directly, even on filesystems that require UTF-8.
    const blob = execFileSync('git', ['rev-parse', 'HEAD:README.md'], { cwd: dir, encoding: 'utf8' }).trim();
    execFileSync('git', ['update-index', '-z', '--index-info'], {
        cwd: dir, input: Buffer.concat([Buffer.from(`100644 ${blob}\t`), Buffer.from([0xff, 0])]),
    });
    commitIndex();
    run(next);
    assert.equal(readFileSync(output, 'utf8'), 'schema_changed=false\nschema_changed=true\nschema_changed=true\n');
});
