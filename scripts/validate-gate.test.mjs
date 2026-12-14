import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Exercise the expression the real final job runs, including rejected states.
const workflow = readFileSync(new URL('../.github/workflows/validate.yml', import.meta.url), 'utf8');
const expression = workflow.match(/Require full validation[\s\S]*?jq -e '([\s\S]*?)' <<</)[1];
const jobs = ['checks', 'tests', 'schema', 'proofs', 'quint', 'workers', 'node', 'consumer', 'compat', 'image'];
const shards = [1, 2, 3, 4];
function needs(fast, changed = true) {
    const input = {
        changes: { result: 'success', outputs: { version_only: String(fast), schema_changed: String(changed) } },
        ...Object.fromEntries(jobs.map((name) => [name, { result: fast || (name === 'compat' && !changed) ? 'skipped' : 'success' }])),
    };
    if (!fast) input.tests.outputs = Object.fromEntries(shards.map((k) => [`shard_${k}`, 'passed']));
    return input;
}
function accepted(input, event = 'pull_request') {
    const result = spawnSync('jq', ['-e', expression], { env: { ...process.env, GITHUB_EVENT_NAME: event }, input: JSON.stringify(input), encoding: 'utf8', timeout: 5000 });
    assert.ok([0, 1].includes(result.status), result.stderr); // A broken expression is not a passing rejection.
    assert.equal(result.error, undefined);
    return result.status === 0;
}

test('Validate accepts complete validation and only the explicitly proven fast path', () => {
    assert.equal(accepted(needs(false)), true);
    assert.equal(accepted(needs(true)), true);
});

test('each failed, cancelled or unexpected skipped job makes normal Validate fail', () => {
    for (const job of ['changes', ...jobs]) {
        for (const result of ['failure', 'cancelled', 'skipped']) {
            const input = needs(false);
            input[job].result = result;
            assert.equal(accepted(input), false, `${job}: ${result}`);
        }
    }
});

test('fast Validate refuses a failed classifier or any unexpectedly run heavy job', () => {
    for (const result of ['failure', 'cancelled', 'skipped']) {
        const input = needs(true);
        input.changes.result = result;
        assert.equal(accepted(input), false);
    }
    for (const job of jobs) {
        for (const result of ['success', 'failure', 'cancelled']) {
            const input = needs(true);
            input[job].result = result;
            assert.equal(accepted(input), false, `${job}: ${result}`);
        }
    }
});

test('missing or unknown detector output requires every normal job to pass', () => {
    for (const output of [undefined, 'unknown', 'false']) {
        const input = needs(false);
        input.changes.outputs.version_only = output;
        assert.equal(accepted(input), true);
        input.tests.result = 'skipped';
        assert.equal(accepted(input), false);
    }
});

test('Validate requires every job and a distinct success for each shard', () => {
    for (const job of ['changes', ...jobs]) {
        const input = needs(false);
        delete input[job];
        assert.equal(accepted(input), false, job);
    }
    for (const shard of shards) {
        for (const result of [undefined, 'failure', 'cancelled', 'skipped']) {
            const input = needs(false);
            input.tests.outputs[`shard_${shard}`] = result;
            assert.equal(accepted(input), false, `shard ${shard}: ${result}`);
        }
    }
});

test('only a successful classification of an unchanged PR permits skipping compatibility alone', () => {
    assert.equal(accepted(needs(false, false)), true);
    for (const result of ['success', 'failure', 'cancelled']) {
        const input = needs(false, false);
        input.compat.result = result;
        assert.equal(accepted(input), false);
    }
    for (const job of ['changes', ...jobs.filter((name) => name !== 'compat')]) {
        const input = needs(false, false);
        input[job].result = 'skipped';
        assert.equal(accepted(input), false, job);
    }
    for (const event of ['push', 'workflow_dispatch']) {
        assert.equal(accepted(needs(false), event), true);
        assert.equal(accepted(needs(true), event), false);
        assert.equal(accepted(needs(false, false), event), false);
    }
    for (const key of ['version_only', 'schema_changed']) {
        for (const value of [undefined, '', 'unknown']) {
            const input = needs(false, false);
            input.changes.outputs[key] = value;
            assert.equal(accepted(input), false);
            input.compat.result = 'success';
            assert.equal(accepted(input), true);
        }
    }
});

// Run the actual job predicates with the same states as the final gate.
test('only compat has a second skip condition and every heavy job runs if classification fails', () => {
    const predicates = [...workflow.matchAll(/^  ([\w-]+):\n    needs: changes\n    if: \$\{\{ (always\(\).*?) \}\}/gm)];
    assert.deepEqual(predicates.map(([, job]) => job).sort(), [...jobs].sort());
    for (const [, job, expression] of predicates) {
        const run = new Function('needs', 'github', 'always', 'cancelled', `return (${expression});`);
        const runs = (input, event = 'pull_request', cancelled = false) => run(input, { event_name: event }, () => true, () => cancelled);
        assert.equal(runs(needs(true)), false);
        assert.equal(runs(needs(false)), true);
        assert.equal(runs(needs(false, false)), job !== 'compat');
        assert.equal(runs(needs(false), 'pull_request', true), false);
        for (const event of ['push', 'workflow_dispatch']) assert.equal(runs(needs(false, false), event), true);
        for (const input of [needs(true), needs(false, false)]) {
            input.changes.result = 'failure';
            assert.equal(runs(input), true);
        }
        for (const key of ['version_only', 'schema_changed']) {
            const input = needs(false, false);
            delete input.changes.outputs[key];
            assert.equal(runs(input), true);
        }
    }
});

test('the Tests matrix covers both passes exactly once, keeping the local lint and CI Checks', () => {
    const lane = workflow.split('\n  tests:\n')[1].split('\n  schema:\n')[0];
    assert.match(lane, /fail-fast: false/);
    assert.match(lane, /shard: \[1, 2, 3, 4\]/);
    assert.ok(lane.includes('./scripts/test-suite.sh --shard ${{ matrix.shard }}/4\n          echo "shard_${{ matrix.shard }}=passed"'));
    for (const k of shards) assert.ok(lane.includes('shard_' + k + ': ${{ steps.tests.outputs.shard_' + k + ' }}'));
    assert.doesNotMatch(lane, /pnpm (test|lint)/);
    assert.match(workflow, /  checks:[\s\S]*?run: \|\n          pnpm lint/);
    assert.equal(JSON.parse(readFileSync(new URL('../package.json', import.meta.url))).scripts.test, 'pnpm lint && ./scripts/test-suite.sh');
    const cwd = new URL('..', import.meta.url);
    const list = (...args) => execFileSync('scripts/test-suite.sh', ['--list', ...args], { cwd, encoding: 'utf8' }).trim().split('\n');
    const all = list();
    const proxy = all.filter((line) => line.startsWith('proxy '));
    assert.equal(proxy.length, 12);
    assert.ok(proxy.every((line) => all.includes(line.slice(6))));
    const normal = execFileSync(process.execPath, ['scripts/test-files.mjs', 'scripts/*.test.mjs', 'packages/*/test/**/*.test.ts',
        'dev/**/test/*.test.ts', 'examples/**/test/*.test.ts'], { cwd, encoding: 'utf8' }).trim().split('\n');
    assert.deepEqual(all.filter((line) => !line.startsWith('proxy ')), normal);
    assert.equal(new Set(all).size, all.length);
    const split = shards.flatMap((k) => {
        const files = list('--shard', `${k}/4`);
        assert.deepEqual(list('--shard', `${k}/4`), files);
        return files;
    });
    assert.deepEqual(split.sort(), all.sort());
    for (const bad of ['', '0/4', '5/4', '2/0', '1/999999', '1/2/3', '1/4x']) {
        const result = spawnSync('scripts/test-suite.sh', ['--list', '--shard', bad], { cwd, encoding: 'utf8' });
        assert.notEqual(result.status, 0);
        assert.match(result.stderr, /expected --shard/);
    }
});
