import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Exercise the expression the real final job runs, including rejected states.
const workflow = readFileSync(new URL('../.github/workflows/validate.yml', import.meta.url), 'utf8');
const expression = workflow.match(/Require full validation[\s\S]*?jq -e '([\s\S]*?)' <<</)[1];
const jobs = ['checks', 'tests', 'schema', 'formal', 'proofs', 'quint', 'workers', 'node', 'consumer', 'compat', 'image'];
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
    const predicates = [...workflow.matchAll(/^  ([\w-]+):\n    needs: (?:changes|\[changes, formal-plan, formal-shard\])\n    if: \$\{\{ (always\(\).*?) \}\}/gm)];
    assert.deepEqual(predicates.map(([, job]) => job).sort(), [...jobs, 'formal-plan'].sort());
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

// `Formal model` answers for its plan and shards: the shards ran and held, or
// the plan found a green run of the same inputs and they were skipped.
const formalGate = workflow.match(/Require every shard[\s\S]*?jq -e '([\s\S]*?)' <<</)[1];
function formalAccepted(plan, shard) {
    const input = { 'formal-plan': plan, 'formal-shard': { result: shard } };
    const result = spawnSync('jq', ['-e', formalGate], { input: JSON.stringify(input), encoding: 'utf8', timeout: 5000 });
    assert.ok([0, 1].includes(result.status), result.stderr);
    return result.status === 0;
}

test('Formal model passes on held shards or a hit, and on nothing else', () => {
    const planned = (hit) => ({ result: 'success', outputs: { hit } });
    assert.equal(formalAccepted(planned('false'), 'success'), true);
    assert.equal(formalAccepted(planned('true'), 'skipped'), true);
    for (const result of ['failure', 'cancelled', 'skipped']) {
        assert.equal(formalAccepted(planned('false'), result), false, `shards ${result}`);
    }
    for (const result of ['success', 'failure', 'cancelled']) {
        assert.equal(formalAccepted(planned('true'), result), false, `hit, shards ${result}`);
    }
    // A plan with no answer is no hit: the shards must have held.
    assert.equal(formalAccepted({ result: 'success', outputs: {} }, 'skipped'), false);
    assert.equal(formalAccepted({ result: 'success', outputs: {} }, 'success'), true);
    for (const result of ['failure', 'cancelled', 'skipped']) {
        assert.equal(formalAccepted({ result, outputs: { hit: 'true' } }, 'skipped'), false, `plan ${result}`);
        assert.equal(formalAccepted({ result, outputs: { hit: 'false' } }, 'success'), false, `plan ${result}`);
    }
});

test('the shards partition formal.sh and the workflow runs each of them', () => {
    const list = (...args) => spawnSync('scripts/formal.sh', ['--list', ...args], { encoding: 'utf8', cwd: new URL('..', import.meta.url).pathname });
    const all = list().stdout.trim().split('\n');
    assert.ok(all.length > 100);
    const matrix = workflow.match(/shard: \[([a-z, ]+)\]/)[1].split(', ');
    assert.deepEqual(matrix, ['large', 'rest']);
    const sharded = matrix.flatMap((shard) => list('--shard', shard).stdout.trim().split('\n'));
    assert.deepEqual([...sharded].sort(), [...all].sort());
    const large = list('--shard', 'large').stdout.trim().split('\n');
    assert.ok(large.every((line) => ['Sharing', 'Mixed'].includes(line.split(/\s+/)[1])));
});

test('formal-key.sh is deterministic, keyed on the models and names the Java', () => {
    const cwd = new URL('..', import.meta.url).pathname;
    const key = () => spawnSync('scripts/formal-key.sh', { encoding: 'utf8', cwd });
    const first = key();
    assert.equal(first.status, 0, first.stderr);
    assert.equal(key().stdout, first.stdout);
    assert.match(first.stdout, /\nformal-[0-9a-f]{64}\n$/);
    for (const line of ['formal/Coffre.tla', 'formal/Tunnel.cfg', 'scripts/formal.sh', '.github/workflows/validate.yml', 'java.version = ', 'java.vendor = ', 'os.arch = ']) {
        assert.ok(first.stdout.includes(line), line);
    }
});
