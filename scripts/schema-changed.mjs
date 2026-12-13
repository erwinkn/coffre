// compat-check.sh runs npm's release against this checkout's @coffre/db.
// Its migrator imports core/schemas, which in turn loads the client.
import { execFileSync } from 'node:child_process';
import { appendFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const inputs = [
    'packages/db', 'packages/core/src', 'packages/client/src',
    'scripts/compat', 'scripts/compat-check.sh', 'scripts/compat-migrate.mjs',
    'scripts/test-upgrade.sh', 'packages/vault/test/adopt-upgraded.ts', 'scripts/schema-changed.mjs', 'scripts/version-only.mjs',
    'scripts/ensure-database.mjs', 'scripts/ensure-postgres.sh',
    'scripts/postgres-port-available.mjs', 'scripts/reserve-postgres-port.sh',
    '.github/workflows/validate.yml', '.github/actions/prepare',
    'docker-compose.yml', '.npmrc', 'pnpm-workspace.yaml', 'pnpm-lock.yaml',
];

export function schemaChanged(event, base, cwd = process.cwd()) {
    if (event !== 'pull_request' || !/^[0-9a-f]{40}$/.test(base)) return true;
    try {
        const git = (...args) => execFileSync('git', args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
        // Only trust the base of the merge commit that Actions checked out.
        if (git('rev-parse', '--verify', 'HEAD^1').toString().trim() !== base) return true;
        const diff = git('diff', '--name-only', '-z', '--no-renames', '--no-ext-diff', '--no-textconv', '--ignore-submodules=none', base, 'HEAD', '--');
        const paths = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(diff).split('\0');
        if (paths.pop() !== '' || !paths.length) return true;
        return paths.some((path) => !path || path.endsWith('.sql') || path.endsWith('package.json') ||
            inputs.some((input) => path === input || path.startsWith(`${input}/`)));
    } catch {
        return true;
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const changed = schemaChanged(process.env.GITHUB_EVENT_NAME, process.argv[2]);
    console.log(`schema_changed=${changed}`);
    if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `schema_changed=${changed}\n`);
}
