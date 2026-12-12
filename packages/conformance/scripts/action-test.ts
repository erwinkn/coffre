import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { ACTION_VALUES, maskProbes, verifyMasks } from './action-fixtures.ts';

const [command, path] = process.argv.slice(2);

const INCOMPLETE_KEY = 'ACTION_TEST_INCOMPLETE';
const UNNAMED_KEY = 'UNNAMED_SECRET';

switch (command) {
  case 'serve':
    if (!path || !process.env.GITHUB_ENV) throw new Error('serve needs a ready-file path and GITHUB_ENV');
    await serve(path, process.env.GITHUB_ENV);
    break;
  case 'assert-env':
    for (const [key, value] of Object.entries(ACTION_VALUES)) {
      if (process.env[key] !== value) throw new Error(`${key} was not exported intact`);
    }
    if (process.env[INCOMPLETE_KEY] !== undefined) throw new Error(`${INCOMPLETE_KEY} was exported past require-complete`);
    if (process.env[UNNAMED_KEY] !== undefined) throw new Error(`${UNNAMED_KEY} was exported, though no step that exported named it`);
    for (const [marker, value] of maskProbes()) console.log(marker + value);
    console.log('All exported values match, including multiline, punctuation, empty and GITHUB_TOKEN.');
    break;
  case 'verify-masks':
    if (!path) throw new Error('verify-masks needs a completed job log');
    verifyMasks(readFileSync(path, 'utf8'));
    console.log('The GitHub runner masked every probe, including each multiline value line.');
    break;
  default:
    throw new Error('usage: action-test.ts serve <ready-file> | assert-env | verify-masks <job-log>');
}

async function serve(readyFile: string, environmentFile: string): Promise<void> {
  const { boot } = await import('../src/harness.ts');
  const { signInAdmin } = await import('../src/checks/people.ts');
  const stopped = new Promise<void>((resolve) => {
    process.once('SIGTERM', resolve);
    process.once('SIGINT', resolve);
  });
  const local = (login: string) => `postgresql://${login}@127.0.0.1:${process.env.COFFRE_POSTGRES_PORT ?? '55432'}/postgres`;
  const deployment = await boot('workers', fileURLToPath(new URL('../../../examples/workers', import.meta.url)), {
    port: 3982,
    postgres: local('coffre_owner:local-dev-only'),
    runtime: local('coffre_runtime:local-runtime-only'),
    vaultRuntime: local('coffre_vault_runtime:local-vault-only'),
  });
  try {
    const { value: admin } = await signInAdmin(deployment);
    await admin.api.projects.create('action-test', { name: 'Action test' });
    await admin.api.environments.create('action-test/ci', { name: 'CI' });
    await admin.api.environments.create('action-test/deploy', { name: 'Deploy' });
    const { GITHUB_TOKEN, ...named } = ACTION_VALUES;
    const values = { ...named, [UNNAMED_KEY]: 'coffre-action-unnamed-5f0c2e' };
    await admin.api.secrets.set('action-test/ci', values);
    await admin.api.secrets.set('action-test/deploy', { GITHUB_TOKEN: GITHUB_TOKEN! });
    await admin.api.environments.create('action-test/incomplete', { name: 'Incomplete' });
    await admin.api.secrets.set('action-test/incomplete', { [INCOMPLETE_KEY]: 'never-exported' });
    await admin.api.environments.dismiss('action-test/ci', { GITHUB_TOKEN: true, [INCOMPLETE_KEY]: true });
    await admin.api.environments.dismiss('action-test/deploy', { ...Object.fromEntries(Object.keys(values).map((key) => [key, true as const])), [INCOMPLETE_KEY]: true });
    const member = 'token:action-test';
    await admin.api.members.add(member);
    await admin.api.access.set(member, { 'action-test/ci': 'viewer', 'action-test/deploy': 'viewer', 'action-test/incomplete': 'viewer' });
    const { token } = await admin.api.tokens.issue(member, { label: 'Action test', expiresInDays: 1 });
    console.log(`::add-mask::${token}`);
    appendFileSync(environmentFile, `ACTION_TEST_URL=${deployment.origin}\nACTION_TEST_TOKEN=${token}\n`);
    writeFileSync(readyFile, String(process.pid), { mode: 0o600 });
    await stopped;
  } catch (error) {
    console.error(`The processes' output, last lines:\n${deployment.output(4000)}`);
    throw error;
  } finally {
    await deployment.stop();
  }
}
