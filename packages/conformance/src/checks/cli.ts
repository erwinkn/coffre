import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';

import { CoffreError, parseJson, type CoffreClient } from '@coffre/client';

import { bearer } from '../browser.ts';
import { KEYS } from '../fixtures.ts';
import { expect, Failure } from '../report.ts';
import type { Person } from './people.ts';

export const PROBE = { project: 'conformance', environment: 'live', service: 'token:conformance-probe', key: 'SIGN_IN_CANARY' } as const;

export type Canary = { project: string; environment: string; key: string; value: string };

const SHOWN = /coffre_(svc|cli|web)_[A-Za-z0-9_-]{8,}|coffre-canary-[0-9a-f]{8,}/;

function entry(): string {
  const main = join(dirname(createRequire(import.meta.url).resolve('@coffre/cli/package.json')), 'dist', 'main.js');
  if (!existsSync(main)) throw new Failure('@coffre/cli is not built: run `pnpm build` at the root of the coffre repository');
  return main;
}

type Run = { code: number | null; output: string };

type Running = { output: () => string; exited: Promise<number | null>; kill: (signal: NodeJS.Signals) => void; waitFor: (pattern: RegExp, what: string) => Promise<RegExpExecArray> };

export class Cli {
  readonly origin: string;
  readonly home: string;

  constructor(origin: string) {
    this.origin = origin;
    this.home = mkdtempSync(join(tmpdir(), 'coffre-conformance-cli-'));
  }

  start(args: string[], env: Record<string, string> = {}, input?: string): Running {
    const inherited = Object.fromEntries(Object.entries(process.env).filter(([name]) => !name.startsWith('COFFRE_') && name !== 'NODE_OPTIONS'));
    const child = spawn(process.execPath, [entry(), ...args], {
      env: { ...inherited, HOME: this.home, NO_COLOR: '1', ...env },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => (output += chunk));
    child.stdin.end(input ?? '');
    const exited = new Promise<number | null>((resolve) => child.on('exit', (code) => resolve(code)));
    return {
      output: () => output,
      exited,
      kill: (signal) => child.kill(signal),
      waitFor: async (pattern, what) => {
        for (let tries = 0; !pattern.test(output); tries += 1) {
          if (tries >= 1200 || child.exitCode !== null) {
            child.kill('SIGKILL');
            throw new Failure(`coffre never got to ${what}`, output);
          }
          await sleep(50);
        }
        return pattern.exec(output)!;
      },
    };
  }

  async run(args: string[], env: Record<string, string> = {}, input?: string): Promise<Run> {
    const running = this.start(args, env, input);
    const code = await running.exited;
    return { code, output: running.output() };
  }

  session(): string {
    const store = parseJson(readFileSync(join(this.home, '.coffre', 'credentials.json'), 'utf8')) as { instances: Record<string, { token?: string }> };
    const token = store.instances[this.origin]?.token;
    expect(token !== undefined, `no session for ${this.origin} in the CLI's credentials`, Object.keys(store.instances));
    return token;
  }

  remove(): void {
    rmSync(this.home, { recursive: true, force: true });
  }
}

export async function cliLogin(cli: Cli, person: Person): Promise<{ detail: string; value: Cli }> {
  const login = cli.start(['login', cli.origin, '--no-browser']);
  const [, code] = await login.waitFor(/shows the code\s+(\S+)/, 'its device login');
  await person.api.deviceLogins.decide(code!, true);
  const status = await login.exited;
  expect(status === 0, `coffre login exited ${status}`, login.output());
  await bearer(cli.origin, cli.session()).me();
  return { detail: `${person.email}, through \`coffre login\` approved in the browser`, value: cli };
}

function marks(output: string): Record<string, string> {
  const lines = [...output.matchAll(/^ {2}([✓✗–]) (\S.{18}) /gm)];
  return Object.fromEntries(lines.map(([, mark, name]) => [name!.trim(), mark!]));
}

async function verification(cli: Cli, as: string, expected: number, args: string[] = [], input?: string) {
  const { code, output } = await cli.run(['verify', 'instance', ...args], {}, input);
  expect(code === expected, `coffre verify instance ${as} exited ${code}${expected === 0 ? '' : `, not ${expected}`}`, output);
  return { output, seen: marks(output) };
}

export async function verifyWithToken(cli: Cli, live: { token: string; canary: Canary }): Promise<string> {
  const { canary } = live;
  const login = await cli.run(['login', cli.origin, '--token'], {}, `${live.token}\n`);
  expect(login.code === 0, `coffre login --token exited ${login.code}`, login.output);
  const run = await verification(cli, 'with a token', 0, [cli.origin, '--canary', `${canary.project}/${canary.environment}/${canary.key}`], `${canary.value}\n`);
  const { seen } = run;
  expect(!('owner log proofs' in seen), "a token's run held the log to its head, which only an owner's reads whole", run.output);
  expect(!run.output.includes(live.token) && !run.output.includes(canary.value), 'the run printed its token or its canary', run.output);
  const ok = Object.values(seen).filter((mark) => mark === '✓').length;
  return `${ok} checks ok as no one and as the token; neither the token nor the canary shown`;
}

async function everythingElse(api: CoffreClient): Promise<string> {
  const { members } = await api.members.list();
  const { projects } = await api.projects.list();
  return JSON.stringify({
    members: members.filter(({ member }) => member !== PROBE.service),
    projects: projects.map(({ slug, archivedAt, environments }) => ({ slug, archivedAt, environments: environments.map(({ slug: env }) => env) })),
  });
}

export async function verifyAsUser(cli: Cli, user: Person, admin: Person): Promise<{ detail: string; value: string }> {
  const before = await everythingElse(admin.api);
  const run = await verification(cli, 'as a user', 1);
  expect(run.seen.owner === '✗', 'the run went on past a user', run.output);
  expect(/is not an admin or owner of all of \S+: nothing was made/.test(run.output), 'the run did not say plainly why it stopped', run.output);
  const service = await admin.api.members.get(PROBE.service).then(
    () => 'there',
    (error: unknown) => (error instanceof CoffreError && error.status === 404 ? 'absent' : Promise.reject(error)),
  );
  expect(service === 'absent', `${PROBE.service} was made for a user`);
  await bearer(cli.origin, cli.session()).me();
  expect((await everythingElse(admin.api)) === before, 'the run changed a member, a grant, a project or an environment for a user');
  return { detail: `${user.email}, a user, is told plainly; nothing made, the session still signed in`, value: before };
}

export async function verifyAsOwner(cli: Cli): Promise<{ detail: string; value: string }> {
  const session = cli.session();
  const run = await verification(cli, 'as the admin', 0);
  const { seen } = run;
  expect(seen['owner log proofs'] === '✓', "the run did not hold the log's newest entries to the head the vault signed", run.output);
  const skipped = Object.entries(seen).filter(([, mark]) => mark !== '✓').map(([name]) => name);
  expect(skipped.length === 0, `the run skipped ${skipped.join(', ')}`, run.output);
  expect(!SHOWN.test(run.output) && !run.output.includes(session), 'the run printed a credential, the session or its canary', SHOWN.exec(run.output)?.[0]);
  expect(/your session stays/.test(run.output), 'the run did not say the session stays', run.output);
  await bearer(cli.origin, session).me();
  const setup = /^ {2}✓ setup +(.*)$/m.exec(run.output)?.[1] ?? '';
  return { detail: `${Object.keys(seen).length} checks ok, the session still signed in; ${setup.split(';')[0]}`, value: setup };
}

export async function verifyInterrupted(cli: Cli, admin: Person): Promise<string> {
  const session = cli.session();
  const running = cli.start(['verify', 'instance']);
  try {
    await running.waitFor(/✓ token reveal/, 'its token checks');
    running.kill('SIGINT');
    const status = await running.exited;
    expect(status === 130, `the interrupted run exited ${status}, not 130`, running.output());
  } finally {
    running.kill('SIGKILL');
  }
  const { tokens } = await admin.api.tokens.list(PROBE.service);
  expect(tokens.length === 0, `the interrupted run left ${PROBE.service} ${tokens.length} credential(s)`, tokens);
  await bearer(cli.origin, session).me();
  expect(!SHOWN.test(running.output()), 'the run printed a credential or a canary', SHOWN.exec(running.output())?.[0]);
  return 'Ctrl-C mid-run: exit 130, its credential revoked, the session still signed in; nothing it printed shows either, or its canary';
}

export async function verifyLeftovers(cli: Cli, admin: Person, setups: string[], before: string, kept: Canary): Promise<string> {
  expect(setups[0]!.includes(`the service account ${PROBE.service.replace(/^token:/, 'service:')}`), 'the first run did not make its service account', setups[0]);
  expect(setups.slice(1).every((line) => line.startsWith('all found')), 'a later run made something again', setups);
  const { tokens } = await admin.api.tokens.list(PROBE.service);
  expect(tokens.length === 0, `${PROBE.service} still holds ${tokens.length} credential(s)`, tokens);
  const { sessions } = await bearer(cli.origin, cli.session()).sessions.list();
  const current = sessions.filter(({ current }) => current);
  expect(current.length === 1 && current[0]!.kind === 'cli', "the CLI's session is not the one it was", sessions);
  const place = `${kept.project}/${kept.environment}`;
  const { values } = await admin.api.secrets.reveal(`${place}/${kept.key}`);
  expect(values[kept.key] === kept.value, `${place}/${kept.key}, kept beside the run's own, was changed`);
  expect((await everythingElse(admin.api)) === before, 'the runs changed a member, a grant, a project or an environment besides their own');
  const { entries } = await admin.api.audit.list({ actor: PROBE.service, limit: 50 });
  expect(entries.length > 0, `the audit log holds no entry by ${PROBE.service}`);
  return `the second run found all; ${PROBE.service} holds no credential; the CLI's session signed in; ${place}/${kept.key} untouched; nothing else changed; ${entries.length} entries by ${PROBE.service} stay`;
}

export async function verifyKeys(cli: Cli): Promise<string> {
  const wrong = Buffer.alloc(32, 7).toString('base64');
  const runs: { args: string[]; input: string; code: number; key: string; said?: RegExp }[] = [
    { args: ['--vault-id', KEYS.VAULT_KEY_ID], input: `${KEYS.VAULT_KEY}\n`, code: 0, key: '✓' },
    { args: [], input: `${wrong}\n`, code: 1, key: '✗', said: /✗ key +not this instance's/ },
    { args: [], input: 'not-a-key\n', code: 1, key: '✗', said: /✗ key +not a key/ },
  ];
  for (const { args, input, code, key, said } of runs) {
    const run = await cli.run(['verify', 'keys', ...args], {}, input);
    expect(run.code === code && marks(run.output)['key'] === key, `coffre verify keys exited ${run.code}`, run.output);
    if (said !== undefined) expect(said.test(run.output), 'it did not say the key is not right', run.output);
    for (const shown of [KEYS.VAULT_KEY, KEYS.APP_KEY, wrong, 'not-a-key']) expect(!run.output.includes(shown), 'a key was printed', run.output);
  }
  return "this deployment's vault key passes, vault ID included; a wrong key and a malformed one are each named; no key shown";
}

export async function manageByCli(cli: Cli): Promise<string> {
  const steps: string[] = [];
  const ci = new Cli(cli.origin);
  const helper = new Cli(cli.origin);
  const as = (who: Cli, label: string) => async (args: string[], input?: string, code = 0): Promise<string> => {
    const run = await who.run(args, {}, input);
    expect(run.code === code, `coffre ${args.join(' ')}${label} exited ${run.code}, not ${code}`, run.output);
    steps.push(`${args.slice(0, 2).join(' ')}${label}`);
    return run.output;
  };
  const [coffre, service, agent] = [as(cli, ''), as(ci, ', as the service'), as(helper, ', with a personal token')];
  const revoked = async (who: Cli, label: string, args: string[]): Promise<void> => {
    for (const started = Date.now(); ; await sleep(250)) {
      const run = await who.run(args, {});
      const waited = Date.now() - started;
      if (run.code === 0 && waited < 3000) continue;
      expect(run.code === 1, `coffre ${args.join(' ')}${label} exited ${run.code} ${waited} ms after its token was revoked, not 1`, run.output);
      expect(/does not know this bearer token/.test(run.output), `a revoked token${label} was not refused plainly`, run.output);
      steps.push(`${args.slice(0, 2).join(' ')}${label}`);
      return;
    }
  };
  try {
    const value = `cli-value-${randomBytes(8).toString('hex')}`;
    await coffre(['projects', 'create', 'conformance-cli', '--name', 'CLI']);
    await coffre(['environments', 'create', 'conformance-cli/ci']);
    const again = (await coffre(['projects', 'create', 'conformance-cli'])) + (await coffre(['environments', 'create', 'conformance-cli/ci']));
    expect(again.includes('conformance-cli exists already: nothing changed') && again.includes('conformance-cli/ci exists already: nothing changed'),
      'making a project or an environment that is there already did not say nothing changed', again);
    await coffre(['set', 'conformance-cli/ci/API_KEY'], value);
    await coffre(['rename', 'conformance-cli/ci/API_KEY', 'API_TOKEN']);
    const refused = await coffre(['grant', 'conformance-cli', 'conformance-deploy', '--role', 'viewer', '--env', 'ci', '--service'], undefined, 1);
    expect(refused.includes('admit them first, `coffre admit service:conformance-deploy`'), 'grant to a service not yet admitted did not say to admit it', refused);
    const admitted = await coffre(['admit', 'conformance-deploy', '--service']);
    expect(admitted.includes('admitted service:conformance-deploy') && !admitted.includes('token:'), 'admit --service did not name the service account as service:<name>', admitted);
    expect(admitted.includes('next: coffre grant <project> conformance-deploy'), 'admit --service did not say what comes next', admitted);
    await coffre(['grant', 'conformance-cli', 'conformance-deploy', '--role', 'viewer', '--env', 'ci', '--service']);

    const file = join(cli.home, 'ci-token');
    const wrote = await coffre(['tokens', 'issue', 'conformance-deploy', '--label', 'conformance', '--expires-in', '1', '--output-file', file]);
    const token = readFileSync(file, 'utf8').trim();
    expect(token.startsWith('coffre_svc_') && (statSync(file).mode & 0o777) === 0o600, 'the token file is not a 0600 file holding a service token', statSync(file).mode);
    expect(!wrote.includes(token), 'tokens issue --output-file printed the token');
    const signedIn = await service(['login', cli.origin, '--token'], `${token}\n`);
    expect(!signedIn.includes(token), 'coffre login --token printed the token');
    const read = await service(['get', 'conformance-cli/ci/API_TOKEN']);
    expect(read.trim() === value, 'the issued token did not read the renamed secret', read);

    const [listed] = parseJson(await coffre(['tokens', 'conformance-deploy', '--json'])) as { id: string; label: string }[];
    expect(listed?.label === 'conformance', 'tokens --json does not list the issued token', listed);
    const preview = await coffre(['tokens', 'revoke', 'conformance-deploy', listed!.id]);
    expect(/Nothing changed\. Re-run with --apply/.test(preview), 'tokens revoke without --apply did not preview', preview);
    await service(['get', 'conformance-cli/ci/API_TOKEN']);
    await coffre(['tokens', 'revoke', 'conformance-deploy', listed!.id, '--apply']);
    await revoked(ci, ', as the service', ['get', 'conformance-cli/ci/API_TOKEN']);

    const personal = join(cli.home, 'agent-token');
    await coffre(['tokens', 'issue', '--label', 'conformance-agent', '--scope', 'conformance-cli/ci=viewer', '--expires-in', '30m', '--output-file', personal]);
    const pat = readFileSync(personal, 'utf8').trim();
    expect(pat.startsWith('coffre_pat_') && (statSync(personal).mode & 0o777) === 0o600, 'the personal token file is not a 0600 file holding a personal token', statSync(personal).mode);
    const loggedIn = await agent(['login', cli.origin, '--token'], `${pat}\n`);
    expect(!loggedIn.includes(pat), 'coffre login --token printed a personal token');
    const whoami = await agent(['whoami']);
    expect(whoami.includes('personal token "conformance-agent"'), 'whoami does not name the personal token it signed in with', whoami);
    expect((await agent(['get', 'conformance-cli/ci/API_TOKEN'])).trim() === value, 'the personal token did not read within its scope');
    await agent(['set', 'conformance-cli/ci/OTHER'], 'x\n', 1);
    const minted = await agent(['tokens', 'issue', '--label', 'again', '--scope', 'conformance-cli/ci=viewer'], undefined, 1);
    expect(/a personal token cannot do this/.test(minted), 'a personal token made another, or was not refused plainly', minted);
    const [mine] = parseJson(await coffre(['tokens', '--json'])) as { id: string; label: string }[];
    expect(mine?.label === 'conformance-agent', 'tokens --json does not list the personal token', mine);
    await coffre(['tokens', 'revoke', mine!.id, '--apply']);
    await revoked(helper, ', with a personal token', ['get', 'conformance-cli/ci/API_TOKEN']);

    await coffre(['revoke', 'conformance-cli', 'conformance-deploy', '--env', 'ci', '--service']);
    await coffre(['archive', 'conformance-cli/ci/API_TOKEN']);
    const keys = parseJson(await coffre(['list', 'conformance-cli/ci', '--json'])) as { key: string; archived: boolean }[];
    expect(keys.length === 1 && keys[0]!.key === 'API_TOKEN' && keys[0]!.archived, 'the renamed secret is not listed, archived', keys);
    await coffre(['projects', 'archive', 'conformance-cli']);
    const projects = parseJson(await coffre(['projects', '--json'])) as { slug: string; archivedAt: string | null }[];
    expect(projects.find(({ slug }) => slug === 'conformance-cli')?.archivedAt !== null, 'the project is not archived', projects);
    const sessions = parseJson(await coffre(['sessions', '--json'])) as { kind: string; current: boolean }[];
    expect(sessions.some(({ kind, current }) => kind === 'cli' && current), "sessions --json does not mark this CLI's session", sessions);
    return `${steps.length} commands: ${[...new Set(steps)].join(', ')}; each token only in its 0600 file and piped to login, refused once revoked; a personal token reads within its scope and makes no token`;
  } finally {
    ci.remove();
    helper.remove();
  }
}
