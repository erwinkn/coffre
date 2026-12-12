import { urlComponent } from '@coffre/client';
import { createHash, createHmac, pbkdf2Sync, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';

import { postgresClient, postgresSession, quoteIdentifier, quoteLiteral, type PostgresClient } from '@coffre/db/connect';
import { migrateDatabase, type MigrationPlan } from '@coffre/db/migrate';

import { cappedLimit, type Connections, connectionsOf, hyperdriveLimit, limitReason, tooFewConnections } from './connections.ts';
import { readDatabaseUrl } from './database-url.ts';
import { deploymentKind, install, installAsLocked, installed } from './deployment.ts';
import { init, KINDS, UNRELEASED, type Kind } from './init.ts';
import { generateKeys, jsonWarning, keyGuide, keyValues, needsTerminal, type Keys } from './keys.ts';
import { type GuideBlock, type Screen, showSecrets, type Value } from './secrets.ts';
import { StepFailed, Steps } from './steps.ts';
import { Cancelled, type Keyboard, listed, openTerminal, type Output, paragraph, release, row, select, style } from './tty.ts';
import { cliVersion } from './version.ts';
import { Cloudflare, type Database, deployedSummary, Later } from './workers.ts';

const ROLES = { app: 'coffre_runtime', vault: 'coffre_vault_runtime', backup: 'coffre_backup_login' } as const;
const HYPERDRIVE = { app: 'coffre', vault: 'coffre-vault' } as const;
type Component = keyof typeof ROLES;
const COMPONENTS = ['app', 'vault', 'backup'] as const;
type Runtime = Exclude<Component, 'backup'>;

export type Password = 'created' | 'reset' | 'kept';

export type Login = {
  role: string;
  login: string;
  password: Password;
  url: string | null;
};

export type SetupResult = {
  keys: Keys | null;
  app: Login;
  vault: Login;
  backup: Login;
  version: string;
  connections: Connections;
};

class SetupError extends Error {}

export function loginFor(role: string, administrator: string): string {
  const dot = administrator.indexOf('.');
  return dot === -1 ? role : `${role}${administrator.slice(dot)}`;
}

export function loginUrl(administrator: URL, login: string, password: string): string {
  const url = new URL(administrator.href);
  url.username = encodeURIComponent(login);
  url.password = password;
  return url.href;
}

export function hyperdriveCommand(target: string, limit: number | null): string {
  const connections = limit === null ? '' : ` --origin-connection-limit=${limit}`;
  return `read -rs COFFRE_DB_URL && pnpm exec wrangler hyperdrive ${target}${connections} --connection-string="\${COFFRE_DB_URL%%[?]*}"; unset COFFRE_DB_URL`;
}

export function scramVerifier(password: string, salt = randomBytes(16), iterations = 4096): string {
  const salted = pbkdf2Sync(password, salt, iterations, 32, 'sha256');
  const stored = createHash('sha256').update(createHmac('sha256', salted).update('Client Key').digest()).digest();
  const server = createHmac('sha256', salted).update('Server Key').digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString('base64')}$${stored.toString('base64')}:${server.toString('base64')}`;
}

function newPassword(): string {
  return randomBytes(24).toString('base64url');
}

export async function setup(args: string[]): Promise<void> {
  const secrets: string[] = [];
  const clean = (error: unknown) => redact(error instanceof Error ? error.message : String(error), secrets);
  let options: Options;
  try {
    options = parseOptions(args);
  } catch (error) {
    return fail(process.stderr, clean(error));
  }
  const terminal = options.json ? null : openTerminal();
  if (!options.json && terminal === null) return fail(process.stderr, needsTerminal('coffre setup'));
  const out = terminal?.out ?? process.stderr;
  const s = style(out);
  const questions = (): Keyboard | null => terminal?.keys ?? (process.stdin.isTTY ? process.stdin : null);
  const dir = process.cwd();
  let kind = deploymentKind(dir);
  const offers = terminal !== null && process.platform !== 'win32';
  try {
    const about = offers && (kind === 'workers' || kind === 'empty') ? "a deployment's database, keys and Cloudflare" : "a deployment's database logins, migrations and keys";
    if (s.ansi) out.write(`\n  ${s.bold('coffre setup')}  ${s.dim(about)}\n\n`);
    if (kind === 'empty' && terminal !== null) kind = await scaffold(dir, terminal.keys, out, clean);
    const { url: administrator, secrets: typed } = await readDatabaseUrl(out, s, {
      question: "The database administrator's connection string",
      hint: "Hidden as you type. Your host's admin URL, such as PlanetScale's Connect page gives.",
      command: 'coffre setup',
    });
    secrets.push(...typed);
    const database = await inspect(administrator, kind === 'workers', out, clean);
    let cloudflare: Cloudflare | null = null;
    if (offers && kind === 'workers') {
      const choice = await select(terminal.keys, out, s, 'Set Cloudflare up too?', [
        'Yes: Hyperdrive, GitHub sign-in, the keys as secrets, and the deploy',
        "No, I'll do Cloudflare myself",
      ]);
      if (choice === 0) {
        await installFirst(dir, out, clean);
        cloudflare = await Cloudflare.connect(dir, out, terminal.keys, clean, secrets, asRead(administrator, database.used, database.existing), {
          resetPasswords: options.resetPasswords,
        });
      }
    }
    const result = await run(administrator, out, questions, { resetPasswords: options.resetPasswords, cloudflare, connections: database.connections }, secrets, clean);
    if (cloudflare !== null) {
      if (cloudflare.keys !== null || result.backup.url !== null) await showSecrets(terminal!, cloudflare.screen(result.backup.url === null ? null : { values: backupValues(result.backup), guide: BACKUP_GUIDE }));
      if (result.backup.url !== null) await activate(administrator, result.backup, out, clean);
      await cloudflare.deploy(out, clean, terminal!.keys, { rotateDeployToken: options.rotateDeployToken });
      out.write(deployedSummary(cloudflare, out, result.backup.url !== null));
    } else if (options.json) {
      jsonWarning(process.stderr, listed(shownNames(result), 'and'));
      process.stdout.write(`${JSON.stringify(asJson(result))}\n`);
    } else if (result.keys === null && COMPONENTS.every((component) => result[component].url === null)) {
      out.write(nothingToSave(out));
    } else {
      await showSecrets(terminal!, setupScreen(result));
      out.write(summary(result, out));
    }
  } catch (error) {
    if (error instanceof Cancelled) return fail(out, 'cancelled; nothing after the last step done was changed', 130);
    if (error instanceof Later) {
      out.write(error.message);
      process.exit(0);
    }
    if (!(error instanceof StepFailed)) return fail(out, clean(error));
    process.exit(1);
  } finally {
    if (terminal !== null) release(terminal.keys);
  }
}

function fail(out: Output, message: string, code = 1): never {
  const s = style(out);
  out.write(`${s.red('✗')} ${message}\n`);
  process.exit(code);
}

type Options = { resetPasswords: boolean; rotateDeployToken: boolean; json: boolean };

function parseOptions(args: string[]): Options {
  try {
    const { values } = parseArgs({
      args,
      options: {
        'reset-passwords': { type: 'boolean', default: false },
        'rotate-deploy-token': { type: 'boolean', default: false },
        json: { type: 'boolean', default: false },
      },
      allowPositionals: false,
      strict: true,
    });
    return { resetPasswords: values['reset-passwords'], rotateDeployToken: values['rotate-deploy-token'], json: values.json };
  } catch {
    const leaked = args.some((arg) => /postgres(ql)?:|@/i.test(arg));
    throw new SetupError(
      `coffre setup takes only --reset-passwords, --rotate-deploy-token and --json. It asks for the administrator's connection string, at a hidden prompt or on stdin, ` +
        `never from the command line, where the shell's history and other users can read it.` +
        (leaked ? ' One of the arguments looks like one: change that password, which is in your shell history now.' : ''),
    );
  }
}

async function scaffold(dir: string, keys: Keyboard, out: Output, clean: (error: unknown) => string): Promise<Kind | 'empty'> {
  const s = style(out);
  const names = { workers: 'Cloudflare Workers', node: 'Node' } as const;
  const empty = existsSync(join(dir, '.git')) ? 'This directory holds only .git' : 'This directory is empty';
  const kinds = KINDS.filter((kind) => UNRELEASED[kind] === undefined);
  const choice = await select(keys, out, s, `${empty}. Make a deployment of coffre here?`, [
    ...kinds.map((kind) => names[kind]),
    'No, only the database',
  ]);
  const kind = kinds[choice];
  if (kind === undefined) return 'empty';
  const steps = new Steps(out, [`Write a ${names[kind]} deployment`, 'Install its packages'], () => null, clean);
  try {
    await steps.run(0, async () => `Wrote a ${names[kind]} deployment: ${init(kind, dir, cliVersion()).length} files`);
    await steps.run(1, async () => {
      await install(dir);
      return 'Installed its packages, with pnpm';
    });
  } finally {
    steps.end();
  }
  out.write('\n');
  return kind;
}

type Inspected = { connections: Connections; used: boolean; existing: ReadonlyMap<string, boolean> };

async function inspect(administrator: URL, workers: boolean, out: Output, clean: (error: unknown) => string): Promise<Inspected> {
  const user = urlComponent(administrator.username);
  const where = whereOf(administrator);
  const steps = new Steps(
    out,
    [`Connect to ${where}`, `Check ${user} can create roles`, ...(workers ? [`Check ${where} has room for Hyperdrive`] : [])],
    () => null,
    clean,
  );
  const client = postgresClient(administrator.href, { max: 1, application_name: 'coffre-setup' });
  let inspected!: Inspected;
  try {
    await steps.run(0, async () => {
      inspected = { connections: await connectionsOf(client), used: await holdsData(client), existing: await existingLogins(client) };
      return `Connected to ${where} as ${user}`;
    });
    await steps.run(1, async () => {
      const [self] = await client.unsafe<{ rolsuper: boolean; rolcreaterole: boolean }[]>(
        'SELECT rolsuper, rolcreaterole FROM pg_roles WHERE rolname = current_user',
      );
      if (!self?.rolsuper && !self?.rolcreaterole) {
        throw new SetupError(`${user} cannot create roles: connect as the database's administrator, which has CREATEROLE`);
      }
      return `${user} can create roles`;
    });
    if (workers) {
      await steps.run(2, async () => {
        const limit = hyperdriveLimit(inspected.connections);
        if (limit === null) throw new SetupError(tooFewConnections(inspected.connections));
        return `${where} has room for both Hyperdrive configs, with a connection limit of ${limit} each`;
      });
    }
  } finally {
    steps.end();
    await Promise.allSettled([client.end()]);
  }
  return inspected;
}

function whereOf(administrator: URL): string {
  return `${administrator.hostname}${urlComponent(administrator.pathname)}`;
}

async function installFirst(dir: string, out: Output, clean: (error: unknown) => string): Promise<void> {
  if (installed(dir)) return;
  const steps = new Steps(out, ['Install its packages'], () => null, clean);
  try {
    await steps.run(0, async () => {
      await installAsLocked(dir);
      return existsSync(join(dir, 'pnpm-lock.yaml')) ? 'Installed its packages, as pnpm-lock.yaml says' : 'Installed its packages, with pnpm';
    });
  } finally {
    steps.end();
  }
}

async function run(
  administrator: URL,
  out: Output,
  questions: () => Keyboard | null,
  options: { resetPasswords: boolean; cloudflare: Cloudflare | null; connections: Connections },
  secrets: string[],
  clean: (error: unknown) => string,
): Promise<SetupResult> {
  const { cloudflare, connections } = options;
  const user = urlComponent(administrator.username);
  const version = cliVersion();
  const steps = new Steps(
    out,
    [
      'Make the three logins',
      'Migrate the database',
      "Check each login's rights",
      ...(cloudflare === null ? [] : Cloudflare.TITLES),
    ],
    questions,
    clean,
  );
  const step = (i: number, work: Parameters<Steps['run']>[1]) => steps.run(i, work);

  const client = postgresClient(administrator.href, { max: 1, application_name: 'coffre-setup' });
  try {
    let logins!: Record<Component, Login>;
    await step(0, async (progress) => {
      const reset =
        cloudflare === null
          ? async (existing: ReadonlyMap<string, boolean>) => {
              const asked = COMPONENTS.map((component) => ROLES[component]).filter((role) => existing.has(role) && !(role === ROLES.backup && !existing.get(role)));
              const all =
                options.resetPasswords ||
                (asked.length > 0 && (await progress.ask(`${listed(asked, 'and')} ${asked.length === 1 ? 'exists' : 'exist'} already. Set new passwords?`)));
              return () => all;
            }
          : async (existing: ReadonlyMap<string, boolean>) => {
              cloudflare.recheck(asRead(administrator, await holdsData(client), existing));
              return (component: Component) => (component === 'backup' ? options.resetPasswords : cloudflare.newPasswords[component]);
            };
      logins = await provision(client, administrator, user, reset, secrets, cloudflare !== null);
      return described(logins, cloudflare !== null);
    });
    await step(1, async (progress) => {
      let plan: MigrationPlan = { applied: 0, total: 0, pending: [] };
      await migrateDatabase(administrator.href, {
        backupLogin: ROLES.backup,
        onPlan(planned) {
          plan = planned;
          const pending = planned.total - planned.applied;
          progress.note(pending === 0 ? 'Checking the database is up to date' : `Migrating the database: ${count(pending, 'migration')} to apply`);
        },
      });
      const pending = plan.total - plan.applied;
      return {
        text:
          pending === 0
            ? `The database is up to date, at coffre ${version}'s schema`
            : `Migrated the database to coffre ${version}'s schema: ${count(pending, 'migration')} applied`,
        details: [`${ROLES.backup} is a member of coffre_backup, which reads every row and writes none`],
      };
    });
    let used = false;
    await step(2, async () => {
      const details: string[] = [];
      for (const component of COMPONENTS) {
        const login = logins[component];
        const allowed = login.url === null ? await granted(client, login.role) : await probed(login.url);
        details.push(checked(component, login, allowed));
      }
      const kept = COMPONENTS.map((component) => logins[component]).filter((login) => login.url === null && login.password === 'kept');
      if (kept.length > 0) details.push(`${listed(kept.map(({ role }) => role), 'and')}: from the catalog, with no new password to log in with`);
      if (logins.backup.url === null && logins.backup.password !== 'kept') details.push(`${logins.backup.role}: from the catalog, its password still to come`);
      used = await holdsData(client);
      return { text: 'Each login holds only its rights', details };
    });
    if (cloudflare !== null) {
      const limit = hyperdriveLimit(connections)!;
      let low: Awaited<ReturnType<Cloudflare['hyperdrive']>>['low'] = [];
      await step(3, async () => {
        const made = await cloudflare.hyperdrive(logins, limit);
        low = made.low;
        return { text: made.text, details: [...made.details, limitReason(connections, limit)] };
      });
      if (low.length > 0) {
        const [one, other] = low;
        const below = other === undefined
          ? `${one!.name} is at ${one!.limit} connections, below its share of ${limit}`
          : `${one!.name} and ${other.name} are at ${one!.limit === other.limit ? `${one!.limit} connections each` : `${one!.limit} and ${other.limit} connections`}, below their share of ${limit}`;
        steps.aside(
          `${below}. Hyperdrive splits a config's connections among its shards, and a transaction holds one to its commit, a wait ` +
            'for a lock included: with few connections, one call waiting on the audit log stops every other on its shard. Unless the ' +
            `database serves more than coffre, raise ${other === undefined ? 'it' : 'them'}:`,
        );
        for (const { id } of low) steps.print(`  pnpm exec wrangler hyperdrive update ${id} --origin-connection-limit=${limit}`);
      }
      await step(4, (progress) => cloudflare.github(progress, { aside: (text) => steps.aside(text), link: (label, address) => steps.link(label, address) }));
      await step(5, async () => cloudflare.write());
      if (logins.backup.password !== 'kept') {
        const password = newPassword();
        secrets.push(password);
        logins.backup = { ...logins.backup, url: loginUrl(administrator, logins.backup.login, password) };
      }
      return { keys: null, ...logins, version, connections };
    }
    const fresh = !used && (logins.app.url !== null || logins.vault.url !== null);
    return { keys: fresh ? generateKeys() : null, ...logins, version, connections };
  } finally {
    steps.end();
    await Promise.allSettled([client.end()]);
  }
}

const LOGS = ['log_pending', 'log', 'audit_archive', 'audit_log'];

async function holdsData(client: PostgresClient): Promise<boolean> {
  const [row] = await client.unsafe<{ present: string[] }[]>(
    "SELECT coalesce(array_agg(name), '{}') AS present FROM unnest($1::text[]) AS name WHERE to_regclass('public.' || name) IS NOT NULL",
    [LOGS],
  );
  const present = row!.present;
  if (present.length === 0) return false;
  const any = present.map((name) => `EXISTS (SELECT 1 FROM ${name})`).join(' OR ');
  return (await client.unsafe<{ used: boolean }[]>(`SELECT ${any} AS used`))[0]!.used;
}

function asRead(administrator: URL, used: boolean, existing: ReadonlyMap<string, boolean>): Database {
  const user = urlComponent(administrator.username);
  const login = (component: Runtime) => ({ login: loginFor(ROLES[component], user), exists: existing.has(ROLES[component]) });
  return { administrator, used, logins: { app: login('app'), vault: login('vault') } };
}

async function existingLogins(client: PostgresClient): Promise<Map<string, boolean>> {
  const rows = await client.unsafe<{ rolname: string; rolcanlogin: boolean }[]>('SELECT rolname, rolcanlogin FROM pg_roles WHERE rolname = ANY($1)', [Object.values(ROLES)]);
  return new Map(rows.map(({ rolname, rolcanlogin }) => [rolname, rolcanlogin]));
}

async function provision(
  client: PostgresClient,
  administrator: URL,
  user: string,
  reset: (existing: ReadonlyMap<string, boolean>) => Promise<(component: Component) => boolean>,
  secrets: string[],
  later: boolean,
): Promise<Record<Component, Login>> {
  const existing = await existingLogins(client);
  const resets = await reset(existing);
  const logins = {} as Record<Component, Login>;
  for (const component of ['backup', 'app', 'vault'] as const) {
    const role = ROLES[component];
    const create = !existing.has(role);
    const locked = component === 'backup' && existing.get(role) === false;
    const login: Login = { role, login: loginFor(role, user), password: create ? 'created' : 'reset', url: null };
    const sql = (attributes: string) =>
      `${create ? 'CREATE' : 'ALTER'} ROLE ${quoteIdentifier(role)} ${attributes}${create ? ' INHERIT NOCREATEDB NOCREATEROLE' : ''}`;
    if (!create && !locked && !resets(component)) {
      logins[component] = { ...login, password: 'kept' };
    } else if (component === 'backup' && later) {
      await changeRole(client, user, role, sql(create || locked ? 'NOLOGIN' : 'LOGIN'));
      logins[component] = login;
    } else {
      const password = newPassword();
      secrets.push(password);
      await changeRole(client, user, role, sql(`LOGIN PASSWORD ${quoteLiteral(scramVerifier(password))}`));
      logins[component] = { ...login, url: loginUrl(administrator, login.login, password) };
    }
  }
  return logins;
}

async function changeRole(client: PostgresClient, user: string, role: string, sql: string): Promise<void> {
  try {
    await client.unsafe(sql);
  } catch (error) {
    if ((error as { code?: string }).code !== '42501' || sql.startsWith('CREATE')) throw error;
    throw new SetupError(`${user} may not change ${role}, which another role made: have that role grant ${user} ADMIN on ${role}, or drop ${role}, then run coffre setup again`);
  }
}

async function activate(administrator: URL, backup: Login, out: Output, clean: (error: unknown) => string): Promise<void> {
  const user = urlComponent(administrator.username);
  const steps = new Steps(out, [`Give ${backup.role} the password shown`], () => null, clean);
  const client = postgresClient(administrator.href, { max: 1, application_name: 'coffre-setup' });
  try {
    await steps.run(0, async () => {
      try {
        const verifier = quoteLiteral(scramVerifier(decodeURIComponent(new URL(backup.url!).password)));
        await changeRole(client, user, backup.role, `ALTER ROLE ${quoteIdentifier(backup.role)} LOGIN PASSWORD ${verifier}`);
      } catch (error) {
        throw new SetupError(
          `${clean(error)}. The password shown is not in effect: ${backup.role} ` +
            (backup.password === 'created' ? 'cannot log in, and coffre setup run again shows another.' : 'keeps its earlier one, and coffre setup --reset-passwords shows another.'),
        );
      }
      const allowed = await probed(backup.url!);
      checked('backup', backup, allowed);
      return `${backup.role} logs in with the password shown, and reads the log`;
    });
  } finally {
    steps.end();
    await Promise.allSettled([client.end()]);
  }
}

function described(logins: Record<Component, Login>, later: boolean): { text: string; details: string[] } {
  const verbs = { created: 'Created', reset: 'Set new passwords for', kept: 'Kept' } as const;
  const all = COMPONENTS.map((component) => logins[component]);
  const pending = later && logins.backup.password !== 'kept' ? logins.backup : null;
  const said = all.filter((login) => login !== pending);
  const happened = [...new Set(said.map(({ password }) => password))];
  const text = happened
    .map((password, i) => {
      const roles = said.filter((login) => login.password === password).map(({ role }) => role);
      const phrase = password === 'reset' && roles.length === 1 ? 'Set a new password for' : verbs[password];
      const verb = i === 0 ? phrase : phrase.toLowerCase();
      return `${verb} ${listed(roles, 'and')}${password === 'kept' ? `, with ${roles.length === 1 ? 'its password' : 'their passwords'}` : ''}`;
    })
    .join('; ');
  const after =
    pending === null
      ? []
      : [`${pending.role}: ${pending.password === 'created' ? 'made, unable to log in' : 'as it was'} until you have saved the password the screen shows`];
  const branch = logins.app.login !== logins.app.role ? [`They log in as ${listed(all.map(({ login }) => login), 'and')}`] : [];
  return { text, details: [...after, ...branch] };
}

const BOUNDARY = [
  {
    what: 'read the log',
    expected: { app: true, vault: true, backup: true },
    sql: 'SELECT 1 FROM log LIMIT 1',
    privilege: "has_table_privilege($1, 'public.log', 'SELECT')",
  },
  {
    what: 'write members',
    expected: { app: false, vault: true, backup: false },
    sql: `INSERT INTO principals (id, status, role, generation, created_at, created_by, status_changed_at, status_changed_by)
          VALUES ('user:coffre-setup@probe.invalid', 'active', 'member', 0, now(), 'system:coffre-setup', now(), 'system:coffre-setup')`,
    privilege: "has_table_privilege($1, 'public.principals', 'INSERT')",
  },
  {
    what: 'write the log',
    expected: { app: false, vault: true, backup: false },
    sql: `INSERT INTO log_pending (kept, body, mac) VALUES (false, '{}', decode(repeat('00', 36), 'hex'))`,
    privilege: "has_table_privilege($1, 'public.log_pending', 'INSERT')",
  },
  {
    what: 'create tables',
    expected: { app: false, vault: false, backup: false },
    sql: 'CREATE TABLE coffre_setup_probe (probe integer)',
    privilege: "has_schema_privilege($1, 'public', 'CREATE') OR has_database_privilege($1, current_database(), 'CREATE')",
  },
] as const;

async function probed(url: string): Promise<boolean[]> {
  const client = postgresSession(url, { application_name: 'coffre-setup' });
  try {
    const allowed: boolean[] = [];
    for (const { sql } of BOUNDARY) {
      await client.unsafe('BEGIN');
      try {
        await client.unsafe(sql);
        allowed.push(true);
      } catch (error) {
        if ((error as { code?: string }).code !== '42501') throw error;
        allowed.push(false);
      } finally {
        await client.unsafe('ROLLBACK');
      }
    }
    return allowed;
  } finally {
    await client.end();
  }
}

async function granted(client: PostgresClient, role: string): Promise<boolean[]> {
  const allowed: boolean[] = [];
  for (const { privilege } of BOUNDARY) {
    allowed.push((await client.unsafe<{ allowed: boolean }[]>(`SELECT ${privilege} AS allowed`, [role]))[0]!.allowed);
  }
  return allowed;
}

function checked(component: Component, login: Login, allowed: boolean[]): string {
  const wrong = BOUNDARY.flatMap(({ what, expected }, i) =>
    allowed[i] === expected[component] ? [] : [`${allowed[i] ? 'can' : 'cannot'} ${what}`],
  );
  if (wrong.length > 0) {
    throw new SetupError(
      `${login.role} ${wrong.join(', and ')}: the database's privileges are not what coffre needs. ` +
        'Nothing is shown: fix them, then run coffre setup again with --reset-passwords.',
    );
  }
  const can = BOUNDARY.filter(({ expected }) => expected[component]).map(({ what }) => what);
  const cannot = BOUNDARY.filter(({ expected }) => !expected[component]).map(({ what }) => what);
  return `${login.role.padEnd(20)} ${can.length > 0 ? `can ${listed(can, 'and')}; ` : ''}cannot ${listed(cannot, 'or')}`;
}

export function backupValues(backup: Login): Value[] {
  return backup.url === null
    ? []
    : [
        {
          label: 'Backup database URL',
          value: backup.url,
          mask: 'password',
          about: "The backup login's: reads every row, the log's included, and writes none. Goes where coffre backup runs, as a secret.",
        },
      ];
}

export function setupValues({ keys, app, vault, backup }: SetupResult): Record<Component, Value[]> {
  const made = keys === null ? { app: [], vault: [] } : keyValues(keys);
  const database = (login: Login, component: Runtime): Value[] =>
    login.url === null
      ? []
      : [
          {
            label: `${component === 'app' ? 'App' : 'Vault'} database URL`,
            value: login.url,
            mask: 'password',
            about: `The ${component}'s own database login. Goes in the ${component}: its Hyperdrive config, or DATABASE_URL.`,
          },
        ];
  return {
    app: [...made.app, ...database(app, 'app')],
    vault: [...made.vault, ...database(vault, 'vault')],
    backup: backupValues(backup),
  };
}

export const BACKUP_GUIDE: GuideBlock = {
  title: 'Backups',
  lines: [
    "The backup database URL goes in your backup job's secrets, never in a Worker or in .env: the job pipes it to coffre backup, which reads it on stdin. docs/restore.md has the job.",
  ],
};

export function setupScreen(result: SetupResult): Screen {
  const { app, vault, backup } = setupValues(result);
  const set = (['app', 'vault'] as const).filter((component) => result[component].url !== null);
  const created = set.some((component) => result[component].password === 'created');
  const keys = keyGuide();
  const limit = hyperdriveLimit(result.connections);
  const updated = set.filter((component) => result[component].password !== 'created');
  const hyperdrive = set.map((component) => {
    const login = result[component];
    const target = login.password === 'created' ? `create ${HYPERDRIVE[component]} --caching-disabled` : `update <the ${component}'s config id>`;
    return { command: hyperdriveCommand(target, limit === null ? null : cappedLimit(null, limit)) };
  });
  const workers = [
    ...(set.length === 0
      ? []
      : limit === null
        ? [`No Hyperdrive config for each database URL: ${tooFewConnections(result.connections)}.`]
        : [
            `${created ? 'A Hyperdrive config for each database URL, with caching off' : 'Each Hyperdrive config, pointed at its new database URL'}. Run each command, then paste its URL at the silent prompt: it stays out of your shell's history, and the command drops the URL's parameters, since Hyperdrive connects over TLS itself.`,
            ...(updated.length === 0
              ? []
              : [
                  `Setup can't see the limit each config has now, and the update ${updated.length === 1 ? 'command sets' : 'commands set'} it to ${limit}. Below that, a call waiting on a lock stops the others on its Hyperdrive shard: leave --origin-connection-limit out only for a config you keep lower because its database serves more than coffre (pnpm exec wrangler hyperdrive get <id> shows its limit).`,
                ]),
            ...hyperdrive.flatMap((command, i) => [`The ${set[i]} database URL:`, command]),
            `Each command sets its config's connection limit to ${limit}, so that both fit under the database's max_connections, with some left for migrations (${limitReason(result.connections, limit)}).`,
            'Or make them in the Cloudflare dashboard, under Hyperdrive.',
            ...(created ? ['Their ids go under hyperdrive, in app/wrangler.jsonc and vault/wrangler.jsonc.'] : []),
          ]),
    ...(result.keys === null ? [] : keys.workers),
  ];
  const node = [
    ...(result.keys === null ? [] : keys.node),
    ...set.map((component) => `${component === 'app' ? '.env' : 'vault.env'} takes the ${component} database URL, as DATABASE_URL.`),
    'Keep each file readable only by its process (chmod 600).',
  ];
  return {
    title: 'coffre setup',
    sections: [
      ...(app.length > 0 ? [{ title: 'App', values: app }] : []),
      ...(vault.length > 0 ? [{ title: 'Vault', values: vault }] : []),
      ...(backup.length > 0 ? [{ title: 'Backup', values: backup }] : []),
    ],
    guide: [
      ...(app.length + vault.length > 0
        ? [
            { title: 'On Cloudflare Workers', lines: workers },
            { title: 'On Node', lines: node },
          ]
        : []),
      ...(backup.length > 0 ? [BACKUP_GUIDE] : []),
    ],
  };
}

function shownNames(result: SetupResult): string[] {
  return Object.values(setupValues(result)).flat().filter(({ mask }) => mask !== 'none').map(({ label }) => `the ${label.replace(/^[A-Z]/, (c) => c.toLowerCase())}`);
}

export function asJson({ keys, app, vault, backup }: SetupResult) {
  const database = (login: Login) => (login.url === null ? {} : { DATABASE_URL: login.url });
  return {
    app: { ...(keys === null ? {} : { APP_KEY: keys.APP_KEY }), ...database(app) },
    vault: { ...(keys === null ? {} : { VAULT_KEY_ID: keys.VAULT_KEY_ID, VAULT_KEY: keys.VAULT_KEY }), ...database(vault) },
    backup: database(backup),
    logins: Object.fromEntries([app, vault, backup].map(({ role, login, password }) => [role, { login, password }])),
  };
}

export function summary(result: SetupResult, out: Output): string {
  const s = style(out);
  const names = Object.values(setupValues(result)).flat().filter(({ mask }) => mask !== 'none').map(({ label }) => label.replace(/^[A-Z]/, (c) => c.toLowerCase()));
  const created = result.app.password === 'created' || result.vault.password === 'created';
  const reset = result.app.password === 'reset' || result.vault.password === 'reset';
  const workers = [
    ...(created ? ['a Hyperdrive config for each database URL, with caching off'] : reset ? ['each Hyperdrive config updated with its new database URL'] : []),
    ...(result.keys === null ? [] : ['VAULT_KEY_ID under vars', 'APP_KEY and VAULT_KEY as secrets']),
  ];
  const fresh = created || result.keys !== null;
  const runtime = result.keys !== null || result.app.url !== null || result.vault.url !== null;
  return [
    '',
    `  ${s.green('✓')} ${s.bold(`The ${listed(names, 'and')} ${names.length === 1 ? 'was' : 'were'} shown once.`)}`,
    s.dim(paragraph(out, `${names.length === 1 ? "It isn't" : "They aren't"} stored anywhere. A lost database URL comes back with coffre setup --reset-passwords; a lost key can't be recovered.`, 4)),
    '',
    ...(result.keys === null ? [] : [row(out, s, 'Vault ID', `${result.keys.VAULT_KEY_ID}, not a secret`), '']),
    `    ${s.bold('Next')}`,
    ...(runtime
      ? [
          row(out, s, 'Workers', `${workers.join('; ')}${fresh ? '; then pnpm run deploy' : ', which needs no redeploy'}.`),
          row(out, s, 'Node', fresh ? '.env and vault.env, then pnpm vault and pnpm start.' : 'each DATABASE_URL updated, then both processes restarted.'),
        ]
      : []),
    ...(result.backup.url === null ? [] : [row(out, s, 'Backups', "the backup database URL in your backup job's secrets, for coffre backup: docs/restore.md.")]),
    s.dim(paragraph(out, 'After every upgrade of coffre, pnpm exec coffre migrate --yes here first, then the deploy or the restart: until it runs, the new version serves nothing. docs/deploy.md has each step.', 4)),
    '',
    '',
  ].join('\n');
}

function nothingToSave(out: Output): string {
  const s = style(out);
  return [
    '',
    `  ${s.green('✓')} ${s.bold('Nothing new to save.')}`,
    s.dim(
      paragraph(
        out,
        'The logins kept their passwords, and setup makes keys only with new ones, for a database that holds no data yet. coffre setup --reset-passwords sets new passwords.',
        4,
      ),
    ),
    '',
    '',
  ].join('\n');
}

function redact(text: string, secrets: readonly string[]): string {
  return secrets.filter((secret) => secret.length >= 4).reduce((out, secret) => out.split(secret).join('…'), text);
}

function count(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}
