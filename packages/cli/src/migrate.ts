import { urlComponent } from '@coffre/client';
import { parseArgs } from 'node:util';

import { AfterMigrations, backupLoginProblem, DatabaseAhead, migrateDatabase, migrationStatus, NotOwner } from '@coffre/db/migrate';

import { readDatabaseUrl } from './database-url.ts';
import { coffrePins, deploymentKind } from './deployment.ts';
import { type Step, StepFailed, Steps } from './steps.ts';
import { Cancelled, type Keyboard, listed, openTerminal, type Output, release, style } from './tty.ts';
import { cliVersion } from './version.ts';

class MigrateError extends Error {}

export type Deployment = { dir: string; version: string };

export function deploymentAt(dir: string): Deployment | null {
  const kind = deploymentKind(dir);
  if (kind !== 'workers' && kind !== 'node') return null;
  const versions = [...new Set(Object.values(coffrePins(dir)))];
  if (versions.length !== 1) {
    throw new MigrateError(
      `this deployment's @coffre/* packages are pinned at ${versions.length === 0 ? 'no version' : listed(versions, 'and')}, not one: ` +
        '`coffre update` moves them together',
    );
  }
  return { dir, version: versions[0]! };
}

export function pinProblem(cli: string, pinned: string): string | null {
  if (cli === pinned) return null;
  return `this deployment pins coffre ${pinned}, and this CLI is ${cli}, whose migrations are another version's: ` +
    "migrate with the deployment's own, `pnpm exec coffre migrate`, after `pnpm install`";
}

export function migrationFailure(error: unknown): string {
  if (error instanceof NotOwner) return `${error.message}. Nothing was changed`;
  if (error instanceof AfterMigrations) return error.message;
  for (let cause: unknown = error; cause instanceof Error; cause = cause.cause) {
    const code = (cause as { code?: unknown }).code;
    if (typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code)) {
      return `${cause.message}. Nothing was changed: the migrations run in one transaction.`;
    }
  }
  return error instanceof Error ? error.message : String(error);
}

type Options = { yes: boolean; backupLogin?: string };

export async function migrate(args: string[]): Promise<void> {
  const secrets: string[] = [];
  const clean = (error: unknown) => redact(error instanceof Error ? error.message : String(error), secrets);
  let options: Options;
  try {
    options = parseOptions(args);
  } catch (error) {
    return fail(process.stderr, clean(error));
  }
  const terminal = openTerminal();
  const out = terminal?.out ?? process.stderr;
  try {
    const deployment = deploymentAt(process.cwd());
    if (deployment === null) {
      throw new MigrateError(
        "coffre migrate runs in a deployment's folder, as its pipeline does before each deploy, with the migrations of the version it pins: " +
          'there, `pnpm exec coffre migrate`',
      );
    }
    await migrateDeployment(deployment, options, out, terminal, secrets, clean);
  } catch (error) {
    if (error instanceof Cancelled) return fail(out, 'cancelled; nothing was changed', 130);
    if (!(error instanceof StepFailed)) return fail(out, clean(error));
    process.exit(1);
  } finally {
    if (terminal !== null) release(terminal.keys);
  }
}

async function migrateDeployment(
  deployment: Deployment,
  options: Options,
  out: Output,
  terminal: { keys: Keyboard } | null,
  secrets: string[],
  clean: (error: unknown) => string,
): Promise<void> {
  const s = style(out);
  const problem = pinProblem(cliVersion(), deployment.version);
  if (problem !== null) throw new MigrateError(problem);

  if (s.ansi) out.write(`\n  ${s.bold('coffre migrate')}  ${s.dim(`this deployment, coffre ${deployment.version}`)}\n\n`);
  const { url, secrets: typed } = await readDatabaseUrl(out, s, {
    question: "The database owner's connection string",
    hint: "Hidden as you type. The login that owns coffre's tables, direct: not a runtime login, not Hyperdrive.",
    command: 'coffre migrate',
  });
  secrets.push(...typed);
  const where = `${url.hostname}${urlComponent(url.pathname)}`;
  let status: Awaited<ReturnType<typeof migrationStatus>>;
  try {
    status = await migrationStatus(url.href);
  } catch (error) {
    if (error instanceof NotOwner) throw new MigrateError(migrationFailure(error));
    if (!(error instanceof DatabaseAhead)) throw error;
    throw new MigrateError(
      `${where} is ahead of coffre ${deployment.version}: ${error.message.replace(/^the database /, '')}. ` +
        'Deploy that version, or, to go back, restore the database from before it (docs/restore.md). Nothing was changed',
    );
  }
  const { applied, pending, notOwner } = status;
  if (pending.length === 0) {
    if (notOwner !== null) {
      if (options.backupLogin !== undefined) throw new MigrateError(`${notOwner.message}. Nothing was changed`);
      out.write(`${s.green('✓')} ${where} is up to date, at coffre ${deployment.version}'s schema: ${count(applied.length, 'migration')}, the last ${applied.at(-1)}\n`);
      out.write(`  ${s.dim(`The next migration needs another login: ${notOwner.message}`)}\n`);
      return;
    }
    try {
      await migrateDatabase(url.href, { backupLogin: options.backupLogin });
    } catch (error) {
      throw new MigrateError(migrationFailure(error));
    }
    out.write(`${s.green('✓')} ${where} is up to date, at coffre ${deployment.version}'s schema: ${count(applied.length, 'migration')}, the last ${applied.at(-1)}; ${reasserted(options)}\n`);
    return;
  }
  if (notOwner !== null) throw new MigrateError(`${notOwner.message}. Nothing was changed`);
  if (!options.yes && terminal === null) {
    throw new MigrateError('Not a terminal, so nothing to confirm on: pass --yes to migrate without asking.');
  }
  out.write(`  ${count(pending.length, 'migration')} to apply to ${where}, for coffre ${deployment.version}: ${listed(pending, 'and')}\n\n`);
  const steps = new Steps(out, [`Apply ${listed(pending, 'and')}`], () => terminal?.keys ?? null, clean);
  try {
    await steps.run(0, (step) => apply(url, where, pending, step, options));
  } finally {
    steps.end();
  }
}

async function apply(url: URL, where: string, pending: string[], step: Step, options: Options): Promise<string> {
  if (!options.yes && !(await step.ask(`Apply ${count(pending.length, 'migration')} to ${where}?`))) throw new Cancelled();
  step.note(`Applying ${listed(pending, 'and')}`);
  try {
    await migrateDatabase(url.href, {
      backupLogin: options.backupLogin,
      onPlan(plan) {
        if (plan.pending.join() !== pending.join()) {
          throw new MigrateError(`another migration ran meanwhile: ${where} now lacks ${listed(plan.pending, 'and') || 'nothing'}`);
        }
      },
    });
  } catch (error) {
    if (error instanceof MigrateError) throw error;
    throw new MigrateError(migrationFailure(error));
  }
  return `Applied ${listed(pending, 'and')}, and ${reasserted(options)}`;
}

function reasserted({ backupLogin }: Options): string {
  return `reasserted the database's privileges${backupLogin === undefined ? '' : ` and ${backupLogin}'s membership in coffre_backup`}`;
}

function parseOptions(args: string[]): Options {
  let values;
  try {
    ({ values } = parseArgs({
      args,
      options: { yes: { type: 'boolean', default: false }, 'backup-login': { type: 'string' } },
      strict: true,
    }));
  } catch {
    const leaked = args.some((arg) => /postgres(ql)?:|@/i.test(arg));
    throw new MigrateError(
      'coffre migrate takes only --yes and --backup-login <role>. ' +
        `It asks for the database owner's connection string, at a hidden prompt or on stdin, ` +
        `never from the command line, where the shell's history and other users can read it.` +
        (leaked ? ' One of the arguments looks like one: change that password, which is in your shell history now.' : ''),
    );
  }
  const backupLogin = values['backup-login'];
  const problem = backupLogin === undefined ? null : backupLoginProblem(backupLogin);
  if (problem !== null) throw new MigrateError(problem);
  return { yes: values.yes, ...(backupLogin === undefined ? {} : { backupLogin }) };
}

function count(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function redact(text: string, secrets: string[]): string {
  return secrets.filter((secret) => secret.length > 0).reduce((shown, secret) => shown.split(secret).join('…'), text);
}

function fail(out: Output, message: string, code = 1): never {
  const s = style(out);
  out.write(`${s.red('✗')} ${message}\n`);
  process.exit(code);
}
