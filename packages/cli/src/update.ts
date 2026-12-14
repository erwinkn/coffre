import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, posix, sep, win32 } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { parseJson, isJsonObject, parseJsonObject, type JsonValue, type JsonObject } from '@coffre/client';
import { KNOWN_MIGRATIONS } from '@coffre/db/schema-version';

import { WORKFLOW } from './deploy-on-push.ts';
import {
  bumpPins, capture, coffrePins, deploymentKind, excludeUntil, generateRouteTree, HeldBack, install, installAsLocked, installed,
  minimumReleaseAge, movePins, pinPackageManager, removeCleared, resolveAgain, ROUTE_TREE, snapshotFiles, START_PACKAGES, startPinMoves,
  type Held, type Moved, type PinMove,
} from './deployment.ts';
import { templateDir, type Kind } from './init.ts';
import { after as later, applyChanges, CLEAN_BREAK, type Move, pageMove, shownChange } from './layout.ts';
import { StepFailed, runSteps } from './steps.ts';
import { Cancelled, listed, openTerminal, release, style } from './tty.ts';
import { cliVersion } from './version.ts';

const PACKAGE = '@coffre/cli';
const EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PNPM = /^pnpm@\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+sha(?:1|224|256|384|512)\.[0-9a-f]+)?$/;
const ROUTES = 'app/src/routes/';

export type Install = { kind: 'npm'; prefix?: string; dir?: string } | { kind: 'pnpm' } | { kind: 'npx' } | { kind: 'checkout' } | { kind: 'project'; dir: string } | { kind: 'unknown'; path: string };
export type Globals = { npm: string | null; pnpm: string | null; pnpmHome: string | null };
export type Plan = { pages: Move; start: PinMove[]; packageManager: string | null };

export function installOf(path: string, globals: Globals, isProject: (dir: string) => boolean = dependsOnCli, shimmed: (prefix: string, dir: string) => boolean = hasShim): Install {
  const within = (dir: string | null) => dir !== null && (path === dir || path.startsWith(dir + sep));
  if (path.includes(`${sep}_npx${sep}`)) return { kind: 'npx' };
  if (within(globals.pnpm) || within(globals.pnpmHome)) return { kind: 'pnpm' };
  if (within(globals.npm)) return { kind: 'npm' };
  const modules = path.indexOf(`${sep}node_modules${sep}`);
  if (modules !== -1 && isProject(path.slice(0, modules))) return { kind: 'project', dir: path.slice(0, modules) };
  const moved = npmPrefixOf(path);
  if (moved !== null && shimmed(moved.prefix, moved.dir)) return { kind: 'npm', ...moved };
  if (modules !== -1) return { kind: 'unknown', path };
  return path.includes(`${sep}packages${sep}cli${sep}`) ? { kind: 'checkout' } : { kind: 'unknown', path };
}

export function npmPrefixOf(path: string, flavour: typeof posix = sep === '\\' ? win32 : posix): { prefix: string; dir: string } | null {
  const tail = flavour === win32 ? ['node_modules', '@coffre', 'cli'] : ['lib', 'node_modules', '@coffre', 'cli'];
  const parts = path.split(flavour.sep);
  const at = parts.findIndex((_, i) => tail.every((name, j) => parts[i + j] === name) && i > 0);
  if (at === -1) return null;
  const above = parts.slice(0, at).join(flavour.sep);
  const prefix = above === '' || /^[A-Za-z]:$/.test(above) ? above + flavour.sep : above;
  return { prefix, dir: parts.slice(0, at + tail.length).join(flavour.sep) };
}

function hasShim(prefix: string, dir: string): boolean {
  try {
    return sep === '\\' ? existsSync(join(prefix, 'coffre.cmd')) : realpathSync(join(prefix, 'bin', 'coffre')).startsWith(realpathSync(dir) + sep);
  } catch {
    return false;
  }
}

const manifestAt = (dir: string) => parseJsonObject(readFileSync(join(dir, 'package.json'), 'utf8'));

function dependsOnCli(dir: string): boolean {
  try {
    const manifest = manifestAt(dir);
    return ['dependencies', 'devDependencies', 'optionalDependencies'].some((field) => isJsonObject(manifest[field]) && manifest[field][PACKAGE] !== undefined);
  } catch {
    return false;
  }
}

function journalTags(folder: string): string[] {
  const { entries } = parseJsonObject(readFileSync(join(folder, 'meta', '_journal.json'), 'utf8'));
  if (!Array.isArray(entries)) throw new Error('missing migration entries');
  return entries.map((entry: unknown) => {
    if (typeof entry !== 'object' || !entry || !('tag' in entry) || typeof entry.tag !== 'string') throw new Error('missing migration tag');
    return entry.tag;
  });
}

export function deploymentMigrations(dir: string): string[] | null {
  try {
    const server = createRequire(realpathSync(join(dir, 'node_modules', '@coffre', 'server', 'package.json')));
    return journalTags(join(dirname(server.resolve('@coffre/db/package.json')), 'dist', 'migrations', 'postgres'));
  } catch {
    return null;
  }
}

export function migrationsAdded(from: string, to: string, before: readonly string[], after: readonly string[]): string {
  const added = after.filter((tag) => !before.includes(tag));
  if (added.length === 0) return `coffre ${to} adds no migration to ${from}'s: just deploy it.`;
  return `coffre ${to} adds ${added.length === 1 ? '1 migration' : `${added.length} migrations`} to ${from}'s (${listed(added, 'and')}): run \`pnpm exec coffre migrate\` here first, then deploy.`;
}

export function updateCommand(how: Install & { kind: 'npm' | 'pnpm' }, version: string): readonly [string, readonly string[]] {
  return how.kind === 'pnpm'
    ? ['pnpm', ['add', '-g', `${PACKAGE}@${version}`]]
    : ['npm', ['install', '-g', ...(how.prefix === undefined ? [] : ['--prefix', how.prefix]), `${PACKAGE}@${version}`]];
}

export function notUpdated(how: Exclude<Install, { kind: 'npm' | 'pnpm' }>, latest: string, deployment: string | null): { text: string; details: string[] } {
  switch (how.kind) {
    case 'npx': return { text: 'Nothing to update: npx runs the version it is given', details: [`npx ${PACKAGE}@${latest} … runs ${latest}`] };
    case 'checkout': return { text: 'Nothing to update here: this CLI runs from a checkout of coffre', details: ['git pull, then pnpm install and pnpm build'] };
    case 'project':
      return how.dir === deployment
        ? { text: "This CLI is one of the deployment's packages, updated with them below", details: [] }
        : { text: `Nothing updated: this CLI is a dependency of ${how.dir}`, details: [`update it there: its @coffre/cli pin, to ${latest}`] };
    case 'unknown':
      return {
        text: "Nothing updated: coffre can't tell how this CLI was installed",
        details: [
          `It runs from ${how.path}, which neither npm nor pnpm lists as its global, nor is it a project's`,
          `Installed with npm: npm install -g ${PACKAGE}@${latest}`,
          `With pnpm: pnpm add -g ${PACKAGE}@${latest}`,
          `In a project: its ${PACKAGE} pin, to ${latest}, then its install`,
        ],
      };
  }
}

async function latestVersion(): Promise<string> {
  const registry = (process.env.npm_config_registry ?? 'https://registry.npmjs.org/').replace(/\/?$/, '/');
  const response = await fetch(`${registry}${PACKAGE}/latest`, { headers: { accept: 'application/json' } });
  if (!response.ok) throw new Error(`${registry} answered ${response.status} for ${PACKAGE}`);
  const { version } = parseJsonObject(await response.text());
  if (typeof version !== 'string') throw new Error(`${registry} gave no version for ${PACKAGE}`);
  return version;
}

export function globalCli(manager: 'npm' | 'pnpm', env: NodeJS.ProcessEnv = process.env, cwd = homedir()): string | null | undefined {
  const ran = spawnSync(manager, ['ls', '-g', '--json', '--depth', '0', '--long'], { cwd, encoding: 'utf8', timeout: 15_000, env: { ...env, COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' } });
  let listedPackages: JsonValue;
  try {
    listedPackages = parseJson(ran.stdout);
  } catch {
    return undefined;
  }
  for (const each of [listedPackages].flat()) {
    if (!isJsonObject(each) || !isJsonObject(each.dependencies)) continue;
    const cli = each.dependencies[PACKAGE];
    const path = isJsonObject(cli) ? cli.path : undefined;
    if (typeof path !== 'string') continue;
    try {
      return realpathSync(path);
    } catch {
      return null;
    }
  }
  return ran.status === 0 ? null : undefined;
}

function thisInstall(self: string): Install {
  const pnpm = globalCli('pnpm');
  const home = pnpm === undefined && process.env.PNPM_HOME ? process.env.PNPM_HOME : null;
  const realOr = (path: string) => { try { return realpathSync(path); } catch { return path; } };
  return installOf(self, { npm: globalCli('npm') ?? null, pnpm: pnpm ?? null, pnpmHome: home === null ? null : realOr(home) });
}

async function command(name: string, args: string[], cwd: string, plan?: { env: NodeJS.ProcessEnv }): Promise<string> {
  const env = { ...(plan?.env ?? process.env), COREPACK_ENABLE_DOWNLOAD_PROMPT: '0' };
  const { code, stderr, output } = await capture(cwd, name, args, env, plan ? 'separate' : 'merged').catch(() => { throw new Error(`${name} is not installed`); });
  if (code === 0) return output;
  if (plan !== undefined) throw new Error(stderr.trim().split('\n').at(-1) || `${name} exited with ${code}`);
  if (/minimumReleaseAge|minimum-release-age/i.test(output)) {
    throw new Error(`${name} holds back releases newer than its minimumReleaseAge, and this one is new: wait, or allow @coffre/* (minimumReleaseAgeExclude), as a deployment coffre init writes does`);
  }
  throw new Error(`${name} ${args.join(' ')} failed: ${output.trim().split('\n').slice(-3).join(' ')}`);
}

export function parsePlan(said: unknown, dir: string): Plan {
  const isObj = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);
  const nullable = (value: unknown): value is string | null => value === null || typeof value === 'string';
  if (!isObj(said)) throw new Error('not a plan');
  const { pages, start, packageManager } = said;
  if (packageManager !== null && !(typeof packageManager === 'string' && PNPM.test(packageManager))) throw new Error(`packageManager ${JSON.stringify(packageManager)} is not an exact pnpm`);
  if (!Array.isArray(start)) throw new Error('start is not a list');
  const pins = start.map((pin): PinMove => {
    if (!isObj(pin) || typeof pin.name !== 'string' || typeof pin.from !== 'string' || typeof pin.to !== 'string') throw new Error('a start pin is not a name, from and to');
    if (!START_PACKAGES.includes(pin.name)) throw new Error(`${pin.name} is not one of the Start app's packages`);
    if (!EXACT.test(pin.to)) throw new Error(`${pin.name} ${JSON.stringify(pin.to)} is not an exact version`);
    return { name: pin.name, from: pin.from, to: pin.to };
  });
  if (!isObj(pages)) throw new Error('pages is not a move');
  let move: Move;
  if (Array.isArray(pages.problems)) {
    if (!pages.problems.every((problem) => typeof problem === 'string')) throw new Error('a page problem is not a line');
    move = { problems: pages.problems };
  } else if (Array.isArray(pages.changes)) {
    move = {
      changes: pages.changes.map((change) => {
        if (!isObj(change) || typeof change.path !== 'string' || !nullable(change.was) || !nullable(change.becomes)) throw new Error('a page change is not a path, was and becomes');
        const { path } = change;
        if (!path.startsWith(ROUTES) || path.includes('\\') || path.slice(ROUTES.length).split('/').some((part) => part === '' || part === '.' || part === '..')) throw new Error(`${JSON.stringify(path)} is not a file in ${ROUTES}`);
        const now = existsSync(join(dir, path)) ? readFileSync(join(dir, path), 'utf8') : null;
        if (now !== change.was) throw new Error(`${path} is not as it says it was`);
        return { path, was: change.was, becomes: change.becomes };
      }),
    };
  } else throw new Error('pages has neither changes nor problems');
  return { pages: move, start: pins, packageManager: packageManager };
}

export function planHere(dir: string, kind: Kind): Plan {
  const template = templateDir(kind);
  const pinned = [...new Set(Object.values(coffrePins(dir)))];
  let packageManager: string | null = null;
  try {
    const manager = manifestAt(template).packageManager;
    packageManager = typeof manager === 'string' ? manager : null;
  } catch {
    packageManager = null;
  }
  return { pages: pinned.length === 1 && pinned[0] !== undefined ? pageMove(dir, template, pinned[0]) : { changes: [] }, start: startPinMoves(dir, template), packageManager };
}

export async function planOf(version: string, dir: string, env: NodeJS.ProcessEnv = process.env): Promise<Plan> {
  const scratch = mkdtempSync(join(tmpdir(), 'coffre-plan-'));
  try {
    writeFileSync(join(scratch, 'package.json'), '{ "private": true }\n');
    if (existsSync(join(dir, '.npmrc'))) copyFileSync(join(dir, '.npmrc'), join(scratch, '.npmrc'));
    await command('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', `${PACKAGE}@${version}`], scratch, { env });
    const root = join(scratch, 'node_modules', PACKAGE);
    const manifest = manifestAt(root);
    if (manifest.version !== version) throw new Error(`npm installed ${typeof manifest.version === 'object' ? JSON.stringify(manifest.version) : String(manifest.version)}`);
    if (!isJsonObject(manifest.bin) || typeof manifest.bin.coffre !== 'string') throw new Error('it has no coffre command');
    const said = (await command(process.execPath, [join(root, manifest.bin.coffre), 'update', '--plan', dir], scratch, { env })).trim().split('\n').at(-1) ?? '';
    return parsePlan(parseJson(said), dir);
  } catch (error) {
    throw new Error(`coffre ${version}'s own CLI could not say what it changes (${error instanceof Error ? error.message : String(error)})`);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

export async function update(args: string[]): Promise<void> {
  let yes: boolean;
  let planArg: string | undefined;
  try {
    ({ yes, plan: planArg } = parseArgs({ args, options: { yes: { type: 'boolean', default: false }, plan: { type: 'string' } }, strict: true }).values);
  } catch {
    process.stderr.write('usage: coffre update [--yes]\n');
    process.exit(2);
  }
  if (planArg !== undefined) {
    const kind = deploymentKind(planArg);
    if (kind !== 'workers' && kind !== 'node') {
      process.stderr.write(`${planArg} holds no deployment coffre init wrote\n`);
      process.exit(1);
    }
    return void process.stdout.write(`${JSON.stringify(planHere(planArg, kind))}\n`);
  }
  const terminal = openTerminal();
  const out = terminal?.out ?? process.stderr;
  const s = style(out);
  const keys = () => terminal?.keys ?? null;
  const ask = async (question: string, step: { ask(question: string): Promise<boolean> }) => {
    if (yes) return true;
    if (keys() === null) throw new Error('Not a terminal, so nothing to confirm on: pass --yes to update without asking.');
    return step.ask(question);
  };

  const current = cliVersion();
  const how = thisInstall(realpathSync(fileURLToPath(import.meta.url)));
  const dir = process.cwd();
  const kind = deploymentKind(dir);
  const deployment = kind === 'workers' || kind === 'node' ? dir : null;
  const pinned = [...new Set(Object.values(deployment === null ? {} : coffrePins(deployment)))];
  if (s.ansi) out.write(`\n  ${s.bold('coffre update')}  ${s.dim(`this CLI${deployment === null ? '' : ', and this deployment'}`)}\n\n`);
  let before: readonly string[] = (deployment === null ? null : deploymentMigrations(deployment)) ?? KNOWN_MIGRATIONS;
  const from = deployment !== null && pinned.length === 1 ? pinned[0] ?? current : current;
  let after: readonly string[] | null = null;
  let latest = current;
  try {
    await runSteps(out, keys, (error) => (error instanceof Error ? error.message : String(error)),
      ["Look up coffre's latest release", async () => {
        latest = await latestVersion();
        return `coffre ${latest} is the latest release${current === latest ? '' : `; this CLI is ${current}`}`;
      }],
      ['Update this CLI', async (step) => {
        if (current === latest) return `This CLI is up to date, at ${current}`;
        if (how.kind !== 'npm' && how.kind !== 'pnpm') return notUpdated(how, latest, deployment);
        const run = updateCommand(how, latest);
        if (!(await ask(`Update this CLI from ${current} to ${latest}, with ${run[0]} ${run[1].join(' ')}?`, step))) return { text: `This CLI stays at ${current}`, details: [] };
        step.note(`Updating this CLI, with ${run[0]}`);
        await command(run[0], [...run[1]], homedir());
        const updated = how.kind === 'npm' && how.dir !== undefined ? how.dir : globalCli(how.kind);
        try {
          if (updated) after ??= journalTags(join(updated, 'dist', 'migrations', 'postgres'));
        } catch {
          after = null;
        }
        return `Updated this CLI from ${current} to ${latest}, with ${run[0]}`;
      }],
      deployment !== null && ["Update this deployment's coffre packages", async (step) => {
        const was = pinned.length === 1 ? from : listed(pinned, 'and');
        if (pinned.some((version) => later(CLEAN_BREAK, version))) {
          after = null;
          return {
            text: `This deployment stays as it is, at ${was}: coffre ${CLEAN_BREAK} was a clean break, and moves no deployment from before it. Nothing was changed`,
            details: [`Deploy coffre ${latest} afresh, with coffre init (docs/deploy.md, "From a release before ${CLEAN_BREAK}")`],
          };
        }
        const atLatest = pinned.length === 1 && pinned[0] === latest;
        const agreed = current !== latest;
        let plan: Plan;
        if (!agreed && (kind === 'node' || kind === 'workers')) plan = planHere(deployment, kind);
        else {
          const question = atLatest
            ? `Bring this deployment's pages and pins to coffre ${latest}'s, as its own CLI says, and install it?`
            : `Move this deployment from ${was} to ${latest}, with the pages and pins its own CLI says, and install it?`;
          step.under([`To say what changes, coffre ${latest}'s own CLI runs, fetched with npm; then that changes, unasked`]);
          const accepted = await ask(question, step);
          step.under([]);
          if (!accepted) return { text: `This deployment stays as it is, at ${was}`, details: [] };
          step.note(`Asking coffre ${latest}'s own CLI what it changes`);
          try {
            plan = await planOf(latest, deployment);
          } catch (error) {
            throw new Error(`${error instanceof Error ? error.message : String(error)}. Nothing was changed: run coffre ${latest}'s own, npx ${PACKAGE}@${latest} update`);
          }
        }
        const details: string[] = [];
        const cleared = removeCleared(deployment, new Date());
        if (cleared.length > 0) details.push(`No longer excluded from minimumReleaseAge, now old enough: ${listed(cleared, 'and')}`);
        const pnpm = plan.packageManager;
        const currentPm = manifestAt(deployment).packageManager;
        const repin = pnpm !== null && currentPm !== pnpm;
        if ('problems' in plan.pages) {
          return { text: `This deployment stays as it is, at ${was}: coffre ${latest}'s pages are not all where this one's are. Nothing was changed`, details: [...details, ...plan.pages.problems] };
        }
        const move = plan.pages.changes;
        const shared = plan.start;
        if (atLatest && !repin && move.length === 0 && shared.length === 0) return { text: `This deployment's coffre packages are at ${latest} already`, details };
        if (!agreed) {
          const on = pnpm?.replace('@', ' ');
          const question = atLatest
            ? move.length > 0 ? "Change coffre's page files, as above, and install it?" : repin ? `Pin this deployment to ${on}, as coffre installs with, and install it?` : `Move its Start app's packages to the versions coffre ${latest} is built with, and install it?`
            : `Move this deployment from ${was} to ${latest}${move.length > 0 ? ", with coffre's pages as above," : ''}${repin ? ` on ${on},` : ''} and install it?`;
          step.under([...move.flatMap((change) => shownChange(change)), ...(move.length > 0 ? [`~ ${ROUTE_TREE}, regenerated`] : []), ...shared.map(({ name, from: f, to }) => `~ ${name} ${f} → ${to}`)]);
          const accepted = await ask(question, step);
          step.under([]);
          if (!accepted) return { text: `This deployment stays as it is, at ${was}`, details };
        }
        const names = [...new Set(['package.json', 'pnpm-workspace.yaml', 'pnpm-lock.yaml', ...move.map(({ path }) => path), ...(move.length > 0 ? [ROUTE_TREE] : [])])];
        const saved = snapshotFiles(deployment, names);
        const kept = `${listed(names, 'and')} are as they were`;
        const decide = async (error: HeldBack): Promise<{ until: Date | null; lines: string[] }> => {
          const age = minimumReleaseAge(deployment);
          const clears = error.held.map(({ spec, publishedAt }) => ({ spec, clears: new Date(publishedAt.getTime() + age * 60_000) })).sort((x, y) => x.clears.getTime() - y.clears.getTime());
          const last = clears.at(-1)?.clears;
          if (!last) throw error;
          const lines = clears.map(({ spec, clears: at }) => `${spec}, old enough from ${when(at)}`);
          const d = age / (24 * 60);
          const heading = `pnpm holds back ${clears.length === 1 ? '1 package' : `${clears.length} packages`} younger than this deployment's minimumReleaseAge, ${Number.isInteger(d) ? `${d} day${d === 1 ? '' : 's'}` : `${age} minutes`}, and no older version fits`;
          if (yes || keys() === null) throw new HeldBack(error.held, `${heading}: ${lines.join('; ')}. Run coffre update after ${when(last)}, or on a terminal to let them through until then`);
          step.under(lines);
          const choice = await step.choose(heading, [
            `Wait: stay at ${was}, and run coffre update again after ${when(last)}`,
            `Proceed: let ${clears.length === 1 ? 'it' : 'these'} through until each is old enough, named in pnpm-workspace.yaml`,
          ]);
          step.under([]);
          if (choice === 0) {
            saved.restore();
            return { until: last, lines: [...lines, `${kept}. Run coffre update again after ${when(last)}`] };
          }
          excludeUntil(deployment, clears, `for coffre ${latest}`);
          return { until: null, lines: ['Let through until each is old enough, named in pnpm-workspace.yaml:', ...clears.map(({ spec, clears: at }) => `  ${spec}, until ${when(at)}`), `The first coffre update after ${when(last)} removes them`] };
        };
        try {
          if (existsSync(join(deployment, 'pnpm-lock.yaml')) && !installed(deployment)) {
            step.note('Installing its packages as they are, to know its migrations');
            await installAsLocked(deployment);
            details.push('Installed its packages as they were, as pnpm-lock.yaml says, to know its migrations');
          }
          before = deploymentMigrations(deployment) ?? before;
          if (move.length > 0) {
            applyChanges(deployment, move);
            details.push(`Changed coffre's page files: ${listed(move.map(({ path }) => path), 'and')}`);
          }
          if (shared.length > 0) {
            movePins(deployment, shared);
            details.push(`Moved its Start app's ${listed(shared.map(({ name, to }) => `${name} to ${to}`), 'and')}, as coffre's pages are built with`);
          }
          bumpPins(deployment, latest);
          if (repin && pnpm !== null) {
            const replaced = pinPackageManager(deployment, pnpm);
            details.push(`Pinned ${pnpm}${replaced ? `, not ${replaced}` : ''}: every install, here and in CI, holds minimumReleaseAge alike`);
          }
          step.note(`Installing coffre ${latest}'s packages, with pnpm`);
          try {
            await install(deployment, { purge: true });
          } catch (error) {
            if (!(error instanceof HeldBack)) throw error;
            step.note('Resolving again, for versions old enough');
            try {
              const moved = await resolveAgain(deployment);
              details.push(`Resolved again, for versions old enough, as ${error.held.map(({ spec }) => spec).join(', ')} held back:`, ...movedLines(moved, error.held));
            } catch (again) {
              if (!(again instanceof HeldBack)) throw again;
              const decided = await decide(again);
              if (decided.until !== null) return { text: `This deployment stays at ${was}, until ${when(decided.until)}`, details: decided.lines };
              step.note(`Installing coffre ${latest}'s packages, with pnpm`);
              details.push(...decided.lines, ...movedLines(await resolveAgain(deployment), again.held));
            }
          }
        } catch (error) {
          saved.restore();
          if (error instanceof Cancelled) throw error;
          throw new Error(`${error instanceof Error ? error.message : String(error)}. ${kept}${error instanceof HeldBack ? '' : '; node_modules may be incomplete, which pnpm install puts right'}`);
        }
        after = deploymentMigrations(deployment) ?? after;
        if (move.length > 0) {
          step.note('Regenerating its route tree');
          try {
            if (await generateRouteTree(deployment)) details.push(`Regenerated ${ROUTE_TREE}, as the build writes it, for those page files`);
          } catch (error) {
            details.push(`Could not regenerate ${ROUTE_TREE} (${error instanceof Error ? error.message : String(error)}): the next build writes it`);
          }
        }
        return { text: atLatest ? `Pinned ${pnpm}, and installed it` : `Moved this deployment from ${was} to ${latest}, and installed it`, details };
      }],
    );
  } catch (error) {
    const finish = (message: string, code: number): never => {
      if (message !== '') out.write(`${message}\n`);
      process.exit(code);
    };
    if (error instanceof Cancelled) finish(`${s.red('✗')} cancelled; nothing after the last step done was changed`, 130);
    if (error instanceof StepFailed) finish('', 1);
    finish(`${s.red('✗')} ${error instanceof Error ? error.message : String(error)}`, 1);
  } finally {
    if (terminal !== null) release(terminal.keys);
  }
  out.write('\n');
  if (after !== null) {
    out.write(`  ${migrationsAdded(from, latest, before, after)}\n`);
    if (deployment !== null) {
      const deploy = kind === 'node' ? 'Restart the server to deploy it.' : existsSync(join(deployment, WORKFLOW)) ? `Commit and push to main to deploy it, with ${WORKFLOW}.` : 'Deploy it with `pnpm run deploy`.';
      out.write(`  ${s.dim(deploy)}\n`);
    }
    out.write('\n');
  }
}

export function movedLines(moved: Moved[], held: Held[]): string[] {
  const named = new Set(held.map(({ spec }) => spec.slice(0, spec.lastIndexOf('@'))));
  const ordered = [...moved.filter(({ name }) => named.has(name)), ...moved.filter(({ name }) => !named.has(name))];
  const shown = ordered.slice(0, 8).map(({ name, from, to }) => `  ${name} ${from.join(', ') || 'none'} → ${to.join(', ') || 'none'}`);
  return ordered.length > shown.length ? [...shown, `  and ${ordered.length - shown.length} more, in pnpm-lock.yaml`] : shown;
}

export const when = (date: Date): string => `${date.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
