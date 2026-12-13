import type { RouteKey } from '@coffre/client';
import type { SessionName } from './flags.ts';

export type SessionRule = {
  readonly session?: readonly SessionName[];
  readonly own?: readonly string[];
  readonly self?: true;
};

export type Entry = {
  readonly command: string;
  readonly usage: readonly string[];
  readonly about?: readonly string[];
  readonly rule?: SessionRule;
};

export type Section = { readonly title: string; readonly entries: readonly Entry[] };

const P = '<project>/<environment>';

function entry<C extends string>(command: C, args: string | [string, ...string[]], ...rest: (string | SessionRule)[]) {
  const [first, ...more] = typeof args === 'string' ? [args] : args;
  const last = rest.at(-1);
  const rule = typeof last === 'object' ? last : undefined;
  const about = (rule === undefined ? rest : rest.slice(0, -1)) as string[];
  return { command, usage: [command + first, ...more], about, ...(rule === undefined ? {} : { rule }) };
}

export const SECTIONS = [
  { title: 'New deployment', entries: [
    entry('init', ' --workers [<dir>]', 'two Cloudflare Workers: the app and its vault', { session: [] }),
    entry('init', ' --node [<dir>]', 'a Node server, and its vault beside it: back in a later release, 0.16.0 is Workers only'),
    entry('setup', ' [--reset-passwords] [--rotate-deploy-token] [--json]',
      'its database logins, migrations and keys in one go,',
      'shown once on a screen of their own; on Workers,',
      'Cloudflare too, and deploys on every push to GitHub;',
      'in an empty directory, the deployment first',
      { session: [], self: true },
    ),
    entry('keys', ' [--json]', 'the app key, vault key and vault ID alone, shown the same way', { session: [] }),
  ] },
  { title: 'Upgrade', entries: [
    entry('update', ' [--yes]', 'this CLI, and in a deployment, its coffre packages', { session: [] }),
    entry('migrate', ' [--yes] [--backup-login <role>]',
      "in a deployment's folder, its database to the schema of",
      "the version it pins; asks for the owner's connection",
      'string (piped in, and --yes, without a terminal, to apply);',
      '--backup-login grants that existing role coffre_backup,',
      'which reads every row for pg_dump, on every run; coffre',
      'never makes the role, nor revokes it when the flag is left off',
      { session: [], self: true },
    ),
  ] },
  { title: 'Backup', entries: [
    entry('backup', ' [<file>]', 'the database, with pg_dump, as the backup login, and a', 'manifest of what it holds beside it'),
    entry('restore', ' <dump> [--keys] [--no-manifest]', 'into an empty database, then checked against its', 'manifest and its log; with --keys, as the vault would'),
  ] },
  { title: 'Session', entries: [
    entry('login', ' [<url>] [--no-browser]', 'sign in; use <url> in this directory and below,', 'and by default', { session: ['url', 'auth-mode', 'verbose'], own: ['service'] }),
    entry('login', ' <url> --token', "a CI run's or a script's sign-in: a bearer or personal", 'token, asked for or piped in'),
    entry('login', ' <url> --service <name> [--id-token]',
      "the same, as a service account, by OIDC, the run's ID token:",
      "GitHub's runner gives it; elsewhere, --id-token asks for it",
    ),
    entry('logout', ' [<url>]', { session: ['url', 'verbose'] }),
    entry('whoami', ' [--json]'),
    entry('use', ' [<url>]', 'list instances, or switch the default one', { session: [] }),
    entry('sessions', ' [--json]', "where you are signed in, this CLI's session among them"),
    entry('sessions revoke', ' <id> [--apply]', 'signs that session out'),
    entry('apps', ' [--json]', 'the MCP clients you connected, such as Claude'),
    entry('apps revoke', ' <id> [--apply]', 'disconnects that app'),
    entry('tokens', ' [--json]', 'your personal tokens, which act as you'),
    entry('tokens issue', [' --label <label> --scope <path>=<role>,…', '             [--expires-in <30m|4h|2d>] [--output-file <path>]'],
      'a personal token, for a script or an agent: it acts as you',
      'on what --scope says, at most what you hold now and less',
      'whenever you hold less; never on access or sign-in. An hour',
      'unless told, a week at most; every entry it makes names it',
    ),
    entry('tokens revoke', ' <id> [--apply]', 'ends that personal token (`coffre logout` with it, too), or', "a run's or export's handle"),
    entry('identities', ' [--json]', 'the accounts you sign in with'),
    entry('identities unlink', ' <id> [--apply]', 'stops that account signing you in'),
  ] },
  { title: 'Secrets', entries: [
    entry('list', `      ${P} [--older-than <days>d | --stale] [--json]`,
      'keys, versions, who changed them and when; no secret value,',
      'a plain one as it is',
      "--stale: those unchanged past the instance's rotateAfterDays",
    ),
    entry('get', `       ${P}/<KEY>`),
    entry('set', `       ${P}/<KEY>`, 'the value asked for, or piped in'),
    entry('set', `       ${P}/<KEY> [value] --plain`,
      'a value that is no secret, an account id: shown to whoever lists',
      'the environment, and given to its apps as it is; written again',
      'without --plain, it is a secret again. In <env>@me, shown to you',
      'alone, and a value written saying nothing takes the level of the',
      'key it overrides, then of your own',
    ),
    entry('set', `       ${P}/<KEY> --sensitive`,
      "a value shown to nobody, Owners included: people's apps use it",
      'through the credential proxy, and service accounts read it;',
      'written again, it stays sensitive unless --secret says otherwise',
    ),
    entry('mark', `      ${P}[/<KEY>] <plain|secret|sensitive>`,
      "a key, or every value of the environment's own, made stricter, its",
      'value kept: plain to secret, secret to sensitive; looser takes the',
      'value written again, coffre set … --secret, but an Owner of the',
      'project makes a sensitive value secret in place, never shown to',
      'them by it. A reference or an inherited key at another level is',
      'left, and named, to mark where it is held',
    ),
    entry('set', `       ${P}/<KEY> --ref ${P}/<KEY>`,
      'a reference: whoever reads its environment reads that',
      "secret's current value through it; you need read on it",
    ),
    entry('set', `       ${P}/<KEY> --generate <recipe> [--public-key <KEY>]`,
      'a value made here and never shown, by a recipe: bytes:32,',
      'bytes:32:hex (or base64, base64url), aes:256, or a key pair,',
      'ed25519, ecdsa:p-256 or ecdh:p-384, its public key in',
      'JWT_PUBLIC_KEY beside JWT_PRIVATE_KEY, or --public-key;',
      'kept, for regenerate',
    ),
    entry('regenerate', ` ${P}/<KEY> [--recipe <recipe>]`,
      'a new value by its recipe, or --recipe to rotate onto a new one,',
      'never shown; a key pair, both its keys at once',
    ),
    entry('references', ' <project>[/<environment>[/<KEY>]] [--json]', 'the references into and out of it, and who reads through them'),
    entry('references break', ` ${P}/<KEY> [--apply]`, 'who would stop reading through it; --apply breaks it'),
    entry('run', `       [--keep-existing] [--proof <proof>] ${P}... -- <command>`,
      'several environments: their keys together, and a key in two',
      'of them stops it before anything is read; --keep-existing lets',
      'a variable already set in your shell, empty ones too, win',
      "over coffre's value for it; <environment>@me reads your",
      'personal config of it, or it while you have none; where the',
      'deployment generates, your own value of each key a recipe made,',
      'made once, in your personal config; as a --service, key-bound',
      'where the instance has it: --proof says how it proves itself (none:',
      "a GitHub Actions job's ID token), the environments are the session's",
      'unless named, and credentials go through a local listener',
    ),
    entry('export', [`    ${P}... [--keys <KEY | PREFIX_*>...] [--format dotenv|json|shell|github]`, '          [--output-file <file> [--watch [--interval 60s] [--on-change <command>]]]'],
      'several, as run takes them; --keys reads only the keys it',
      'names, each one some environment must hold, and github',
      'needs it; --output-file writes them to a file only you can',
      'read, which --watch keeps current: it asks their version',
      'each interval, reads only once it changed, and runs',
      '--on-change after each new file',
    ),
    entry('version', `   ${P} [--json]`, 'what reading it would open, as a version that changes', 'whenever a read would; it reads no value, and is not logged'),
    entry('history', `   ${P}/<KEY> [--json]`),
    entry('rollback', `  ${P}/<KEY> <version>`),
    entry('prune', `     ${P}/<KEY> --before <version>`, 'retire versions below <version> from use and rollback'),
    entry('import', `    ${P} [--file .env] [--apply]`),
    entry('rename', `    ${P}/<KEY> <NEW_KEY>`, 'the key, with its versions; onto a reference to it, in its place'),
    entry('archive', `   ${P}/<KEY>`, 'out of reads, runs and exports; its versions kept'),
    entry('unarchive', ` ${P}/<KEY>`),
    entry('reset', `     ${P}/<KEY> [--undo]`, "in a fork, back to its parent's value; its own is kept,", 'and --undo serves it again'),
    entry('remove', `    ${P}/<KEY> [--undo]`, "in a fork, does without its parent's key; --undo inherits it", 'again'),
    entry('move', `      ${P}/<KEY> (<folder> | --none)`, 'into a folder, to arrange the list; nothing else changes'),
    entry('folders', `   ${P} [--json]`, 'its key folders, and the keys in each; move makes them'),
    entry('folders rename', ` ${P} <folder> <new-folder>`, 'every key in it moves; onto an existing folder, the two merge'),
    entry('folders remove', ` ${P} <folder> [--apply]`, 'every key out of it, into no folder; more than one is', 'shown first'),
    entry('missing', `   ${P} [--dismissed | --check] [--json]`,
      'keys its sibling environments have and it lacks, by name, read',
      'or not; --dismissed, those its team decided it does not need;',
      '--check exits 1 when one is missing, for CI',
    ),
    entry('missing dismiss', [` ${P}/<KEY>`, `missing dismiss ${P} --all`], 'for the whole team, logged; restore brings it back'),
    entry('missing restore', ` ${P}/<KEY>`),
  ] },
  { title: 'Projects', entries: [
    entry('projects', ' [--json]', 'with their environments'),
    entry('projects create', ' <project>'),
    entry('projects rename', ' <project> --slug <new-project>'),
    entry('projects archive', ' <project>', 'out of reach, and back with unarchive'),
    entry('projects unarchive', ' <project>'),
    entry('projects delete', ' <project> [--apply]', 'an archived one, for good: what it erases and revokes;', '--apply deletes it, and frees its name'),
    entry('move', ' <project> (<folder> | --none)', 'into a folder of projects'),
    entry('folders', ' [--json]', 'the folders of projects, and the projects in each'),
    entry('folders rename', ' <folder> <new-folder>', 'every project in it moves; you must manage each of them'),
    entry('folders remove', ' <folder> [--apply]', 'every project out of it, each staying where it is'),
    entry('environments create', ` ${P}`),
    entry('fork', ` ${P} <new-environment> [--reference | --inherit]`,
      'a new environment beside it, each key a copy of its value,',
      'without history; --reference makes each key a reference',
      'to its parent instead; --inherit copies nothing: it reads',
      "its parent's keys live, but for those it sets or removes",
    ),
    entry('personal', '  <project> [--json]',
      "its members' personal configs, <environment>@me: whose, of",
      'what, and their key names, never values; `environments delete',
      '<project>/<slug>` deletes one, as its owner deletes <env>@me',
    ),
    entry('environments rename', ` ${P} --slug <new-environment>`),
    entry('environments archive', ` ${P}`),
    entry('environments unarchive', ` ${P}`),
    entry('environments delete', ` ${P} [--apply]`, 'an archived one, for good, as a project'),
    entry('environments protect', ` ${P}`, 'each role holds its protected column there, for people:', "managing the project's environments does it"),
    entry('environments unprotect', ` ${P}`, 'an Owner of the project, or of the whole instance, only'),
  ] },
  { title: 'Access', entries: [
    entry('roles', ' [<role>] [--instance] [--json]', 'every role, in two columns: anywhere, and in a protected', 'environment, where a person holds the second', { session: [] }),
    entry('roles set', [' <role> [--name <name>] [--description <text>]', '          [--permissions <a,b>] [--protected <a,b>] [--instance] [--apply]'],
      'a role edited, or one made, by an Owner of the whole instance:',
      'what it would change for whom, and --apply saves it',
    ),
    entry('roles reset', ' <role> [--instance] [--apply]', 'a built-in role back as it ships, shown first'),
    entry('roles remove', ' <role>', 'a role an Owner made, once no grant names it'),
    entry('access', ' [<project>[/<environment>] | <member> [--service]] [--json]',
      'the members, their instance roles and grants; who reaches',
      'a place; or what one member holds',
      { own: ['service'] },
    ),
    entry('admit', [' <principal> [--service] [--role <role>]', '      [--projects <a,b> | --except-projects <a,b>]', '      [--environments <a,b> | --except-environments <a,b>]', '      [--grant <project>[/<env>]=<role>,…]'],
      'a member: a person by their email, or a service account,',
      "service:<name> or --service. --role sets a person's",
      'instance role, member, auditor, developer, admin or owner,',
      'in every project and environment unless a scope flag',
      'narrows it; never your own. --grant gives a service',
      'account its first grants with it: refused, it is not added',
      { own: ['service'] },
    ),
    entry('grant', [' <project> <principal> --role <role> [--env <env>] [--service]', '      [--expires YYYY-MM-DD]'],
      'a member, admitted first: on a project, or one of its',
      'environments with --env',
      { own: ['service'] },
    ),
    entry('revoke', ' <project> <principal> [--env <env>] [--service]', 'their grant there', { own: ['service'] }),
    entry('offboard', ' <principal> [--service] [--apply]', 'what removing them revokes, and what to rotate', { own: ['service'] }),
    entry('settings', [' [service-accounts [--projects <a,b> | --except-projects <a,b>]', '         [--environments <a,b> | --except-environments <a,b>]] [--json]'],
      "the instance's settings; with service-accounts, where anyone",
      'who holds access sets one up, giving it at most what they',
      'hold: no flag is everywhere',
    ),
  ] },
  { title: 'Service accounts, for CI and other machines: admit, grant, then OIDC or a bearer token; anyone with access sets one up where `coffre settings` lets them', entries: [
    entry('trust', ' <service> [--github … | --gitlab … | --issuer …] [--apply]',
      'OIDC, no stored secret: the CI runs that may sign in as',
      "it, by their platform's ID token; `coffre trust` alone says how",
    ),
    entry('untrust', ' <service> <binding-id> [--apply]', 'the CI runs it would cut off; --apply removes it'),
    entry('tokens', ' <service> [--json]', 'its bearer tokens, for CI without OIDC'),
    entry('tokens issue', [' <service> [--expires-in <days>] [--label <label>]', '             [--scope <path>=<role>,…] [--output-file <path>]'],
      'a bearer token, on stdout or in a new 0600 file, shown once',
      'and kept nowhere; 90 days unless told. It reaches what --scope',
      'says, at most what the account holds, all of it unless told,',
      'and nothing the account is given later',
    ),
    entry('tokens revoke', ' <service> <id> [--apply]'),
  ] },
  { title: 'Workloads: apps that use secrets through coffre, with a session bound to a key they never export', entries: [
    entry('enroll', ' <service> [--binding <id>] [--expires <duration> | --promote <code-id> | --list] [--json]',
      'mint a workload enrollment code, list codes or promote one for the next deploy',
    ),
    entry('freeze', ' [<target> --reason <text>]',
      'every use under the target refused from its next request,',
      'its sessions and codes kept: instance, service:<name>,',
      'binding:<id> or session:<id>;',
      'alone, what is frozen',
    ),
    entry('unfreeze', ' <target>', 'lifts it'),
    entry('serve', [' --url <url> --service <name> --proof <proof> [--place <project>/<env>]', '      [--listen <address>] [--tunnel <name>=<address>]...'],
      "a workload's sidecar: it holds the session and its key,",
      'and forwards what the app sends it, signed; --listen, 127.0.0.1:7300',
      'unless given, or unix:<path>; each --tunnel a Postgres listener;',
      '--proof kubernetes[:<file>], aws, gcp, azure:<audience>, fly,',
      'vercel, github, enrollment, oidc (those two read stdin) or',
      'oidc:<file>, read before each sign-in; --place which of the',
      "session's environments its tunnels are in",
      { own: ['service', 'url'] },
    ),
  ] },
  { title: 'Audit', entries: [
    entry('audit', ' [<path>] [--limit N] [--actor <id>] [--denied] [--detail] [--json]',
      'a project, environment or KEY: market/prod/DATABASE_URL lists',
      'who read or changed it, reads of several that listed it included',
    ),
  ] },
  { title: 'Verify', entries: [
    entry('verify', '', 'asks which of these, on a terminal', { session: ['url', 'service', 'auth-mode'] }),
    entry('verify instance', ' [<url>]', 'the instance from outside: as no one, then as you, an', 'admin or owner'),
    entry('verify keys', ' [--vault-id <id>]', 'the vault key or signing key you keep, checked on this machine'),
    entry('verify log', '', 'not in 0.16.0: the vault checks the audit log itself, and the', 'audit page proves each entry it shows'),
    entry('verify backup', ' <dump> [--keys] [--no-manifest]',
      'a backup, restored into an empty scratch database and',
      'checked as restore does; needs no coffre role',
    ),
  ] },
] as const satisfies readonly Section[];

export type Command = (typeof SECTIONS)[number]['entries'][number]['command'];

export const ENTRIES: readonly Entry[] = SECTIONS.flatMap(({ entries }): readonly Entry[] => entries);

export const SESSION_RULES: Readonly<Record<string, SessionRule>> = {
  help: { session: [] },
  ...Object.fromEntries(ENTRIES.filter((item): item is Entry & { rule: SessionRule } => item.rule !== undefined).map(({ command, rule }) => [command, rule])),
};

const SESSION_FLAGS = `  Session flags, before the command: coffre [flags] <command>, for that command alone
    --url <url>                     which instance to talk to; else the one this directory is pinned
                                    to, by a login in it or above it, or its repository's coffre.json
                                    names, { "url": "https://…" }, whichever is nearer; else the default
    --service <name>                the service account a CI run signs in as, by OIDC: its ID token,
                                    which a trust binding accepts (coffre trust); on GitHub Actions, with
                                    \`permissions: id-token: write\`, nothing else
    --auth-mode signin|cloudflare   normally detected at login
    Without them, the session \`coffre login\` saved.
    --verbose                       each request on stderr: its method, path, status and time, and
                                    each time the CLI asks again; never a header, a body or a value

  A secret is asked for, at a hidden prompt, or piped in; never a flag or an argument:
    printf '%s' "$TOKEN" | coffre login https://coffre.example.com --token

  coffre <command> --help says more of each; coffre --version, which version this is.
`;

const COLUMN = 44;

function lines(entry: Entry): string[] {
  const usage = entry.usage.map((line, i) => `    ${i === 0 ? 'coffre ' : '       '}${line}`);
  const about = entry.about ?? [];
  const last = usage.at(-1)!;
  if (about.length > 0 && last.length < COLUMN - 1) {
    return [...usage.slice(0, -1), `${last.padEnd(COLUMN)}${about[0]}`, ...about.slice(1).map((line) => `${' '.repeat(COLUMN)}${line}`)];
  }
  return [...usage, ...about.map((line) => `${' '.repeat(COLUMN)}${line}`)];
}

export function usage(): string {
  const sections = SECTIONS.map(({ title, entries }) => [`  ${title}`, ...entries.flatMap(lines)].join('\n'));
  return `coffre - secrets, with an audit log\n\n${sections.join('\n\n')}\n\n${SESSION_FLAGS}`;
}

export function lookup(argv: readonly string[]): { command: Command; args: string[] } | { group: string } | null {
  for (let count = Math.min(argv.length, 2); count > 0; count--) {
    const words = argv.slice(0, count).join(' ');
    if (ENTRIES.some((entry) => entry.command === words)) return { command: words as Command, args: argv.slice(count) };
  }
  const [first] = argv;
  return first !== undefined && ENTRIES.some((entry) => entry.command.startsWith(`${first} `)) ? { group: first } : null;
}

export function help(command: string): string {
  const entries = ENTRIES.filter((entry) => entry.command === command || entry.command.startsWith(`${command} `));
  return `usage:\n${entries.flatMap(lines).join('\n')}\n`;
}

export type Reach = { commands: readonly Command[] } | { browser: string } | { unbuilt: string };

export const PARITY: { [K in RouteKey]: Reach } = {
  'GET /me': { commands: ['whoami'] },
  'GET /projects': { commands: ['projects'] },
  'PUT /projects/:project': { commands: ['projects create'] },
  'PATCH /projects/:project': { commands: ['projects rename', 'projects archive', 'projects unarchive', 'move'] },
  'DELETE /projects/:project': { commands: ['projects delete'] },
  'PUT /projects/:project/:environment': { commands: ['environments create', 'fork'] },
  'GET /projects/:project/:environment/missing': { commands: ['missing'] },
  'GET /personal/:project': { commands: ['personal'] },
  'GET /projects/:project/:environment/version': { commands: ['version', 'export'] },
  'PATCH /projects/:project/:environment/dismissals': { commands: ['missing dismiss', 'missing restore', 'remove'] },
  'PATCH /projects/:project/:environment': { commands: ['environments rename', 'environments archive', 'environments unarchive', 'environments protect', 'environments unprotect'] },
  'DELETE /projects/:project/:environment': { commands: ['environments delete'] },
  'GET /secrets/:project/:environment': { commands: ['list'] },
  'PATCH /secrets/:project/:environment': { commands: ['set', 'mark', 'regenerate', 'import'] },
  'DELETE /secrets/:project/:environment/:key/reference': { commands: ['references break'] },
  'PATCH /folders/:folder': { commands: ['folders rename'] },
  'DELETE /folders/:folder': { commands: ['folders remove'] },
  'PATCH /folders/:project/:environment/:folder': { commands: ['folders rename'] },
  'DELETE /folders/:project/:environment/:folder': { commands: ['folders remove'] },
  'GET /references': { commands: ['references', 'access'] },
  'PATCH /secrets/:project/:environment/:key': { commands: ['rename', 'archive', 'unarchive', 'move', 'reset'] },
  'GET /secrets/:project/:environment/:key/versions': { commands: ['history'] },
  'POST /secrets/:project/:environment/:key/restore': { commands: ['rollback'] },
  'POST /secrets/:project/:environment/:key/prune': { commands: ['prune'] },
  'POST /reveals': { commands: ['get', 'run', 'export'] },
  'GET /members': { commands: ['access'] },
  'GET /members/:member': { commands: ['offboard'] },
  'GET /members/:member/access': { commands: ['access'] },
  'PUT /members/:member': { commands: ['admit'] },
  'DELETE /members/:member': { commands: ['offboard'] },
  'GET /members/:member/tokens': { commands: ['tokens'] },
  'POST /members/:member/tokens': { commands: ['tokens issue'] },
  'DELETE /members/:member/tokens/:id': { commands: ['tokens revoke'] },
  'POST /handles': { commands: ['run', 'export'] },
  'DELETE /handles/:id': { commands: ['run'] },
  'GET /members/:member/bindings': { commands: ['trust'] },
  'POST /members/:member/bindings': { commands: ['trust'] },
  'POST /members/:member/bindings/keys': { commands: ['trust'] },
  'DELETE /members/:member/bindings/:id': { commands: ['untrust'] },
  'GET /workloads/lookup': { commands: ['trust'] },
  'GET /members/:member/bindings/:id/enrollments': { commands: ['enroll'] },
  'POST /members/:member/bindings/:id/enrollments': { commands: ['enroll'] },
  'POST /members/:member/bindings/:id/enrollments/:enrollment/promote': { commands: ['enroll'] },
  'POST /members/:member/tokens/:id/approve': { unbuilt: "approving a session a binding holds for a person (PR 3): 501 in every release, so no `coffre approve`" },
  'GET /freezes': { commands: ['freeze'] },
  'POST /freezes': { commands: ['freeze'] },
  'DELETE /freezes/:target': { commands: ['unfreeze'] },
  'GET /workloads/repositories': {
    browser: "the pages' repository picker: `coffre trust` names its repository, which `GET /workloads/lookup` resolves through the same GitHub App",
  },
  'PATCH /access/:member': { commands: ['grant', 'revoke'] },
  'GET /roles': { commands: ['roles', 'roles set', 'roles reset', 'roles remove'] },
  'PUT /roles/:role': { commands: ['roles set'] },
  'DELETE /roles/:role': { commands: ['roles reset', 'roles remove'] },
  'PUT /instance-roles/:role': { commands: ['roles set'] },
  'DELETE /instance-roles/:role': { commands: ['roles reset'] },
  'GET /settings': { commands: ['settings'] },
  'GET /proxy': { browser: 'Instance Owners manage proxy routes in Settings' },
  'PUT /proxy/:name': { browser: 'Instance Owners manage proxy routes in Settings' },
  'DELETE /proxy/:name': { browser: 'Instance Owners manage proxy routes in Settings' },
  'PUT /settings': { commands: ['settings'] },
  'GET /passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'POST /auth/challenge': { browser: 'passkeys are managed on the account and member pages' },
  'POST /auth/confirm': { browser: 'passkeys are managed on the account and member pages' },
  'POST /passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'PATCH /passkeys/:id': { browser: 'passkeys are managed on the account and member pages' },
  'DELETE /passkeys/:id': { browser: 'passkeys are managed on the account and member pages' },
  'DELETE /members/:member/passkeys': { browser: 'passkeys are managed on the account and member pages' },
  'GET /sessions': { commands: ['sessions'] },
  'DELETE /sessions/:id': { commands: ['sessions revoke'] },
  'GET /identities': { commands: ['identities'] },
  'DELETE /identities/:id': { commands: ['identities unlink'] },
  'GET /device-logins/:code': {
    browser: '`coffre login` shows its code, and a browser signed in to coffre approves it: a CLI approving a login would vouch for itself',
  },
  'POST /device-logins/:code': { browser: 'approving `coffre login`, in a browser signed in to coffre, as above' },
  'GET /oauth/authorizations': {
    browser: 'an MCP client opens the consent page in a browser signed in to coffre, which shows what it asks for: a CLI approving an app would vouch for it',
  },
  'POST /oauth/authorizations': { browser: 'approving an MCP client, on that page, as above' },
  'GET /approvals/:id': {
    browser: "an MCP client's change waits for its person on coffre's own page, signed in as them: a terminal deciding it would be the agent's own",
  },
  'POST /approvals/:id': { browser: 'approving or denying that change, on that page, as above' },
  'GET /apps': { commands: ['apps'] },
  'DELETE /apps/:id': { commands: ['apps revoke'] },
  'GET /audit': { commands: ['audit'] },
  'GET /audit/keys': { commands: ['verify keys'] },
};
