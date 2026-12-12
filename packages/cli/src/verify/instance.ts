import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';

import { CoffreError, judgeProofs, shownMember, type CoffreClient, type ProofJudgment } from '@coffre/client';

import { readSecret } from '../secret.ts';
import { browsersOnly, credentialHeaders, instanceOrigin, resolveTarget, SIGN_IN_HINT, signInError, type Local, type SessionFlags, type Store } from '../instance.ts';
import { style, type Output } from '../tty.ts';
import { anonymousChecks } from './anonymous.ts';
import { Checks, client, expect, Failure, stop } from './checks.ts';
import { parseCanary, tokenChecks, type Canary } from './token.ts';

export const PROBE = {
  project: 'conformance',
  environment: 'live',
  service: 'token:conformance-probe',
  key: 'SIGN_IN_CANARY',
} as const;

export const INSTANCE_USAGE = `usage:
  coffre verify instance [<url>]
  coffre verify instance [<url>] --canary <project>/<environment>/<KEY>, signed in with a bearer token

Checks an instance from outside, the current one unless <url> names another:

  as no one        health, headers, every route refusing no one, changes from
                   another site refused, /api/auth, nothing like a value shown
  as an owner      with your \`coffre login\` session, as an owner or a root
                   admin: finds or makes conformance/live and
                   service:conformance-probe, issues it a credential, writes a
                   fresh canary, and runs the token's checks below; then
                   holds the audit log's newest entries to the head the vault
                   signed. The credential is revoked however the run ends,
                   and your session stays signed in
  with a token     signed in with a bearer token, \`coffre login <url> --token\`,
                   as CI is: one that reads the canary's environment and
                   holds auditor on its project. Its value nowhere but its
                   reveal, the reveal audited, nothing else in reach
  --canary         the canary the token reads; its value is asked for, or
                   piped in, so that it stays out of the shell's history

Each run adds a few entries to the instance's audit log, kept as long as
it keeps uses (90 days by default): the canary's read, and the reads it was
refused.
A run as an owner leaves its project, environment and service for the next,
and writes its canary and its grants. Exits 1 when a check fails.`;

type Issued = { member: string; id: string };

export async function verifyInstance(
  args: string[],
  store: Store,
  session: SessionFlags,
  local: Local | null,
  fetching: (instance: string) => typeof fetch,
  out: Output = process.stdout,
): Promise<void> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: { canary: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
  });
  if (values.help) stop(0, INSTANCE_USAGE);
  if (positionals.length > 1) stop(2, INSTANCE_USAGE);
  if (positionals[0] !== undefined && session.url !== undefined) {
    stop(2, 'coffre: name the instance once: coffre verify instance <url>, or coffre --url <url> verify instance');
  }
  if (session.service !== undefined) {
    stop(
      2,
      'coffre: verify instance checks as no one, then with a bearer token `coffre login --token` saved, or as you with the session `coffre login` saved: ' +
        '--service is for other commands',
    );
  }
  const requested = positionals[0] ?? session.url ?? local?.origin ?? store.current;
  if (!requested) stop(1, `coffre: ${signInError('not signed in anywhere yet: run `coffre login <url>` first')}`);
  let origin: string;
  try {
    origin = instanceOrigin(requested);
  } catch (error) {
    stop(2, `coffre: ${error instanceof Error ? error.message : String(error)}`);
  }
  const send = fetching(origin);
  const s = style(out);
  const report = new Checks(out);
  const saved = store.instances[origin];
  if (saved?.mode === 'cloudflare' || session.authMode === 'cloudflare') stop(1, `coffre: ${browsersOnly(origin)}`);
  if (saved?.kind === 'run') {
    stop(2, `coffre: verify instance checks as no one, then with a bearer token, or as you: the session saved for ${origin} is a run's ID token`);
  }

  if (saved?.kind === 'token' && saved.token !== undefined) {
    const token = saved.token;
    if (values.canary === undefined) stop(2, 'coffre: with a token, name its canary: --canary <project>/<environment>/<KEY>');
    if (values.canary.includes('=')) stop(2, "coffre: the canary's value is asked for, never an argument: paste it, or pipe it in");
    let canary: Canary;
    try {
      parseCanary(values.canary, '-');
      canary = parseCanary(values.canary, await readSecret({ label: 'Canary value', hint: `The value of ${values.canary}, which the token reads. Hidden as you type.` }));
    } catch (error) {
      stop(2, `coffre: ${error instanceof Error ? error.message : String(error)}`);
    }
    out.write(`${s.bold(`Checking ${origin}`)}, as no one and with the bearer token \`coffre login --token\` saved\n`);
    out.write(s.dim("  The token's reads add a few entries to the instance's audit log, kept as long as it keeps uses.\n\n"));
    if (await anonymousChecks(report, origin, send)) stop(1, `coffre: ${browsersOnly(origin)}`);
    await tokenChecks(report, origin, { token, canary }, send);
    return finish(out, report);
  }
  if (values.canary !== undefined) {
    stop(2, 'coffre: --canary goes with a bearer token, `coffre login <url> --token`; as an owner, the run writes a canary of its own');
  }

  if (store.instances[origin] === undefined) stop(1, `coffre: ${signInError(`not signed in: run \`coffre login ${origin}\` first`)}`);
  let headers: () => Record<string, string>;
  try {
    const to = resolveTarget({ ...session, url: origin }, store);
    headers = () => credentialHeaders(to.credential);
  } catch (error) {
    stop(1, `coffre: ${error instanceof Error ? error.message : String(error)}`);
  }
  out.write(`${s.bold(`Checking ${origin}`)}, as no one, then as you\n`);
  out.write(
    s.dim(
      `  It keeps ${PROBE.project}/${PROBE.environment} and ${shownMember(PROBE.service)} for the next run, and its reads stay in the audit log as long as it keeps uses.\n\n`,
    ),
  );
  if (await anonymousChecks(report, origin, send)) stop(1, `coffre: ${browsersOnly(origin)}`);
  await ownerChecks(report, origin, headers, send);
  finish(out, report);
}

export async function ownerChecks(report: Checks, origin: string, headers: () => Record<string, string>, send: typeof fetch): Promise<void> {
  const api = client(origin, headers, send);
  const owner = await report.check('owner', {}, () => signedIn(api, origin));
  if (owner === undefined) return;
  const issued: Issued[] = [];
  let ended: Promise<string> | null = null;
  const end = () => (ended ??= cleanUp(api, issued));
  const interrupted = (code: number) => () => void end().finally(() => process.exit(code));
  const onInt = interrupted(130);
  const onTerm = interrupted(143);
  process.once('SIGINT', onInt);
  process.once('SIGTERM', onTerm);
  try {
    const live = await report.check('setup', {}, () => setUp(api, issued));
    await tokenChecks(report, origin, live ?? {}, send);
    await report.check('owner log proofs', {}, () => logProofs(origin, headers, send));
  } finally {
    process.off('SIGINT', onInt);
    process.off('SIGTERM', onTerm);
    await report.check('clean-up', {}, end);
  }
}

async function signedIn(api: CoffreClient, origin: string): Promise<{ detail: string; value: string }> {
  let me;
  try {
    me = await api.me();
  } catch (error) {
    if (error instanceof CoffreError && error.status === 401) {
      throw new Failure(`your session on ${origin} is missing, expired or revoked: run \`coffre login ${origin}\`, then again`, SIGN_IN_HINT);
    }
    throw error;
  }
  const who = me.principal.id;
  if (!me.runsInstance) {
    throw new Failure(`${who} is not an admin or owner of all of ${origin}: nothing was made. Sign in as one, or with a bearer token, \`coffre login ${origin} --token\`, and name its --canary`);
  }
  return { detail: `${who}, ${/^[aeiou]/.test(me.instanceRole) ? 'an' : 'a'} ${me.instanceRole}, with this CLI's session`, value: who };
}

async function setUp(api: CoffreClient, issued: Issued[]): Promise<{ detail: string; value: { token: string; canary: Canary } }> {
  const place = `${PROBE.project}/${PROBE.environment}`;
  const made: string[] = [];
  const { projects } = await api.projects.list();
  const project = projects.find(({ slug }) => slug === PROBE.project);
  expect(project?.archivedAt == null, `${PROBE.project} is archived: unarchive it, or the run has nowhere to go`);
  if (project === undefined) {
    await api.projects.create(PROBE.project, { name: 'Conformance' });
    made.push(`the project ${PROBE.project}`);
  }
  const environment = project?.environments.find(({ slug }) => slug === PROBE.environment);
  expect(environment?.details?.archivedAt == null, `${place} is archived: unarchive it, or the run has nowhere to go`);
  if (environment === undefined) {
    await api.environments.create(place, { name: 'Live' });
    made.push(`the environment ${place}`);
  }
  if ((await api.members.add(PROBE.service)).created) made.push(`the service account ${shownMember(PROBE.service)}`);
  const { changes } = await api.access.set(PROBE.service, { [place]: 'viewer', [PROBE.project]: 'auditor' });
  const granted = Object.entries(changes).filter(([, change]) => change !== 'unchanged');
  if (granted.length > 0) made.push(`its grants on ${granted.map(([where]) => where).join(' and ')}`);
  const value = `coffre-canary-${randomBytes(12).toString('hex')}`;
  await api.secrets.set(place, { [PROBE.key]: value });
  const credential = await api.tokens.issue(PROBE.service, { label: 'coffre verify instance, one run', expiresInDays: 1 });
  issued.push({ member: PROBE.service, id: credential.id });
  return {
    detail: `${made.length === 0 ? 'all found' : `made ${made.join(', ')}`}; a fresh ${place}/${PROBE.key} and a fresh credential for ${shownMember(PROBE.service)}`,
    value: { token: credential.token, canary: { project: PROBE.project, environment: PROBE.environment, key: PROBE.key, value } },
  };
}

const PROOF_WAIT = { seconds: 90, every: 2 };

async function logProofs(origin: string, headers: () => Record<string, string>, send: typeof fetch): Promise<string> {
  const wait = PROOF_WAIT;
  const deadline = AbortSignal.timeout(wait.seconds * 1000);
  const api = client(origin, headers, (input, init) => send(input, { ...init, signal: deadline }));
  let judged: ProofJudgment | undefined;
  let listed = 0;
  while (!deadline.aborted) {
    const page = await api.audit.list({ detail: '1', limit: 200 }).catch((error: unknown) => {
      if (deadline.aborted) return null;
      throw error;
    });
    if (page === null || deadline.aborted) break;
    judged = judgeProofs(page);
    listed = page.entries.length;
    if (!judged.racing) break;
    await new Promise((resolve) => setTimeout(resolve, wait.every * 1000));
  }
  expect(judged !== undefined, `no page of the audit log came in ${wait.seconds} s`);
  const { head, proven, numbered, failed, misplaced, missing } = judged;
  expect(head !== null, `the vault has signed no head of the audit log in ${wait.seconds} s: is its signer running?`);
  expect(failed.length === 0, 'entries the head numbers do not prove against it: the log was changed after it was signed', failed.slice(0, 5));
  expect(misplaced.length === 0, 'an entry the head numbers is not proven, or one past it is', { head, misplaced: misplaced.slice(0, 5) });
  expect(missing !== null, 'the page is not of the whole log, so it cannot say what it lacks', { head });
  expect(missing.length === 0, 'the newest stretch of the audit log lacks entries the head counts', { head, missing: missing.slice(0, 5) });
  expect(proven > 0, `no entry is proven against the head of ${head.size} after ${wait.seconds} s`, { head });
  const past = listed - numbered;
  return `${proven} ${proven === 1 ? 'entry' : 'entries'} of the newest page proven against the vault's head of ${head.size}, signed at ${head.signedAt}; ${past} past it, none missing`;
}

async function cleanUp(api: CoffreClient, issued: Issued[]): Promise<string> {
  for (const { member, id } of issued) await api.tokens.revoke(member, id);
  const { tokens } = await api.tokens.list(PROBE.service).catch(() => ({ tokens: [] as unknown[] }));
  const others = tokens.length === 0 ? 'no working credential' : `${tokens.length} credential${tokens.length === 1 ? '' : 's'} this run did not issue, left as they are`;
  return (
    `${issued.length === 0 ? 'nothing issued' : 'the credential revoked'}; your session stays. Staying: ${PROBE.project}/${PROBE.environment} and its ` +
    `${PROBE.key}, ${shownMember(PROBE.service)} with ${others}, and this run's entries in the audit log`
  );
}

function finish(out: Output, report: Checks): void {
  const s = style(out);
  const failed = report.failed();
  out.write(failed.length === 0 ? `\n${s.green('✓')} ${s.bold('Conformant')}\n` : `\n${s.red('✗')} ${s.bold('Not conformant:')} ${failed.join(', ')}\n`);
  process.exitCode = failed.length === 0 ? 0 : 1;
}
