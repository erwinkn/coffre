import { CoffreError, type BindingPlan, type BindingView, type JsonObject } from '@coffre/client';
import { credentialScopeInWords } from '@coffre/core/access';
import {
  claimPrefix,
  claimValues,
  fullRef,
  githubReusable,
  githubWorkflow,
  gitlabProject,
  isClaimPrefix,
  POLICY_DEFAULTS,
  PROFILE_SPECS,
  type BearerProfile,
  type BindingClaims,
  type ClaimValue,
} from '@coffre/core/workloads';

const PROFILE_NAMES: ReadonlySet<string> = new Set(Object.keys(PROFILE_SPECS));

export function profilePlatform(profile: string): 'GitHub' | 'GitLab' | 'OIDC' {
  if (!PROFILE_NAMES.has(profile)) return 'OIDC';
  if (profile.startsWith('github')) return 'GitHub';
  return profile === 'gitlab' ? 'GitLab' : 'OIDC';
}

export function summary(binding: Pick<BindingView, 'profile' | 'issuer' | 'claims'>): { title: string; detail: string } {
  const claim = (name: string): string | undefined => {
    const value = binding.claims[name];
    return typeof value === 'string' ? value : undefined;
  };
  const events = claimValues(binding.claims.event_name).join(', ');
  const short = (ref: string | undefined) => ref?.replace(/^refs\/(heads|tags)\//, '') ?? '';
  const env = claim('environment');
  const environment = env === undefined ? '' : `, in environment ${env}`;
  if (binding.profile === 'github') {
    const [workflow, at] = (claim('workflow_ref') ?? '').split('@');
    const [owner, repository, , , file] = (workflow ?? '').split('/');
    return { title: `${owner}/${repository} · ${file}`, detail: `${events} at ${short(at)}${environment}` };
  }
  if (binding.profile.startsWith('github-reusable')) {
    const [jobRef = ''] = (claim('job_workflow_ref') ?? '').split('@');
    const called = jobRef.replace('/.github/workflows/', ' · ');
    const from = binding.profile === 'github-reusable-organization' ? 'any repository of the organization' : `repository ${claim('repository_id')}`;
    return { title: `${called} @ ${claim('job_workflow_sha')?.slice(0, 7)}`, detail: `${events} at ${short(claim('ref'))}, from ${from}${environment}` };
  }
  if (binding.profile === 'gitlab') {
    return { title: `GitLab project ${claim('project_id')}`, detail: `${claimValues(binding.claims.pipeline_source).join(', ')} at ${claim('ref_type')} ${claim('ref')}` };
  }
  const sub = binding.claims.sub;
  return { title: issuerName(binding.issuer), detail: sub === undefined ? '' : `sub ${claimInWords(sub)}` };
}

export function shownClaim(value: ClaimValue): { match: 'is' | 'is one of' | 'starts with'; value: string } {
  if (isClaimPrefix(value)) return { match: 'starts with', value: visible(value.prefix) };
  const values = claimValues(value);
  return { match: values.length === 1 ? 'is' : 'is one of', value: values.map(visible).join(', ') };
}

export function claimInWords(value: ClaimValue): string {
  const shown = shownClaim(value);
  return `${shown.match} ${shown.value}`;
}

const BARE = /^[\x21\x23-\x2b\x2d-\x5b\x5d-\x7e]+(?: [\x21\x23-\x2b\x2d-\x5b\x5d-\x7e]+)*$/;

function visible(value: string): string {
  if (BARE.test(value)) return value;
  return JSON.stringify(value).replace(/[^\x20-\x7e]/gu, (char) => {
    const code = char.codePointAt(0) ?? 0;
    return code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${code.toString(16).padStart(4, '0')}`;
  });
}

export function notAscii(text: string): string | null {
  const char = [...text].find((c) => c < ' ' || c > '~');
  if (char === undefined) return null;
  const code = `U+${(char.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, '0')}`;
  return `the form takes printable ASCII only (letters, digits, punctuation, spaces), on one line, and ${code} is not; coffre trust --claim sends any value`;
}

export function reached(scope: BindingView['scope']): string {
  return credentialScopeInWords(scope ?? {});
}

function issuerName(issuer: string): string {
  try {
    return new URL(issuer).host || issuer;
  } catch {
    return issuer;
  }
}

export type ScopeChoice = { scope: BindingPlan['scope']; chosen: boolean };

export function askedScope(choice: ScopeChoice): { scope?: BindingPlan['scope'] } {
  return choice.chosen ? { scope: choice.scope } : {};
}

export function planned(choice: ScopeChoice, plan: Pick<BindingPlan, 'scope'>): ScopeChoice {
  return choice.chosen ? choice : { scope: plan.scope, chosen: false };
}

export type Platform = 'github' | 'gitlab' | 'other';
export type RefKind = 'branch' | 'tag';
export type ClaimMatch = 'exact' | 'prefix';

export type ClaimField = { id?: string; name: string; match: ClaimMatch; value: string };

const INITIAL_CLAIMS: ClaimField[] = [{ id: 'sub', name: 'sub', match: 'exact', value: '' }];
const wide = <T,>(value: T): T => value;

export const EMPTY_FORM = {
  platform: wide<Platform>('github'), label: '', reusable: false, repository: '', owner: '', typedIds: false,
  repositoryId: '', ownerId: '', workflow: '', environment: '', events: wide<string[]>(['push']), refKind: wide<RefKind>('branch'),
  refName: 'main', called: '', sha: '', anyRepository: false, gitlabUrl: '', project: '', projectId: '',
  namespaceId: '', sources: wide<string[]>(['push']), issuer: '', claims: INITIAL_CLAIMS, repeats: false, jwks: '',
};

export type Form = typeof EMPTY_FORM;

export type GitHubIds = { github: string; repositoryId?: string; ownerId: string };

export function listedIds(repositories: readonly { github: string; repositoryId: string; ownerId: string }[]): GitHubIds[] {
  const owners = new Map(repositories.map(({ github, ownerId }) => [github.split('/')[0] ?? github, ownerId]));
  return [
    ...repositories.map(({ github, repositoryId, ownerId }) => ({ github, repositoryId, ownerId })),
    ...[...owners].map(([github, ownerId]) => ({ github, ownerId })),
  ];
}

export function listingGap(
  listed: { installations: readonly string[]; repositories: readonly unknown[]; truncated: boolean },
  owner: boolean,
): 'partial' | 'not_installed' | 'no_repositories' | null {
  if (listed.truncated) return 'partial';
  if (listed.installations.length === 0) return 'not_installed';
  return !owner && listed.repositories.length === 0 ? 'no_repositories' : null;
}

export function githubTarget(form: Form): { kind: 'repository' | 'owner'; name: string } {
  return form.reusable && form.anyRepository ? { kind: 'owner', name: form.owner.trim() } : { kind: 'repository', name: form.repository.trim() };
}

const GITHUB_NAME = { repository: /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/, owner: /^[A-Za-z0-9-]{1,39}$/ };

export function lookupable(target: { kind: 'repository' | 'owner'; name: string }): boolean {
  return GITHUB_NAME[target.kind].test(target.name);
}

export const lookupKey = (name: string) => name.trim().toLowerCase();

export type GitHubLookup =
  | { state: 'looking' }
  | { state: 'found'; ids: GitHubIds }
  | { state: 'missing' | 'failed'; message: string };

export type GitHubLookups = ReadonlyMap<string, GitHubLookup>;

export function lookupOf(known: GitHubLookups, target: { kind: 'repository' | 'owner'; name: string }): GitHubLookup | null {
  return lookupable(target) ? (known.get(lookupKey(target.name)) ?? null) : null;
}

export function answered(known: GitHubLookups, name: string, answer: GitHubLookup): GitHubLookups {
  const key = lookupKey(name);
  if (answer.state !== 'found' && answer.state !== 'looking' && known.get(key)?.state !== 'looking') return known;
  return new Map(known).set(key, answer);
}

export function lookupFailure(name: string, failure: unknown): GitHubLookup {
  if (failure instanceof CoffreError && failure.status === 404) {
    return { state: 'missing', message: failure.reason === 'not_installed' ? failure.message : `GitHub shows nothing public at ${name}.` };
  }
  if (failure instanceof CoffreError && failure.status === 429) {
    return { state: 'failed', message: "GitHub's hourly limit on lookups without signing in is spent. Enter the IDs, or try again later." };
  }
  return { state: 'failed', message: failure instanceof Error ? failure.message : 'GitHub could not be asked.' };
}

export function bindingOf(
  form: Form,
  found: GitHubIds | null = null,
): { profile: BearerProfile; issuer: string | null; claims: BindingClaims; jwks?: KeySet; policy?: { repeats: true } } {
  const needed = (value: string, what: string) => {
    if (value.trim() === '') throw new Error(`${what} is needed`);
    return value.trim();
  };
  const some = (values: string[], what: string) => {
    if (values.length === 0) throw new Error(`Choose at least one ${what}`);
    return values;
  };
  if (form.platform === 'github') {
    const target = githubTarget(form);
    const what = target.kind === 'owner' ? 'The organization' : 'The repository';
    needed(target.name, what);
    const ids: GitHubIds | null = form.typedIds
      ? {
          github: target.name,
          ...(target.kind === 'repository' ? { repositoryId: needed(form.repositoryId, "The repository's ID") } : {}),
          ownerId: needed(form.ownerId, "The owner's ID"),
        }
      : found !== null && lookupKey(found.github) === lookupKey(target.name) ? found : null;
    if (ids === null) throw new Error(`${what}'s IDs are needed: wait for GitHub to find ${target.name}, or enter them`);
    const ref = fullRef(form.refKind, needed(form.refName, form.refKind === 'branch' ? 'The branch' : 'The tag'));
    const environment = form.environment.trim() === '' ? undefined : form.environment.trim();
    const events = some(form.events, 'event');
    if (form.reusable) {
      const called = needed(form.called, 'The called workflow');
      const sha = needed(form.sha, "The called workflow's commit");
      const caller = !form.anyRepository && form.workflow.trim() !== '' ? { repository: ids.github, workflow: form.workflow.trim() } : undefined;
      return {
        ...githubReusable({
          repositoryId: form.anyRepository ? null : needed(ids.repositoryId ?? '', "The repository's ID"),
          ownerId: ids.ownerId, ref, events, called, sha,
          ...(caller === undefined ? {} : { caller }),
          ...(environment === undefined ? {} : { environment }),
        }),
        issuer: null,
      };
    }
    return {
      ...githubWorkflow({
        repository: ids.github,
        repositoryId: needed(ids.repositoryId ?? '', "The repository's ID"),
        ownerId: ids.ownerId,
        workflow: needed(form.workflow, 'The workflow file'),
        ref,
        events,
        ...(environment === undefined ? {} : { environment }),
      }),
      issuer: null,
    };
  }
  if (form.platform === 'gitlab') {
    return {
      ...gitlabProject({
        namespaceId: needed(form.namespaceId, "The namespace's ID"),
        projectId: needed(form.projectId, "The project's ID"),
        refType: form.refKind,
        ref: needed(form.refName, form.refKind === 'branch' ? 'The branch' : 'The tag'),
        sources: some(form.sources, 'pipeline source'),
      }),
      issuer: form.gitlabUrl.trim() === '' ? null : form.gitlabUrl.trim(),
    };
  }
  const entries = new Map<string, ClaimValue>();
  for (const [index, claim] of form.claims.entries()) {
    for (const [text, what] of [[claim.name, `Claim ${index + 1}'s name`], [claim.value, `Claim ${index + 1}'s value`]] as const) {
      const refused = notAscii(text);
      if (refused !== null) throw new Error(`${what}: ${refused}`);
    }
    const name = claim.name.trim();
    if (index > 0 && name === '' && claim.value === '') continue;
    if (name === '') throw new Error(`"${claim.value}" needs its claim's name`);
    if (entries.has(name)) throw new Error(`${name} is named twice: a claim matches exactly or by its prefix, once`);
    if (name === '__proto__') throw new Error('"__proto__" is not a claim name a binding can match');
    const what = name === 'sub' ? 'The subject' : `The claim ${name}`;
    if (claim.value === '') throw new Error(`${what} is needed`);
    entries.set(name, claim.match === 'prefix' ? claimPrefix(name, claim.value) : claim.value);
  }
  const claims: BindingClaims = Object.fromEntries(entries);
  const jwks = keySetOf(form.jwks);
  return {
    profile: 'custom',
    issuer: needed(form.issuer, 'The issuer'),
    claims,
    ...(jwks === undefined ? {} : { jwks }),
    ...(form.repeats ? { policy: { repeats: true as const } } : {}),
  };
}

export type KeySet = { keys: JsonObject[] };

const isJsonObject = (value: unknown): value is JsonObject =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function keySetOf(text: string): KeySet | undefined {
  if (text.trim() === '') return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('The keys are not JSON: paste the issuer\'s key set, { "keys": [ … ] }');
  }
  const keys = isJsonObject(value) ? value.keys : undefined;
  if (!Array.isArray(keys)) throw new Error('The keys are a key set, { "keys": [ … ] }, as kubectl get --raw /openid/v1/jwks prints it');
  const objects = keys.filter(isJsonObject);
  if (objects.length !== keys.length) throw new Error('The keys are a key set, { "keys": [ … ] }, as kubectl get --raw /openid/v1/jwks prints it');
  return { keys: objects };
}

export function repeatsInWords(policy: { tokenMinutes?: number }): string {
  const minutes = policy.tokenMinutes ?? POLICY_DEFAULTS.tokenMinutes;
  const lifetime = minutes === 60 ? 'an hour' : minutes % 60 === 0 ? `${minutes / 60} hours` : minutes === 1 ? 'a minute' : `${minutes} minutes`;
  return `Never spent: a copy of one signs in again, for any key, until it expires, ${lifetime} at most after its issuer signed it.`;
}

export function claimRows(
  binding: Pick<BindingPlan, 'issuer' | 'jwksUri' | 'keys' | 'claims' | 'policy'>,
): { key: string; name: string; value: string; match?: string; words?: true }[] {
  return [
    { key: 'iss', name: 'iss', value: visible(binding.issuer) },
    ...Object.entries(binding.claims).map(([name, value]) => ({ key: `claim:${name}`, name: visible(name), ...shownClaim(value) })),
    { key: 'keys', name: 'Signing keys', value: keysOf(binding) },
    ...(binding.policy?.repeats === true ? [{ key: 'repeats', name: 'Repeating tokens', value: repeatsInWords(binding.policy), words: true as const }] : []),
  ];
}

export function keysOf(binding: Pick<BindingPlan, 'jwksUri' | 'keys'>): string {
  if (binding.keys === null) return binding.jwksUri;
  return `Uploaded: ${binding.keys.map((key) => `${key.kid ?? key.thumbprint} (${key.alg})`).join(', ')}`;
}
