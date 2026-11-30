import { CoffreError, type BindingPlan, type BindingView } from '@coffre/client';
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
  type BearerProfile,
  type BindingClaims,
  type ClaimValue,
} from '@coffre/core/workloads';

/**
 * Trust bindings as the pages show and make them. A binding is its claims;
 * the presets in core fill them in, and the server holds every one to its
 * profile, whatever built it.
 */

/** A binding in a line: what it trusts, and at which ref. */
export function summary(binding: Pick<BindingView, 'profile' | 'issuer' | 'claims'>): { title: string; detail: string } {
  // Every claim is one value, but what started the run, which may be several.
  const claims = binding.claims as Record<string, string | undefined>;
  const events = claimValues(binding.claims.event_name).join(', ');
  const short = (ref: string | undefined) => ref?.replace(/^refs\/(heads|tags)\//, '') ?? '';
  const environment = claims.environment === undefined ? '' : `, in environment ${claims.environment}`;
  if (binding.profile === 'github') {
    // Parsed here only: a custom binding may name any claim, `workflow_ref` too, and match it by a prefix.
    const [workflow, at] = (claims.workflow_ref ?? '').split('@');
    const [owner, repository, , , file] = (workflow ?? '').split('/');
    return { title: `${owner}/${repository} · ${file}`, detail: `${events} at ${short(at)}${environment}` };
  }
  if (binding.profile.startsWith('github-reusable')) {
    const called = (claims.job_workflow_ref ?? '').split('@')[0]!.replace('/.github/workflows/', ' · ');
    const from = binding.profile === 'github-reusable-organization' ? 'any repository of the organization' : `repository ${claims.repository_id}`;
    return { title: `${called} @ ${claims.job_workflow_sha?.slice(0, 7)}`, detail: `${events} at ${short(claims.ref)}, from ${from}${environment}` };
  }
  if (binding.profile === 'gitlab') {
    return { title: `GitLab project ${claims.project_id}`, detail: `${claimValues(binding.claims.pipeline_source).join(', ')} at ${claims.ref_type} ${claims.ref}` };
  }
  // A custom binding's sub, its operator always said: `sub is 104`, `sub starts with org/1/project/2/`.
  const sub = binding.claims.sub;
  return { title: issuerName(binding.issuer), detail: sub === undefined ? '' : `sub ${claimInWords(sub)}` };
}

/**
 * A claim as the pages show it: how it matches, apart from what it matches,
 * so that the exact value `starts with team/` never reads as a prefix.
 */
export function shownClaim(value: ClaimValue): { match: 'is' | 'is one of' | 'starts with'; value: string; decomposed?: true } {
  const flag = decomposed(value) ? { decomposed: true as const } : {};
  if (isClaimPrefix(value)) return { match: 'starts with', value: visible(value.prefix), ...flag };
  const values = claimValues(value);
  return { match: values.length === 1 ? 'is' : 'is one of', value: values.map(visible).join(', '), ...flag };
}

/** What the listing's marker says of a value outside NFC. */
export const DECOMPOSED =
  "Not in Unicode's NFC form, as decomposed characters are: it may look identical to a different value, which matches differently. coffre compares bytes and normalizes nothing.";

/**
 * Whether a claim holds a value outside Unicode's NFC form, such as `cafe\u0301`,
 * which renders as `café` and is not it, or `\u2126`, the ohm sign, which NFC makes `Ω`. The pages flag it; the value saved and
 * matched stays as it is: normalizing would let two names that look alike match as one.
 */
export function decomposed(value: ClaimValue): boolean {
  return (isClaimPrefix(value) ? [value.prefix] : claimValues(value)).some((v) => v !== v.normalize('NFC'));
}

/** A claim in a line: `is 104`, `starts with org/1/project/2/`. */
export function claimInWords(value: ClaimValue): string {
  const shown = shownClaim(value);
  return `${shown.match} ${shown.value}`;
}

// Shown bare: no quote, backslash or comma, no space but single ones between words, nothing invisible:
// no control, format or separator, nor a default-ignorable one, such as U+034F, which renders as nothing.
const BARE = /^[^\p{C}\p{Z}\p{DI}",\\]+(?: [^\p{C}\p{Z}\p{DI}",\\]+)*$/u;

/**
 * A value as a page can show it and be read one way only: bare when it is
 * plain, else quoted and escaped, each space a page would blur and each
 * invisible character spelled out. No bare value holds a quote or a comma,
 * so it is never taken for a quoted one, nor a list for one value.
 */
function visible(value: string): string {
  if (BARE.test(value)) return value;
  return JSON.stringify(value).replace(/[\p{C}\p{Z}\p{DI}]/gu, (char) => {
    if (char === ' ') return char;
    const code = char.codePointAt(0)!;
    return code > 0xffff ? `\\u{${code.toString(16)}}` : `\\u${code.toString(16).padStart(4, '0')}`;
  });
}

/** What a binding's credentials reach, in words; a null scope, one 0.4 made and never sealed, reaches nothing. */
export function reached(scope: BindingView['scope']): string {
  return credentialScopeInWords(scope ?? {});
}

/** An issuer as a title: its host, when it is a URL; a binding that carries its keys may name any string. */
function issuerName(issuer: string): string {
  try {
    return new URL(issuer).host || issuer;
  } catch {
    return issuer;
  }
}

/**
 * What a new binding reaches, in the Trust dialog: what the person chose in
 * the picker, or until they do, what the server makes it, which the request
 * leaves out: what the bindings it replaces reached, or all the account
 * holds. Once a plan says it, the picker shows it.
 */
export type ScopeChoice = { scope: BindingPlan['scope']; chosen: boolean };

/** The scope the dialog asks for: the person's, or none, for the server's own. */
export function askedScope(choice: ScopeChoice): { scope?: BindingPlan['scope'] } {
  return choice.chosen ? { scope: choice.scope } : {};
}

/** The picker once a plan came back: what the server would make, unless the person chose. */
export function planned(choice: ScopeChoice, plan: Pick<BindingPlan, 'scope'>): ScopeChoice {
  return choice.chosen ? choice : { scope: plan.scope, chosen: false };
}

export type Platform = 'github' | 'gitlab' | 'other';
export type RefKind = 'branch' | 'tag';
/** How a claim of another issuer's binding matches: exactly, or by a prefix of whole segments (`--claim`, `--claim-prefix`). */
export type ClaimMatch = 'exact' | 'prefix';

/** A claim the other issuer's form names: the first is always `sub`. */
export type ClaimField = { name: string; match: ClaimMatch; value: string };

export const EMPTY_FORM = {
  platform: 'github' as Platform,
  label: '',
  // GitHub: the repository, or for a reusable workflow called from any of its repositories, the owner.
  reusable: false,
  repository: '',
  owner: '',
  // IDs typed in, for a repository GitHub does not show: the lookup's otherwise.
  typedIds: false,
  repositoryId: '',
  ownerId: '',
  workflow: '',
  environment: '',
  events: ['push'] as string[],
  refKind: 'branch' as RefKind,
  refName: 'main',
  called: '',
  sha: '',
  anyRepository: false,
  // GitLab
  gitlabUrl: '',
  project: '',
  projectId: '',
  namespaceId: '',
  sources: ['push'] as string[],
  // Any other issuer
  issuer: '',
  // Its claims, each exactly or by its prefix: the subject first, which every such binding names.
  claims: [{ name: 'sub', match: 'exact', value: '' }] as ClaimField[],
  // The issuer hands out the same token again until it expires: never spent, for a key-bound session.
  repeats: false,
  // Its keys, a JWKS pasted, for an issuer coffre cannot fetch them from; empty, they are fetched.
  jwks: '',
};

export type Form = typeof EMPTY_FORM;

/**
 * A GitHub repository or owner by its IDs, under the name GitHub gives it
 * (`acme/api` for `Acme/API`), as its tokens spell it: what the lookup
 * found, or what a picker knows. An owner has no repository ID.
 */
export type GitHubIds = { github: string; repositoryId?: string; ownerId: string };

/** What a GitHub App's listing tells of names' IDs: each repository's, and its owner's, once each. */
export function listedIds(repositories: readonly { github: string; repositoryId: string; ownerId: string }[]): GitHubIds[] {
  const owners = new Map(repositories.map(({ github, ownerId }) => [github.split('/')[0]!, ownerId]));
  return [
    ...repositories.map(({ github, repositoryId, ownerId }) => ({ github, repositoryId, ownerId })),
    ...[...owners].map(([github, ownerId]) => ({ github, ownerId })),
  ];
}

/**
 * What a GitHub App's listing lacks, as the dialog says it under the field:
 * it stopped short (`partial`), which comes first since an empty partial
 * list may only lack what it did not reach; or, whole, the app is installed
 * on no account, or, for a repository, reaches none of theirs.
 */
export function listingGap(
  listed: { installations: readonly string[]; repositories: readonly unknown[]; truncated: boolean },
  owner: boolean,
): 'partial' | 'not_installed' | 'no_repositories' | null {
  if (listed.truncated) return 'partial';
  if (listed.installations.length === 0) return 'not_installed';
  return !owner && listed.repositories.length === 0 ? 'no_repositories' : null;
}

/** Who the GitHub form names: a repository, or for a reusable workflow called from any of its repositories, an owner. */
export function githubTarget(form: Form): { kind: 'repository' | 'owner'; name: string } {
  return form.reusable && form.anyRepository ? { kind: 'owner', name: form.owner.trim() } : { kind: 'repository', name: form.repository.trim() };
}

const GITHUB_NAME = { repository: /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/, owner: /^[A-Za-z0-9-]{1,39}$/ };

/** Whether a name is one GitHub could know: `acme/api` for a repository, `acme` for an owner; not `acme/` while it is typed. */
export function lookupable(target: { kind: 'repository' | 'owner'; name: string }): boolean {
  return GITHUB_NAME[target.kind].test(target.name);
}

/** How the dialog remembers a lookup, by name in any case: GitHub's names are case-insensitive. */
export const lookupKey = (name: string) => name.trim().toLowerCase();

/**
 * What GitHub said of a name: still asking; its IDs; nothing public there
 * (private, or not there), which is final; or no answer, such as when the
 * hour's lookups are spent, which asking again may change.
 */
export type GitHubLookup =
  | { state: 'looking' }
  | { state: 'found'; ids: GitHubIds }
  | { state: 'missing' | 'failed'; message: string };

/** The lookups a page made, by `lookupKey`: a Map, since `constructor` is an owner's name, not a lookup made. */
export type GitHubLookups = ReadonlyMap<string, GitHubLookup>;

/** What the page knows of the name the form names: nothing yet, or nothing to ask while it reads as no name. */
export function lookupOf(known: GitHubLookups, target: { kind: 'repository' | 'owner'; name: string }): GitHubLookup | null {
  return lookupable(target) ? (known.get(lookupKey(target.name)) ?? null) : null;
}

/**
 * The lookups with one more answer. IDs found always stand. Anything else
 * replaces only the lookup under way for that name: a failure arriving after
 * the name was found otherwise, as a repository's owner, changes nothing.
 */
export function answered(known: GitHubLookups, name: string, answer: GitHubLookup): GitHubLookups {
  const key = lookupKey(name);
  if (answer.state !== 'found' && answer.state !== 'looking' && known.get(key)?.state !== 'looking') return known;
  return new Map(known).set(key, answer);
}

/** A lookup that failed, as the dialog says it. */
export function lookupFailure(name: string, failure: unknown): GitHubLookup {
  if (failure instanceof CoffreError && failure.status === 404) {
    // With the deployment's GitHub App, the server says where to install it.
    return { state: 'missing', message: failure.reason === 'not_installed' ? failure.message : `GitHub shows nothing public at ${name}.` };
  }
  if (failure instanceof CoffreError && failure.status === 429) {
    return { state: 'failed', message: "GitHub's hourly limit on lookups without signing in is spent. Enter the IDs, or try again later." };
  }
  return { state: 'failed', message: failure instanceof Error ? failure.message : 'GitHub could not be asked.' };
}

/**
 * The binding the form describes, or why it does not describe one yet. The
 * server checks the rest. A GitHub binding takes its IDs, and its
 * repository's name as GitHub spells it, from `found`, unless typed in.
 */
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
    // Typed in, or found under the name now in the field: never IDs found for a name since changed.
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
      if (form.anyRepository) return { ...githubReusable({ repositoryId: null, ownerId: ids.ownerId, ref, events, called, sha, environment }), issuer: null };
      const caller = form.workflow.trim() === '' ? undefined : { repository: ids.github, workflow: form.workflow.trim() };
      const repositoryId = needed(ids.repositoryId ?? '', "The repository's ID");
      return { ...githubReusable({ repositoryId, ownerId: ids.ownerId, ref, events, called, sha, caller, environment }), issuer: null };
    }
    return {
      ...githubWorkflow({
        repository: ids.github,
        repositoryId: needed(ids.repositoryId ?? '', "The repository's ID"),
        ownerId: ids.ownerId,
        workflow: needed(form.workflow, 'The workflow file'),
        ref,
        events,
        environment,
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
  // Entries, not assignments: a row named `__proto__` stays a claim the server refuses, not the object's prototype.
  const entries = new Map<string, ClaimValue>();
  for (const [index, claim] of form.claims.entries()) {
    const name = claim.name.trim();
    // A row added and left empty asks for nothing.
    if (index > 0 && name === '' && claim.value === '') continue;
    if (name === '') throw new Error(`"${claim.value}" needs its claim's name`);
    if (entries.has(name)) throw new Error(`${name} is named twice: a claim matches exactly or by its prefix, once`);
    // The API's JSON parser drops a `__proto__` key before the server weighs it: the binding would match less than the form says.
    if (name === '__proto__') throw new Error('"__proto__" is not a claim name a binding can match');
    const what = name === 'sub' ? 'The subject' : `The claim ${name}`;
    if (claim.value === '') throw new Error(`${what} is needed`);
    // A value goes as typed, spaces and all, as `--claim` and `--claim-prefix` send it: trimmed, it would match another.
    // A prefix is held to core's rule, which the server holds it to, and core's sentence says the spelling that works.
    entries.set(name, claim.match === 'prefix' ? claimPrefix(name, claim.value) : claim.value);
  }
  const claims: BindingClaims = Object.fromEntries(entries);
  const jwks = keySetOf(form.jwks);
  return {
    profile: 'custom',
    issuer: needed(form.issuer, 'The issuer'),
    claims,
    ...(jwks === undefined ? {} : { jwks }),
    // A policy makes it a key-bound session's binding, the only kind that repeats (`--workload --repeats`).
    ...(form.repeats ? { policy: { repeats: true as const } } : {}),
  };
}

/**
 * Why a paste or a drop into a claim's field is refused, or null: a
 * one-line field drops a line break, and would match a value other than the
 * one pasted. `coffre trust --claim` sends one as typed.
 */
export function lineBreakRefused(text: string): string | null {
  return /[\r\n]/.test(text) ? 'A claim\'s value holds no line break here: the field would drop it. coffre trust --claim sends one as typed.' : null;
}

/** A JWKS, as the API takes it: each key the server checks. */
export type KeySet = { keys: Record<string, unknown>[] };

/** The key set pasted in a field, or undefined for none; throws a sentence when it is not one. */
export function keySetOf(text: string): KeySet | undefined {
  if (text.trim() === '') return undefined;
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error('The keys are not JSON: paste the issuer\'s key set, { "keys": [ … ] }');
  }
  const keys = (value as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(keys)) throw new Error('The keys are a key set, { "keys": [ … ] }, as kubectl get --raw /openid/v1/jwks prints it');
  return { keys: keys as Record<string, unknown>[] };
}

/**
 * What a repeating binding does with its issuer's tokens, and what a copy of
 * one can do, for as long as its policy lets a token live (docs/workloads.md):
 * `tokenMinutes`, which a policy leaves out at its default.
 */
export function repeatsInWords(policy: { tokenMinutes?: number }): string {
  const minutes = policy.tokenMinutes ?? POLICY_DEFAULTS.tokenMinutes;
  const lifetime = minutes === 60 ? 'an hour' : minutes % 60 === 0 ? `${minutes / 60} hours` : minutes === 1 ? 'a minute' : `${minutes} minutes`;
  return `Never spent: a copy of one signs in again, for any key, until it expires, ${lifetime} at most after its issuer signed it.`;
}

/**
 * A binding's rows, as its Claims table shows them: the issuer, every claim
 * in full, a prefix as one (`starts with org/1/project/2/`), its keys, and
 * whether its tokens repeat. `claim` marks a claim's name, `words` a value
 * that is a sentence, not one to copy.
 */
export function claimRows(
  binding: Pick<BindingPlan, 'issuer' | 'jwksUri' | 'keys' | 'claims' | 'policy'>,
): { key: string; name: string; value: string; match?: string; words?: true; decomposed?: true }[] {
  // A claim may be called `keys` or `tokens`: the rows that are not claims key apart from every claim's.
  return [
    { key: 'iss', name: 'iss', value: binding.issuer },
    ...Object.entries(binding.claims).map(([name, value]) => ({ key: `claim:${name}`, name, ...shownClaim(value) })),
    { key: 'keys', name: 'Signing keys', value: keysOf(binding) },
    ...(binding.policy?.repeats === true ? [{ key: 'repeats', name: 'Repeating tokens', value: repeatsInWords(binding.policy), words: true as const }] : []),
  ];
}

/** Where a binding's keys come from, in a line: the URL coffre fetches, or the keys uploaded with it, by `kid` or thumbprint. */
export function keysOf(binding: Pick<BindingPlan, 'jwksUri' | 'keys'>): string {
  if (binding.keys === null) return binding.jwksUri;
  return `Uploaded: ${binding.keys.map((key) => `${key.kid ?? key.thumbprint} (${key.alg})`).join(', ')}`;
}

