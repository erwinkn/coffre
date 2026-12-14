import type { BindingFields } from '../schemas.ts';
import type { JsonObject, JsonValue } from '@coffre/client';
import { isServiceMember, shownMember, ROW_ID as UUID } from '../schemas.ts';
import type { Constraints } from './constraints.ts';

export const GITHUB_ISSUER = 'https://token.actions.githubusercontent.com';
export const GITLAB_ISSUER = 'https://gitlab.com';

export const GITHUB_EVENTS = ['push', 'workflow_dispatch', 'schedule', 'release', 'pull_request', 'workflow_run'] as const;

export const EVENT_EXPOSURE: Readonly<Record<string, string>> = {
  pull_request:
    'Anyone who can push a branch to the repository can open a pull request and run their own code as this service account, unreviewed. ' +
    'Pull requests from forks get no ID token, unless the repository sends them write tokens.',
  workflow_run:
    "A fork's pull request can start workflow_run. The workflow comes from the default branch, so this is safe unless it runs code or artifacts from the run that started it.",
};

export const GITLAB_PIPELINE_SOURCES = ['push', 'web', 'schedule'] as const;

const GITHUB_EVENT = { name: 'event_name', values: GITHUB_EVENTS, why: "other events can run a stranger's code" };
export const GOOGLE_ISSUER = 'https://accounts.google.com';

export type BindingReads = Readonly<Record<string, { readonly keys?: readonly string[] | '*' }>>;

export type BindingPolicy = {
  readonly sources?: readonly string[];
  readonly audience?: string;
  readonly keyAudience?: true;
  readonly reads?: BindingReads;
  readonly sessionHours?: number;
  readonly replicas?: number;
  readonly sessionDays?: number;
  readonly overlapMinutes?: number;
  readonly mintedBy?: string;
  readonly approve?: true;
  readonly onContention?: 'alert';
  readonly unsignedUploads?: true;
  readonly repeats?: true;
  readonly tokenMinutes?: number;
};

export const POLICY_DEFAULTS = {
  keyAudience: false,
  sessionHours: 24,
  sessionDays: 30,
  overlapMinutes: 15,
  approve: false,
  onContention: 'freeze',
  unsignedUploads: false,
  repeats: false,
  tokenMinutes: 60,
} as const;

export type PolicyField = keyof BindingPolicy;

const SESSION_FIELDS: readonly PolicyField[] = ['reads', 'sources', 'sessionHours', 'unsignedUploads'];
const KEY_AUDIENCE: readonly PolicyField[] = [...SESSION_FIELDS, 'keyAudience'];

export type ProfileRules = {
  binding(binding: CheckedBinding, policy: BindingPolicy): void;
  token(claims: JsonObject, binding: { issuer: string; claims: BindingClaims; policy: BindingPolicy }): string | null;
};

const SERVICE_ACCOUNT_SUB = /^system:serviceaccount:([a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?):([a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)$/;
const GOOGLE_ID = /^[1-9]\d{0,31}$/;
const AZURE_V1 = /^https:\/\/sts\.windows\.net\/([0-9a-f-]{36})\/$/;
const AZURE_V2 = /^https:\/\/login\.microsoftonline\.com\/([0-9a-f-]{36})\/v2\.0$/;
const FLY_ISSUER = /^https:\/\/oidc\.fly\.io\/[a-z0-9][a-z0-9-]{0,62}$/;
const FLY_ID = /^[A-Za-z0-9_-]{1,64}$/;
const VERCEL_ISSUER = /^https:\/\/oidc\.vercel\.com(\/[a-z0-9][a-z0-9-]{0,62})?$/;
const VERCEL_OWNER = /^(team_)?[A-Za-z0-9]{8,64}$/;
const VERCEL_PROJECT = /^prj_[A-Za-z0-9]{8,64}$/;
const VERCEL_ENVIRONMENT = /^[a-z0-9][a-z0-9-]{0,63}$/;
const AWS_ACCOUNT = /^\d{12}$/;
const AWS_ROLE_ID = /^AROA[A-Z0-9]{8,124}$/;

function shaped(claims: BindingClaims, name: string, pattern: RegExp, what: string): void {
  if (!pattern.test(claims[name] as string)) throw new BindingInvalid(`${name} is ${what}`);
}

type Issuer =
  | { kind: 'fixed'; url: string }
  | { kind: 'default'; url: string }
  | { kind: 'urn'; url: string }
  | { kind: 'pattern'; reserved: RegExp }
  | { kind: 'any' };

type Definition = {
  readonly bearer: boolean;
  readonly issuer: Issuer;
  readonly requiredClaims: readonly string[];
  readonly policyFields: readonly PolicyField[];
  readonly eventClaim?: { name: string; values: readonly string[]; why: string };
  readonly keyAudience?: true;
  readonly repeats?: true;
  readonly prefixes?: true;
  readonly requiredPolicy?: 'audience' | 'replicas';
  readonly checkClaims?: (claims: BindingClaims) => void;
  readonly checkBinding?: ProfileRules['binding'];
  readonly checkToken?: ProfileRules['token'];
};

const keyBound = { policyFields: KEY_AUDIENCE, keyAudience: true } as const;
const github = { ...keyBound, bearer: true, issuer: { kind: 'default', url: GITHUB_ISSUER }, eventClaim: GITHUB_EVENT } as const;
const reusable = ['ref', 'event_name', 'job_workflow_ref', 'job_workflow_sha'];

const definitions = {
  github: {
    ...github, requiredClaims: ['repository_owner_id', 'repository_id', 'workflow_ref', 'ref', 'event_name'],
    checkClaims: claims => checkGitHub('github', claims),
  },
  'github-reusable': {
    ...github, requiredClaims: ['repository_owner_id', 'repository_id', ...reusable],
    checkClaims: claims => checkGitHub('github-reusable', claims),
  },
  'github-reusable-organization': {
    ...github, requiredClaims: ['repository_owner_id', ...reusable],
    checkClaims(claims) {
      if (claims.repository_id !== undefined) throw new BindingInvalid('a binding for any repository of the organization names no repository_id: use github-reusable');
      checkGitHub('github-reusable-organization', claims);
    },
  },
  gitlab: {
    bearer: true, issuer: { kind: 'default', url: GITLAB_ISSUER },
    requiredClaims: ['namespace_id', 'project_id', 'ref_type', 'ref', 'pipeline_source'], policyFields: SESSION_FIELDS,
    eventClaim: { name: 'pipeline_source', values: GITLAB_PIPELINE_SOURCES, why: 'merge-request pipelines name another project' },
    checkClaims: checkGitLab,
  },
  custom: { bearer: true, prefixes: true, issuer: { kind: 'any' }, requiredClaims: ['sub'], policyFields: [...KEY_AUDIENCE, 'repeats', 'tokenMinutes'] },
  kubernetes: {
    bearer: false, issuer: { kind: 'any' }, requiredClaims: ['sub', 'kubernetes.io.serviceaccount.uid'], policyFields: SESSION_FIELDS,
    checkBinding({ claims }) {
      const sub = SERVICE_ACCOUNT_SUB.exec(claims.sub as string);
      if (sub === null) throw new BindingInvalid('sub is the service account\'s, system:serviceaccount:<namespace>:<name>');
      shaped(claims, 'kubernetes.io.serviceaccount.uid', UUID, "the service account's UID, which a service account made again under the same name does not keep: kubectl get serviceaccount <name> -o jsonpath='{.metadata.uid}'");
      for (const [name, value] of [['kubernetes.io.namespace', sub[1]], ['kubernetes.io.serviceaccount.name', sub[3]]] as const) {
        if (claims[name] !== undefined && claims[name] !== value) throw new BindingInvalid(`${name} is ${value}, as its sub says`);
      }
    },
    checkToken(claims) {
      if (typeof claims.sub !== 'string') return 'the token\'s sub is no service account\'s';
      const sub = SERVICE_ACCOUNT_SUB.exec(claims.sub);
      if (sub === null) return 'the token\'s sub is no service account\'s';
      const namespace = claimAt(claims, 'kubernetes.io.namespace');
      const name = claimAt(claims, 'kubernetes.io.serviceaccount.name');
      return namespace === sub[1] && name === sub[3] ? null : 'the token names another service account under kubernetes.io than its sub';
    },
  },
  gcp: {
    bearer: false, ...keyBound, issuer: { kind: 'fixed', url: GOOGLE_ISSUER }, requiredClaims: ['sub'],
    checkBinding({ claims }) {
      shaped(claims, 'sub', GOOGLE_ID, "the service account's unique ID, its digits, which a service account made again under the same email does not keep: gcloud iam service-accounts describe <email> --format='value(uniqueId)'");
    },
  },
  azure: {
    bearer: false, issuer: { kind: 'pattern', reserved: /^https:\/\/(sts\.windows\.net|login\.microsoftonline\.com)\// },
    requiredClaims: ['tid', 'oid'], policyFields: [...SESSION_FIELDS, 'audience'], requiredPolicy: 'audience', repeats: true,
    checkBinding({ issuer, claims }, policy) {
      const tenant = AZURE_V1.exec(issuer)?.[1] ?? AZURE_V2.exec(issuer)?.[1];
      if (tenant === undefined || !UUID.test(tenant)) {
        throw new BindingInvalid('an azure binding\'s issuer is https://sts.windows.net/<tenant>/ (v1 tokens) or https://login.microsoftonline.com/<tenant>/v2.0 (v2), by the tenant\'s ID');
      }
      shaped(claims, 'tid', UUID, "the tenant's ID");
      if (claims.tid !== tenant) throw new BindingInvalid('tid is the tenant its issuer names');
      shaped(claims, 'oid', UUID, "the managed identity's object ID (its principal ID): az identity show --query principalId");
      if (AZURE_V2.test(issuer) && !UUID.test(policy.audience ?? '')) {
        throw new BindingInvalid("a v2 token's audience is the API's application (client) ID, a GUID, never its App ID URI: Entra puts no other in a v2 token");
      }
    },
    checkToken(claims, binding) {
      const version = AZURE_V1.test(binding.issuer) ? '1.0' : '2.0';
      return claims.ver === version ? null : `the token is of version ${JSON.stringify(claims.ver ?? null)}, and its binding's issuer issues ${version}`;
    },
  },
  fly: {
    bearer: false, ...keyBound, issuer: { kind: 'pattern', reserved: /^https:\/\/oidc\.fly\.io\// }, requiredClaims: ['org_id', 'app_id'],
    checkBinding({ issuer, claims }) {
      if (!FLY_ISSUER.test(issuer)) throw new BindingInvalid('a fly binding\'s issuer is https://oidc.fly.io/<organization>, by its slug');
      shaped(claims, 'org_id', FLY_ID, "the organization's ID, as its tokens' org_id says it");
      shaped(claims, 'app_id', FLY_ID, "the app's ID, as its tokens' app_id says it");
    },
  },
  vercel: {
    bearer: false, ...keyBound, issuer: { kind: 'pattern', reserved: /^https:\/\/oidc\.vercel\.com(\/|$)/ },
    requiredClaims: ['owner_id', 'project_id', 'environment'],
    checkBinding({ issuer, claims }) {
      if (!VERCEL_ISSUER.test(issuer)) throw new BindingInvalid('a vercel binding\'s issuer is https://oidc.vercel.com/<team> (team mode) or https://oidc.vercel.com (global mode)');
      shaped(claims, 'owner_id', VERCEL_OWNER, "the team's ID, team_…, as .vercel/project.json's orgId says it");
      shaped(claims, 'project_id', VERCEL_PROJECT, "the project's ID, prj_…, as .vercel/project.json's projectId says it");
      shaped(claims, 'environment', VERCEL_ENVIRONMENT, 'production, preview, development or a custom environment\'s slug');
    },
  },
  aws: {
    bearer: false, issuer: { kind: 'urn', url: 'urn:coffre:aws' }, requiredClaims: ['account', 'role_id'], policyFields: SESSION_FIELDS,
    checkBinding({ claims }) {
      const extra = Object.keys(claims).filter((name) => name !== 'account' && name !== 'role_id');
      if (extra.length > 0) throw new BindingInvalid(`an aws binding names its role's account and role_id alone, not ${extra.join(', ')}`);
      shaped(claims, 'account', AWS_ACCOUNT, 'the account\'s 12 digits');
      shaped(claims, 'role_id', AWS_ROLE_ID, "the role's unique ID, AROA…, which a role made again under the same name does not keep: aws iam get-role --role-name <name> --query Role.RoleId");
    },
  },
  enrollment: {
    bearer: false, issuer: { kind: 'urn', url: 'urn:coffre:enrollment' }, requiredClaims: [], requiredPolicy: 'replicas',
    policyFields: ['reads', 'sources', 'replicas', 'sessionDays', 'overlapMinutes', 'mintedBy', 'approve', 'onContention', 'unsignedUploads'],
  },
  cloudflare: { bearer: false, issuer: { kind: 'urn', url: 'urn:coffre:cloudflare' }, requiredClaims: [], policyFields: ['reads'] },
} as const satisfies Record<string, Definition>;

export type WorkloadProfile = keyof typeof definitions;
type Defaults = Omit<typeof POLICY_DEFAULTS, 'keyAudience' | 'repeats'> & { keyAudience: boolean; repeats: boolean };
type Catalogue = {
  readonly [K in WorkloadProfile]: Definition & {
    readonly profile: K;
    readonly bearer: typeof definitions[K]['bearer'];
    readonly issuer: typeof definitions[K]['issuer'];
    readonly defaults: Readonly<Partial<Defaults>>;
  }
};
export type ProfileSpec = Catalogue[WorkloadProfile];
export type BearerProfile = Extract<ProfileSpec, { bearer: true }>['profile'];

export const WORKLOAD_PROFILES = Object.keys(definitions) as readonly WorkloadProfile[];

function byProfile<T>(get: (name: WorkloadProfile) => T): Record<WorkloadProfile, T> {
  return Object.fromEntries(WORKLOAD_PROFILES.map(name => [name, get(name)])) as Record<WorkloadProfile, T>;
}

export const PROFILE_SPECS = byProfile(profile => {
  const spec: Definition = definitions[profile];
  const defaults: Partial<Defaults> = Object.fromEntries(Object.entries(POLICY_DEFAULTS).filter(([field]) => spec.policyFields.includes(field as PolicyField)));
  if (spec.keyAudience) defaults.keyAudience = true;
  if (spec.repeats) defaults.repeats = true;
  return { profile, ...spec, defaults };
}) as Catalogue;

export const BEARER_PROFILES: readonly BearerProfile[] = WORKLOAD_PROFILES.filter((profile): profile is BearerProfile => PROFILE_SPECS[profile].bearer);
export const OIDC_PROFILES: readonly WorkloadProfile[] = WORKLOAD_PROFILES.filter(profile => PROFILE_SPECS[profile].issuer.kind !== 'urn');
export const REPEATING_PROFILES: readonly WorkloadProfile[] = WORKLOAD_PROFILES.filter(profile => PROFILE_SPECS[profile].repeats);
export const KEY_NAMING_PROFILES: readonly WorkloadProfile[] = WORKLOAD_PROFILES.filter(profile => PROFILE_SPECS[profile].keyAudience);
export const REQUIRED_CLAIMS = byProfile(profile => PROFILE_SPECS[profile].requiredClaims);
export const POLICY_FIELDS = byProfile(profile => PROFILE_SPECS[profile].policyFields);

type UrnSpec = Extract<ProfileSpec, { issuer: { kind: 'urn' } }>;
export const PROFILE_URNS = Object.fromEntries(Object.values(PROFILE_SPECS).flatMap(({ profile, issuer }) =>
  issuer.kind === 'urn' ? [[profile, issuer.url]] : [])) as { readonly [S in UrnSpec as S['profile']]: S['issuer']['url'] };

export function isBearerProfile(profile: string): profile is BearerProfile {
  return (BEARER_PROFILES as readonly string[]).includes(profile);
}

export const MAX_BINDINGS = 16;
export const MAX_CLAIMS = 16;
export const MAX_CLAIM_BYTES = 256;

const RESERVED = new Set(['iss', 'aud', 'exp', 'iat', 'nbf', 'jti']);
const CLAIM_NAME = /^[A-Za-z0-9_.:/-]{1,64}$/;
const DIGITS = /^[1-9][0-9]{0,19}$/;
const SHA = /^[0-9a-f]{40}$/;
const REF = /^refs\/(heads|tags)\/\S{1,200}$/;
const WORKFLOW = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/\.github\/workflows\/[^@\s]+\.ya?ml@\S+$/;
const ENVIRONMENT = /^(?! )[^\p{Cc}]{1,255}(?<! )$/u;

export type ClaimValue = string | string[] | ClaimPrefix;

export type ClaimPrefix = { readonly prefix: string };

const CLAIM_PREFIX = /^(?=[^\p{Cc}]*[^/:|.\p{Cc}])[^\p{Cc}]*[/:|.]$/u;

export function isClaimPrefix(value: unknown): value is ClaimPrefix {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && typeof (value as { prefix?: unknown }).prefix === 'string';
}
export type BindingClaims = Record<string, ClaimValue>;

export function isBindingClaims(value: unknown): value is BindingClaims {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  return Object.values(value).every((entry) =>
    typeof entry === 'string'
    || (Array.isArray(entry) && entry.every((item) => typeof item === 'string'))
    || isClaimPrefix(entry),
  );
}

export type CheckedBinding = { profile: WorkloadProfile; issuer: string; claims: BindingClaims };

export class BindingInvalid extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BindingInvalid';
  }
}

export function defaultIssuer(profile: WorkloadProfile): string | null {
  const issuer = PROFILE_SPECS[profile]?.issuer;
  return issuer !== undefined && 'url' in issuer ? issuer.url : null;
}

export const MAX_ISSUER_BYTES = 400;

export function checkBinding(
  input: { profile: string; issuer: string | null; claims: BindingFields },
  options: { allowLoopback?: boolean; uploaded?: boolean } = {},
): CheckedBinding {
  const profile = input.profile as WorkloadProfile;
  if (!WORKLOAD_PROFILES.includes(profile)) {
    throw new BindingInvalid(`unknown profile "${input.profile}": one of ${WORKLOAD_PROFILES.join(', ')}`);
  }
  const issuer = input.issuer ?? defaultIssuer(profile);
  if (issuer === null) throw new BindingInvalid(`a ${profile} binding names its issuer`);
  const spec = PROFILE_SPECS[profile];
  if (spec.issuer.kind === 'urn') {
    const urn = spec.issuer.url;
    if (issuer !== urn) throw new BindingInvalid(`a ${profile} binding's issuer is ${urn}`);
    if (options.uploaded === true) throw new BindingInvalid(`a ${profile} binding carries no keys: its proof is no ID token`);
  } else if (options.uploaded === true) checkIssuerName(issuer);
  else checkFetchUrl(issuer, 'the issuer', { ...(options.allowLoopback === undefined ? {} : { allowLoopback: options.allowLoopback }), path: true, query: false });
  if (spec.issuer.kind === 'fixed' && issuer !== spec.issuer.url) throw new BindingInvalid(`a ${profile} binding's issuer is ${spec.issuer.url}`);
  const forced = OIDC_PROFILES.filter(name => {
    const rule = PROFILE_SPECS[name].issuer;
    return rule.kind === 'pattern' ? rule.reserved.test(issuer) : 'url' in rule && rule.url === issuer;
  });
  if (forced.length > 0 && !forced.includes(profile)) {
    throw new BindingInvalid(`${issuer} signs only for the ${forced[0]} profile${forced.length > 1 ? 's' : ''}`);
  }

  const entries = Object.entries(input.claims);
  if (entries.length > MAX_CLAIMS) throw new BindingInvalid(`a binding names at most ${MAX_CLAIMS} claims`);
  const { eventClaim: event, requiredClaims: required } = spec;
  const claims: BindingClaims = {};
  for (const [name, value] of entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (!CLAIM_NAME.test(name) || name === '__proto__') throw new BindingInvalid(`"${name}" is not a claim name a binding can match`);
    if (RESERVED.has(name)) throw new BindingInvalid(`a binding never names "${name}": the exchange checks it`);
    if (name === event?.name) {
      const given: unknown[] = Array.isArray(value) ? value : [value];
      if (given.length === 0 || given.some((each) => !event.values.includes(each as string))) {
        throw new BindingInvalid(`${name} must be one or more of ${event.values.join(', ')}: ${event.why}`);
      }
      const values = event.values.filter((each) => given.includes(each));
      claims[name] = values.length === 1 ? values[0]! : values;
      continue;
    }
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      claims[name] = checkedPrefix(profile, name, value);
      continue;
    }
    if (typeof value !== 'string' || value.length === 0) {
      throw new BindingInvalid(`claim ${name} must be a nonempty string${Array.isArray(value) && event !== undefined ? `: only ${event.name} lists several` : ''}`);
    }
    if (new TextEncoder().encode(value).length > MAX_CLAIM_BYTES) {
      throw new BindingInvalid(`claim ${name} is longer than ${MAX_CLAIM_BYTES} bytes`);
    }
    claims[name] = value;
  }
  if (required.length === 0 && entries.length > 0) throw new BindingInvalid(`a ${profile} binding names no claims: its proof carries none`);
  const missing = required.filter((name) => claims[name] === undefined);
  if (missing.length > 0) throw new BindingInvalid(`the ${profile} profile requires ${missing.join(', ')}`);
  spec.checkClaims?.(claims);
  return { profile, issuer, claims };
}

function checkIssuerName(issuer: string): void {
  if (issuer === '' || /^\s|\s$/.test(issuer) || /\p{Cc}/u.test(issuer)) {
    throw new BindingInvalid('the issuer is its tokens\' iss, exactly: no control character, no space at either end');
  }
  if (new TextEncoder().encode(issuer).length > MAX_ISSUER_BYTES) throw new BindingInvalid(`the issuer is longer than ${MAX_ISSUER_BYTES} bytes`);
  if (Object.values(PROFILE_SPECS).some(spec => spec.issuer.kind === 'default' && spec.issuer.url === issuer)) {
    throw new BindingInvalid(`${issuer} publishes its keys and rotates them: coffre fetches them, so upload none`);
  }
  if (issuer.startsWith('urn:coffre:')) throw new BindingInvalid(`${issuer} is coffre's own, for a binding that is no ID token's`);
}

function checkedPrefix(profile: WorkloadProfile, name: string, value: object): ClaimPrefix {
  const { prefix, ...rest } = value as { prefix?: unknown };
  if (typeof prefix !== 'string' || Object.keys(rest).length > 0) throw new BindingInvalid(`claim ${name} is a string, or a prefix: { "prefix": "<segment>/<segment>/" }`);
  if (!PROFILE_SPECS[profile].prefixes) throw new BindingInvalid(`only a custom binding matches a claim by its prefix: a ${profile} binding pins IDs its platform never reuses`);
  return claimPrefix(name, prefix);
}

export function claimPrefix(name: string, prefix: string): ClaimPrefix {
  if (new TextEncoder().encode(prefix).length > MAX_CLAIM_BYTES) throw new BindingInvalid(`claim ${name}'s prefix is longer than ${MAX_CLAIM_BYTES} bytes`);
  if (CLAIM_PREFIX.test(prefix)) return { prefix };
  throw new BindingInvalid(`claim ${name}'s prefix must contain a name, have no control characters, and end with the delimiter its issuer uses: "/", ":", "|" or "."`);
}

export function claimValues(value: ClaimValue | undefined): string[] {
  return value === undefined || isClaimPrefix(value) ? [] : typeof value === 'string' ? [value] : value;
}

export function shownClaim(value: ClaimValue): string {
  return isClaimPrefix(value) ? `starts with ${value.prefix}` : claimValues(value).join(', ');
}

const EVENT_REFS: Record<string, { prefix: string; why: string }> = {
  release: { prefix: 'refs/tags/', why: 'a release runs at its tag: refs/tags/<tag>' },
  schedule: { prefix: 'refs/heads/', why: 'a schedule runs on the default branch: refs/heads/<branch>' },
  workflow_run: { prefix: 'refs/heads/', why: 'a workflow_run runs on the default branch: refs/heads/<branch>' },
  pull_request: { prefix: 'refs/heads/', why: 'a pull request matches by the branch it merges into: refs/heads/<branch>' },
};

function checkGitHub(profile: WorkloadProfile, claims: BindingClaims): void {
  for (const id of ['repository_owner_id', 'repository_id']) {
    const value = claims[id];
    if (value !== undefined && !DIGITS.test(value as string)) throw new BindingInvalid(`${id} is GitHub's numeric ID, not a name`);
  }
  if (claims.environment !== undefined && !ENVIRONMENT.test(claims.environment as string)) {
    throw new BindingInvalid('environment is a GitHub environment\'s name: at most 255 characters, no control character, no space at either end');
  }
  const events = claimValues(claims.event_name);
  const ref = claims.ref as string;
  if (!REF.test(ref)) throw new BindingInvalid('ref is a full ref: refs/heads/<branch> or refs/tags/<tag>');
  for (const event of events) {
    const rule = EVENT_REFS[event];
    if (rule !== undefined && !ref.startsWith(rule.prefix)) throw new BindingInvalid(rule.why);
  }
  const workflow = claims.workflow_ref as string | undefined;
  if (profile === 'github') {
    if (!WORKFLOW.test(workflow!) || !workflow!.endsWith(`@${ref}`)) {
      throw new BindingInvalid('workflow_ref is <owner>/<repository>/.github/workflows/<file>@<ref>, at the binding\'s ref');
    }
    return;
  }
  if (!WORKFLOW.test(claims.job_workflow_ref as string)) {
    throw new BindingInvalid('job_workflow_ref is <owner>/<repository>/.github/workflows/<file>@<ref>');
  }
  if (!SHA.test(claims.job_workflow_sha as string)) throw new BindingInvalid('job_workflow_sha is the called workflow\'s full commit SHA');
  if (workflow !== undefined && !WORKFLOW.test(workflow)) {
    throw new BindingInvalid('workflow_ref, which narrows the binding to one caller, is <owner>/<repository>/.github/workflows/<file>@<ref>');
  }
}

function checkGitLab(claims: BindingClaims): void {
  for (const id of ['namespace_id', 'project_id']) {
    if (!DIGITS.test(claims[id] as string)) throw new BindingInvalid(`${id} is GitLab's numeric ID, not a path`);
  }
  if (claims.ref_type !== 'branch' && claims.ref_type !== 'tag') throw new BindingInvalid('ref_type is branch or tag');
  if ((claims.ref as string).startsWith('refs/')) throw new BindingInvalid('GitLab\'s ref is the branch or tag name, without refs/');
}

export function claimAt(claims: JsonObject, name: string): JsonValue | undefined {
  const parts = name.split('.');
  let found: JsonValue | undefined;
  let readings = 0;
  const walk = (at: JsonValue | undefined, from: number): void => {
    if (readings > 1) return;
    if (from === parts.length) {
      found = at;
      readings++;
      return;
    }
    if (typeof at !== 'object' || at === null || Array.isArray(at)) return;
    for (let to = from + 1; to <= parts.length; to++) {
      const key = parts.slice(from, to).join('.');
      if (Object.hasOwn(at, key)) walk((at as JsonObject)[key], to);
    }
  };
  walk(claims, 0);
  return readings === 1 ? found : undefined;
}

export function differingClaims(profile: WorkloadProfile, expected: BindingClaims, token: JsonObject): string[] {
  const github = profile.startsWith('github');
  const claims = github ? atBaseBranch(token) : token;
  return Object.entries(expected)
    .filter(([name, value]) => {
      const actual = claimAt(claims, name);
      if (typeof actual !== 'string') return true;
      if (isClaimPrefix(value)) {
        const stored = PROFILE_SPECS[profile]?.prefixes && Object.keys(value).length === 1 && CLAIM_PREFIX.test(value.prefix);
        return !(stored && actual.length > value.prefix.length && actual.startsWith(value.prefix));
      }
      if (typeof value !== 'string' && !Array.isArray(value)) return true;
      if (github && name === 'environment') return actual.toLowerCase() !== (value as string).toLowerCase();
      return !claimValues(value).includes(actual);
    })
    .map(([name]) => name);
}

function atBaseBranch(claims: JsonObject): JsonObject {
  const { event_name: event, ref, base_ref: base, workflow_ref: workflow } = claims;
  if (event !== 'pull_request' || typeof ref !== 'string' || typeof base !== 'string' || base === '') return claims;
  const at = `refs/heads/${base}`;
  const file = typeof workflow === 'string' && workflow.endsWith(`@${ref}`) ? `${workflow.slice(0, workflow.length - ref.length)}${at}` : workflow;
  return { ...claims, ref: at, workflow_ref: file };
}

export function canonicalClaims(claims: BindingClaims): string {
  return JSON.stringify(Object.fromEntries(Object.entries(claims).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))));
}

export function checkFetchUrl(
  value: string,
  what: string,
  options: { allowLoopback?: boolean; path: boolean; query: boolean },
): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new BindingInvalid(`${what} is not a URL`);
  }
  if (url.username !== '' || url.password !== '') throw new BindingInvalid(`${what} carries no user or password`);
  if (url.hash !== '' || (!options.query && url.search !== '')) throw new BindingInvalid(`${what} has no ${options.query ? 'fragment' : 'query or fragment'}`);
  if (!options.path && url.pathname !== '/') throw new BindingInvalid(`${what} has no path`);
  if (url.href !== value && url.href !== `${value}/`) throw new BindingInvalid(`${what} must be written as a plain URL: ${url.href}`);
  const host = url.hostname;
  const loopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]';
  if (options.allowLoopback === true && loopback) return url;
  if (url.protocol !== 'https:') throw new BindingInvalid(`${what} must use https`);
  if (url.port !== '' && url.port !== '443') throw new BindingInvalid(`${what} must use port 443`);
  if (addressLiteral(host)) throw new BindingInvalid(`${what} names a host, not an IP address`);
  if (!isPublicHost(host)) throw new BindingInvalid(`${what} must be a public host name`);
  return url;
}

export type Preset = { profile: BearerProfile; claims: BindingClaims };

export function fullRef(kind: 'branch' | 'tag', name: string): string {
  return `refs/${kind === 'branch' ? 'heads' : 'tags'}/${name}`;
}

export function githubEventsAt(kind: 'branch' | 'tag'): string[] {
  return GITHUB_EVENTS.filter((event) => EVENT_REFS[event] === undefined || EVENT_REFS[event].prefix === fullRef(kind, ''));
}

export function workflowRef(repository: string, file: string, ref: string): string {
  return `${repository}/.github/workflows/${file.replace(/^\.github\/workflows\//, '')}@${ref}`;
}

export type Starts<One extends string, Many extends string> =
  | ({ [K in One]: string } & { [K in Many]?: never })
  | ({ [K in Many]: string[] } & { [K in One]?: never });

function started(input: JsonObject, one: string, many: string): ClaimValue {
  const single = input[one];
  const list = input[many];
  if (single !== undefined && list !== undefined) throw new BindingInvalid(`name ${one} or ${many}, not both`);
  if (single !== undefined) return single as string;
  if (list === undefined) throw new BindingInvalid(`name ${one} or ${many}`);
  return list as string[];
}

export function githubWorkflow(input: {
  repository: string;
  repositoryId: string;
  ownerId: string;
  workflow: string;
  ref: string;
  environment?: string;
} & Starts<'event', 'events'>): Preset {
  return {
    profile: 'github',
    claims: {
      repository_owner_id: input.ownerId,
      repository_id: input.repositoryId,
      workflow_ref: workflowRef(input.repository, input.workflow, input.ref),
      ref: input.ref,
      event_name: started(input, 'event', 'events'),
      ...inEnvironment(input.environment),
    },
  };
}

function inEnvironment(environment: string | undefined): BindingClaims {
  return environment === undefined ? {} : { environment };
}

export function githubReusable(input: {
  repositoryId: string | null;
  ownerId: string;
  ref: string;
  called: string;
  sha: string;
  caller?: { repository: string; workflow: string };
  environment?: string;
} & Starts<'event', 'events'>): Preset {
  const claims: BindingClaims = {
    repository_owner_id: input.ownerId,
    ...(input.repositoryId === null ? {} : { repository_id: input.repositoryId }),
    ref: input.ref,
    event_name: started(input, 'event', 'events'),
    job_workflow_ref: input.called,
    job_workflow_sha: input.sha,
    ...inEnvironment(input.environment),
  };
  if (input.caller !== undefined) claims.workflow_ref = workflowRef(input.caller.repository, input.caller.workflow, input.ref);
  return { profile: input.repositoryId === null ? 'github-reusable-organization' : 'github-reusable', claims };
}

export function gitlabProject(input: {
  namespaceId: string;
  projectId: string;
  refType: 'branch' | 'tag';
  ref: string;
} & Starts<'source', 'sources'>): Preset {
  return {
    profile: 'gitlab',
    claims: {
      namespace_id: input.namespaceId,
      project_id: input.projectId,
      ref_type: input.refType,
      ref: input.ref,
      pipeline_source: started(input, 'source', 'sources'),
    },
  };
}

export const MAX_TOKEN_MINUTES = 1440;

export const MAX_READ_PLACES = 64;
export const MAX_READ_KEYS = 256;
export const MAX_SOURCES = 16;
export const MAX_REPLICAS = 64;

export const CREDENTIAL_NAME = /^[a-z][a-z0-9-]{0,31}$/;

function integer(value: unknown, name: string, min: number, max: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < min || (value as number) > max) {
    throw new BindingInvalid(`${name} is a whole number from ${min} to ${max}`);
  }
  return value as number;
}

function sortedUnique(values: readonly string[]): string[] {
  return [...new Set(values)].sort();
}

function uuidList(value: unknown, what: string, max: number): string[] {
  if (!Array.isArray(value) || value.length > max || value.some((id) => typeof id !== 'string' || !UUID.test(id.toLowerCase()))) {
    throw new BindingInvalid(`${what} lists at most ${max} IDs`);
  }
  return sortedUnique(value.map((id: string) => id.toLowerCase()));
}

function checkReads(value: unknown): BindingReads | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new BindingInvalid('reads maps environment IDs to { keys }');
  const entries = Object.entries(value as JsonObject);
  if (entries.length > MAX_READ_PLACES) throw new BindingInvalid(`reads names at most ${MAX_READ_PLACES} environments`);
  const reads: Record<string, { keys?: readonly string[] | '*' }> = {};
  const seen = new Set<string>();
  for (const [environment, entry] of entries) {
    const id = environment.toLowerCase();
    if (!UUID.test(id)) throw new BindingInvalid(`reads names environments by ID: ${environment} is none`);
    if (seen.has(id)) throw new BindingInvalid(`reads names ${id} twice`);
    seen.add(id);
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) throw new BindingInvalid('each environment of reads is { keys }');
    const { keys, ...rest } = entry as JsonObject;
    if (Object.keys(rest).length > 0) throw new BindingInvalid(`each environment of reads holds keys, not ${Object.keys(rest).join(', ')}`);
    if (keys !== undefined) {
      const listed = keys === '*' ? '*' : uuidList(keys, 'reads.keys', MAX_READ_KEYS);
      if (listed === '*' || listed.length > 0) reads[id] = { keys: listed };
    }
  }
  return Object.keys(reads).length === 0 ? undefined : reads;
}

export function checkPolicy(profile: WorkloadProfile, input: unknown, options: { service: string; uploaded?: boolean }): BindingPolicy {
  if (input === undefined || input === null) input = {};
  if (typeof input !== 'object' || Array.isArray(input)) throw new BindingInvalid('a policy is an object');
  const given = input as JsonObject;
  const { policyFields: allowed, requiredPolicy, keyAudience, defaults } = PROFILE_SPECS[profile];
  const extra = Object.keys(given).filter((name) => given[name] !== undefined && !allowed.includes(name as PolicyField));
  if (extra.length > 0) throw new BindingInvalid(`a ${profile} binding's policy holds ${allowed.join(', ') || 'nothing'}, not ${extra.join(', ')}`);
  const policy: { -readonly [K in PolicyField]?: BindingPolicy[K] } = {};

  if (given.audience !== undefined) {
    if (typeof given.audience !== 'string' || given.audience === '' || given.audience.length > 400 || /\p{Cc}|^\s|\s$/u.test(given.audience)) {
      throw new BindingInvalid('audience is the exact audience the platform puts in its tokens');
    }
    policy.audience = given.audience;
  } else if (requiredPolicy === 'audience') {
    throw new BindingInvalid(`a ${profile} binding names the audience its platform puts in its tokens: ${profile} lets no caller choose one`);
  }
  if (given.keyAudience !== undefined && typeof given.keyAudience !== 'boolean') throw new BindingInvalid('keyAudience is true or false');
  if (keyAudience) {
    if (given.keyAudience === false) {
      throw new BindingInvalid(`a ${profile} binding's tokens name the session's key in their audience: ${profile} lets its caller choose one, so a copied token works for no other key`);
    }
    policy.keyAudience = true;
  } else if (given.keyAudience === true) policy.keyAudience = true;
  if (given.reads !== undefined) {
    const reads = checkReads(given.reads);
    if (reads !== undefined) policy.reads = reads;
  }
  if (given.sources !== undefined) {
    if (!Array.isArray(given.sources) || given.sources.length > MAX_SOURCES) throw new BindingInvalid(`sources lists at most ${MAX_SOURCES} CIDRs`);
    const sources = sortedUnique(given.sources.map((source: unknown) => {
      const block = typeof source === 'string' ? parseCidr(source) : null;
      if (block === null) throw new BindingInvalid(`sources lists CIDRs, such as 162.220.232.0/24 or 2001:db8::/32: ${String(source)} is none`);
      return block.text;
    }));
    if (sources.length > 0) policy.sources = sources;
  }
  const number = (name: 'sessionHours' | 'sessionDays' | 'overlapMinutes' | 'replicas' | 'tokenMinutes', min: number, max: number) => {
    if (given[name] === undefined) return;
    const value = integer(given[name], name, min, max);
    if (name === 'replicas' || value !== defaults[name]) policy[name] = value;
  };
  number('sessionHours', 1, 168);
  number('sessionDays', 1, 90);
  number('overlapMinutes', 1, 60);
  number('replicas', 1, MAX_REPLICAS);
  number('tokenMinutes', 1, MAX_TOKEN_MINUTES);
  if (requiredPolicy === 'replicas' && policy.replicas === undefined) {
    throw new BindingInvalid('an enrollment binding says how many replicas run, its replicas: a code admits twice that many sessions');
  }
  if (given.mintedBy !== undefined) {
    const named = typeof given.mintedBy === 'string' ? (given.mintedBy.startsWith('token:') ? given.mintedBy : `token:${given.mintedBy}`) : '';
    if (!isServiceMember(named)) throw new BindingInvalid('mintedBy names a service account');
    if (named === options.service) throw new BindingInvalid(`mintedBy names another service than ${shownMember(options.service)}: a session of its own would mint codes for itself`);
    policy.mintedBy = named;
  }
  for (const flag of ['approve', 'unsignedUploads', 'repeats'] as const) {
    if (given[flag] === undefined) continue;
    if (typeof given[flag] !== 'boolean') throw new BindingInvalid(`${flag} is true or false`);
    if (given[flag]) policy[flag] = true;
  }
  if (policy.repeats === true && policy.keyAudience === true) {
    throw new BindingInvalid("repeats is for an issuer that fixes the audience and hands the same token out again: a token that names the session's key is never spent already");
  }
  if (given.tokenMinutes !== undefined && policy.repeats !== true) {
    throw new BindingInvalid('tokenMinutes is for a binding whose tokens repeat: one that spends its tokens takes each once, within the hour');
  }
  if (given.onContention !== undefined) {
    if (given.onContention !== 'freeze' && given.onContention !== 'alert') throw new BindingInvalid('onContention is freeze or alert');
    if (given.onContention === 'alert') policy.onContention = 'alert';
  }
  return policy;
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

export function policyText(policy: BindingPolicy): string {
  return canonicalJson(policy);
}

export type Cidr = { version: 4 | 6; bytes: Uint8Array; bits: number; text: string };

function ipv4(text: string): Uint8Array | null {
  const parts = text.split('.');
  if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9][0-9]{0,2})$/.test(part) || Number(part) > 255)) return null;
  return Uint8Array.from(parts.map(Number));
}

function ipv6(text: string): Uint8Array | null {
  const halves = text.toLowerCase().split('::');
  if (halves.length > 2) return null;
  const groups = halves.map((half) => (half === '' ? [] : half.split(':')));
  if (groups.flat().some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;
  const count = groups.flat().length;
  if (halves.length === 1 ? count !== 8 : count > 7) return null;
  const words = halves.length === 1 ? groups[0]! : [...groups[0]!, ...Array<string>(8 - count).fill('0'), ...groups[1]!];
  const bytes = new Uint8Array(16);
  words.forEach((word, i) => {
    const value = parseInt(word, 16);
    bytes[2 * i] = value >> 8;
    bytes[2 * i + 1] = value & 0xff;
  });
  return bytes;
}

export function parseAddress(text: string): { version: 4 | 6; bytes: Uint8Array } | null {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(text);
  if (mapped !== null) return parseAddress(mapped[1]!);
  const v4 = ipv4(text);
  if (v4 !== null) return { version: 4, bytes: v4 };
  const v6 = text.includes(':') ? ipv6(text) : null;
  return v6 === null ? null : { version: 6, bytes: v6 };
}

function ipv6Text(bytes: Uint8Array): string {
  const words = Array.from({ length: 8 }, (_, i) => (bytes[2 * i]! << 8) | bytes[2 * i + 1]!);
  let best = { at: -1, length: 0 };
  for (let i = 0; i < 8;) {
    if (words[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && words[j] === 0) j++;
    if (j - i > best.length) best = { at: i, length: j - i };
    i = j;
  }
  const hexes = words.map((word) => word.toString(16));
  if (best.length < 2) return hexes.join(':');
  return `${hexes.slice(0, best.at).join(':')}::${hexes.slice(best.at + best.length).join(':')}`;
}

export function parseCidr(text: string): Cidr | null {
  const slash = text.indexOf('/');
  if (slash < 0 || !/^(0|[1-9][0-9]{0,2})$/.test(text.slice(slash + 1))) return null;
  const address = parseAddress(text.slice(0, slash));
  const bits = Number(text.slice(slash + 1));
  if (address === null || bits > address.bytes.length * 8) return null;
  for (let bit = bits; bit < address.bytes.length * 8; bit++) {
    if ((address.bytes[bit >> 3]! >> (7 - (bit & 7))) & 1) return null;
  }
  const shown = address.version === 4 ? Array.from(address.bytes).join('.') : ipv6Text(address.bytes);
  return { ...address, bits, text: `${shown}/${bits}` };
}

export function addressWithin(address: string, sources: readonly string[]): boolean {
  const parsed = parseAddress(address);
  if (parsed === null) return false;
  return sources.some((source) => {
    const block = parseCidr(source);
    return block !== null && containsAddress(block, parsed);
  });
}

function containsAddress(block: Cidr, parsed: { version: 4 | 6; bytes: Uint8Array }): boolean {
  if (block.version !== parsed.version) return false;
  for (let bit = 0; bit < block.bits; bit++) {
    const mask = 1 << (7 - (bit & 7));
    if ((block.bytes[bit >> 3]! & mask) !== (parsed.bytes[bit >> 3]! & mask)) return false;
  }
  return true;
}

const SPECIAL = [
  '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16',
  '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.88.99.0/24', '192.168.0.0/16',
  '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
  '2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20',
].map((cidr) => parseCidr(cidr)!);

export function isPublicAddress(address: string): boolean {
  const parsed = parseAddress(address);
  if (parsed === null) return false;
  if (address.includes(':') && (parsed.version !== 6 || (parsed.bytes[0]! >> 5) !== 1)) return false;
  return !SPECIAL.some((block) => containsAddress(block, parsed));
}

export function canonicalHost(host: string): string {
  return host.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.+$/, '');
}

function addressLiteral(host: string): boolean {
  return host.includes(':') || /^[0-9.]+$/.test(host);
}

export function isPublicHost(host: string): boolean {
  const name = canonicalHost(host);
  if (addressLiteral(name)) return isPublicAddress(name);
  return name.includes('.') && !/(^|\.)(localhost|local|internal|localdomain|home\.arpa)$/.test(name);
}

export function freezeTarget(text: string): string | null {
  if (text === 'instance') return text;
  const colon = text.indexOf(':');
  if (colon < 0) return null;
  const kind = text.slice(0, colon);
  const rest = text.slice(colon + 1);
  switch (kind) {
    case 'token':
    case 'service':
      return isServiceMember(`token:${rest}`) ? `token:${rest}` : null;
    case 'binding':
    case 'session':
      return UUID.test(rest.toLowerCase()) ? `${kind}:${rest.toLowerCase()}` : null;
    case 'credential': {
      const [environment, name, ...more] = rest.split('/');
      if (more.length > 0 || environment === undefined || name === undefined) return null;
      return UUID.test(environment.toLowerCase()) && CREDENTIAL_NAME.test(name) ? `credential:${environment.toLowerCase()}/${name}` : null;
    }
    default:
      return null;
  }
}

export type WorkloadCaller = {
  readonly kind: 'workload';
  readonly principal: string;
  readonly credentialId: string;
  readonly bindingId: string;
  readonly profile: WorkloadProfile;
  readonly constraints: Constraints | null;
  readonly hdr: readonly string[] | null;
  readonly sourceIp: string | null;
};

export type WorkloadAlert = {
  readonly kind: 'enrolled' | 'contention' | 'limit' | 'expiring' | 'frozen' | 'unknown_key' | 'audit';
  readonly service: string;
  readonly binding: string | null;
  readonly session: string | null;
  readonly ip: string | null;
  readonly text: string;
};

export function enrollmentContended(
  roots: readonly { createdAt: Date; expiresAt: Date; revokedAt: Date | null }[],
  replicas: number, overlapMinutes: number, since: number, at: number,
): boolean {
  const from = Math.max(since, at - 3_600_000);
  let created = 0;
  const events = new Map<number, number>();
  for (const root of roots) {
    const start = root.createdAt.getTime();
    if (start > at) continue;
    if (start >= from && ++created > 4 * replicas) return true;
    const left = Math.max(start, from);
    const right = Math.min(root.expiresAt.getTime(), root.revokedAt?.getTime() ?? at, at);
    if (left >= right) continue;
    events.set(left, (events.get(left) ?? 0) + 1);
    events.set(right, (events.get(right) ?? 0) - 1);
  }
  let live = 0;
  let previous = from;
  let excess = 0;
  for (const [time, delta] of [...events].sort(([a], [b]) => a - b)) {
    excess += Math.max(0, live - replicas) * (time - previous);
    live += delta;
    previous = time;
  }
  return excess > overlapMinutes * replicas * 60_000;
}
