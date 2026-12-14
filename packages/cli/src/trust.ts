import { execFile } from 'node:child_process';

import { isJsonObject, parseJson, apiMember, CoffreError, shownMember, type BindingPlan, type BindingView, type JsonObject, type JsonValue, type KeysPlan, type WorkloadIds } from '@coffre/client';
import { credentialScopeInWords, ROLE_ID, type Role } from '@coffre/core/access';
import { UUID_PATTERN, asServicePrincipalId, type ServicePrincipalId } from '@coffre/core/brands';
import {
  BindingInvalid, checkPolicy, claimPrefix, claimValues, EVENT_EXPOSURE, fullRef, GITHUB_EVENTS, githubEventsAt, githubReusable, githubWorkflow,
  GITLAB_PIPELINE_SOURCES, gitlabProject, parseCidr, PROFILE_SPECS, shownClaim,
  type BindingClaims, type ClaimValue, type WorkloadProfile,
} from '@coffre/core/workloads';

import { errorCode, isJsonArray } from './boundary.ts';
import { flag, many, optionalFlag, text, UsageError, type Values } from './flags.ts';
import { listed } from './tty.ts';

const bindingOptions = {
  github: text, workflow: text, reusable: text, sha: text, 'any-repository': optionalFlag, 'github-environment': text,
  gitlab: text, 'gitlab-url': text, source: many, issuer: text, claim: many, 'claim-prefix': many,
  branch: text, tag: text, event: many, 'repository-id': text, 'owner-id': text, 'project-id': text, 'namespace-id': text,
  aws: text, 'role-id': text, kubernetes: text, uid: text, gcp: text,
  azure: optionalFlag, tenant: text, object: text, audience: text,
  fly: text, 'org-id': text, 'app-id': text, vercel: text, 'vercel-environment': text,
  enrollment: optionalFlag, cloudflare: optionalFlag, workload: optionalFlag,
  reads: many, 'session-hours': text, 'unsigned-uploads': optionalFlag, repeats: optionalFlag, 'token-minutes': text,
  replicas: text, 'minted-by': text, approve: optionalFlag, 'session-days': text, 'overlap-minutes': text, 'on-contention': text,
};

export type TrustFlags = Values<typeof bindingOptions>;
export const TRUST_OPTIONS = { ...bindingOptions, scope: many, label: text, replace: many, 'jwks-file': text, 'replace-keys': optionalFlag, apply: flag };

export type PolicyRequest = {
  audience?: string; reads?: Record<string, string[] | '*'>; sources?: string[]; sessionHours?: number; replicas?: number;
  sessionDays?: number; overlapMinutes?: number; mintedBy?: string; approve?: true; onContention?: 'freeze' | 'alert';
  unsignedUploads?: true; repeats?: true; tokenMinutes?: number;
};

export type BindingRequest = { profile: WorkloadProfile; issuer: string | null; claims: BindingClaims; policy?: PolicyRequest };
export type PlatformLookup = {
  awsRole(name: string): Promise<{ roleId: string; arn: string }>;
  kubernetesIssuer(): Promise<string>;
  kubernetesUid(namespace: string, name: string): Promise<string>;
  gcpUniqueId(email: string): Promise<string>;
};
export type Lookup = (input: { github?: string; gitlab?: string; gitlabUrl?: string }) => Promise<WorkloadIds>;

export const TRUST_USAGE = `usage: coffre trust <service>                       its trust bindings
       coffre trust <service> --github <owner>/<repo> --workflow <file> (--branch <b> | --tag <t>)
                    [--event push,workflow_dispatch,schedule,release,pull_request,workflow_run]
                    [--github-environment <name>]
       coffre trust <service> --github <owner>/<repo> --reusable <owner>/<repo>/.github/workflows/<file>@<ref>
                    --sha <commit> (--branch <b> | --tag <t>) [--event …] [--github-environment <name>]
       coffre trust <service> --github <owner> --reusable … --any-repository
       coffre trust <service> --gitlab <group>/<project> (--branch <b> | --tag <t>)
                    [--source push,web,schedule] [--gitlab-url <url>]
       coffre trust <service> --issuer <url> --claim sub=<subject> [--claim <name>=<value> …]
       coffre trust <service> --issuer <url> --claim-prefix sub=<segment>/<segment>/ [--claim …]
       coffre trust <service> --issuer <iss> --jwks-file <path> --claim sub=<subject> [--claim …]
       coffre trust <service> --issuer <iss> --replace-keys --jwks-file <path>
         IDs, when the lookup cannot see a private repository, owner or project:
                    [--repository-id <n> --owner-id <n>] [--project-id <n> --namespace-id <n>]
         [--scope <path>=<role>,…] [--label <text>] [--replace <binding-id>] [--apply]
         --scope is what its runs reach, as market/dev=developer: at most what the account holds,
         all of it unless told, and nothing it is given later
         --event and --source take one or more, push alone unless told; a pull request matches
         by the branch it merges into
         --github-environment takes only the jobs that run in that GitHub environment, under its
         protection rules
         --claim names a nested claim by its path: kubernetes.io.serviceaccount.uid=<uid>
         --claim-prefix takes, on an --issuer binding, a claim that starts with the prefix and goes on:
         sub=org/7/project/42/ takes org/7/project/42/thread/9, never org/7/project/423/…; a
         prefix ends with /, :, | or .
         --jwks-file uploads the issuer's public keys, a JWKS, for an issuer coffre cannot fetch them
         from, such as a private Kubernetes cluster's (kubectl get --raw /openid/v1/jwks): then
         --issuer is any string its tokens name, and coffre asks it nothing
         --replace-keys gives every binding of the service on --issuer the keys of --jwks-file, as
         when the issuer rotates its keys: a set that holds the old and the new takes tokens of both
       coffre untrust <service> <binding-id> [--apply]   shows the CI runs it would cut off; --apply removes it
A service account, service:<name>, signs in by OIDC this way, its CI's ID token matched by a trust
binding, with no stored secret; or, for CI without OIDC, with a bearer token: coffre tokens issue <service>.

A workload signs in for a key-bound session, by its platform's proof:
       coffre trust <service> --aws arn:aws:iam::<account>:role/<name> [--role-id AROA…]
       coffre trust <service> --kubernetes <namespace>/<service-account> [--issuer <url>] [--uid <uid>]
                    [--jwks-file <path>] [--claim <name>=<value> …]
       coffre trust <service> --gcp <service-account-email | unique-id> [--claim …]
       coffre trust <service> --azure --tenant <tenant-id> --object <object-id> --audience <app-id-uri>
       coffre trust <service> --azure --tenant <tenant-id> --object <object-id> --audience <the API's client ID>
                    --issuer https://login.microsoftonline.com/<tenant-id>/v2.0   for an API that takes v2 tokens
                    [--claim …]
       coffre trust <service> --fly <organization> --org-id <id> --app-id <id> [--claim …]
       coffre trust <service> --vercel <team> --owner-id team_… --project-id prj_…
                    [--vercel-environment production] [--issuer https://oidc.vercel.com] [--claim …]
       coffre trust <service> --enrollment --replicas <n> [--minted-by <service>] [--approve]
                    [--session-days 30] [--overlap-minutes 15] [--on-contention freeze|alert]
       coffre trust <service> --cloudflare
       coffre trust <service> (--github … | --gitlab … | --issuer …) --workload
         and, for any of them:
                    [--reads <project>/<env>=<KEY>,… | <project>/<env>=*] [--source <cidr> …]
                    [--session-hours 24] [--unsigned-uploads]
         and, for --issuer … --workload, whose issuer hands out the same token until it expires:
                    [--repeats [--token-minutes 60]]
         --aws, --kubernetes and --gcp look up the IDs they bind with the aws, kubectl and gcloud you
         are signed in to; --role-id, --uid and a unique ID skip the lookup
         --reads lists the values its sessions may read, which its platform then holds: every other
         key they use through coffre, never read
         --source takes CIDRs its sessions must come from; with --gitlab, push, web and schedule
         remain pipeline sources
         --workload makes a CI run's binding one for a key-bound session; without it, --github,
         --gitlab and --issuer make one for /api/auth/oidc's five-minute bearer credential
         --repeats never spends a token, so the same one signs in again, for any key, until its exp:
         it must live --token-minutes at most, iat to exp (60 unless set, 1440 at most), and each
         session it makes ends at its exp`;

export function serviceMember(value: string): ServicePrincipalId {
  const member = apiMember(value);
  return asServicePrincipalId(member.startsWith('token:') ? member : `token:${member}`);
}

function listOf(values: string[] | undefined): string[] | undefined {
  return values === undefined ? undefined : [...new Set(values.flatMap((value) => value.split(',')).map((value) => value.trim()).filter((value) => value !== ''))];
}

export function scopeFrom(values: string[] | undefined, flagName = '--scope'): Record<string, Role> | undefined {
  const pairs = listOf(values);
  if (pairs === undefined) return undefined;
  return Object.fromEntries(pairs.map((pair) => {
    const [path, role, ...rest] = pair.split('=');
    if (!path || role === undefined || rest.length > 0 || !ROLE_ID.test(role)) {
      throw new UsageError(`${flagName} takes <project>[/<environment>]=<role>, a role \`coffre roles\` lists, such as viewer or developer; not "${pair}"`);
    }
    return [path, role];
  }));
}

export const reaches = (scope: Record<string, string> | null): string => (scope === null ? 'all its account holds' : credentialScopeInWords(scope));

export function describeEvents(binding: Pick<BindingPlan, 'profile' | 'claims'>): string | null {
  const spec = PROFILE_SPECS[binding.profile];
  if (spec?.eventClaim === undefined) return null;
  const gitlab = binding.profile === 'gitlab';
  const chosen = claimValues(binding.claims[spec.eventClaim.name]);
  const tag = gitlab ? binding.claims.ref_type === 'tag' : typeof binding.claims.ref === 'string' && binding.claims.ref.startsWith('refs/tags/');
  const all: readonly string[] = gitlab ? spec.eventClaim.values : githubEventsAt(tag ? 'tag' : 'branch').filter((event) => EVENT_EXPOSURE[event] === undefined);
  const others = all.filter((value) => !chosen.includes(value));
  const [what, flagName] = gitlab ? ['pipelines', '--source'] : ['runs', '--event'];
  const accepts = `Accepts ${what} started by ${listed(chosen, 'and')}.`;
  const lines = [others.length === 0 ? accepts : `${accepts} Not by ${listed(others, 'or')}: add them with ${flagName}, as ${flagName} ${[...chosen, ...others].join(',')}.`];
  for (const event of chosen) if (EVENT_EXPOSURE[event] !== undefined) lines.push(`${event}: ${EVENT_EXPOSURE[event]}`);
  return lines.join('\n');
}

type Platform = Extract<(typeof PROFILE_SPECS)[WorkloadProfile], { bearer: false }>['profile'];
const URN_ISSUERS: ReadonlySet<string> = new Set(Object.values(PROFILE_SPECS).flatMap(({ issuer }) => (issuer.kind === 'urn' ? [issuer.url] : [])));

const PLATFORM_ONLY: Partial<Record<keyof TrustFlags, readonly string[]>> = {
  'role-id': ['aws'], uid: ['kubernetes'], tenant: ['azure'], object: ['azure'], audience: ['azure'],
  'org-id': ['fly'], 'app-id': ['fly'], 'vercel-environment': ['vercel'], 'owner-id': ['github', 'vercel'], 'project-id': ['gitlab', 'vercel'],
};

const CI_ONLY = ['workflow', 'reusable', 'sha', 'any-repository', 'github-environment', 'gitlab-url', 'branch', 'tag', 'event', 'repository-id', 'namespace-id'] as const satisfies readonly (keyof TrustFlags)[];

const POLICY_FLAGS = {
  reads: 'reads', source: 'sources', 'session-hours': 'sessionHours', 'unsigned-uploads': 'unsignedUploads',
  repeats: 'repeats', 'token-minutes': 'tokenMinutes', replicas: 'replicas', 'minted-by': 'mintedBy',
  approve: 'approve', 'session-days': 'sessionDays', 'overlap-minutes': 'overlapMinutes', 'on-contention': 'onContention',
} as const satisfies Partial<Record<keyof TrustFlags, keyof PolicyRequest>>;

export async function bindingFrom(
  flags: TrustFlags, lookup: Lookup, options: { service?: string; platforms?: PlatformLookup; uploaded?: boolean } = {},
): Promise<BindingRequest> {
  const platforms = PLATFORMS.filter((name) => flags[name] !== undefined && flags[name] !== false);
  const named = [...platforms, ...(['github', 'gitlab'] as const).filter((name) => flags[name] !== undefined)];
  if (named.length === 0 && flags.issuer === undefined) {
    throw new Error(`name one of --github, --gitlab or --issuer, or a workload's platform: ${PLATFORMS.map((name) => `--${name}`).join(', ')}`);
  }
  if (named.length > 1) throw new Error(`name one platform, not ${named.map((name) => `--${name}`).join(' and ')}`);
  const kind = named[0] ?? 'issuer';
  const flagsByName: Record<string, TrustFlags[keyof TrustFlags]> = flags;
  for (const [flagName, kinds] of Object.entries(PLATFORM_ONLY)) {
    if (Object.hasOwn(flags, flagName) && flagsByName[flagName] !== undefined && !kinds.includes(kind)) throw new Error(`--${flagName} is ${kinds.map((name) => `--${name}`).join(' or ')}'s`);
  }
  if (flags['claim-prefix'] !== undefined && named.length > 0) throw new Error(`--claim-prefix is a custom binding's, --issuer's: --${kind} pins IDs its platform never reuses`);
  if (flags.issuer !== undefined && named.length > 0 && !['kubernetes', 'azure', 'vercel'].includes(kind)) {
    throw new Error(`--issuer names a custom binding's issuer, or a cluster's, a tenant's or a team's: --${kind} names its own`);
  }
  const given = listOf(flags.source);
  const cidrs = given?.filter((value) => /[./:]/.test(value));
  const pipelines = given?.filter((value) => !/[./:]/.test(value));
  for (const cidr of cidrs ?? []) if (parseCidr(cidr) === null) throw new Error(`--source takes CIDRs, such as 162.220.232.0/24 or 2001:db8::/32: ${cidr} is none`);
  const policy = policyFrom(flags, cidrs);

  const [platform] = platforms;
  if (platform !== undefined) {
    if (flags.workload === true) throw new Error(`--${kind} makes a workload's binding: --workload is for --github, --gitlab and --issuer`);
    const ci = CI_ONLY.find((flagName) => flags[flagName] !== undefined);
    if (ci !== undefined) throw new Error(`--${ci} says which CI runs a --github or --gitlab binding takes: --${kind} has none`);
    if (pipelines !== undefined && pipelines.length > 0) throw new Error(`--source takes CIDRs, such as 162.220.232.0/24: ${pipelines.join(', ')} is none`);
    const binding = await platformBinding(platform, flags, options.platforms ?? platformLookup());
    return checked(binding, { ...binding.policy, ...policy }, options.service, options.uploaded === true);
  }

  const events = listOf(flags.event);
  if (flags.github === undefined && events !== undefined) throw new Error("--event is a GitHub run's: --source names a GitLab pipeline's");
  if (flags.github === undefined && flags['github-environment'] !== undefined) throw new Error('--github-environment narrows a GitHub binding: name the repository with --github');
  if (flags.gitlab === undefined && pipelines !== undefined && pipelines.length > 0) throw new Error(`--source is a GitLab pipeline's, or a CIDR: ${pipelines.join(', ')} is neither`);
  for (const event of events ?? []) if (!GITHUB_EVENTS.some((known) => known === event)) throw new Error(`--event takes ${GITHUB_EVENTS.join(', ')}, not ${event}`);
  for (const source of pipelines ?? []) if (!GITLAB_PIPELINE_SOURCES.some((known) => known === source)) throw new Error(`--source takes ${GITLAB_PIPELINE_SOURCES.join(', ')}, or CIDRs, not ${source}`);
  const binding = flags.github !== undefined
    ? await github(flags, events ?? ['push'], lookup)
    : flags.gitlab !== undefined
      ? await gitlab(flags, pipelines !== undefined && pipelines.length > 0 ? pipelines : ['push'], lookup)
      : { profile: 'custom' as const, issuer: flags.issuer ?? null, claims: claimsFrom(flags) };
  if (flags.workload === true) return checked(binding, policy ?? {}, options.service, options.uploaded === true);
  if (policy !== undefined) {
    const flagName = Object.entries(POLICY_FLAGS).find(([, field]) => policy[field] !== undefined)?.[0];
    throw new Error(`--${flagName} is a key-bound session's: add --workload, for a binding that signs in at /api/auth/workload`);
  }
  return binding;
}

function policyFrom(flags: TrustFlags, sources: string[] | undefined): PolicyRequest | undefined {
  const policy: PolicyRequest = {};
  if (flags.reads !== undefined) policy.reads = readsFrom(flags.reads);
  if (sources !== undefined && sources.length > 0) policy.sources = sources;
  for (const flagName of ['session-hours', 'replicas', 'session-days', 'overlap-minutes', 'token-minutes'] as const) {
    const value = flags[flagName];
    if (value === undefined) continue;
    if (!/^\d{1,6}$/.test(value)) throw new Error(`--${flagName} takes a whole number, not ${value}`);
    policy[POLICY_FLAGS[flagName]] = Number(value);
  }
  if (flags['minted-by'] !== undefined) policy.mintedBy = serviceMember(flags['minted-by']);
  if (flags.approve === true) policy.approve = true;
  if (flags['unsigned-uploads'] === true) policy.unsignedUploads = true;
  if (flags.repeats === true) policy.repeats = true;
  const contention = flags['on-contention'];
  if (contention !== undefined) {
    if (contention !== 'freeze' && contention !== 'alert') throw new Error(`--on-contention takes freeze or alert, not ${contention}`);
    policy.onContention = contention;
  }
  return Object.keys(policy).length === 0 ? undefined : policy;
}

export function readsFrom(values: string[]): Record<string, string[] | '*'> {
  const reads: Record<string, string[] | '*'> = {};
  for (const value of values) {
    const at = value.indexOf('=');
    const [path, list] = at < 0 ? [value, ''] : [value.slice(0, at), value.slice(at + 1)];
    const keys = list.split(',').map((key) => key.trim()).filter((key) => key !== '');
    if (!/^[^/=\s]+\/[^/=\s]+$/.test(path) || keys.length === 0) throw new Error(`--reads takes <project>/<environment>=<KEY>,<KEY>, or <project>/<environment>=* for every key of it; not "${value}"`);
    if (Object.hasOwn(reads, path)) throw new Error(`--reads names ${path} twice: list its keys once, comma-separated`);
    if (keys.includes('*') && keys.length > 1) throw new Error(`--reads ${path}=* reads every key of it: name keys, or *, not both`);
    reads[path] = keys.includes('*') ? '*' : [...new Set(keys)].sort();
  }
  return reads;
}

function checked(binding: BindingRequest, policy: PolicyRequest, service: string | undefined, uploaded: boolean): BindingRequest {
  const allowed: readonly string[] = PROFILE_SPECS[binding.profile].policyFields;
  for (const [flagName, field] of Object.entries(POLICY_FLAGS)) {
    if (policy[field] !== undefined && !allowed.includes(field)) {
      const takes = Object.entries(POLICY_FLAGS).filter(([, each]) => allowed.includes(each)).map(([name]) => `--${name}`);
      throw new Error(`${/^[aeiou]/.test(binding.profile) ? 'an' : 'a'} ${binding.profile} binding takes ${takes.join(', ') || 'no policy flag'}, not --${flagName}`);
    }
  }
  try {
    checkPolicy(binding.profile, { ...policy, reads: undefined }, { service: service ?? '', uploaded });
  } catch (error) {
    if (error instanceof BindingInvalid) throw new Error(error.message);
    throw error;
  }
  return { ...binding, policy };
}

function claimsFrom(flags: TrustFlags): BindingClaims {
  const claims: BindingClaims = {};
  const pairs = [...(flags.claim ?? []).map((pair) => ['claim', pair] as const), ...(flags['claim-prefix'] ?? []).map((pair) => ['claim-prefix', pair] as const)];
  for (const [flagName, pair] of pairs) {
    const at = pair.indexOf('=');
    if (at <= 0) throw new Error(`--${flagName} takes <name>=<value>, not "${pair}"`);
    const [name, value] = [pair.slice(0, at), pair.slice(at + 1)];
    if (Object.hasOwn(claims, name)) throw new Error(`--claim and --claim-prefix name ${name} once: a claim matches exactly or by its prefix`);
    if (flagName === 'claim') {
      claims[name] = value;
      continue;
    }
    try {
      claims[name] = claimPrefix(name, value);
    } catch (error) {
      if (error instanceof BindingInvalid) throw new Error(`--claim-prefix ${name}=${value}: ${error.message}`);
      throw error;
    }
  }
  return claims;
}

const ROLE_ARN = /^arn:aws:iam::(\d{12}):role\/(?:[\w+=,.@-]+\/)*([\w+=,.@-]{1,64})$/;
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const DNS_SUBDOMAIN = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const GOOGLE_ACCOUNT = /^[a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9.-]*\.gserviceaccount\.com$/;

type PlatformContext = {
  flags: TrustFlags;
  lookup: PlatformLookup;
  extra: BindingClaims;
  claimed: (own: BindingClaims) => BindingClaims;
  required: (flagName: keyof TrustFlags, what: string) => string;
};

const PLATFORM_BUILDERS: Record<Platform, (ctx: PlatformContext) => Promise<BindingRequest> | BindingRequest> = {
  async aws({ flags, lookup, extra }) {
    if (Object.keys(extra).length > 0) throw new Error('an aws binding names the role alone: its proof carries no other claim');
    const [, account, name] = ROLE_ARN.exec(flags.aws ?? '') ?? [];
    if (!account || !name) throw new Error(`--aws takes a role's ARN, arn:aws:iam::<account>:role/<name>, not ${flags.aws}`);
    let roleId = flags['role-id'];
    if (roleId === undefined) {
      const found = await lookup.awsRole(name);
      if (found.arn !== flags.aws) throw new Error(`aws iam get-role finds ${found.arn}, not ${flags.aws}: sign in to the role's account, or add --role-id <AROA…>`);
      roleId = found.roleId;
    }
    return { profile: 'aws', issuer: null, claims: { account, role_id: roleId } };
  },
  async kubernetes({ flags, lookup, claimed }) {
    const [namespace, name, ...rest] = (flags.kubernetes ?? '').split('/');
    if (!namespace || !name || rest.length > 0 || !DNS_LABEL.test(namespace) || !DNS_SUBDOMAIN.test(name)) {
      throw new Error(`--kubernetes takes <namespace>/<service-account>, not ${flags.kubernetes}`);
    }
    const issuer = flags.issuer ?? (await lookup.kubernetesIssuer());
    const uid = flags.uid ?? (await lookup.kubernetesUid(namespace, name));
    return { profile: 'kubernetes', issuer, claims: claimed({ sub: `system:serviceaccount:${namespace}:${name}`, 'kubernetes.io.serviceaccount.uid': uid }) };
  },
  async gcp({ flags, lookup, claimed }) {
    const account = flags.gcp ?? '';
    const sub = /^\d+$/.test(account) ? account : GOOGLE_ACCOUNT.test(account) ? await lookup.gcpUniqueId(account) : null;
    if (sub === null) throw new Error(`--gcp takes a service account's email or unique ID, not ${account}`);
    return { profile: 'gcp', issuer: PROFILE_SPECS.gcp.issuer.url, claims: claimed({ sub }) };
  },
  azure({ flags, claimed, required }) {
    const tenant = required('tenant', "the managed identity's tenant ID");
    const object = required('object', "the managed identity's object ID");
    const audience = required('audience', "the application ID URI Entra mints its tokens for, the resource's audience");
    return { profile: 'azure', issuer: flags.issuer ?? `https://sts.windows.net/${tenant}/`, claims: claimed({ tid: tenant, oid: object }), policy: { audience } };
  },
  fly({ flags, claimed, required }) {
    if (!DNS_LABEL.test(flags.fly ?? '')) throw new Error(`--fly takes the organization's slug, as its tokens' issuer names it, not ${flags.fly}`);
    return { profile: 'fly', issuer: `https://oidc.fly.io/${flags.fly}`, claims: claimed({ org_id: required('org-id', "the organization's ID"), app_id: required('app-id', "the app's ID") }) };
  },
  vercel({ flags, claimed, required }) {
    if (!DNS_LABEL.test(flags.vercel ?? '')) throw new Error(`--vercel takes the team's slug, as its tokens' issuer names it, not ${flags.vercel}`);
    const claims = claimed({
      owner_id: required('owner-id', "the team's ID, from .vercel/project.json's orgId"),
      project_id: required('project-id', "the project's ID, from .vercel/project.json's projectId"),
      environment: flags['vercel-environment'] ?? 'production',
    });
    return { profile: 'vercel', issuer: flags.issuer ?? `https://oidc.vercel.com/${flags.vercel}`, claims };
  },
  enrollment({ extra }) {
    if (Object.keys(extra).length > 0) throw new Error('a enrollment binding names no claims: its proof carries none');
    return { profile: 'enrollment', issuer: null, claims: {} };
  },
  cloudflare({ extra }) {
    if (Object.keys(extra).length > 0) throw new Error('a cloudflare binding names no claims: its proof carries none');
    return { profile: 'cloudflare', issuer: null, claims: {} };
  },
};

const PLATFORMS = Object.keys(bindingOptions).filter((key): key is Platform => Object.hasOwn(PLATFORM_BUILDERS, key));

function platformBinding(platform: Platform, flags: TrustFlags, lookup: PlatformLookup): Promise<BindingRequest> | BindingRequest {
  const extra = claimsFrom(flags);
  return PLATFORM_BUILDERS[platform]({
    flags, lookup, extra,
    claimed: (own) => {
      const taken = Object.keys(extra).find((name) => Object.hasOwn(own, name));
      if (taken !== undefined) throw new Error(`--${platform} sets ${taken} from its own flags: --claim adds other claims`);
      return { ...extra, ...own };
    },
    required: (flagName, what) => {
      const value = flags[flagName];
      if (typeof value !== 'string' || value === '') throw new Error(`--${platform} names ${what}: --${flagName} <${what.split(' ').at(-1)}>`);
      return value;
    },
  });
}

export function platformLookup(): PlatformLookup {
  return {
    async awsRole(name) {
      const instead = 'add --role-id <AROA…>';
      const result = parsed(await run('aws', ['iam', 'get-role', `--role-name=${name}`, '--query', 'Role.[RoleId,Arn]', '--output', 'json'], instead), 'aws iam get-role', instead);
      const [roleId, arn] = isJsonArray(result) ? result : [];
      if (typeof roleId !== 'string' || !/^AROA[A-Z0-9]+$/.test(roleId) || typeof arn !== 'string') throw new Error(`aws iam get-role answered no role ID and ARN; ${instead}`);
      return { roleId, arn };
    },
    async kubernetesIssuer() {
      const instead = "add --issuer, the cluster's service account issuer";
      const result = parsed(await run('kubectl', ['get', '--raw', '/.well-known/openid-configuration'], instead), 'kubectl get --raw', instead);
      const issuer = isJsonObject(result) ? result.issuer : undefined;
      if (typeof issuer !== 'string' || issuer === '') throw new Error(`the cluster's discovery names no issuer; ${instead}`);
      return issuer;
    },
    async kubernetesUid(namespace, name) {
      const instead = 'add --uid <uid>';
      const uid = (await run('kubectl', ['get', 'serviceaccount', name, '--namespace', namespace, '--output', 'jsonpath={.metadata.uid}'], instead)).trim();
      if (!UUID_PATTERN.test(uid)) throw new Error(`kubectl answered no service account UID; ${instead}`);
      return uid;
    },
    async gcpUniqueId(email) {
      const instead = 'name it by its unique ID: --gcp <digits>';
      const id = (await run('gcloud', ['iam', 'service-accounts', 'describe', email, '--format=value(uniqueId)'], instead)).trim();
      if (!/^\d+$/.test(id)) throw new Error(`gcloud answered no unique ID; ${instead}`);
      return id;
    },
  };
}

function parsed(out: string, what: string, instead: string): JsonValue {
  try {
    return parseJson(out);
  } catch {
    throw new Error(`${what} answered what is not JSON; ${instead}`);
  }
}

function run(command: string, args: string[], instead: string): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(command, args, { encoding: 'utf8', timeout: 30_000, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
      if (error === null) return resolve(stdout);
      const what = `${command} ${args.slice(0, 2).join(' ')}`;
      const why = errorCode(error) === 'ENOENT' ? `${command} is not installed here`
        : error.killed ? `${what} did not answer within 30 s`
        : `${what} failed${stderr.trim() === '' ? '' : `: ${stderr.trim().split('\n')[0]?.slice(0, 200)}`}`;
      reject(new Error(`${why}; ${instead}`));
    });
  });
}

function refFrom(flags: TrustFlags, form: 'full' | 'name'): { ref: string; type: 'branch' | 'tag' } {
  const name = flags.branch ?? flags.tag;
  if (name === undefined || (flags.branch !== undefined && flags.tag !== undefined)) throw new Error('name one of --branch or --tag');
  const type = flags.branch !== undefined ? 'branch' : 'tag';
  return { ref: form === 'name' ? name : fullRef(type, name), type };
}

async function github(flags: TrustFlags, events: string[], lookup: Lookup): Promise<BindingRequest> {
  const { ref } = refFrom(flags, 'full');
  const environment = flags['github-environment'];
  const found = async (name: string, ids: string, flagsToAdd: string): Promise<Extract<WorkloadIds, { github: string }>> => {
    try {
      const answer = await lookup({ github: name });
      if (!('github' in answer)) throw new Error('not a GitHub repository or owner');
      return answer;
    } catch (error) {
      if (!(error instanceof CoffreError && error.status === 404)) throw error;
      throw new Error(`GitHub shows coffre nothing of ${name}: it is private, or not there. Get its IDs with\n  gh api ${name.includes('/') ? 'repos' : 'users'}/${name} --jq '${ids}'\nand add ${flagsToAdd}, to this coffre trust.`);
    }
  };
  const github = flags.github ?? '';
  const repository = async () => {
    if (flags['repository-id'] !== undefined && flags['owner-id'] !== undefined) return { github, repositoryId: flags['repository-id'], ownerId: flags['owner-id'] };
    const answer = await found(github, '"--repository-id \\(.id) --owner-id \\(.owner.id)"', 'the two flags it prints, --repository-id <n> --owner-id <n>');
    if (!('repositoryId' in answer)) throw new Error(`--github takes <owner>/<repo>, not ${flags.github}`);
    return answer;
  };
  if (flags.reusable !== undefined) {
    if (flags.sha === undefined) throw new Error('a reusable workflow is trusted at one commit: --sha <commit>');
    const called = { ref, events, called: flags.reusable, sha: flags.sha, ...(environment === undefined ? {} : { environment }) };
    const owner = github.split('/')[0] ?? '';
    const { github: name, repositoryId, ownerId } = flags['any-repository'] === true
      ? { github, repositoryId: null, ownerId: flags['owner-id'] ?? (await found(owner, '"--owner-id \\(.id)"', 'the flag it prints, --owner-id <n>')).ownerId }
      : await repository();
    const caller = flags.workflow === undefined ? {} : { caller: { repository: name, workflow: flags.workflow } };
    return { ...githubReusable({ ...called, ...caller, repositoryId, ownerId }), issuer: null };
  }
  if (flags.workflow === undefined) throw new Error('name the workflow file: --workflow deploy.yml');
  const { github: name, repositoryId, ownerId } = await repository();
  return { ...githubWorkflow({ repository: name, repositoryId, ownerId, workflow: flags.workflow, ref, events, ...(environment === undefined ? {} : { environment }) }), issuer: null };
}

async function gitlab(flags: TrustFlags, sources: string[], lookup: Lookup): Promise<BindingRequest> {
  const project = flags.gitlab ?? '';
  const { ref, type } = refFrom(flags, 'name');
  const ids = flags['project-id'] !== undefined && flags['namespace-id'] !== undefined
    ? { projectId: flags['project-id'], namespaceId: flags['namespace-id'] }
    : await lookup({ gitlab: project, ...(flags['gitlab-url'] === undefined ? {} : { gitlabUrl: flags['gitlab-url'] }) }).then((found) => {
        if (!('projectId' in found)) throw new Error('not a GitLab project');
        return found;
      }, (error: unknown) => {
        if (!(error instanceof CoffreError && error.status === 404)) throw error;
        const host = flags['gitlab-url'] === undefined ? '' : ` --hostname ${new URL(flags['gitlab-url']).host}`;
        throw new Error(`GitLab shows coffre nothing of ${project}: it is private, or not there. Get its IDs with\n  glab api${host} projects/${encodeURIComponent(project)} | jq -r '"--project-id \\(.id) --namespace-id \\(.namespace.id)"'\nand add the two flags it prints, --project-id <n> --namespace-id <n>, to this coffre trust.`);
      });
  return { ...gitlabProject({ namespaceId: ids.namespaceId, projectId: ids.projectId, refType: type, ref, sources }), issuer: flags['gitlab-url'] ?? null };
}

export function keySetFrom(text: string, path: string): { keys: JsonObject[] } {
  let value: JsonValue;
  try {
    value = parseJson(text);
  } catch {
    throw new Error(`${path} is not JSON: --jwks-file takes the issuer's key set, { "keys": [ … ] }`);
  }
  const keys = isJsonObject(value) ? value.keys : undefined;
  if (!Array.isArray(keys) || !keys.every(isJsonObject)) throw new Error(`${path} is no key set: --jwks-file takes { "keys": [ … ] }, as kubectl get --raw /openid/v1/jwks prints it`);
  return { keys };
}

export const keysLine = (binding: Pick<BindingPlan, 'jwksUri' | 'keys'>): string =>
  binding.keys == null ? binding.jwksUri : `uploaded: ${binding.keys.map((key) => `${key.kid ?? `thumbprint ${key.thumbprint}`} (${key.alg})`).join(', ')}`;

export type PolicyView = PolicyRequest & { keyAudience?: true };
type Described = Pick<BindingPlan, 'profile' | 'issuer' | 'jwksUri' | 'keys' | 'claims'> & { scope: BindingPlan['scope'] | null; policy?: PolicyView | null };

export function describeBinding(binding: Described): string[] {
  const width = Math.max(0, ...Object.keys(binding.claims).map((name) => name.length));
  const claims = Object.entries(binding.claims).map(([name, value], i) => `  ${i === 0 ? 'claims ' : '       '}  ${name.padEnd(width)}  ${shownClaim(value)}`);
  const signer = URN_ISSUERS.has(binding.issuer) ? [] : [`  issuer   ${binding.issuer}`, `  keys     ${keysLine(binding)}`];
  return [`  profile  ${binding.profile}`, ...signer, ...claims, `  reaches  ${credentialScopeInWords(binding.scope ?? {})}`, ...policyLines(binding.profile, binding.policy ?? null)];
}

const tokenLife = (minutes: number): string =>
  minutes === 60 ? 'an hour' : minutes % 60 === 0 ? `${minutes / 60} hours` : `${minutes} minute${minutes === 1 ? '' : 's'}`;

export function policyLines(profile: string, policy: PolicyView | null): string[] {
  if (policy === null) return [];
  const spec = Object.values(PROFILE_SPECS).find((item) => item.profile === profile);
  const uploads = policy.unsignedUploads === true ? '; streamed uploads no digest binds go through' : '';
  const sessions = profile === 'enrollment'
    ? `  sessions key-bound, each renewed every 30 s and ended at its code's expiry, ${policy.sessionDays ?? PROFILE_SPECS.enrollment.defaults.sessionDays} days after minting${uploads}`
    : profile === 'cloudflare' ? null : `  sessions key-bound, at most ${policy.sessionHours ?? spec?.defaults.sessionHours ?? 24} h from each proof${uploads}`;
  const lines = sessions === null ? [] : [sessions];
  if (policy.audience !== undefined) lines.push(`  audience ${policy.audience}`);
  else if (policy.keyAudience === true || spec?.keyAudience === true) lines.push("  audience names the session's key: <publicUrl>#jkt=<thumbprint>");
  const reads = Object.entries(policy.reads ?? {});
  if (reads.length === 0) lines.push('  reads    nothing: every secret value is used through coffre, never read');
  for (const [i, [place, keys]] of reads.entries()) {
    lines.push(`  ${i === 0 ? 'reads   ' : '        '} ${place}: ${keys === '*' ? 'every key, those made later included' : keys.join(', ')}, exposed if ${profile} is breached`);
  }
  if (policy.repeats === true) {
    lines.push(`  tokens   never spent: one signs in again, for any key, until its exp, ${tokenLife(policy.tokenMinutes ?? spec?.defaults.tokenMinutes ?? 60)} after its iat at most`);
  }
  if (policy.sources !== undefined) lines.push(`  from     ${policy.sources.join(', ')}`);
  if (profile === 'enrollment') {
    const minted = policy.mintedBy === undefined ? 'its managers' : `its managers and ${shownMember(policy.mintedBy)}`;
    lines.push(`  codes    minted by ${minted}, ${policy.sessionDays ?? PROFILE_SPECS.enrollment.defaults.sessionDays} days each; up to ${2 * (policy.replicas ?? 1)} sessions of ${policy.replicas} replica${policy.replicas === 1 ? '' : 's'}`);
    lines.push(`           ${policy.onContention === 'alert' ? 'alerts' : 'freezes'} when a copy contends past ${policy.overlapMinutes ?? PROFILE_SPECS.enrollment.defaults.overlapMinutes} minutes of overlap${policy.approve === true ? '; each session waits for approval' : ''}`);
  }
  return lines;
}

export function withheldLine(withheld: readonly string[] | undefined): string | null {
  return withheld === undefined || withheld.length === 0 ? null
    : `reads no sensitive value of ${withheld.join(', ')}: only one an Owner of ${withheld.length === 1 ? 'its project' : 'their projects'} issues does`;
}

export function describeKeys(member: string, plan: KeysPlan, saved: { bindings: readonly { id: string }[]; replaced: string[] } | null): string {
  const replaced = saved?.replaced ?? plan.replaces;
  const count = replaced.length === 1 ? 'binding' : `${replaced.length} bindings`;
  const unread = withheldLine(plan.withheld);
  return [
    saved === null
      ? `Would give ${shownMember(member)}'s ${count} on ${plan.issuer} these keys, each replaced by a binding the same but for them:`
      : `Gave ${shownMember(member)}'s ${count} on ${plan.issuer} these keys:`,
    `  keys     ${keysLine(plan)}`,
    ...replaced.map((id, i) => (saved === null ? `  replaces ${id}` : `  ${saved.bindings[i]?.id} replaces ${id}`)),
    ...(unread === null ? [] : [`  ${unread}`]),
    saved === null ? 'Credentials those bindings issued, five minutes each at most, would end at once.' : 'Credentials the bindings replaced issued have ended.',
  ].join('\n') + '\n';
}

export function describePlan(member: string, plan: BindingPlan & { policy?: PolicyView | null }, applied: { id: string } | null): string {
  const [who, how] = plan.policy == null ? ['CI runs', 'by OIDC'] : [runsOf(plan), 'for key-bound sessions'];
  const unread = withheldLine(plan.withheld);
  return [
    applied === null ? `Would trust ${who} to sign in as ${shownMember(member)}, ${how}:` : `Trusted ${who} to sign in as ${shownMember(member)}, ${how}, binding ${applied.id}:`,
    ...describeBinding(plan),
    ...plan.replaces.map((replaced) => `  replaces ${replaced.id}${replaced.why === 'keys_moved' ? ': the issuer moved its keys' : ''}`),
    ...(unread === null ? [] : [`  ${unread}`]),
  ].join('\n') + '\n';
}

function refName(ref: string): string {
  const [, kind, name] = /^refs\/(heads|tags)\/(.+)$/.exec(ref) ?? [];
  return kind === undefined ? ref : `${kind === 'heads' ? 'branch' : 'tag'} ${name}`;
}

type RunBuilder = (binding: Pick<BindingView, 'profile' | 'issuer' | 'claims'>, claims: Record<string, string | undefined>, on: (ref: string | undefined, how: ClaimValue | undefined) => string) => string;

const workflowOf = (ref: string) => /^([^/]+\/[^/]+)\/(?:\.github\/workflows\/)?(.+)@/.exec(ref);

const RUN_SUMMARIES: Record<WorkloadProfile, RunBuilder> = {
  github: (binding, claims, on) => {
    const [, repository, file] = workflowOf(claims.workflow_ref ?? '') ?? [];
    return `GitHub Actions runs of ${repository ?? `repository ${claims.repository_id}`}'s workflow ${file ?? '(any)'}, ${on(claims.ref, binding.claims.event_name)}`;
  },
  'github-reusable': (binding, claims, on) => {
    const [, repository, file] = workflowOf(claims.workflow_ref ?? '') ?? [];
    const callers = repository === undefined ? `repository ${claims.repository_id}` : `${repository}'s workflow ${file}`;
    const sha = claims.job_workflow_sha === undefined ? '' : ` at commit ${claims.job_workflow_sha.slice(0, 12)}`;
    return `GitHub Actions runs of ${callers} that call the reusable workflow ${claims.job_workflow_ref}${sha}, ${on(claims.ref, binding.claims.event_name)}`;
  },
  'github-reusable-organization': (binding, claims, on) => {
    const sha = claims.job_workflow_sha === undefined ? '' : ` at commit ${claims.job_workflow_sha.slice(0, 12)}`;
    return `GitHub Actions runs of any repository of owner ${claims.repository_owner_id} that call the reusable workflow ${claims.job_workflow_ref}${sha}, ${on(claims.ref, binding.claims.event_name)}`;
  },
  gitlab: (binding, claims, on) => {
    const ref = claims.ref === undefined ? undefined : `${claims.ref_type === 'tag' ? 'refs/tags' : 'refs/heads'}/${claims.ref}`;
    const where = binding.issuer === 'https://gitlab.com' ? '' : ` on ${binding.issuer}`;
    return `GitLab pipelines of project ${claims.project_id} (namespace ${claims.namespace_id})${where}, ${on(ref, binding.claims.pipeline_source)}`;
  },
  custom: (binding) => `runs whose ID token, from ${binding.issuer}, says ${Object.entries(binding.claims).map(([name, value]) => (typeof value === 'string' ? `${name}=${value}` : `${name} ${shownClaim(value)}`)).join(', ')}`,
  aws: (_binding, claims) => `AWS workloads running as role ${claims.role_id} of account ${claims.account}`,
  kubernetes: (binding, claims) => {
    const [, namespace, name] = /^system:serviceaccount:([^:]+):(.+)$/.exec(claims.sub ?? '') ?? [];
    return `pods of service account ${namespace}/${name} (UID ${claims['kubernetes.io.serviceaccount.uid']}) of the cluster ${binding.issuer}`;
  },
  gcp: (_binding, claims) => `Google Cloud workloads running as service account ${claims.sub}`,
  azure: (_binding, claims) => `Azure workloads of managed identity ${claims.oid} in tenant ${claims.tid}`,
  fly: (_binding, claims) => `Fly Machines of app ${claims.app_id} in organization ${claims.org_id}`,
  vercel: (_binding, claims) => `Vercel functions of project ${claims.project_id} of team ${claims.owner_id}, in ${claims.environment}`,
  enrollment: () => 'workloads enrolled with a code minted for this binding',
  cloudflare: () => "Workers that call it through a service binding's props",
};

export function runsOf(binding: Pick<BindingView, 'profile' | 'issuer' | 'claims'>): string {
  const claims = Object.fromEntries(Object.entries(binding.claims).filter((pair): pair is [string, string] => typeof pair[1] === 'string'));
  const on = (ref: string | undefined, how: ClaimValue | undefined) => {
    const into = claimValues(how).includes('pull_request') ? ' or a pull request into it' : '';
    return [
      ref === undefined ? null : `on ${refName(ref)}${into}`,
      how === undefined ? null : `by ${listed(claimValues(how), 'or')}`,
      claims.environment === undefined || binding.profile === 'custom' ? null : `in environment ${claims.environment}`,
    ].filter(Boolean).join(', ');
  };
  const summarize = RUN_SUMMARIES[binding.profile];
  if (summarize !== undefined) return summarize(binding, claims, on);
  const says = Object.entries(claims).map(([name, value]) => `${name}=${value}`).join(', ');
  return `${binding.profile} workloads${says === '' ? '' : ` whose proof says ${says}`}`;
}

function bindingHead(binding: BindingView): string {
  const used = binding.lastUsedAt === null ? 'never used' : `last used ${binding.lastUsedAt.slice(0, 16).replace('T', ' ')}`;
  return `${binding.id}${binding.label === null ? '' : `  ${binding.label}`}  (added by ${binding.createdBy} ${binding.createdAt.slice(0, 10)}, ${used})`;
}

export function describeRemoval(service: string, binding: BindingView, removed: boolean): string {
  const member = shownMember(service);
  const runs = runsOf(binding);
  return [
    `${removed ? 'Removed' : 'Would remove'} ${member}'s trust binding ${bindingHead(binding)}`,
    ...describeBinding(binding),
    removed
      ? `${runs.charAt(0).toUpperCase()}${runs.slice(1)} can no longer sign in as ${member}, and the credentials they hold have ended.`
      : `${runs.charAt(0).toUpperCase()}${runs.slice(1)} would no longer sign in as ${member}, and the credentials they hold would end at once.\nNothing changed. Re-run with --apply to remove it.`,
  ].join('\n') + '\n';
}

export function describeBindings(member: string, bindings: BindingView[]): string {
  if (bindings.length === 0) return `${shownMember(member)} trusts no CI runs or workloads: none signs in as it by OIDC or a platform's proof\n`;
  return `${bindings.map((binding) => [bindingHead(binding), ...describeBinding(binding)].join('\n')).join('\n\n')}\n`;
}
