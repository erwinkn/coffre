import type { JsonObject } from '@coffre/client';
import { credentialScopeInWords, MAX_SCOPE_PLACES } from '@coffre/core/access';
import { BEARER_PROFILES, claimValues, defaultIssuer, EVENT_EXPOSURE, GITHUB_ISSUER, GITLAB_ISSUER, shownClaim, type BindingClaims, type WorkloadProfile } from '@coffre/core/identity';
import { roleId } from '@coffre/core/schemas';
import { z } from 'zod';

import type { ApiContext } from '../api/context.ts';
import { runRoute } from '../api/router.ts';
import { bind, newBinding, type BindingPlan } from '../api/routes/bindings.ts';
import { FetchRefused, type WorkloadTransport } from '../workloads/transport.ts';
import { APPROVED, approvedTool, managesServiceTool, mono, service, serviceMember, shownService, time, type ApprovedSpec, type Detail, type Replaced, type Tool } from './adapt.ts';

type Scope = Record<string, string>;
const credentialScope = z
  .record(z.string().max(200), roleId)
  .refine((scope) => Object.keys(scope).length <= MAX_SCOPE_PLACES, `a scope names at most ${MAX_SCOPE_PLACES} places`)
  .optional()
  .describe('What it reaches, each project or environment by path and its role, as {"market/dev": "developer"}; at most what the account holds. Left out: all it holds now. Nothing the account is given later reaches it.');

const reaching = (scope: Scope): Replaced<{ scope: Scope }> => ({
  state: { scope },
  details: [{ label: 'Reaches', value: credentialScopeInWords(scope), note: 'Never more than the account holds, and nothing it is given later.' }],
});

type TokenArgs = { service: string; label?: string | undefined; expiresInDays: number; scope?: Scope | undefined };

const serviceToken = (ctx: ApiContext, { service, label, expiresInDays }: TokenArgs, scope: Scope | undefined, dryRun: boolean) =>
  runRoute('POST /members/:member/tokens', { member: serviceMember(service) },
    { label: label ?? null, expiresInDays, ...(scope === undefined ? {} : { scope }) }, ctx, dryRun ? { dryRun: '1' } : {});

type BindingArgs = { service: string; profile: string; issuer?: string | undefined; claims: BindingClaims; scope?: Scope | undefined; label?: string | undefined };
const bindingInput = ({ profile, issuer, claims, label }: BindingArgs, scope: Scope | undefined) => ({ profile, issuer: issuer ?? null, claims, label: label ?? null, ...(scope === undefined ? {} : { scope }) });
type BindingSnapshot = { scope: Scope; replaces: { id: string; why: 'asked' | 'keys_moved' }[] };

async function bindingPlan(ctx: ApiContext, args: BindingArgs): Promise<Replaced<BindingSnapshot>> {
  const member = serviceMember(args.service);
  const plan = (await runRoute('POST /members/:member/bindings', { member }, bindingInput(args, args.scope), ctx, { dryRun: '1' })) as BindingPlan;
  const { details } = reaching(plan.scope);
  const live = plan.replaces.length === 0 ? [] : (await runRoute('GET /members/:member/bindings', { member }, undefined, ctx)).bindings;
  for (const { id, why } of plan.replaces) {
    const ended = live.find((binding) => binding.id === id);
    const claims = ended === undefined ? id : Object.entries(ended.claims).map(([claim, value]) => `${claim}: ${shownClaim(value)}`).join('; ');
    details.push({
      label: 'Ends',
      value: `${ended?.label ?? 'unlabelled'} (${claims})`,
      note: why === 'asked' ? 'Asked to replace it: its runs are refused from now on.' : "Its issuer's keys are elsewhere now: trusting a workload there ends it, and its runs are refused from now on.",
      warn: true,
    });
  }
  return { details, state: { scope: plan.scope, replaces: plan.replaces } };
}

const UNNAMED = 'private or unknown: check this ID yourself';
const UNCHECKED = "coffre can't check this host: check this ID yourself";
const ID_CLAIMS = new Set(['repository_id', 'repository_owner_id', 'project_id', 'namespace_id']);

async function namesOf(transport: WorkloadTransport, profile: WorkloadProfile, issuer: string | null, claims: BindingClaims): Promise<Record<string, string>> {
  const notes: Record<string, string> = {};
  const own = defaultIssuer(profile);
  if (own === null || (issuer ?? own) !== own) {
    for (const claim of Object.keys(claims)) if (ID_CLAIMS.has(claim)) notes[claim] = UNCHECKED;
    return notes;
  }
  const ask = async (url: string): Promise<JsonObject | null> => {
    try {
      const answer = await transport.json(new URL(url));
      return typeof answer === 'object' && answer !== null ? (answer as JsonObject) : null;
    } catch (error) {
      if (error instanceof FetchRefused) return null;
      throw error;
    }
  };
  const text = (value: unknown) => (typeof value === 'string' && value.length > 0 ? value.slice(0, 200) : null);
  const field = (object: JsonObject | null, key: string) => (typeof object?.[key] === 'object' && object[key] !== null ? (object[key] as JsonObject) : null);
  const id = (claim: string) => (typeof claims[claim] === 'string' && /^[1-9][0-9]{0,19}$/.test(claims[claim]) ? claims[claim] : null);
  const name = (claim: string, what: string, path: string | null) => {
    if (claims[claim] !== undefined) notes[claim] = path === null ? UNNAMED : `the ${what} ${path}`;
  };

  const github = profile.startsWith('github');
  const [itemClaim, ownerClaim] = github ? ['repository_id', 'repository_owner_id'] : ['project_id', 'namespace_id'];
  const [itemId, ownerId] = [id(itemClaim), id(ownerClaim)];
  const item = itemId === null ? null : await ask(github ? `https://api.github.com/repositories/${itemId}` : `${GITLAB_ISSUER}/api/v4/projects/${itemId}`);
  const owner = field(item, github ? 'owner' : 'namespace');
  const ownerPath = owner !== null && (typeof owner.id === 'number' || typeof owner.id === 'string') && String(owner.id) === ownerId
    ? text(owner[github ? 'login' : 'full_path'])
    : ownerId === null ? null : text((await ask(github ? `https://api.github.com/user/${ownerId}` : `${GITLAB_ISSUER}/api/v4/namespaces/${ownerId}`))?.[github ? 'login' : 'full_path']);
  name(itemClaim, github ? 'GitHub repository' : 'GitLab project', text(item?.[github ? 'full_name' : 'path_with_namespace']));
  name(ownerClaim, github ? 'GitHub account' : 'GitLab namespace', ownerPath);
  return notes;
}

function claimLines(claims: BindingClaims, names?: Record<string, string>): Detail[] {
  return Object.entries(claims).map(([claim, value]) => {
    const exposed = names && claim === 'event_name' ? claimValues(value).flatMap((event) => (EVENT_EXPOSURE[event] === undefined ? [] : [EVENT_EXPOSURE[event]])) : [];
    const note = exposed.length > 0 ? exposed.join(' ') : names?.[claim];
    return mono(claim, shownClaim(value), { ...(note === undefined ? {} : { note }), ...(exposed.length > 0 ? { warn: true as const } : {}) });
  });
}

function serviceMutation<I extends z.ZodObject<{ service: typeof service }>, S = undefined>(
  spec: Omit<ApprovedSpec<I, S>, 'needs' | 'scope' | 'check' | 'preview'> & {
    preview: (ctx: ApiContext, args: z.infer<I>, viewing: { reveals: boolean; transport: WorkloadTransport }, replaced: Detail[]) => Promise<Detail[]> | Detail[];
  },
): Tool {
  return approvedTool<I, S>({
    ...spec,
    needs: 'services',
    scope: 'manage-access',
    check: (tool, { service }) => managesServiceTool(tool, serviceMember(service)),
    preview: async (ctx, args, viewing, replaced) => [mono('Service account', shownService(args.service)), ...(await spec.preview(ctx, args, viewing, replaced))],
  });
}

const ISSUE_TOKEN = serviceMutation({
  name: 'issue_service_token',
  title: 'Issue a service token',
  description: `Issue a bearer token for a service account. coffre shows the token to the person on its page, once; it never reaches you. ${APPROVED}`,
  idempotent: false,
  destructive: false,
  input: z.object({ service, label: z.string().trim().min(1).max(120).optional(), expiresInDays: z.number().int().min(1).max(366), scope: credentialScope }).strict(),
  summary: ({ service, expiresInDays }) => `issue a token for ${shownService(service)}, good for ${expiresInDays} days`,
  done: ({ service, expiresInDays }, at) => {
    const until = new Date(at.getTime() + expiresInDays * 86_400_000).toISOString().replace(/\.\d+Z$/, 'Z');
    return { result: { service: shownService(service), expiresAt: until }, text: `A token for ${shownService(service)} is issued, good until ${until}. coffre showed it to the person, once; it is not here.` };
  },
  snapshot: async (ctx, args) => reaching((await serviceToken(ctx, args, args.scope, true)).scope),
  preview: (_ctx, { label, expiresInDays }, _viewing, replaced) => [
    ...(label === undefined ? [] : [{ label: 'The app calls it', value: label }]),
    ...replaced,
    { label: 'Good for', value: `${expiresInDays} days` },
    { label: 'The token', value: 'shown here once, after you approve; never to the app' },
  ],
  apply: async (ctx, args, { state }) => {
    const issued = await serviceToken(ctx, args, state.scope, false);
    if (!('token' in issued)) throw new Error('a token asked for came back a plan');
    return { shown: [mono('Token', issued.token)] };
  },
});

const REVOKE_TOKEN = serviceMutation({
  name: 'revoke_service_token',
  title: 'Revoke a service token',
  description: `Revoke one of a service account's tokens, by the ID describe_member lists. ${APPROVED}`,
  idempotent: true,
  destructive: true,
  input: z.object({ service, id: z.uuid() }).strict(),
  summary: ({ service }) => `revoke a token of ${shownService(service)}`,
  done: ({ service, id }) => ({ result: { service: shownService(service), id, revoked: true }, text: 'The token is revoked: whatever used it is refused from now on.' }),
  preview: async (ctx, { service, id }) => {
    const token = (await runRoute('GET /members/:member/tokens', { member: serviceMember(service) }, undefined, ctx)).tokens.find((entry) => entry.id === id);
    return [
      { label: 'Token', value: token === undefined ? `${id}, which it does not hold` : `${token.label ?? 'unlabelled'} (…${token.hint})` },
      ...(token?.lastUsedAt == null ? [] : [time('Last used', token.lastUsedAt)]),
    ];
  },
  apply: async (ctx, { service, id }) => { await runRoute('DELETE /members/:member/tokens/:id', { member: serviceMember(service), id }, undefined, ctx); },
});

const TRUST = serviceMutation({
  name: 'trust_workload',
  title: 'Trust a CI workload',
  description: `Let CI runs whose ID token has these claims sign in as a service account, with no stored token. event_name may list several events; a pull_request run matches by the branch it merges into. A GitHub binding may name environment, a GitHub environment, to take only the jobs that run in it, under its protection rules. ${APPROVED}`,
  idempotent: false,
  destructive: false,
  input: z.object({
    service,
    profile: z.enum(BEARER_PROFILES),
    issuer: z.string().max(400).optional().describe("The issuer's URL, for a custom profile"),
    claims: z.record(z.string().max(64), z.union([z.string().max(1024), z.array(z.string().max(64)).min(1).max(16)]))
      .describe('The ID token claims a run must carry, such as repository_id and ref; event_name or pipeline_source may be a list, as ["push", "pull_request"]; environment, on GitHub, the GitHub environment the job runs in, as "production", matched whatever its case'),
    scope: credentialScope,
    label: z.string().trim().min(1).max(120).optional(),
  }).strict(),
  summary: ({ service, profile }) => `let ${profile} CI runs sign in as ${shownService(service)}`,
  done: ({ service }) => ({ result: { service: shownService(service), trusted: true }, text: `CI runs that match are trusted as ${shownService(service)}: describe_member lists the binding.` }),
  snapshot: (ctx, args) => bindingPlan(ctx, args),
  preview: async (_ctx, { profile, issuer, claims, label }, { transport }, replaced) => {
    const names = await namesOf(transport, profile, issuer ?? null, claims);
    const unfamiliar = issuer !== undefined && issuer !== GITHUB_ISSUER && issuer !== GITLAB_ISSUER;
    return [
      unfamiliar
        ? mono('Runs from', issuer, { note: "Not GitHub's or GitLab's own: whoever runs this host can sign in as the account. Approve only if it is yours.", warn: true })
        : { label: 'Runs from', value: issuer ?? `${profile}'s own issuer` },
      ...claimLines(claims, names),
      ...replaced,
      ...(label === undefined ? [] : [{ label: 'The app calls it', value: label }]),
    ];
  },
  apply: async (ctx, args, { state }) => {
    await bind(ctx, serviceMember(args.service), newBinding.parse({ ...bindingInput(args, state.scope), replaces: state.replaces.map(({ id }) => id) }), { dryRun: false, only: true });
  },
});

const UNTRUST = serviceMutation({
  name: 'untrust_workload',
  title: 'Stop trusting a CI workload',
  description: `Remove one of a service account's trust bindings, by the ID describe_member lists. ${APPROVED}`,
  idempotent: true,
  destructive: true,
  input: z.object({ service, id: z.uuid() }).strict(),
  summary: ({ service }) => `stop trusting a CI workload as ${shownService(service)}`,
  done: ({ service, id }) => ({ result: { service: shownService(service), id, removed: true }, text: 'The binding is removed: those CI runs are refused from now on.' }),
  preview: async (ctx, { service, id }) => {
    const binding = (await runRoute('GET /members/:member/bindings', { member: serviceMember(service) }, undefined, ctx)).bindings.find((entry) => entry.id === id);
    return binding === undefined
      ? [{ label: 'Binding', value: `${id}, which it does not hold` }]
      : [{ label: 'Runs from', value: binding.issuer }, ...claimLines(binding.claims)];
  },
  apply: async (ctx, { service, id }) => { await runRoute('DELETE /members/:member/bindings/:id', { member: serviceMember(service), id }, undefined, ctx); },
});

export const SERVICE_TOOLS: readonly Tool[] = [ISSUE_TOKEN, REVOKE_TOKEN, TRUST, UNTRUST];
