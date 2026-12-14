import type { JsonObject } from '@coffre/client';
import { createHash, timingSafeEqual } from 'node:crypto';

import { formatRecipe, parseRecipe, recipeProblem, type Generation } from '@coffre/core/recipe';
import { environmentPath, folderName, personalOf, rowId, secretKey, slug, wellFormedText } from '@coffre/core/schemas';
import type { KeyWrite, RefusalCode, Replaces, SecretPath, SecretRename, SecretWrite } from '@coffre/core/vault';
import { z } from 'zod';

import type { Nature } from '../../db/queries/secrets.ts';
import { changed, weighed } from '../change.ts';
import type { ApiContext } from '../context.ts';
import { ApiError, badRequest, refusal } from '../errors.ts';
import { parsePath } from '../paths.ts';
import { dryRunFlag, route } from '../route.ts';

const MOST_READ = 1000;
const VALUE_LENGTH = 64 * 1024;

export const secretValue = wellFormedText(VALUE_LENGTH);

const OLD_PLAIN = 'this CLI is older than coffre 0.16, which says "sensitivity": "plain" instead of "plain": true; update it (coffre update, or npm install -g @coffre/cli)';
const oldPlain = (issue: { input?: unknown }): string | undefined => (typeof issue.input === 'object' && issue.input !== null && (issue.input as { plain?: unknown }).plain === true ? OLD_PLAIN : undefined);

export function environmentOf(named: string): { environment: string; mine: boolean } {
  const of = personalOf(named);
  return of === null ? { environment: named, mine: false } : { environment: of, mine: true };
}

type Location = { project: string; environment: string };

export function writeKeys({ project, environment }: Location, keys: KeyWrite[]): SecretWrite {
  return { op: 'secret.write', project, ...environmentOf(environment), keys };
}

export function renameKey({ project, environment, key }: SecretPath, to: string, replaces?: Replaces): SecretRename {
  return { op: 'secret.rename', project, ...environmentOf(environment), key, to, ...(replaces === undefined ? {} : { replaces }) };
}

export function versionOf(read: readonly { key: string; secret: string; version: number }[]): string {
  const hash = createHash('sha256');
  for (const item of read) hash.update(`${item.key}\0${item.secret}:${item.version}\n`);
  return hash.digest('base64url');
}

const LEFT_OUT = new Set<RefusalCode>(['sensitive', 'use_only', 'unknown_key', 'no_value']);

export function stopOf(items: readonly ({ key: string } | { key: string; refused: RefusalCode })[]): { key: string; refused: RefusalCode } | undefined {
  const stops = items.filter((item): item is { key: string; refused: RefusalCode } => 'refused' in item && !LEFT_OUT.has(item.refused));
  return stops.find((item) => item.refused === 'parent_unreadable') ?? stops[0];
}

const readPath = z.string().max(400).transform((text, issue) => {
  const path = parsePath(text, [2, 3]);
  if (!slug.safeParse(path.project).success || !environmentPath.safeParse(path.environment).success || (path.key !== undefined && !secretKey.safeParse(path.key).success)) {
    issue.addIssue({ code: 'custom', message: `"${text.slice(0, 80)}" names no environment or secret` });
    return z.NEVER;
  }
  return { project: path.project, environment: path.environment!, key: path.key };
});

const sourcePath = readPath.refine((path) => path.key !== undefined && personalOf(path.environment) === null, 'a reference names its source as <project>/<environment>/<KEY>, never in a personal config');
const generation = z.object({ recipe: z.string().max(64), pair: z.object({ private: secretKey, public: secretKey }).strict().optional() }).strict();

function generationProblem(patch: Readonly<JsonObject>): string | null {
  const generationOf = (value: unknown): Generation | null =>
    value !== null && typeof value === 'object' && 'generated' in value ? (value as { generated: Generation }).generated : null;
  for (const [key, value] of Object.entries(patch)) {
    const generated = generationOf(value);
    if (generated === null) continue;
    const problem = recipeProblem(generated.recipe);
    if (problem !== null) return `${key}: ${problem}`;
    const recipe = formatRecipe(parseRecipe(generated.recipe));
    const { pair } = generated;
    if (parseRecipe(recipe).kind !== 'pair') {
      if (pair !== undefined) return `${key}: ${recipe} makes one value, not a key pair`;
      continue;
    }
    if (pair === undefined) return `${key}: ${recipe} makes a key pair: name its private and public keys`;
    if (pair.private === pair.public) return `${key}: a key pair's two keys need different names`;
    if (key !== pair.private && key !== pair.public) return `${key}: it is neither key of the pair it names, ${pair.private} and ${pair.public}`;
    const other = key === pair.private ? pair.public : pair.private;
    const theirs = Object.hasOwn(patch, other) ? generationOf(patch[other]) : null;
    if (theirs === null || recipeProblem(theirs.recipe) !== null || formatRecipe(parseRecipe(theirs.recipe)) !== recipe
      || theirs.pair?.private !== pair.private || theirs.pair.public !== pair.public) {
      return `${key}: a key pair is written whole: ${other} needs the same recipe and pair in the same patch`;
    }
  }
  return null;
}

const canonical = ({ recipe, pair }: Generation): Generation => ({ recipe: formatRecipe(parseRecipe(recipe)), ...(pair === undefined ? {} : { pair: { private: pair.private, public: pair.public } }) });

export type DryRunOutcome = 'added' | 'changed' | 'unchanged' | 'archived';
export type DryRunResult = { dryRun: true; keys: Record<string, DryRunOutcome> };
export type SetResult = { operationId: string | null; keys: Record<string, { version: number; sensitivity: Nature } | { archived: true } | { reference: string }> };

const same = (a: string, b: string) => timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());

async function dryRun(ctx: ApiContext, change: SecretWrite, values: ReadonlyMap<string, string>, at: string): Promise<DryRunResult> {
  const { outcomes } = await weighed(ctx, change, at);
  const asked = Object.entries(outcomes).flatMap(([key, outcome]) => (typeof outcome === 'object' ? [{ key, ...outcome.compare }] : []));
  const keys: Record<string, DryRunOutcome> = Object.create(null);
  for (const [key, outcome] of Object.entries(outcomes)) keys[key] = typeof outcome === 'object' ? 'changed' : outcome;
  for (let from = 0; from < asked.length; from += MOST_READ) {
    const batch = asked.slice(from, from + MOST_READ);
    const used = await ctx.vault.use({ ...ctx.shown, project: change.project, environment: change.environment, mine: change.mine ?? false, keys: batch.map((item) => item.key), purpose: 'compare', upstream: null });
    if ('refused' in used) continue;
    const given = new Map(used.values.map((item) => [item.key, item]));
    for (const { key, secret, version } of batch) {
      const got = given.get(key);
      if (got !== undefined && !('refused' in got) && got.secret === secret && got.version === version && same(got.value, values.get(key)!)) keys[key] = 'unchanged';
    }
  }
  return { dryRun: true, keys: { ...keys } };
}

async function refiled(ctx: ApiContext, params: { project: string; environment: string; folder: string }, to: string | null): Promise<string[]> {
  return (await changed(ctx, { op: 'secret.refile', project: params.project, ...environmentOf(params.environment), folder: params.folder, to }, `${params.project}/${params.environment}, folder ${params.folder}`)).moved;
}

const versionNum = z.number().int().min(1).max(2 ** 31 - 1);

export const secretRoutes = {
  ...route('POST /reveals', {
    input: z.object({ path: readPath, keys: z.array(secretKey).min(1).max(MOST_READ).optional() }).strict(),
    run: async (ctx, { input }) => {
      const { path } = input;
      const named = `${path.project}/${path.environment}`;
      if (input.keys !== undefined && path.key !== undefined) throw badRequest('keys names keys of an environment: give its path, <project>/<environment>');
      const one = path.key;
      const answer = await ctx.vault.use({
        ...ctx.shown,
        project: path.project,
        ...environmentOf(path.environment),
        keys: one === undefined ? (input.keys ?? null) : [one],
        purpose: one === undefined ? 'run' : 'reveal',
        upstream: null,
      });
      if ('refused' in answer) throw refusal(answer.refused, one === undefined ? named : `${named}/${one}`);
      const stop = one === undefined ? stopOf(answer.values) : answer.values.find((item) => 'refused' in item);
      if (stop !== undefined && 'refused' in stop) throw refusal(stop.refused, `${named}/${stop.key}`);
      const values: Record<string, string> = Object.create(null);
      const versions: Record<string, number> = Object.create(null);
      const secrets: Record<string, string> = Object.create(null);
      const read: { key: string; secret: string; version: number }[] = [];
      const left: Record<string, string[]> = { sensitive: [], use_only: [] };
      for (const item of answer.values) {
        if ('refused' in item) left[item.refused]?.push(item.key);
        else {
          values[item.key] = item.value;
          versions[item.key] = item.version;
          secrets[item.key] = item.secret;
          read.push(item);
        }
      }
      return { operationId: ctx.shown.request, values: { ...values }, versions: { ...versions }, secrets: { ...secrets }, sensitive: left.sensitive!, useOnly: left.use_only!, version: one === undefined ? versionOf(read) : null };
    },
  }),

  ...route('PATCH /secrets/:project/:environment', {
    input: z.record(secretKey, z.union([
      secretValue,
      z.object({ value: secretValue, generated: generation, replaces: rowId.nullable().optional(), sensitivity: z.enum(['secret', 'sensitive']).optional() }).strict(),
      z.object({ value: secretValue, sensitivity: z.enum(['plain', 'secret', 'sensitive']), replaces: rowId.nullable().optional() }).strict(),
      z.object({ ref: sourcePath }).strict(),
      z.object({ sensitivity: z.enum(['plain', 'secret', 'sensitive']) }).strict(),
    ], { error: oldPlain }).nullable())
      .refine((patch) => Object.keys(patch).length > 0, 'name at least one key'),
    query: dryRunFlag,
    run: async (ctx, { params, input, query }): Promise<SetResult | DryRunResult> => {
      const { environment, mine } = environmentOf(params.environment);
      if (mine && Object.values(input).some((written) => typeof written === 'object' && written !== null && 'ref' in written)) {
        throw badRequest(`${params.project}/${params.environment} is your personal config, which holds values only: make the reference in ${params.project}/${environment}`);
      }
      const problem = generationProblem(input);
      if (problem !== null) throw badRequest(problem);
      const keys = Object.entries(input).map(([key, written]): KeyWrite => (written === null ? { key, archived: true } : typeof written === 'string' ? { key, value: written }
        : 'ref' in written ? { key, ref: { project: written.ref.project, environment: written.ref.environment, key: written.ref.key ?? '' } }
          : !('value' in written) ? { key, nature: written.sensitivity }
          : {
              key,
              value: written.value,
              ...(written.sensitivity === undefined ? {} : { nature: written.sensitivity }),
              ...(written.replaces === undefined ? {} : { replaces: written.replaces }),
              ...('generated' in written && written.generated !== undefined
                ? {
                    generated: canonical({
                      recipe: written.generated.recipe,
                      ...(written.generated.pair === undefined ? {} : { pair: written.generated.pair }),
                    }),
                  }
                : {}),
            }));
      const change = writeKeys(params, keys);
      const at = `${params.project}/${params.environment}`;
      if (query.dryRun !== undefined) return dryRun(ctx, change, new Map(keys.flatMap((item) => (item.value === undefined ? [] : [[item.key, item.value]]))), at);
      const answer = await changed(ctx, change, at);
      const told = keys.flatMap((item): [string, { reference: string } | { archived: true }][] => (item.ref !== undefined ? [[item.key, { reference: `${item.ref.project}/${item.ref.environment}/${item.ref.key}` }]]
        : item.archived === true ? [[item.key, { archived: true }]] : []));
      return { operationId: ctx.shown.request, keys: Object.fromEntries([...Object.entries(answer.keys).map(([key, { version, nature }]) => [key, { version, sensitivity: nature }] as const), ...told]) };
    },
  }),

  ...route('PATCH /secrets/:project/:environment/:key', {
    input: z.object({ key: secretKey, archived: z.boolean(), folder: folderName.nullable(), inherit: z.boolean() }).partial().strict()
      .refine((patch) => patch.key !== undefined || patch.archived !== undefined || patch.folder !== undefined || patch.inherit !== undefined, 'provide a key, an archived flag, a folder or inherit')
      .refine((patch) => patch.inherit === undefined || Object.keys(patch).length === 1, 'inherit goes alone'),
    run: async (ctx, { params, input }) => {
      const at = `${params.project}/${params.environment}/${params.key}`;
      const { archived, folder, inherit } = input;
      if (input.key !== undefined && archived === undefined && folder === undefined) {
        await changed(ctx, renameKey(params, input.key), at);
        return { operationId: ctx.shown.request, key: input.key };
      }
      if (input.key !== undefined && input.key !== params.key) throw badRequest('rename a key on its own, not with an archiving or a folder');
      await changed(
        ctx,
        writeKeys(params, [
          inherit === undefined
            ? {
                key: params.key,
                ...(archived === undefined ? {} : { archived }),
                ...(folder === undefined ? {} : { folder }),
              }
            : { key: params.key, inherit },
        ]),
        at,
      );
      return { operationId: ctx.shown.request, key: params.key, ...(archived === undefined ? {} : { archived }), ...(folder === undefined ? {} : { folder }), ...(inherit === undefined ? {} : { inherit }) };
    },
  }),

  ...route('POST /secrets/:project/:environment/:key/restore', {
    input: z.object({ version: versionNum }).strict(),
    run: async (ctx, { params, input }) => {
      const answer = await changed(ctx, writeKeys(params, [{ key: params.key, restore: input.version }]), `${params.project}/${params.environment}/${params.key}`);
      const { version, nature } = Object.entries(answer.keys).find(([key]) => key === params.key)![1];
      return { operationId: ctx.shown.request, key: params.key, version, sensitivity: nature };
    },
  }),

  ...route('POST /secrets/:project/:environment/:key/prune', {
    input: z.object({ minVersion: versionNum }).strict(),
    run: async (ctx, { params, input }) => {
      const answer = await changed(ctx, {
        op: 'secret.prune', project: params.project, ...environmentOf(params.environment), key: params.key, minVersion: input.minVersion,
      }, `${params.project}/${params.environment}/${params.key}`, {
        looser: (path) => new ApiError('conflict', `${path}: minVersion cannot move below its current floor`, 'looser'),
        is_reference: (path) => new ApiError('conflict', `${path}: that key is a reference: prune its source, which it reads`, 'is_reference'),
      });
      return { operationId: ctx.shown.request, key: answer.key, minVersion: answer.minVersion, currentVersion: answer.currentVersion };
    },
  }),

  ...route('PATCH /folders/:project/:environment/:folder', {
    input: z.object({ name: folderName }).strict(),
    run: async (ctx, { params, input }) => ({ operationId: ctx.shown.request, folder: input.name, moved: await refiled(ctx, params, input.name) }),
  }),

  ...route('DELETE /folders/:project/:environment/:folder', {
    run: async (ctx, { params }) => ({ operationId: ctx.shown.request, folder: null, moved: await refiled(ctx, params, null) }),
  }),

  ...route('PATCH /projects/:project/:environment/dismissals', {
    input: z.record(secretKey, z.literal(true).nullable()).refine((patch) => Object.keys(patch).length > 0, 'name at least one key'),
    run: async (ctx, { params, input }) => {
      const keys = Object.entries(input).map(([key, dismissed]) => ({ key, dismissed: dismissed === true }));
      const answer = await changed(ctx, { op: 'missing.dismiss', project: params.project, ...environmentOf(params.environment), keys }, `${params.project}/${params.environment}`);
      return { operationId: ctx.shown.request, keys: answer.keys };
    },
  }),

  ...route('DELETE /secrets/:project/:environment/:key/reference', {
    run: async (ctx, { params }) => {
      const holder = `${params.project}/${params.environment}/${params.key}`;
      if (environmentOf(params.environment).mine) throw refusal('no_reference', holder);
      const { source } = await changed(ctx, { op: 'reference.break', project: params.project, environment: params.environment, key: params.key }, holder);
      return { operationId: ctx.shown.request, reference: { holder, source: source === null ? '(gone)' : `${source.project}/${source.environment}/${source.key}`, state: 'broken' as const } };
    },
  }),
};
