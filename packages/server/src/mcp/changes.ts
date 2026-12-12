import type { JsonObject } from '@coffre/client';
import { shownMember } from '@coffre/client';
import type { Permission } from '@coffre/core/access';
import type { KeyWrite, Replaces } from '@coffre/core/vault';
import { encodedLength, formatRecipe, MIN_BYTES, randomValue, type Encoding, type Generation } from '@coffre/core/recipe';
import { secretKey, slug } from '@coffre/core/schemas';
import { z } from 'zod';

import type { ApiContext } from '../api/context.ts';
import { changed } from '../api/change.ts';
import { badRequest, conflict, forbidden } from '../api/errors.ts';
import { runRoute } from '../api/router.ts';
import type { WorkloadTransport } from '../workloads/transport.ts';
import type { Tool, ToolContext } from './tools.ts';

export type Detail = { label: string; value: string; kind?: 'mono' | 'time'; note?: string; warn?: true };

export type Replaced = { details: Detail[]; state: unknown };

export type Viewing = { reveals: boolean; transport: WorkloadTransport };

export type Applied = { shown?: Detail[] };

export type Ask = { value: { label: string; note: string } };

export type Change<I extends z.ZodObject = z.ZodObject> = {
  summary: (args: z.infer<I>) => string;
  place: (args: z.infer<I>) => string | null;
  done: (args: z.infer<I>, at: Date) => { text: string; result: JsonObject };
  check?: (tool: ToolContext, args: z.infer<I>) => Promise<void>;
  replaces?: (ctx: ApiContext, args: z.infer<I>) => Promise<Replaced>;
  preview: (ctx: ApiContext, args: z.infer<I>, viewing: Viewing, replaced: Detail[]) => Promise<Detail[]>;
  asks?: (viewing: Viewing) => Ask;
  reveal?: true;
  apply: (ctx: ApiContext, args: z.infer<I>, given: { value?: string; replaced?: Replaced }) => Promise<Applied>;
};

export const secret = z.string().min(1).max(300).describe('A secret, as project/environment/KEY: market/prod/STRIPE_KEY');

export const placeOf = (path: string) => {
  const { project, environment, key } = splitSecret(path);
  return `${project}/${environment}/${key}`;
};

export function splitSecret(path: string): { project: string; environment: string; key: string } {
  const [project, environment, key, ...rest] = path.replace(/^\/+|\/+$/g, '').split('/');
  if (rest.length > 0 || !slug.safeParse(project).success || !slug.safeParse(environment).success || !secretKey.safeParse(key).success) {
    throw badRequest(`"${path}" is not a secret: name one as project/environment/KEY`);
  }
  return { project: project!, environment: environment!, key: key! };
}

export async function needs({ ctx }: ToolContext, path: string, permission: Permission): Promise<void> {
  const { project, environment } = splitSecret(path);
  const { permissions } = await runRoute('GET /secrets/:project/:environment', { project, environment }, undefined, ctx);
  if (!(permissions as readonly string[]).includes(permission)) throw forbidden(`you need ${permission} on ${project}/${environment}`);
}

type Held = { absent: true } | { versionId: string | null; reference: { path: string; sourceId: string } | null; archived: boolean; parent: string | null };

export async function current(ctx: ApiContext, path: string): Promise<Replaced & { state: Held }> {
  const { project, environment, key } = splitSecret(path);
  const { keys } = await runRoute('GET /secrets/:project/:environment', { project, environment }, undefined, ctx);
  const listed = keys.find((row) => row.key === key);
  if (listed === undefined) return { state: { absent: true }, details: [{ label: 'Now', value: 'a new key: there is none yet' }] };
  const state: Held = { versionId: listed.versionId, reference: listed.reference === null ? null : { path: listed.reference.source, sourceId: listed.reference.sourceId }, archived: listed.archived, parent: listed.parent === null ? null : `${listed.parent.from} ${listed.parent.state}` };
  const inherited = listed.parent !== null && listed.parent.state !== 'overridden' ? `, from ${listed.parent.from}` : '';
  const now = listed.reference !== null ? `a reference to ${listed.reference.source}`
    : listed.version === null ? `no value${inherited}`
      : `version ${listed.version}${listed.archived ? ', archived' : ''}${inherited}${listed.updatedBy === null ? '' : `, set by ${shownMember(listed.updatedBy)}`}`;
  return { state, details: [{ label: 'Now', value: now }, ...(listed.updatedAt === null ? [] : [{ label: 'Set', value: new Date(listed.updatedAt).toISOString(), kind: 'time' as const }])] };
}

function replacing(replaced: Replaced | undefined): Replaces {
  const held = replaced?.state as Held | undefined;
  if (held === undefined) throw conflict('coffre could not read what this replaces: open the approval again');
  return 'absent' in held || held.archived ? null : held.reference !== null ? { source: held.reference.sourceId } : held.versionId;
}

async function written(ctx: ApiContext, secret: string, write: Omit<KeyWrite, 'key' | 'replaces' | 'inherit'>, replaced: Replaced | undefined): Promise<void> {
  const { project, environment, key } = splitSecret(secret);
  await changed(ctx, { op: 'secret.write', project, environment, mine: false, keys: [{ key, ...write, replaces: replacing(replaced) } as KeyWrite] }, secret);
}

const CHANGE_OUTPUT = {
  type: 'object',
  properties: {
    status: { type: 'string', enum: ['pending', 'approved', 'denied', 'expired'] },
    message: { type: 'string' },
    approval: { type: 'object', properties: { id: { type: 'string' }, url: { type: 'string' }, expiresAt: { type: 'string' } } },
    result: { type: 'object' },
  },
  required: ['status', 'approval'],
};

export type ChangeTool<I extends z.ZodObject> = Omit<Tool<I>, 'readOnly' | 'output' | 'run' | 'change'> & { change: Change<I>; readOnly?: boolean };

const APPROVAL = z
  .string()
  .regex(/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/)
  .optional()
  .describe("The approval's id from this tool's earlier answer, to hear what became of it: call again with the same arguments and this. Leave it out to ask anew.");

export function changeTool<I extends z.ZodObject>(definition: ChangeTool<I>): Tool {
  // Safety: Each call validates the arguments against this tool’s own extended input schema.
  return { readOnly: false, ...definition, input: definition.input.extend({ approval: APPROVAL }), output: CHANGE_OUTPUT } as Tool;
}

export const approved = 'Nothing changes until the person approves it on coffre.';

export const READABLE: Detail = { label: 'The app', value: 'holds Reveal values: it can read values you can read, this one included' };

const SHOW_VALUE = changeTool({
  name: 'show_secret_value',
  needs: 'secret.read',
  title: "Show a secret's value to the person",
  description:
    "Show the person a secret's value on coffre's own page, after they press Reveal there. The value is never sent to you or this conversation: use this when the person wants to see a value; reveal_secret_values is the one that sends values to you.",
  scope: 'read',
  readOnly: true,
  idempotent: true,
  destructive: false,
  input: z.object({ secret }).strict(),
  change: {
    summary: ({ secret }) => `show you the value of ${secret}`,
    place: ({ secret }) => placeOf(secret),
    done: ({ secret }, at) => {
      const shownAt = at.toISOString().replace(/\.\d+Z$/, 'Z');
      return { result: { secret, shownAt }, text: `The value of ${secret} was shown to the person on coffre at ${shownAt}. It was not sent here.` };
    },
    check: async (tool, { secret }) => needs(tool, secret, 'secret.read'),
    preview: async (ctx, { secret }) => [{ label: 'Secret', value: secret, kind: 'mono' }, ...(await current(ctx, secret)).details],
    reveal: true,
    apply: async (ctx, { secret }) => {
      const { key } = splitSecret(secret);
      const { values } = await runRoute('POST /reveals', {}, { path: secret }, ctx);
      return { shown: [{ label: key, value: values[key] ?? '', kind: 'mono' }] };
    },
  },
});

const REQUEST_VALUE = changeTool({
  name: 'request_secret_value',
  needs: 'secret.write',
  title: 'Ask the person to set a value',
  description: `Set a secret to a value the person types on coffre's page: neither you nor this conversation ever see it. Use it whenever a value is needed; never ask for one in the conversation. ${approved}`,
  scope: 'write',
  idempotent: false,
  destructive: true,
  input: z.object({ secret, note: z.string().trim().min(1).max(500).optional().describe('What the value is for, shown to the person on the page') }).strict(),
  change: {
    summary: ({ secret }) => `set ${secret} to a value you type on coffre`,
    place: ({ secret }) => placeOf(secret),
    done: ({ secret }) => ({ result: { secret }, text: `${secret} is set to the value the person typed on coffre. It went to coffre only.` }),
    check: async (tool, { secret }) => needs(tool, secret, 'secret.write'),
    replaces: async (ctx, { secret }) => current(ctx, secret),
    preview: async (_ctx, { secret, note }, { reveals }, replaced) => [
      { label: 'Secret', value: secret, kind: 'mono' },
      ...replaced,
      ...(note === undefined ? [] : [{ label: 'The app says', value: note }]),
      ...(reveals ? [READABLE] : []),
    ],
    asks: ({ reveals }) => ({ value: { label: 'Value', note: reveals ? 'It goes to coffre, and the app can read it.' : 'It goes to coffre only: the app never sees it.' } }),
    apply: async (ctx, { secret }, { value, replaced }) => {
      if (value === undefined) throw badRequest('type the value to set');
      await written(ctx, secret, { value }, replaced);
      return {};
    },
  },
});

const ALPHABETS = { base64url: 'base64url', hex: 'hex', alphanumeric: 'base62' } as const satisfies Record<string, Encoding>;
type Alphabet = keyof typeof ALPHABETS;
const lengthOf = (alphabet: Alphabet, length: number | undefined) => length ?? encodedLength(ALPHABETS[alphabet], 32);

export function randomOf(alphabet: Alphabet, length?: number): { value: string; generated?: Generation } {
  const encoding = ALPHABETS[alphabet];
  const wanted = lengthOf(alphabet, length);
  let bytes = MIN_BYTES;
  while (encodedLength(encoding, bytes) < wanted) bytes += 1;
  const value = randomValue(encoding, bytes);
  return encodedLength(encoding, bytes) === wanted ? { value, generated: { recipe: formatRecipe({ kind: 'random', encoding, bytes }) } } : { value: value.slice(0, wanted) };
}

function secretTool<I extends z.ZodObject<{ secret: typeof secret }>>(definition: Omit<ChangeTool<I>, 'scope' | 'change'> & { scope?: Tool['scope']; change: Omit<Change<I>, 'place'> }): Tool {
  return changeTool({ scope: 'write', ...definition, change: { place: ({ secret }: { secret: string }) => placeOf(secret), ...definition.change } } as ChangeTool<I>);
}

const GENERATE_VALUE = secretTool({
  name: 'generate_secret_value',
  needs: 'secret.write',
  title: 'Set a secret to a new random value',
  description: `Set a secret to a random value coffre makes on its own server: neither you nor the person sees it, and whatever reads the secret gets it. 32 random bytes in base64url unless asked otherwise. ${approved}`,
  idempotent: false,
  destructive: true,
  input: z
    .object({
      secret,
      length: z.number().int().min(16).max(128).optional().describe('How many characters: 43 for base64url and alphanumeric, 64 for hex, unless asked'),
      alphabet: z.enum(['base64url', 'hex', 'alphanumeric']).optional().describe('base64url unless asked'),
    })
    .strict(),
  change: {
    summary: ({ secret }) => `set ${secret} to a new random value`,
    done: ({ secret }) => ({ result: { secret }, text: `${secret} is set to a new random value. Nobody saw it.` }),
    check: async (tool, { secret }) => needs(tool, secret, 'secret.write'),
    replaces: async (ctx, { secret }) => current(ctx, secret),
    preview: async (_ctx, { secret, length, alphabet = 'base64url' }, { reveals }, replaced) => [
      { label: 'Secret', value: secret, kind: 'mono' },
      ...replaced,
      { label: 'New value', value: `${lengthOf(alphabet, length)} random ${alphabet} characters, made by coffre${reveals ? ',' : ': nobody sees it,'} and earlier versions stay restorable` },
      ...(reveals ? [READABLE] : []),
    ],
    apply: async (ctx, { secret, length, alphabet = 'base64url' }, { replaced }) => {
      await written(ctx, secret, randomOf(alphabet, length), replaced);
      return {};
    },
  },
});

const RENAME = secretTool({
  name: 'rename_secret',
  needs: 'secret.write',
  title: 'Rename a secret',
  description: `Rename a secret's key, keeping its versions. Whatever reads the old name stops finding it. ${approved}`,
  idempotent: true,
  destructive: true,
  input: z.object({ secret, newKey: secretKey.describe('The new key: letters, digits and underscores') }).strict(),
  change: {
    summary: ({ secret, newKey }) => `rename ${secret} to ${newKey}`,
    done: ({ secret, newKey }) => {
      const { project, environment } = splitSecret(secret);
      const renamed = `${project}/${environment}/${newKey}`;
      return { result: { secret: renamed }, text: `${secret} is now ${renamed}. Whatever reads the old name must read the new one.` };
    },
    check: async (tool, { secret }) => needs(tool, secret, 'secret.write'),
    replaces: async (ctx, { secret }) => current(ctx, secret),
    preview: async (_ctx, { secret, newKey }, _viewing, replaced) => {
      const { project, environment } = splitSecret(secret);
      return [{ label: 'Secret', value: secret, kind: 'mono' }, { label: 'Becomes', value: `${project}/${environment}/${newKey}`, kind: 'mono' }, ...replaced];
    },
    apply: async (ctx, { secret, newKey }, { replaced }) => {
      const { project, environment, key } = splitSecret(secret);
      await changed(ctx, { op: 'secret.rename', project, environment, mine: false, key, to: newKey, replaces: replacing(replaced) }, secret);
      return {};
    },
  },
});

function archiving(archived: boolean): Tool {
  return secretTool({
    name: archived ? 'archive_secret' : 'unarchive_secret',
    needs: 'secret.archive',
    title: archived ? 'Archive a secret' : 'Unarchive a secret',
    description: archived
      ? `Archive a secret: coffre run and exports stop setting it, and every version stays restorable. ${approved}`
      : `Bring an archived secret back, as it was. ${approved}`,
    idempotent: true,
    destructive: archived,
    input: z.object({ secret }).strict(),
    change: {
      summary: ({ secret }) => `${archived ? 'archive' : 'unarchive'} ${secret}`,
      done: ({ secret }) => ({ result: { secret, archived }, text: `${secret} is ${archived ? 'archived' : 'live again'}.` }),
      check: async (tool, { secret }) => needs(tool, secret, 'secret.archive'),
      replaces: async (ctx, { secret }) => current(ctx, secret),
      preview: async (_ctx, { secret }, _viewing, replaced) => [
        { label: 'Secret', value: secret, kind: 'mono' },
        ...replaced,
        { label: 'Then', value: archived ? 'not set by coffre run or exports; every version stays restorable' : 'set again by coffre run and exports' },
      ],
      apply: async (ctx, { secret }, { replaced }) => {
        await written(ctx, secret, { archived }, replaced);
        return {};
      },
    },
  });
}

const RESTORE = secretTool({
  name: 'restore_secret_version',
  needs: 'secret.write',
  title: 'Restore a version',
  description: `Make an earlier version of a secret current again, as a new version: secret_history lists them. ${approved}`,
  idempotent: false,
  destructive: true,
  input: z.object({ secret, version: z.number().int().positive().max(2 ** 31 - 1) }).strict(),
  change: {
    summary: ({ secret, version }) => `restore ${secret} to version ${version}`,
    done: ({ secret, version }) => ({ result: { secret, restored: version }, text: `${secret} holds version ${version}'s value again, as a new version.` }),
    check: async (tool, { secret }) => needs(tool, secret, 'secret.write'),
    replaces: async (ctx, { secret }) => current(ctx, secret),
    preview: async (ctx, { secret, version }, _viewing, replaced) => {
      const { versions } = await runRoute('GET /secrets/:project/:environment/:key/versions', splitSecret(secret), {}, ctx);
      const old = versions.find((entry) => entry.version === version);
      return [
        { label: 'Secret', value: secret, kind: 'mono' },
        ...replaced,
        { label: 'Restores', value: old === undefined ? `version ${version}, which it does not have` : `version ${version}, set by ${shownMember(old.createdBy)}, as a new version` },
        ...(old === undefined ? [] : [{ label: 'That version set', value: old.createdAt, kind: 'time' as const }]),
      ];
    },
    apply: async (ctx, { secret, version }, { replaced }) => {
      await written(ctx, secret, { restore: version }, replaced);
      return {};
    },
  },
});

export const SECRET_TOOLS: readonly Tool[] = [SHOW_VALUE, REQUEST_VALUE, GENERATE_VALUE, RENAME, archiving(true), archiving(false), RESTORE];
