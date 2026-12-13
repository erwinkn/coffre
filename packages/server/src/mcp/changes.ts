import { shownMember } from '@coffre/client';
import type { Permission } from '@coffre/core/access';
import { encodedLength, formatRecipe, MIN_BYTES, randomValue, type Encoding, type Generation } from '@coffre/core/recipe';
import { secretKey } from '@coffre/core/schemas';
import type { KeyWrite, Replaces } from '@coffre/core/vault';
import { z } from 'zod';

import { changed } from '../api/change.ts';
import type { ApiContext } from '../api/context.ts';
import { badRequest, forbidden } from '../api/errors.ts';
import { runRoute } from '../api/router.ts';
import { renameKey, writeKeys } from '../api/routes/secrets.ts';
import { APPROVED, approvedTool, mono, READABLE, secret, secretPlace, splitSecret, time, type ApprovedSpec, type Detail, type Replaced, type Tool, type ToolContext } from './adapt.ts';

async function needsSecret({ ctx }: ToolContext, path: string, permission: Permission): Promise<void> {
  const { project, environment } = splitSecret(path);
  const { permissions } = await runRoute('GET /secrets/:project/:environment', { project, environment }, undefined, ctx);
  if (!(permissions as readonly string[]).includes(permission)) throw forbidden(`you need ${permission} on ${project}/${environment}`);
}

type Held = { absent: true } | { versionId: string | null; reference: { path: string; sourceId: string } | null; archived: boolean; parent: string | null };

async function current(ctx: ApiContext, path: string): Promise<Replaced<Held>> {
  const { project, environment, key } = splitSecret(path);
  const { keys } = await runRoute('GET /secrets/:project/:environment', { project, environment }, undefined, ctx);
  const listed = keys.find((row) => row.key === key);
  if (listed === undefined) return { state: { absent: true }, details: [{ label: 'Now', value: 'a new key: there is none yet' }] };
  const state: Held = { versionId: listed.versionId, reference: listed.reference === null ? null : { path: listed.reference.source, sourceId: listed.reference.sourceId }, archived: listed.archived, parent: listed.parent === null ? null : `${listed.parent.from} ${listed.parent.state}` };
  const inherited = listed.parent !== null && listed.parent.state !== 'overridden' ? `, from ${listed.parent.from}` : '';
  const now = listed.reference !== null ? `a reference to ${listed.reference.source}`
    : listed.version === null ? `no value${inherited}`
      : `version ${listed.version}${listed.archived ? ', archived' : ''}${inherited}${listed.updatedBy === null ? '' : `, set by ${shownMember(listed.updatedBy)}`}`;
  return { state, details: [{ label: 'Now', value: now }, ...(listed.updatedAt === null ? [] : [time('Set', new Date(listed.updatedAt).toISOString())])] };
}

const replacing = (held: Held): Replaces => ('absent' in held || held.archived ? null : held.reference !== null ? { source: held.reference.sourceId } : held.versionId);

async function written(ctx: ApiContext, target: string, write: Omit<KeyWrite, 'key' | 'replaces' | 'inherit'>, held: Held): Promise<void> {
  const path = splitSecret(target);
  await changed(ctx, writeKeys(path, [{ key: path.key, ...write, replaces: replacing(held) } as KeyWrite]), target);
}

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

type SecretMutation<I extends z.ZodObject<{ secret: typeof secret }>> = Omit<ApprovedSpec<I, Held>, 'needs' | 'place' | 'check' | 'snapshot' | 'preview'> & {
  needs: Permission;
  preview?: (ctx: ApiContext, args: z.infer<I>, viewing: { reveals: boolean }, replaced: Detail[]) => Promise<Detail[]> | Detail[];
};

function secretMutation<I extends z.ZodObject<{ secret: typeof secret }>>(spec: SecretMutation<I>): Tool {
  return approvedTool<I, Held>({
    ...spec,
    place: ({ secret }) => secretPlace(secret),
    check: (tool, { secret }) => needsSecret(tool, secret, spec.needs),
    snapshot: (ctx, { secret }) => current(ctx, secret),
    preview: async (ctx, args, viewing, replaced) =>
      spec.preview ? spec.preview(ctx, args, viewing, replaced) : [mono('Secret', args.secret), ...replaced],
  });
}

const SHOW_VALUE = approvedTool({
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
  summary: ({ secret }) => `show you the value of ${secret}`,
  place: ({ secret }) => secretPlace(secret),
  done: ({ secret }, at) => {
    const shownAt = at.toISOString().replace(/\.\d+Z$/, 'Z');
    return { result: { secret, shownAt }, text: `The value of ${secret} was shown to the person on coffre at ${shownAt}. It was not sent here.` };
  },
  check: (tool, { secret }) => needsSecret(tool, secret, 'secret.read'),
  preview: async (ctx, { secret }) => [mono('Secret', secret), ...(await current(ctx, secret)).details],
  reveal: true,
  apply: async (ctx, { secret }) => {
    const { key } = splitSecret(secret);
    const { values } = await runRoute('POST /reveals', {}, { path: secret }, ctx);
    return { shown: [mono(key, values[key] ?? '')] };
  },
});

const REQUEST_VALUE = secretMutation({
  name: 'request_secret_value',
  needs: 'secret.write',
  title: 'Ask the person to set a value',
  description: `Set a secret to a value the person types on coffre's page: neither you nor this conversation ever see it. Use it whenever a value is needed; never ask for one in the conversation. ${APPROVED}`,
  idempotent: false,
  destructive: true,
  input: z.object({ secret, note: z.string().trim().min(1).max(500).optional().describe('What the value is for, shown to the person on the page') }).strict(),
  summary: ({ secret }) => `set ${secret} to a value you type on coffre`,
  done: ({ secret }) => ({ result: { secret }, text: `${secret} is set to the value the person typed on coffre. It went to coffre only.` }),
  preview: (_ctx, { secret, note }, { reveals }, replaced) => [
    mono('Secret', secret), ...replaced, ...(note === undefined ? [] : [{ label: 'The app says', value: note }]), ...(reveals ? [READABLE] : []),
  ],
  asks: ({ reveals }) => ({ value: { label: 'Value', note: reveals ? 'It goes to coffre, and the app can read it.' : 'It goes to coffre only: the app never sees it.' } }),
  apply: async (ctx, { secret }, { value, state }) => {
    if (value === undefined) throw badRequest('type the value to set');
    await written(ctx, secret, { value }, state);
  },
});

const GENERATE_VALUE = secretMutation({
  name: 'generate_secret_value',
  needs: 'secret.write',
  title: 'Set a secret to a new random value',
  description: `Set a secret to a random value coffre makes on its own server: neither you nor the person sees it, and whatever reads the secret gets it. 32 random bytes in base64url unless asked otherwise. ${APPROVED}`,
  idempotent: false,
  destructive: true,
  input: z.object({
    secret,
    length: z.number().int().min(16).max(128).optional().describe('How many characters: 43 for base64url and alphanumeric, 64 for hex, unless asked'),
    alphabet: z.enum(['base64url', 'hex', 'alphanumeric']).optional().describe('base64url unless asked'),
  }).strict(),
  summary: ({ secret }) => `set ${secret} to a new random value`,
  done: ({ secret }) => ({ result: { secret }, text: `${secret} is set to a new random value. Nobody saw it.` }),
  preview: (_ctx, { secret, length, alphabet = 'base64url' }, { reveals }, replaced) => [
    mono('Secret', secret),
    ...replaced,
    { label: 'New value', value: `${lengthOf(alphabet, length)} random ${alphabet} characters, made by coffre${reveals ? ',' : ': nobody sees it,'} and earlier versions stay restorable` },
    ...(reveals ? [READABLE] : []),
  ],
  apply: (ctx, { secret, length, alphabet = 'base64url' }, { state }) => written(ctx, secret, randomOf(alphabet, length), state),
});

const RENAME = secretMutation({
  name: 'rename_secret',
  needs: 'secret.write',
  title: 'Rename a secret',
  description: `Rename a secret's key, keeping its versions. Whatever reads the old name stops finding it. ${APPROVED}`,
  idempotent: true,
  destructive: true,
  input: z.object({ secret, newKey: secretKey.describe('The new key: letters, digits and underscores') }).strict(),
  summary: ({ secret, newKey }) => `rename ${secret} to ${newKey}`,
  done: ({ secret, newKey }) => {
    const { project, environment } = splitSecret(secret);
    const renamed = `${project}/${environment}/${newKey}`;
    return { result: { secret: renamed }, text: `${secret} is now ${renamed}. Whatever reads the old name must read the new one.` };
  },
  preview: (_ctx, { secret, newKey }, _viewing, replaced) => {
    const { project, environment } = splitSecret(secret);
    return [mono('Secret', secret), mono('Becomes', `${project}/${environment}/${newKey}`), ...replaced];
  },
  apply: async (ctx, { secret, newKey }, { state }) => {
    await changed(ctx, renameKey(splitSecret(secret), newKey, replacing(state)), secret);
  },
});

const archiving = (archived: boolean): Tool => secretMutation({
  name: archived ? 'archive_secret' : 'unarchive_secret',
  needs: 'secret.archive',
  title: archived ? 'Archive a secret' : 'Unarchive a secret',
  description: archived
    ? `Archive a secret: coffre run and exports stop setting it, and every version stays restorable. ${APPROVED}`
    : `Bring an archived secret back, as it was. ${APPROVED}`,
  idempotent: true,
  destructive: archived,
  input: z.object({ secret }).strict(),
  summary: ({ secret }) => `${archived ? 'archive' : 'unarchive'} ${secret}`,
  done: ({ secret }) => ({ result: { secret, archived }, text: `${secret} is ${archived ? 'archived' : 'live again'}.` }),
  preview: (_ctx, { secret }, _viewing, replaced) => [
    mono('Secret', secret),
    ...replaced,
    { label: 'Then', value: archived ? 'not set by coffre run or exports; every version stays restorable' : 'set again by coffre run and exports' },
  ],
  apply: (ctx, { secret }, { state }) => written(ctx, secret, { archived }, state),
});

const RESTORE = secretMutation({
  name: 'restore_secret_version',
  needs: 'secret.write',
  title: 'Restore a version',
  description: `Make an earlier version of a secret current again, as a new version: secret_history lists them. ${APPROVED}`,
  idempotent: false,
  destructive: true,
  input: z.object({ secret, version: z.number().int().positive().max(2 ** 31 - 1) }).strict(),
  summary: ({ secret, version }) => `restore ${secret} to version ${version}`,
  done: ({ secret, version }) => ({ result: { secret, restored: version }, text: `${secret} holds version ${version}'s value again, as a new version.` }),
  preview: async (ctx, { secret, version }, _viewing, replaced) => {
    const { versions } = await runRoute('GET /secrets/:project/:environment/:key/versions', splitSecret(secret), {}, ctx);
    const old = versions.find((entry) => entry.version === version);
    return [
      mono('Secret', secret),
      ...replaced,
      { label: 'Restores', value: old === undefined ? `version ${version}, which it does not have` : `version ${version}, set by ${shownMember(old.createdBy)}, as a new version` },
      ...(old === undefined ? [] : [time('That version set', old.createdAt)]),
    ];
  },
  apply: (ctx, { secret, version }, { state }) => written(ctx, secret, { restore: version }, state),
});

export const SECRET_TOOLS: readonly Tool[] = [SHOW_VALUE, REQUEST_VALUE, GENERATE_VALUE, RENAME, archiving(true), archiving(false), RESTORE];
