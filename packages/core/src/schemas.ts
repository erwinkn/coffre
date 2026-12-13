export { decodeJson, parseJson, parseJsonObject, type JsonObject, type JsonValue } from '@coffre/client';
import { z } from 'zod';

import { INSTANCE_ROLE_NAMES, ROLE_ID, type InstanceRole } from './access.ts';
import { PROJECT_PAGES } from './pages.ts';

export const bindingFields = z.record(z.string(), z.unknown());
export type BindingFields = z.output<typeof bindingFields>;

export const SLUG = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const slug = z.string().regex(SLUG);
export const PERSONAL_SUFFIX = '@me';

export function personalOf(environment: string): string | null {
  return environment.endsWith(PERSONAL_SUFFIX) ? environment.slice(0, -PERSONAL_SUFFIX.length) : null;
}

export const environmentPath = z.string().refine((value) => slug.safeParse(personalOf(value) ?? value).success, 'not a valid environment');

export const environmentSlug = slug.refine((value) => !(PROJECT_PAGES as readonly string[]).includes(value), {
  error: (issue) => `"${String(issue.input)}" is taken by a project's page, /projects/<project>/${String(issue.input)}: an environment cannot have it`,
});

export const TOMBSTONE = '~';

export function isTombstone(slug: string): boolean {
  return slug.includes(TOMBSTONE);
}

export function tombstoneOf(slug: string, day: Date, n = 1): string {
  const base = `${slug}${TOMBSTONE}deleted-${day.toISOString().slice(0, 10)}`;
  return n === 1 ? base : `${base}-${n}`;
}

export const tombstoneSlug = z.string().regex(/^[a-z0-9][a-z0-9-]{0,62}~deleted-\d{4}-\d{2}-\d{2}(?:-[1-9]\d*)?$/);
export const displayName = z.string().trim().min(1).max(120);
export const folderName = z.string().min(1).max(64)
  .refine((name) => name === name.trim(), 'a folder name cannot start or end with a space')
  .refine((name) => !/[/\p{Cc}\p{Cs}]/u.test(name), 'a folder name cannot hold "/", a control character or half of a surrogate pair');
export const SECRET_KEY = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
export const secretKey = z.string().regex(SECRET_KEY);
export const SERVICE_MEMBER = /^token:[^\s:]\S*$/;
export function isServiceMember(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 256 && !/[\0\p{Cs}]/u.test(value) && SERVICE_MEMBER.test(value);
}
export const ROW_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const rowId = z.uuid().transform((id) => id.toLowerCase());

export function shownMember(member: string): string {
  return member.startsWith('token:') ? `service:${member.slice('token:'.length)}` : member;
}

export const principalType = z.enum(['user', 'service']);
export const principalId = z.string().trim().min(1).max(320);
export const instanceRole = z.enum(INSTANCE_ROLE_NAMES as [InstanceRole, ...InstanceRole[]]);

export const roleId = z.string().regex(ROLE_ID, 'a role is named by lowercase letters, digits and dashes, 2 to 32, starting with a letter');

export const scopeFilter = z.union([
  z.literal('all'),
  z.object({ only: z.array(slug).max(200) }).strict(),
  z.object({ except: z.array(slug).min(1).max(200) }).strict(),
]);

export const scopeInput = z.object({ projects: scopeFilter.optional(), environments: scopeFilter.optional() }).strict();
export const grantId = z.string().uuid();
export const emailAddress = z.string().email().max(320);
