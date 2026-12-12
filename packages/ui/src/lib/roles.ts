import type { ImpactLine, RolesView, RoleView } from '@coffre/client';
import {
  assignableToEnvironment,
  FIXED_ROLES,
  INSTANCE_ROLES,
  PERMISSIONS,
  PROJECT_ONLY_PERMISSIONS,
  ROLES,
  type Permission,
  type RoleDefinition,
} from '@coffre/core/access';

export const PERMISSION_WORDS: Record<Permission, { label: string; note?: string; verb: string }> = {
  'secret.read': { label: 'Read values', verb: 'read values' },
  'secret.use': { label: 'Use values', note: 'placeholders, the proxy', verb: 'use values' },
  'secret.write': { label: 'Write values', verb: 'write values' },
  'secret.archive': { label: 'Retire values', verb: 'retire values' },
  'audit.read': { label: 'Read the log', verb: 'read the log' },
  'environment.manage': { label: 'Manage environments', verb: 'manage environments' },
  'grant.manage': { label: 'Manage access', verb: 'manage access' },
  'project.manage': { label: 'Manage the project', verb: 'manage the project' },
};

export const GRID_PERMISSIONS: readonly Permission[] = [
  'secret.read',
  'secret.use',
  'secret.write',
  'secret.archive',
  'audit.read',
  'environment.manage',
  'grant.manage',
  'project.manage',
];

export function projectWide(permission: Permission): boolean {
  return PROJECT_ONLY_PERMISSIONS.includes(permission);
}

export type Columns = { permissions: Permission[]; protected: Permission[] };
export type Column = 'normal' | 'protected';

export function toggle(columns: Pick<RoleDefinition, 'permissions' | 'protected'>, permission: Permission, column: Column, on: boolean): Columns {
  if (column === 'protected' && projectWide(permission)) return ordered(columns);
  const normal = new Set(columns.permissions);
  const guarded = new Set(columns.protected);
  const along: Permission[] = on ? (permission === 'secret.read' ? ['secret.use'] : []) : permission === 'secret.use' ? ['secret.read'] : [];
  for (const each of [permission, ...along]) {
    if (on) {
      normal.add(each);
      if (column === 'protected') guarded.add(each);
    } else {
      guarded.delete(each);
      if (column === 'normal') normal.delete(each);
    }
  }
  return ordered({ permissions: [...normal], protected: [...guarded] });
}

export function ordered(columns: Pick<RoleDefinition, 'permissions' | 'protected'>): Columns {
  return {
    permissions: PERMISSIONS.filter((permission) => columns.permissions.includes(permission)),
    protected: PERMISSIONS.filter((permission) => columns.protected.includes(permission)),
  };
}

export function sameDefinition(a: RoleDefinition, b: RoleDefinition): boolean {
  const [x, y] = [ordered(a), ordered(b)];
  return a.name.trim() === b.name.trim() && a.description === b.description
    && x.permissions.join() === y.permissions.join() && x.protected.join() === y.protected.join();
}

export function columnInWords(permissions: readonly Permission[]): string {
  const values = ['secret.read', 'secret.use', 'secret.write', 'secret.archive'] as const;
  const held = values.filter((permission) => permissions.includes(permission));
  const verbs = { 'secret.read': 'read', 'secret.use': 'use', 'secret.write': 'write', 'secret.archive': 'retire' } as const;
  const parts = [
    ...(held.length === 0 ? [] : [`${list(held.map((permission) => verbs[permission]))} values`]),
    ...GRID_PERMISSIONS.filter((permission) => !(values as readonly string[]).includes(permission) && permissions.includes(permission)).map((permission) => PERMISSION_WORDS[permission].verb),
  ];
  return parts.length === 0 ? 'nothing' : list(parts);
}

function list(words: readonly string[]): string {
  return words.length <= 1 ? (words[0] ?? '') : `${words.slice(0, -1).join(', ')} and ${words.at(-1)}`;
}

export function roleIdFrom(name: string): string {
  return name
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^[^a-z]+/, '')
    .replace(/-+$/, '')
    .slice(0, 32)
    .replace(/-+$/, '');
}

export function roleIdProblem(id: string, taken: readonly string[]): string | null {
  if (id === '') return 'A role needs an id.';
  if (!/^[a-z0-9-]+$/.test(id)) return 'An id is lowercase letters, digits and dashes.';
  if (!/^[a-z]/.test(id)) return 'An id starts with a letter.';
  if (id.length < 2 || id.length > 32) return 'An id is 2 to 32 characters.';
  if (taken.includes(id)) return `There is a role ${id} already.`;
  return null;
}

export const SHIPPED_ROLES: RolesView = {
  roles: Object.entries(ROLES).map(([id, definition]) => shippedView(id, definition, FIXED_ROLES.roles.includes(id), assignableToEnvironment(id))),
  instanceRoles: Object.entries(INSTANCE_ROLES).map(([id, definition]) =>
    shippedView(id, definition, (FIXED_ROLES.instanceRoles as readonly string[]).includes(id), false)),
  editable: false,
};

function shippedView(id: string, definition: RoleDefinition, fixed: boolean, assignable: boolean): RoleView {
  const shipped = { name: definition.name, description: definition.description, ...ordered(definition) };
  return { id, ...shipped, builtin: true, edited: false, fixed, default: shipped, assignableToEnvironment: assignable, grants: 0 };
}

export function roleNameOf(roles: readonly Pick<RoleView, 'id' | 'name'>[], id: string): string {
  return roles.find((role) => role.id === id)?.name ?? id;
}

export function impactInWords(line: ImpactLine): string {
  const people = [
    line.people > 0 ? (line.people === 1 ? '1 person' : `${line.people} people`) : null,
    line.services > 0 ? (line.services === 1 ? '1 service account' : `${line.services} service accounts`) : null,
  ].filter((part) => part !== null).join(' and ');
  const can = line.change === 'widens' ? 'can now' : 'can no longer';
  const wide = projectWide(line.permission);
  const count = wide ? line.projects : line.environments;
  const only = count === 1 ? placeOf(line.examples[0]) : null;
  const where = only !== null
    ? `${wide ? 'on' : 'in'} ${only}${line.protected ? ', protected' : ''}`
    : `${wide ? 'on' : 'in'} ${count} ${line.protected ? 'protected ' : ''}${wide ? (count === 1 ? 'project' : 'projects') : count === 1 ? 'environment' : 'environments'}`;
  return `${people} ${can} ${PERMISSION_WORDS[line.permission].verb} ${where}`;
}

function placeOf(example: string | undefined): string | null {
  const at = example?.lastIndexOf(' on ') ?? -1;
  return example === undefined || at < 0 ? null : example.slice(at + ' on '.length);
}

export function impactExamples(line: ImpactLine): string | null {
  return line.examples.length === 0 ? null : `${line.examples.join(', ')}${line.people + line.services > line.examples.length ? ', …' : ''}`;
}

export function protectionInWords(roles: readonly Pick<RoleView, 'id' | 'name' | 'permissions' | 'protected'>[]): string | null {
  const differs = (role: Pick<RoleView, 'permissions' | 'protected'>) =>
    role.permissions.some((permission) => !projectWide(permission) && !role.protected.includes(permission));
  const role = roles.find((each) => each.id === 'developer' && differs(each)) ?? roles.find(differs);
  if (role === undefined) return null;
  const held = columnInWords(role.protected);
  const loses = role.permissions.includes('secret.read') && !role.protected.includes('secret.read') && role.protected.length > 0;
  return `${role.name}s ${held === 'nothing' ? 'hold nothing' : held}${loses ? ', and read none' : ''}`;
}
