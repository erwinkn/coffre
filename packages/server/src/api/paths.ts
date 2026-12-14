import { isWellFormedText, MEMBER } from '@coffre/core/schemas';

import { badRequest } from './errors.ts';

export type Path = { project: string; environment?: string; key?: string };

export function parsePath(path: string, depths: readonly (1 | 2 | 3)[] = [1, 2, 3]): Path {
  const parts = path.trim().replace(/^\/+|\/+$/g, '').split('/');
  if (parts.some((part) => part === '') || !depths.includes(parts.length as 1 | 2 | 3)) {
    const shapes = { 1: 'project', 2: 'project/environment', 3: 'project/environment/KEY' };
    throw badRequest(`name a ${depths.map((depth) => shapes[depth]).join(' or ')}`);
  }
  const [project, environment, key] = parts;
  if (project === undefined) throw badRequest('name a project');
  return {
    project,
    ...(environment === undefined ? {} : { environment }),
    ...(key === undefined ? {} : { key }),
  };
}

export function formatPath(path: Path): string {
  return [path.project, path.environment, path.key].filter((part) => part !== undefined).join('/');
}

export function memberOf(raw: string): string {
  const member = raw.startsWith('user:') ? raw.toLowerCase() : raw;
  if (!isWellFormedText(member, 256) || !MEMBER.test(member)) throw badRequest('name a member as user:<email> or token:<name>');
  return member;
}

export const typeOf = (member: string): 'user' | 'service' => (member.startsWith('user:') ? 'user' : 'service');
export const idOf = (member: string): string => member.slice(member.indexOf(':') + 1);
export const compareText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
