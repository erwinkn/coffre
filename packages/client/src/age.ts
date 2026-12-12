import type { SecretKey } from './api.ts';

const DAY = 86_400_000;

export function ageInDays(entry: Pick<SecretKey, 'updatedAt'>, now: number = Date.now()): number | null {
  return entry.updatedAt === null ? null : Math.max(0, Math.floor((now - Date.parse(entry.updatedAt)) / DAY));
}

export function olderThan(entry: Pick<SecretKey, 'archived' | 'updatedAt'>, days: number, now: number = Date.now()): boolean {
  const age = ageInDays(entry, now);
  return !entry.archived && age !== null && age > days;
}
