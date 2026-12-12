import { relations, sql } from 'drizzle-orm';

import type * as schema from './schema.ts';

export function relationsOf(t: Pick<
  typeof schema,
  | 'projects'
  | 'environments'
  | 'secrets'
  | 'secretVersions'
>) {
  return {
    environmentsRelations: relations(t.environments, ({ one }) => ({
      project: one(t.projects, { fields: [t.environments.projectId], references: [t.projects.id] }),
    })),

    secretsRelations: relations(t.secrets, ({ one }) => ({
      project: one(t.projects, { fields: [t.secrets.projectId], references: [t.projects.id] }),
      environment: one(t.environments, { fields: [t.secrets.environmentId], references: [t.environments.id] }),
    })),
  };
}

export const ACTIVE_SUBJECT = sql`CASE WHEN revoked_at IS NULL THEN subject END`;
