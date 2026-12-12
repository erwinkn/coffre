import { ownerKey, type NumberedContext } from '@coffre/core/envelope';
import type { secrets, secretVersions } from '@coffre/db/schema';

import type { Row } from './rows.ts';

export type Held = Pick<Row<typeof secrets>, 'id' | 'projectId' | 'environmentId'>;

type Labelled = Pick<Row<typeof secretVersions>, 'sensitive' | 'plaintext'>;

export function natureOf(version: Labelled): NonNullable<Row<typeof secrets>['nature']> {
  return version.sensitive ? 'sensitive' : version.plaintext !== null ? 'plain' : 'secret';
}

export function contextOf(secret: Held, version: Labelled & Pick<Row<typeof secretVersions>, 'version'>, owner: string | null): NumberedContext {
  const nature = { sensitive: { sensitive: true as const }, plain: { plain: true as const }, secret: {} }[natureOf(version)];
  return { projectId: secret.projectId, environmentId: secret.environmentId, secretId: secret.id, version: version.version, ...(owner === null ? {} : { owner: ownerKey(owner) }), ...nature };
}
