import type { Generation } from '../recipe.ts';

export type SecretsChanges = SecretWrite | SecretPrune | SecretRename | SecretRefile | ReferenceBreak | MissingDismiss;

export type SecretsAnswers = {
  'secret.write': { keys: Record<string, { version: number; nature: Nature }>; outcomes: Record<string, KeyOutcome> };
  'secret.prune': { key: string; minVersion: number; currentVersion: number };
  'reference.break': { source: SecretPath | null };
  'secret.rename': { id: string };
  'secret.refile': { moved: string[] };
  'missing.dismiss': { keys: Record<string, 'dismissed' | 'restored' | 'unchanged'> };
};

export type KeyOutcome = 'added' | 'changed' | 'archived' | 'unchanged' | { compare: { secret: string; version: number } };

export type SecretPath = { project: string; environment: string; key: string };

export type Nature = 'secret' | 'sensitive' | 'plain';

export type KeyWrite = { key: string; archived?: boolean; folder?: string | null; replaces?: Replaces; inherit?: undefined } & (
  | { value: string; nature?: Nature; generated?: Generation; ref?: undefined; restore?: undefined }
  | { restore: number; value?: undefined; nature?: undefined; generated?: undefined; ref?: undefined }
  | { ref: SecretPath; value?: undefined; nature?: undefined; generated?: undefined; restore?: undefined }
  | { value?: undefined; nature?: undefined; generated?: undefined; ref?: undefined; restore?: undefined }
) | { key: string; nature: Nature; replaces?: Replaces; archived?: undefined; folder?: undefined; inherit?: undefined; value?: undefined; generated?: undefined; ref?: undefined; restore?: undefined }
  | { key: string; inherit: boolean; archived?: undefined; folder?: undefined; value?: undefined; nature?: undefined; generated?: undefined; replaces?: undefined; ref?: undefined; restore?: undefined };

export type Replaces = string | null | { source: string };

type Destination = { project: string; environment: string; mine?: boolean };

export type SecretWrite = Destination & {
  op: 'secret.write';
  keys: KeyWrite[];
};

export type SecretPrune = Destination & {
  op: 'secret.prune';
  key: string;
  minVersion: number;
};

export type SecretRename = Destination & {
  op: 'secret.rename';
  key: string;
  to: string;
  replaces?: Replaces;
};

export type SecretRefile = Destination & {
  op: 'secret.refile';
  folder: string;
  to: string | null;
};

export type ReferenceBreak = SecretPath & { op: 'reference.break' };

export type MissingDismiss = Destination & {
  op: 'missing.dismiss';
  keys: { key: string; dismissed: boolean }[];
};
