import { createHash } from 'node:crypto';

export type SecretContext = {
  projectId: string;
  environmentId: string;
  secretId: string;
  owner?: string;
  sensitive?: true;
  plain?: true;
  version?: number;
};

export const AAD_VERSION = 'coffre.aad.v1';

const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function assertUuid(value: string, field: string): void {
  if (typeof value !== 'string' || !UUID_RE.test(value)) {
    throw new Error(`context.${field} must be a lowercase UUID, got: ${String(value)}`);
  }
}

export function checkContext(ctx: SecretContext): void {
  assertUuid(ctx.projectId, 'projectId');
  assertUuid(ctx.environmentId, 'environmentId');
  assertUuid(ctx.secretId, 'secretId');
  if (ctx.owner !== undefined && (typeof ctx.owner !== 'string' || !OWNER_RE.test(ctx.owner))) {
    throw new Error(`context.owner must be a lowercase SHA-256, got: ${String(ctx.owner)}`);
  }
  if (ctx.sensitive !== undefined && ctx.sensitive !== true) throw new Error(`context.sensitive is true or absent, got: ${String(ctx.sensitive)}`);
  if (ctx.plain !== undefined && (ctx.plain !== true || ctx.sensitive === true)) throw new Error(`context.plain is true or absent, and never with sensitive, got: ${String(ctx.plain)}`);
  if (ctx.version !== undefined && !(Number.isSafeInteger(ctx.version) && ctx.version > 0)) throw new Error(`context.version is a version's number, from 1, got: ${String(ctx.version)}`);
}

const OWNER_RE = /^[0-9a-f]{64}$/;

export function ownerKey(member: string): string {
  return createHash('sha256').update(member, 'utf8').digest('hex');
}

export function encodeAad(ctx: SecretContext): Buffer {
  checkContext(ctx);
  return Buffer.from(
    `${AAD_VERSION}|${ctx.projectId}|${ctx.environmentId}|${ctx.secretId}${ctx.owner === undefined ? '' : `|owner:${ctx.owner}`}${ctx.sensitive === true ? '|sensitive' : ''}${ctx.plain === true ? '|plain' : ''}${ctx.version === undefined ? '' : `|version:${ctx.version}`}`,
    'utf8',
  );
}
