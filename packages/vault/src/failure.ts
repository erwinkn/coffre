import { KekRefusedError, KekUnavailableError } from '@coffre/core/kek';
import { isUnavailable, POOL_FULL, poolFull } from '@coffre/db/dialect';

export function failureOf(error: unknown): { status: number; body: { error: string; code?: string; name?: string } } {
  const message = error instanceof Error ? error.message : 'the vault failed';
  const kek = keyServiceFailure(error);
  if (kek !== undefined) return { status: kek instanceof KekRefusedError ? 500 : 503, body: { error: message, name: kek.name } };
  let code: string | undefined;
  for (let cause = error; typeof cause === 'object' && cause !== null && code === undefined; cause = (cause as { cause?: unknown }).cause) {
    const found = (cause as { code?: unknown }).code;
    if (typeof found === 'string') code = found;
  }
  if (!isUnavailable(error)) return { status: 500, body: code === undefined ? { error: message } : { error: message, code } };
  return { status: 503, body: { error: message, code: code !== undefined && isUnavailable({ code }) ? code : poolFull(error) ? POOL_FULL : '08006' } };
}

function keyServiceFailure(error: unknown): KekUnavailableError | undefined {
  for (let cause = error; typeof cause === 'object' && cause !== null; cause = (cause as { cause?: unknown }).cause) {
    if (cause instanceof KekUnavailableError) return cause;
  }
  return undefined;
}
