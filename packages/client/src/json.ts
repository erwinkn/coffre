export type JsonValue = null | boolean | number | string | readonly JsonValue[] | JsonObject;
export type JsonObject = { [name: string]: JsonValue | undefined };

type Decoded<T> = { ok: true; value: T } | { ok: false; error: unknown };

export function decodeJson(text: string): Decoded<JsonValue> {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (error) {
    return { ok: false, error };
  }
}

export function parseJson(text: string): JsonValue {
  const decoded = decodeJson(text);
  if (!decoded.ok) throw decoded.error;
  return decoded.value;
}

export function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function parseJsonObject(text: string): JsonObject {
  const value = parseJson(text);
  if (!isJsonObject(value)) throw new TypeError('expected a JSON object');
  return value;
}

export function fromBase64(text: string): string {
  try {
    return atob(text);
  } catch (cause) {
    if (cause instanceof Error) throw cause;
    throw new TypeError('invalid base64', { cause });
  }
}

export function urlComponent(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch (cause) {
    if (cause instanceof URIError) throw cause;
    throw new URIError('invalid percent encoding', { cause });
  }
}
