import { parseJson, type JsonObject, type JsonValue } from '@coffre/core/schemas';
import { readFileSync } from 'node:fs';

type StateValue = JsonValue | undefined | StateValue[] | { [key: string]: StateValue };

function plain(value: JsonValue | undefined): StateValue {
  if (Array.isArray(value)) return value.map(plain);
  if (value === null || typeof value !== 'object') return value;
  const v = value as JsonObject;
  if ('#bigint' in v) return Number(v['#bigint']);
  if ('#map' in v) return Object.fromEntries((v['#map'] as [string, JsonValue][]).map(([key, item]) => [key, plain(item)]));
  if ('#set' in v) return (v['#set'] as JsonValue[]).map(plain);
  if ('#tup' in v) return (v['#tup'] as JsonValue[]).map(plain);
  if ('tag' in v && 'value' in v) return v.tag === 'Some' ? plain(v.value) : v.tag === 'None' ? undefined : v.tag;
  return Object.fromEntries(Object.entries(v).map(([key, item]) => [key.split('::').at(-1)!, plain(item)]));
}

export function statesOf<State>(file: string): State[] {
  return (parseJson(readFileSync(file, 'utf8')) as { states: JsonValue[] }).states.map(plain) as State[];
}
