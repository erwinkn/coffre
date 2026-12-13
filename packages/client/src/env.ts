import { credentials, type ProxiedCredential } from './credential.ts';
import type { CoffreClient } from './index.ts';
import type { Workload } from './workload.ts';

type Values = { string: string; url: string; boolean: boolean; integer: number; number: number };
type Value = Values[keyof Values];

type Scalar = {
  [K in keyof Values]: { type: K } & (
    | { required?: boolean; secret?: boolean; default?: never }
    | { required?: false; secret?: false; default: Values[K] }
  )
}[keyof Values];

export type EnvField = { description?: string } & (
  | (Scalar & { name?: never })
  | { type: 'credential'; name: string; required?: boolean; default?: never; secret?: never }
);

type Fields = Record<string, EnvField>;
type Source = Readonly<Record<string, string | undefined>>;

type Missing<F extends EnvField> = F extends { default: Value } ? never
  : 'required' extends keyof F ? false extends F['required'] ? undefined : never
  : never;

export type Env<S extends Fields> = {
  readonly [K in keyof S]: (Values & { credential: ProxiedCredential })[S[K]['type']] | Missing<S[K]>;
};

export type EnvIssue = { name: string; reason: string; description?: string };

export class EnvError extends Error {
  readonly issues: readonly EnvIssue[];

  constructor(issues: readonly EnvIssue[]) {
    const lines = issues.map(({ name, reason, description }) => `  ${name}: ${reason}${description ? ` (${description})` : ''}`);
    super(`Invalid environment\n${lines.join('\n')}`);
    this.name = 'EnvError';
    this.issues = issues;
  }
}

const expected = {
  string: 'a string without NUL',
  url: 'an absolute URL',
  boolean: 'true or false',
  integer: 'a safe integer',
  number: 'a finite decimal number',
};

function decode(type: keyof Values, raw: string): Value | undefined {
  if (typeof raw !== 'string' || raw.includes('\0')) return undefined;
  switch (type) {
    case 'string': return raw;
    case 'url': return raw.trim() === raw && URL.canParse(raw) ? raw : undefined;
    case 'boolean': return raw === 'true' ? true : raw === 'false' ? false : undefined;
    case 'integer': {
      const integer = Number(raw);
      return /^[+-]?\d+$/.test(raw) && Number.isSafeInteger(integer) ? integer : undefined;
    }
    case 'number': {
      if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/.test(raw)) return undefined;
      const number = Number(raw);
      return Number.isFinite(number) ? number : undefined;
    }
  }
}

function checkField(name: string, field: EnvField): void {
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name)) throw new TypeError(`Invalid environment variable name ${name}`);
  for (const key of Object.keys(field)) {
    if (!['type', 'description', 'secret', 'required', 'default', 'name'].includes(key)) throw new TypeError(`${name}: unknown option ${key}`);
  }
  if (field.description !== undefined && typeof field.description !== 'string') throw new TypeError(`${name}: expected a description string`);
  for (const key of ['required', 'secret'] as const) {
    if (field[key] !== undefined && typeof field[key] !== 'boolean') throw new TypeError(`${name}: expected a boolean for ${key}`);
  }
  if (field.type === 'credential') {
    if (typeof field.name !== 'string' || !/^[a-z][a-z0-9-]{0,31}$/.test(field.name)) throw new TypeError(`${name}: invalid credential name`);
    if (field.secret !== undefined || field.default !== undefined) throw new TypeError(`${name}: a credential takes neither secret nor default`);
    return;
  }
  if (field.name !== undefined) throw new TypeError(`${name}: only a credential takes a name`);
  if (typeof field.type !== 'string' || !Object.hasOwn(expected, field.type)) throw new TypeError(`${name}: unknown variable type`);
  if (field.default === undefined) return;
  if (field.secret) throw new TypeError(`${name}: a secret cannot have a default`);
  if (field.required) throw new TypeError(`${name}: a required variable cannot have a default`);
  if (decode(field.type, String(field.default)) !== field.default) throw new TypeError(`${name}: expected ${expected[field.type]} as default`);
}

export function defineEnv<const S extends Fields>(
  schema: S & { [K in keyof S]: Record<Exclude<keyof S[K], keyof EnvField>, never> },
) {
  const prototype = Object.getPrototypeOf(schema);
  if (prototype !== null && prototype !== Object.prototype) {
    throw new TypeError("Expected a plain environment schema. Declare __proto__ as ['__proto__'].");
  }
  if (Object.getOwnPropertySymbols(schema).length) throw new TypeError('Environment names must be strings');
  const entries = Object.getOwnPropertyNames(schema).map((name) => {
    const field: EnvField = Object.freeze({ ...schema[name] });
    checkField(name, field);
    return [name, field] as const;
  });
  const keys = entries.filter(([, field]) => field.secret).map(([name]) => name);

  const needsProxy = entries.some(([, field]) => field.type === 'credential');

  function read(source: Source, secrets: Source, session?: Workload, withheld?: Map<string, string>): Env<S> {
    const issues: EnvIssue[] = [];
    const lookup = needsProxy && !session ? credentials(source) : undefined;
    const result: Record<string, Value | ProxiedCredential | undefined> = Object.create(null);
    for (const [name, field] of entries) {
      if (field.type === 'credential') {
        const { name: proxy, description } = field;
        try {
          result[name] = session ? session.credential(proxy) : lookup?.(proxy);
        } catch {
          issues.push({ name, description, reason: `invalid COFFRE_CREDENTIALS or COFFRE_HANDLE for ${proxy}` });
          continue;
        }
        if (!result[name] && field.required !== false) issues.push({ name, description, reason: `missing proxy credential ${proxy}` });
        continue;
      }
      const values = field.secret ? secrets : source;
      const raw = Object.hasOwn(values, name) ? values[name] : undefined;
      const value = raw === undefined ? field.default : decode(field.type, raw);
      let reason = field.secret ? withheld?.get(name) : undefined;
      if (!reason && value === undefined) {
        if (raw !== undefined) reason = `expected ${expected[field.type]}`;
        else if (field.required !== false) reason = 'missing required variable';
      }
      if (reason) issues.push({ name, reason, description: field.description });
      result[name] = value;
    }
    if (issues.length) throw new EnvError(issues);
    // Safety: every declared key was decoded, defaulted or checked for optionality above.
    return Object.freeze({ ...result }) as Env<S>;
  }

  async function load(...args: [session: Workload, source?: Source] | [client: CoffreClient, path: string, source?: Source]): Promise<Env<S>> {
    const [client, pathOrSource, local] = args;
    if ('credential' in client) {
      if (typeof pathOrSource === 'string') throw new TypeError('Choose the environment with workload({ place })');
      const source = pathOrSource ?? {};
      if (!keys.length && !needsProxy) return read(source, {});
      const place = client.place();
      return keys.length ? reveal(client.client, place, source, client) : read(source, {}, client);
    }
    if (typeof pathOrSource !== 'string') throw new TypeError('Expected a project/environment path');
    return keys.length ? reveal(client, pathOrSource, local ?? {}) : read(local ?? {}, {});
  }

  async function reveal(client: CoffreClient, path: string, source: Source, session?: Workload): Promise<Env<S>> {
    const { values, sensitive = [], useOnly = [] } = await client.secrets.reveal(path, keys);
    const withheld = new Map<string, string>();
    for (const key of sensitive) withheld.set(key, 'withheld by coffre (sensitive)');
    for (const key of useOnly) withheld.set(key, 'withheld by coffre (use-only)');
    return read(source, values, session, withheld);
  }

  return {
    // Safety: the entries retain each declaration under its original name.
    fields: Object.freeze(Object.fromEntries(entries)) as Readonly<S>,
    parse: (source: Source) => read(source, source),
    load,
  };
}
