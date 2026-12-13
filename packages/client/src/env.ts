import type { CoffreClient } from './index.ts';

type Values = { string: string; url: string; boolean: boolean; integer: number; number: number };
type Value = Values[keyof Values];

export type EnvField = { description?: string } & {
  [K in keyof Values]: { type: K } & (
    | { required?: boolean; secret?: boolean; default?: never }
    | { required?: false; secret?: false; default: Values[K] }
  )
}[keyof Values];

type Fields = Record<string, EnvField>;
type Source = Readonly<Record<string, string | undefined>>;

type Missing<F extends EnvField> = F extends { default: Value } ? never
  : 'required' extends keyof F ? false extends F['required'] ? undefined : never
  : never;

export type Env<S extends Fields> = {
  readonly [K in keyof S]: Values[S[K]['type']] | Missing<S[K]>;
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
  if (typeof field.type !== 'string' || !Object.hasOwn(expected, field.type)) throw new TypeError(`${name}: unknown variable type`);
  for (const key of Object.keys(field)) {
    if (!['type', 'description', 'secret', 'required', 'default'].includes(key)) throw new TypeError(`${name}: unknown option ${key}`);
  }
  if (field.description !== undefined && typeof field.description !== 'string') throw new TypeError(`${name}: expected a description string`);
  for (const key of ['required', 'secret'] as const) {
    if (field[key] !== undefined && typeof field[key] !== 'boolean') throw new TypeError(`${name}: expected a boolean for ${key}`);
  }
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

  function read(source: Source, secrets: Source, withheld = new Map<string, string>()): Env<S> {
    const issues: EnvIssue[] = [];
    const result: Record<string, Value | undefined> = Object.create(null);
    for (const [name, field] of entries) {
      const values = field.secret ? secrets : source;
      const raw = Object.hasOwn(values, name) ? values[name] : undefined;
      const value = raw === undefined ? field.default : decode(field.type, raw);
      let reason = field.secret ? withheld.get(name) : undefined;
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

  return {
    // Safety: the entries retain each declaration under its original name.
    fields: Object.freeze(Object.fromEntries(entries)) as Readonly<S>,
    parse: (source: Source) => read(source, source),
    async load(coffre: CoffreClient, path: string, source: Source = {}): Promise<Env<S>> {
      if (!keys.length) return read(source, {});
      const { values, sensitive = [], useOnly = [] } = await coffre.secrets.reveal(path, keys);
      const withheld = new Map<string, string>();
      for (const key of sensitive) withheld.set(key, 'withheld by coffre (sensitive)');
      for (const key of useOnly) withheld.set(key, 'withheld by coffre (use-only)');
      return read(source, values, withheld);
    },
  };
}
