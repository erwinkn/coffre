import { parseArgs, type ParseArgsOptionsConfig as Options } from 'node:util';

import type { SessionFlags } from './instance.ts';
import { listed } from './tty.ts';

export const text = { type: 'string' } as const;
export const many = { type: 'string', multiple: true } as const;
export const flag = { type: 'boolean', default: false } as const;
export const optionalFlag = { type: 'boolean' } as const;
export const json = { json: flag };
export const apply = { apply: flag };

export class UsageError extends Error {}

export type { Options };
export type Arity = string[] | { min: number; names: string[] };

export function parse<O extends Options>(args: string[], options: O, arity?: Arity) {
  const { values, positionals } = parseArgs({ args, options, allowPositionals: true, strict: true });
  if (arity !== undefined) {
    const { names, min } = Array.isArray(arity) ? { names: arity, min: arity.length } : arity;
    if (positionals.length > names.length) throw new UsageError(`too many arguments: ${positionals.slice(names.length).join(' ')}`);
    if (positionals.length < min) throw new UsageError(`name ${listed(names.slice(positionals.length), 'and')}`);
  }
  return { values, positionals };
}

export type Values<O extends Options> = ReturnType<typeof parse<O>>['values'];

export function withArgs<O extends Options, A extends unknown[]>(
  options: O, arity: Arity, run: (values: Values<O>, args: string[], ...context: A) => Promise<void>,
) {
  return async (args: string[], ...context: A): Promise<void> => {
    const { values, positionals } = parse(args, options, arity);
    await run(values, positionals, ...context);
  };
}

export const SESSION_OPTIONS = {
  url: text, service: text, 'auth-mode': text, verbose: optionalFlag,
} as const;

type SessionName = keyof typeof SESSION_OPTIONS;

export type SessionArgs = Values<typeof SESSION_OPTIONS>;

const TAKES: Record<string, readonly SessionName[]> = {
  init: [],
  keys: [],
  setup: [],
  update: [],
  migrate: [],
  use: [],
  roles: [],
  help: [],
  login: ['url', 'auth-mode', 'verbose'],
  logout: ['url', 'verbose'],
  verify: ['url', 'service', 'auth-mode'],
};

const OWN: Record<string, readonly string[]> = { access: ['service'], admit: ['service'], grant: ['service'], revoke: ['service'], offboard: ['service'], login: ['service'], serve: ['service', 'url'] };

const SELF = new Set(['setup', 'migrate']);

export function commandLine(argv: readonly string[]): { session: SessionArgs; command: string | undefined; rest: string[] } {
  let at = 0;
  for (; at < argv.length; at++) {
    const [name, value] = argv[at]!.startsWith('--') ? argv[at]!.slice(2).split(/=(.*)/s) : [];
    if (name === undefined || !Object.hasOwn(SESSION_OPTIONS, name)) break;
    if (value === undefined && SESSION_OPTIONS[name as SessionName].type === 'string') at++;
  }
  const session: SessionArgs = { ...parseArgs({ args: argv.slice(0, at), options: SESSION_OPTIONS, strict: true }).values };
  const [command, ...rest] = argv.slice(at);
  if (command === undefined || command.startsWith('-')) return { session, command, rest };

  const own = OWN[command] ?? [];
  const end = rest.indexOf('--');
  for (const arg of SELF.has(command) ? [] : end === -1 ? rest : rest.slice(0, end)) {
    const name = arg.startsWith('--') ? arg.slice(2).split('=')[0]! : '';
    if (Object.hasOwn(SESSION_OPTIONS, name) && !own.includes(name)) {
      throw new Error(`--${name} is a session flag, which goes before the command: coffre --${name}${placeholder(name)} ${command} …`);
    }
  }
  const takes = TAKES[command];
  const extra = takes === undefined ? [] : Object.keys(session).filter((name) => !takes.includes(name as SessionName));
  if (extra.length > 0) {
    throw new Error(`${listed(extra.map((name) => `--${name}`), 'and')} ${extra.length === 1 ? 'does' : 'do'} nothing for coffre ${command}`);
  }
  return { session, command, rest };
}

export function talksToInstance(command: string): boolean {
  return TAKES[command] === undefined;
}

function placeholder(name: string): string {
  return { url: ' <url>', service: ' <name>', 'auth-mode': ' signin|cloudflare', verbose: '' }[name] ?? ' …';
}

export function readSession(args: SessionArgs): SessionFlags {
  for (const [name, value] of Object.entries(args)) {
    if (typeof value === 'string' && value.trim() === '') throw new Error(`--${name} is empty: an unset variable, perhaps`);
  }
  return { url: args.url?.trim(), service: args.service?.trim(), authMode: args['auth-mode']?.trim(), verbose: args.verbose === true };
}
