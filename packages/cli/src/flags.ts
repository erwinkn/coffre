import { parseArgs, type ParseArgsOptionsConfig as Options } from 'node:util';

import { SESSION_RULES } from './commands.ts';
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
export type Arity = readonly string[] | { readonly min: number; readonly names: readonly string[] };

type TupleOf<N extends readonly string[]> =
  N extends readonly [] ? [] :
  N extends readonly [string] ? [string] :
  N extends readonly [string, string] ? [string, string] :
  N extends readonly [string, string, string] ? [string, string, string] :
  string[];

export type ArityArgs<R extends Arity | undefined> =
  R extends readonly string[] ? TupleOf<R> :
  R extends { readonly min: 1 } ? [string, ...string[]] :
  R extends { readonly min: 2 } ? [string, string, ...string[]] :
  string[];

function arityBounds(arity: Arity): { names: readonly string[]; min: number } {
  return 'min' in arity ? arity : { names: arity, min: arity.length };
}

function fitsArity<R extends Arity | undefined>(positionals: string[], arity: R | undefined): positionals is string[] & ArityArgs<R> {
  if (arity === undefined) return true;
  const { names, min } = arityBounds(arity);
  return positionals.length >= min && positionals.length <= names.length;
}

export function parse<O extends Options, const R extends Arity | undefined = undefined>(args: string[], options: O, arity?: R) {
  const { values, positionals } = parseArgs({ args, options, allowPositionals: true, strict: true });
  if (arity !== undefined) {
    const { names, min } = arityBounds(arity);
    if (positionals.length > names.length) throw new UsageError(`too many arguments: ${positionals.slice(names.length).join(' ')}`);
    if (positionals.length < min) throw new UsageError(`name ${listed(names.slice(positionals.length), 'and')}`);
  }
  if (!fitsArity<R>(positionals, arity)) throw new UsageError('invalid arguments');
  return { values, positionals };
}

export type Values<O extends Options> = ReturnType<typeof parse<O>>['values'];

export function withArgs<O extends Options, const R extends Arity, A extends unknown[]>(
  options: O, arity: R, run: (values: Values<O>, args: ArityArgs<R>, ...context: A) => Promise<void>,
) {
  return async (args: string[], ...context: A): Promise<void> => {
    const { values, positionals } = parse(args, options, arity);
    await run(values, positionals, ...context);
  };
}

export const SESSION_OPTIONS = {
  url: text, service: text, 'auth-mode': text, verbose: optionalFlag,
} as const;

export type SessionName = keyof typeof SESSION_OPTIONS;

export type SessionArgs = Values<typeof SESSION_OPTIONS>;

const PLACEHOLDERS: Record<SessionName, string> = {
  url: ' <url>', service: ' <name>', 'auth-mode': ' signin|cloudflare', verbose: '',
};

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

  const rule = SESSION_RULES[command];
  const own = rule?.own ?? [];
  const end = rest.indexOf('--');
  for (const arg of rule?.self ? [] : end === -1 ? rest : rest.slice(0, end)) {
    const name = arg.startsWith('--') ? arg.slice(2).split('=')[0]! : '';
    if (Object.hasOwn(SESSION_OPTIONS, name) && !own.includes(name)) {
      throw new Error(`--${name} is a session flag, which goes before the command: coffre --${name}${PLACEHOLDERS[name as SessionName]} ${command} …`);
    }
  }
  const takes = rule?.session;
  const extra = takes === undefined ? [] : Object.keys(session).filter((name) => !takes.includes(name as SessionName));
  if (extra.length > 0) {
    throw new Error(`${listed(extra.map((name) => `--${name}`), 'and')} ${extra.length === 1 ? 'does' : 'do'} nothing for coffre ${command}`);
  }
  return { session, command, rest };
}

export function talksToInstance(command: string): boolean {
  return SESSION_RULES[command]?.session === undefined;
}

export function readSession(args: SessionArgs): SessionFlags {
  for (const [name, value] of Object.entries(args)) {
    if (typeof value === 'string' && value.trim() === '') throw new Error(`--${name} is empty: an unset variable, perhaps`);
  }
  return { url: args.url?.trim(), service: args.service?.trim(), authMode: args['auth-mode']?.trim(), verbose: args.verbose === true };
}
