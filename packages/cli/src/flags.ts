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

export type ArityArgs<R extends Arity | undefined> =
  R extends readonly string[] ? { -readonly [K in keyof R]: string } :
  R extends { readonly min: 1 } ? [string, ...string[]] :
  R extends { readonly min: 2 } ? [string, string, ...string[]] :
  string[];

function checkArity<R extends Arity | undefined>(positionals: string[], arity: R): asserts positionals is string[] & ArityArgs<R> {
  if (arity === undefined) return;
  const { names, min } = 'min' in arity ? arity : { names: arity, min: arity.length };
  if (positionals.length > names.length) throw new UsageError(`too many arguments: ${positionals.slice(names.length).join(' ')}`);
  if (positionals.length < min) throw new UsageError(`name ${listed(names.slice(positionals.length), 'and')}`);
}

export function parse<O extends Options, const R extends Arity | undefined = undefined>(args: string[], options: O, arity: R) {
  const { values, positionals } = parseArgs({ args, options, allowPositionals: true, strict: true });
  checkArity(positionals, arity);
  return { values, positionals };
}

export type Values<O extends Options> = ReturnType<typeof parse<O>>['values'];

export const SESSION_OPTIONS = {
  url: text, service: text, 'auth-mode': text, verbose: optionalFlag,
} as const;

export type SessionName = keyof typeof SESSION_OPTIONS;

export type SessionArgs = Values<typeof SESSION_OPTIONS>;

const PLACEHOLDERS: Record<SessionName, string> = {
  url: ' <url>', service: ' <name>', 'auth-mode': ' signin|cloudflare', verbose: '',
};

const sessionName = (name: string | undefined): name is SessionName => name !== undefined && Object.hasOwn(SESSION_OPTIONS, name);

export function commandLine(argv: readonly string[]): { session: SessionArgs; command: string | undefined; rest: string[] } {
  let at = 0;
  for (; at < argv.length; at++) {
    const arg = argv[at];
    const [name, value] = arg?.startsWith('--') ? arg.slice(2).split(/=(.*)/s) : [];
    if (!sessionName(name)) break;
    if (value === undefined && SESSION_OPTIONS[name].type === 'string') at++;
  }
  const session: SessionArgs = { ...parseArgs({ args: argv.slice(0, at), options: SESSION_OPTIONS, strict: true }).values };
  const [command, ...rest] = argv.slice(at);
  if (command === undefined || command.startsWith('-')) return { session, command, rest };

  const rule = SESSION_RULES[command];
  const own = rule?.own ?? [];
  const end = rest.indexOf('--');
  for (const arg of rule?.self ? [] : end === -1 ? rest : rest.slice(0, end)) {
    const name = arg.startsWith('--') ? arg.slice(2).split('=')[0] : '';
    if (sessionName(name) && !own.includes(name)) {
      throw new Error(`--${name} is a session flag, which goes before the command: coffre --${name}${PLACEHOLDERS[name]} ${command} …`);
    }
  }
  const takes = rule?.session;
  const extra = takes === undefined ? [] : Object.keys(session).filter((name) => sessionName(name) && !takes.includes(name));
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
