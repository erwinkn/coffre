import { byFolder, type CoffreClient } from '@coffre/client';

import { errorCode, messageOf } from './boundary.ts';
import { help, isCommand, lookup, usage, type Command } from './commands.ts';
import { parse, talksToInstance, UsageError, type Arity, type ArityArgs, type Options, type Values } from './flags.ts';

export class CheckFailed extends Error {}

export type Io = {
  out: { write(text: string): void };
  err: { write(text: string): void; isTTY?: boolean };
};

export const STDIO: Io = { out: process.stdout, err: process.stderr };
export type Connect = () => CoffreClient;
type Auth = 'read' | 'create' | 'default';
type Metadata = { auth?: Auth; help?: string };
type Handler = (connect: Connect, args: string[], io?: Io) => Promise<void>;
export type RegisteredCommand = Metadata & (Handler | { run(args: string[]): void | Promise<void> });

function output(io: Io, json: boolean, apply: boolean) {
  const write = (text: string) => io.out.write(text);
  const line = (text: string) => write(`${text}\n`);
  const asJson = (value: unknown) => line(JSON.stringify(value, null, 2));
  function show<T>(data: T, human: (data: T) => void) {
    if (json) asJson(data);
    else human(data);
  }
  function table<T>(rows: readonly T[], format: (row: T) => string, empty?: string | (() => string)) {
    if (json) return asJson(rows);
    if (!rows.length && empty !== undefined) line(typeof empty === 'function' ? empty() : empty);
    for (const row of rows) line(format(row));
  }
  function grouped<T extends { folder: string | null }>(rows: readonly T[], render: (row: T, indent: string) => void) {
    if (json) return asJson(rows);
    for (const [folder, items] of byFolder(rows)) {
      if (folder !== null) line(`${folder}/`);
      for (const item of items) render(item, folder === null ? '' : '  ');
    }
  }
  async function review<T>(save: () => Promise<T>, preview: () => string, done: (saved: T) => string) {
    write(apply ? done(await save()) : preview());
  }
  function savePlan<T>(save: () => Promise<T>, describe: (result: T | null) => string) {
    return review(save, () => `${describe(null)}Run it again with --apply to save it.\n`, describe);
  }
  function confirm<T>(preview: string, action: string, save: () => Promise<T>, done: string) {
    return review(save, () => `${preview}\nNothing changed. Re-run with --apply to ${action}.\n`, () => `${done}\n`);
  }
  return { ...io, line, show, asJson, table, grouped, review, confirm, savePlan };
}

type CommandSpec<O extends Options, R extends Arity | undefined, T> = Metadata & {
  flags: O;
  args: R;
  run: (values: Values<O>, args: ArityArgs<R>, connect: Connect, io: ReturnType<typeof output>) => T | Promise<T>;
  render?: (result: T) => string;
};

export function command<O extends Options, const R extends Arity | undefined, T = void>(
  { flags, args, run, render, ...metadata }: CommandSpec<O, R, T>,
): Handler & Metadata {
  const execute = async (connect: Connect, argv: string[], io = STDIO) => {
    const { values, positionals } = parse(argv, flags, args);
    const json = 'json' in values && values.json === true;
    const out = output(io, json, 'apply' in values && values.apply === true);
    const result = await run(values, positionals, connect, out);
    if (render) out.show(result, (value) => out.line(render(value)));
  };
  return Object.assign(execute, metadata);
}

function parseError(error: unknown): string | null {
  if (!(error instanceof Error)) return null;
  const code = errorCode(error);
  if (error instanceof UsageError) return error.message;
  if (typeof code !== 'string' || !code.startsWith('ERR_PARSE_ARGS')) return null;
  const message = error.message.split(/\.(\s|$)/)[0] ?? '';
  return message.charAt(0).toLowerCase() + message.slice(1);
}

export async function dispatch(
  registry: Record<Command, RegisteredCommand>,
  line: { command: string | undefined; rest: string[] },
  ctx: { auth: Record<Auth, Connect>; version: () => string; refusalBefore: () => string | null; fail: (message: string) => never },
): Promise<void> {
  const { command, rest } = line;
  const helpText = (words: string): string => {
    const own = isCommand(words) ? registry[words].help : undefined;
    return own === undefined ? help(words) : `${own}\n`;
  };
  if (command === '--version' || command === '-v') {
    process.stdout.write(`${ctx.version()}\n`);
    process.exit(0);
  }
  if (command === undefined || command === '--help' || command === '-h' || command === 'help') {
    const about = command === 'help' && rest.length > 0 ? lookup(rest) : null;
    if (command === 'help' && rest.length > 0 && about === null) {
      process.stderr.write(`coffre: no command ${rest.join(' ')}\n${usage()}`);
      process.exit(2);
    }
    process.stdout.write(about === null ? usage() : helpText('group' in about ? about.group : about.command));
    process.exit(0);
  }
  const found = lookup([command, ...rest]);
  if (found === null) {
    process.stderr.write(`coffre: no command ${command}\n\n${usage()}`);
    process.exit(1);
  }
  const words = 'group' in found ? found.group : found.command;
  const args = 'group' in found ? rest : found.args;
  const end = args.indexOf('--');
  if ((end === -1 ? args : args.slice(0, end)).some((arg) => arg === '--help' || arg === '-h')) {
    process.stdout.write(helpText(words));
    process.exit(0);
  }
  if ('group' in found) {
    process.stderr.write(`coffre: ${command} needs a command after it\n${helpText(words)}`);
    process.exit(2);
  }
  if (talksToInstance(command) && command !== 'serve') {
    const refusal = ctx.refusalBefore();
    if (refusal !== null) ctx.fail(refusal);
  }
  try {
    const registered = registry[found.command];
    if (typeof registered === 'function') await registered(ctx.auth[registered.auth ?? 'default'], found.args);
    else await registered.run(found.args);
  } catch (error) {
    if (error instanceof CheckFailed) {
      process.stderr.write(`coffre: ${error.message}\n`);
      process.exitCode = 1;
    } else {
      const misuse = parseError(error);
      if (misuse === null) ctx.fail(messageOf(error));
      process.stderr.write(`coffre: ${misuse}\n${helpText(words)}`);
      process.exit(2);
    }
  }
}
