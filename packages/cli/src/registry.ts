import { help, lookup, usage, type Command } from './commands.ts';
import { parse, talksToInstance, UsageError, type Arity, type ArityArgs, type Options, type Values } from './flags.ts';
import { CheckFailed } from './manage.ts';

export type CommandHandler = (args: string[]) => void | Promise<void>;

export type RegisteredCommand = {
  readonly run: CommandHandler;
  readonly help?: string;
};

export type CommandSpec<O extends Options = Options, R extends Arity | undefined = undefined> = {
  readonly options: O;
  readonly arity?: R;
  readonly help?: string;
  readonly run: (values: Values<O>, args: ArityArgs<R>) => void | Promise<void>;
};

export function defineCommand<O extends Options, const R extends Arity | undefined = undefined>(spec: CommandSpec<O, R>): RegisteredCommand {
  return {
    ...(spec.help === undefined ? {} : { help: spec.help }),
    run: async (args) => {
      const { values, positionals } = parse(args, spec.options, spec.arity);
      await spec.run(values, positionals);
    },
  };
}

function parseError(error: unknown): string | null {
  const code = (error as { code?: unknown } | null)?.code;
  if (error instanceof UsageError) return error.message;
  if (typeof code !== 'string' || !code.startsWith('ERR_PARSE_ARGS')) return null;
  const message = (error as Error).message.split(/\.(\s|$)/)[0]!;
  return message.charAt(0).toLowerCase() + message.slice(1);
}

export async function dispatch(
  registry: Record<Command, RegisteredCommand>,
  line: { command: string | undefined; rest: string[] },
  ctx: { version: () => string; refusalBefore: () => string | null; fail: (message: string) => never },
): Promise<void> {
  const { command, rest } = line;
  const helpText = (words: string): string => {
    const own = registry[words as Command]?.help;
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
    await registry[found.command].run(found.args);
  } catch (error) {
    if (error instanceof CheckFailed) {
      process.stderr.write(`coffre: ${error.message}\n`);
      process.exitCode = 1;
    } else {
      const misuse = parseError(error);
      if (misuse === null) ctx.fail(error instanceof Error ? error.message : String(error));
      process.stderr.write(`coffre: ${misuse}\n${helpText(words)}`);
      process.exit(2);
    }
  }
}
