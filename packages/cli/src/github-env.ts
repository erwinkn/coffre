import { randomUUID } from 'node:crypto';
import { EOL } from 'node:os';

import { assertEnvironmentEntry } from '@coffre/core/dotenv';

type Entries = Iterable<readonly [key: string, value: string]>;

export const RUNS_CODE: readonly string[] = [
  'PATH', 'BASH_ENV', 'SHELLOPTS', 'BASHOPTS', 'PS4', 'IFS', 'ZDOTDIR', 'GCONV_PATH',
  'LD_PRELOAD', 'LD_LIBRARY_PATH', 'LD_AUDIT', 'DYLD_*',
  'GIT_SSH', 'GIT_SSH_COMMAND', 'GIT_ASKPASS', 'SSH_ASKPASS', 'GIT_EXEC_PATH', 'GIT_PROXY_COMMAND', 'GIT_EXTERNAL_DIFF',
  'GIT_EDITOR', 'GIT_SEQUENCE_EDITOR', 'GIT_PAGER', 'GIT_TEMPLATE_DIR', 'GIT_DIR', 'GIT_CONFIG', 'GIT_CONFIG_*',
  'EDITOR', 'VISUAL', 'PAGER', 'BROWSER',
  'NODE_OPTIONS', 'NODE_PATH', 'YARN_YARN_PATH',
  ...['SCRIPT_SHELL', 'SHELL', 'NODE_OPTIONS', 'NODE_GYP', 'GIT', 'EDITOR', 'BROWSER', 'VIEWER', 'ONLOAD_SCRIPT', 'INIT_MODULE', 'USERCONFIG', 'GLOBALCONFIG', 'PNPMFILE', 'GLOBAL_PNPMFILE']
    .flatMap((setting) => [`NPM_CONFIG_${setting}`, `PNPM_CONFIG_${setting}`]),
  'PYTHONPATH', 'PYTHONHOME', 'PYTHONSTARTUP', 'PYTHONUSERBASE', 'PYTHONBREAKPOINT', 'PYTHONWARNINGS',
  'PERL5OPT', 'PERL5LIB', 'PERLLIB', 'PERL5DB', 'RUBYOPT', 'RUBYLIB', 'LUA_INIT*', 'PHPRC', 'PHP_INI_SCAN_DIR',
  'JAVA_TOOL_OPTIONS', 'JDK_JAVA_OPTIONS', '_JAVA_OPTIONS', 'JAVA_OPTS', 'MAVEN_OPTS', 'MAVEN_ARGS', 'GRADLE_OPTS', 'SBT_OPTS', 'ANT_OPTS', 'CATALINA_OPTS', 'CLASSPATH',
  'DOTNET_STARTUP_HOOKS', 'DOTNET_ADDITIONAL_DEPS', 'PREBUILDEVENT', 'POSTBUILDEVENT', 'RUNCOMMAND', 'COR_ENABLE_PROFILING', 'COR_PROFILER*', 'CORECLR_ENABLE_PROFILING', 'CORECLR_PROFILER*',
  'CC', 'CXX', 'CPP', 'AR', 'LD', 'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'LDFLAGS', 'MAKEFLAGS', 'MFLAGS', 'GOFLAGS', 'GOCACHEPROG', 'GOAUTH', 'CGO_*FLAGS',
  'RUSTC', 'RUSTC_*', 'RUSTDOC', 'RUSTDOC_*', 'RUSTFLAGS', 'RUSTDOCFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_ENCODED_RUSTDOCFLAGS',
  'CARGO_BUILD_*', 'CARGO_TARGET_*_RUNNER', 'CARGO_TARGET_*_LINKER', 'CARGO_TARGET_*_RUSTFLAGS', 'CARGO_HOST_*',
  'CARGO_REGISTRY_CREDENTIAL_PROVIDER', 'CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS', 'CARGO_REGISTRIES_*_CREDENTIAL_PROVIDER', 'CARGO_CREDENTIAL_ALIAS_*',
];

const RUNS_CODE_PATTERN = new RegExp(`^(?:${RUNS_CODE.map((pattern) => pattern.replaceAll('*', '\\w*')).join('|')})$`);

export function runsCode(key: string): boolean {
  return RUNS_CODE_PATTERN.test(key.toUpperCase());
}

export function githubMasks(entries: Entries): string {
  let out = '';
  for (const [, value] of entries) {
    for (const mask of new Set([value, ...value.split(/\r\n|\r|\n/)])) {
      if (mask === '') continue;
      out += `::add-mask::${mask.replaceAll('%', '%25').replaceAll('\r', '%0D').replaceAll('\n', '%0A')}\n`;
    }
  }
  return out;
}

export function githubEnvironment(
  entries: Entries,
  nextDelimiter: () => string = () => `coffre_${randomUUID()}`,
  newline = EOL,
): string {
  let out = '';
  for (const [key, value] of entries) {
    assertEnvironmentEntry(key, value);
    if (runsCode(key)) throw new Error(`${key} cannot be set through GITHUB_ENV: a later step's shell, loader or runtime would take code to run from it`);
    let delimiter: string;
    do { delimiter = nextDelimiter(); } while (value.includes(delimiter));
    out += `${key}<<${delimiter}${newline}${value}${newline}${delimiter}${newline}`;
  }
  return out;
}
