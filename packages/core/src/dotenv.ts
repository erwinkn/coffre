export type ParsedEntry = { key: string; value: string; line: number };
export type ParseProblem = { line: number; key?: string; reason: string };

export type ParseResult = {
  entries: ParsedEntry[];
  problems: ParseProblem[];
};

const KEY_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export function parseDotenv(input: string): ParseResult {
  const entries: ParsedEntry[] = [];
  const problems: ParseProblem[] = [];
  const seen = new Set<string>();

  const lines = input.split(/\r\n|\n|\r/);

  for (let index = 0; index < lines.length; index++) {
    const lineNumber = index + 1;
    const raw = lines[index] ?? '';
    const trimmed = raw.trim();

    if (trimmed === '' || trimmed.startsWith('#')) continue;

    const withoutExport = trimmed.startsWith('export ')
      ? trimmed.slice('export '.length).trim()
      : trimmed;

    const equals = withoutExport.indexOf('=');
    if (equals === -1) {
      problems.push({ line: lineNumber, reason: 'no "=" on this line' });
      continue;
    }

    const key = withoutExport.slice(0, equals).trim();
    if (!KEY_RE.test(key)) {
      problems.push({ line: lineNumber, reason: 'key must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$' });
      continue;
    }

    const rest = withoutExport.slice(equals + 1).trim();
    let value: string;

    if (rest.startsWith('"')) {
      const closing = findClosingQuote(rest, '"');
      if (closing === -1) {
        problems.push({
          line: lineNumber,
          key,
          reason: 'unterminated double quote (multi-line values are not supported)',
        });
        continue;
      }
      value = unescapeDoubleQuoted(rest.slice(1, closing));
      if (trailingIsSignificant(rest.slice(closing + 1))) {
        problems.push({
          line: lineNumber,
          key,
          reason: 'unexpected text after the closing quote',
        });
        continue;
      }
    } else if (rest.startsWith("'")) {
      const closing = rest.indexOf("'", 1);
      if (closing === -1) {
        problems.push({
          line: lineNumber,
          key,
          reason: 'unterminated single quote (multi-line values are not supported)',
        });
        continue;
      }
      value = rest.slice(1, closing);
      if (trailingIsSignificant(rest.slice(closing + 1))) {
        problems.push({
          line: lineNumber,
          key,
          reason: 'unexpected text after the closing quote',
        });
        continue;
      }
    } else {
      const text = withoutExport.slice(equals + 1);
      const comment = text.search(/\s#/);
      value = (comment === -1 ? text : text.slice(0, comment)).trim();
      if (/^=+$/.test(value)) {
        problems.push({ line: lineNumber, reason: 'a value pasted on its own, not KEY=value: only "=" follows what would be its key' });
        continue;
      }
      if (value === '') {
        problems.push({ line: lineNumber, reason: 'no value: write KEY="" for an empty one' });
        continue;
      }
    }

    if (value.includes('\u0000')) {
      problems.push({
        line: lineNumber,
        key,
        reason: 'value contains a NUL byte, which cannot be passed in an environment',
      });
      continue;
    }

    if (seen.has(key)) {
      problems.push({ line: lineNumber, key, reason: 'duplicate key in this file' });
      continue;
    }
    seen.add(key);

    entries.push({ key, value, line: lineNumber });
  }

  return { entries, problems };
}

function trailingIsSignificant(rest: string): boolean {
  const trimmed = rest.trim();
  return trimmed !== '' && !trimmed.startsWith('#');
}

function findClosingQuote(text: string, quote: string): number {
  for (let index = 1; index < text.length; index++) {
    if (text[index] === '\\') {
      index++;
      continue;
    }
    if (text[index] === quote) return index;
  }
  return -1;
}

function unescapeDoubleQuoted(text: string): string {
  return text.replace(/\\(.)/g, (match, character: string) => {
    switch (character) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case '\\':
      case '"':
      case "'":
        return character;
      default:
        return match;
    }
  });
}

const PLAIN_VALUE = /^[A-Za-z0-9_./:@+,=%?-]*$/;

export function formatDotenv(entries: Iterable<readonly [key: string, value: string]>): string {
  let out = '';
  for (const [key, value] of entries) {
    assertEnvironmentEntry(key, value);
    out += `${key}=${quoteDotenv(value)}\n`;
  }
  return out;
}

export function assertEnvironmentEntry(key: string, value: string): void {
  if (!KEY_RE.test(key)) throw new Error(`${JSON.stringify(key)} is not a valid variable name`);
  if (value.includes('\u0000')) throw new Error(`${key} contains a NUL byte`);
}

function quoteDotenv(value: string): string {
  if (PLAIN_VALUE.test(value) && !/^=*$/.test(value)) return value;
  if (!/['\n\r]/.test(value)) return `'${value}'`;
  const escaped = value.replace(/[\\"\n\r]/g, (character) => {
    switch (character) {
      case '\n':
        return '\\n';
      case '\r':
        return '\\r';
      default:
        return `\\${character}`;
    }
  });
  return `"${escaped}"`;
}

export function formatShellExports(entries: Iterable<readonly [key: string, value: string]>): string {
  let out = '';
  for (const [key, value] of entries) {
    assertEnvironmentEntry(key, value);
    out += `export ${key}='${value.replaceAll("'", "'\\''")}'\n`;
  }
  return out;
}
