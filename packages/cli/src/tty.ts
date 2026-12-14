import { openSync } from 'node:fs';
import { emitKeypressEvents } from 'node:readline';
import type { Writable } from 'node:stream';
import tty from 'node:tty';

export type Paint = (text: string) => string;

export type Style = {
  ansi: boolean;
  bold: Paint;
  dim: Paint;
  accent: Paint;
  green: Paint;
  red: Paint;
};

export type Output = Writable & { isTTY?: boolean; columns?: number; rows?: number; hasColors?(): boolean; getColorDepth?(): number };

const plain: Paint = (text) => text;

export function style(stream: Output): Style {
  if (stream.isTTY !== true) return { ansi: false, bold: plain, dim: plain, accent: plain, green: plain, red: plain };
  const depth = stream.hasColors?.() ? stream.getColorDepth?.() ?? 1 : 1;
  const sgr = (open: string, close: string): Paint => (text) => `\x1b[${open}m${text}\x1b[${close}m`;
  const colour = (rgb: [number, number, number], index256: number, index16: number): Paint =>
    depth >= 24 ? sgr(`38;2;${rgb.join(';')}`, '39') : depth >= 8 ? sgr(`38;5;${index256}`, '39') : depth >= 4 ? sgr(String(index16), '39') : plain;
  return {
    ansi: true,
    bold: sgr('1', '22'),
    dim: sgr('2', '22'),
    accent: colour([91, 141, 239], 69, 94),
    green: colour([63, 174, 111], 71, 32),
    red: colour([229, 83, 75], 167, 31),
  };
}

const ESCAPE = /\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07/g;

export function width(text: string): number {
  return [...text.replace(ESCAPE, '')].length;
}

export function truncate(text: string, columns: number): string {
  if (width(text) <= columns) return text;
  let out = '';
  let used = 0;
  for (let i = 0; i < text.length; ) {
    ESCAPE.lastIndex = i;
    const code = text[i] === '\x1b' ? ESCAPE.exec(text) : null;
    if (code !== null && code.index === i) {
      out += code[0];
      i += code[0].length;
      continue;
    }
    const point = text.codePointAt(i);
    if (point === undefined) break;
    const char = String.fromCodePoint(point);
    if (used === columns - 1) return `${out}…${text.includes('\x1b') ? '\x1b[0m' : ''}`;
    out += char;
    used += 1;
    i += char.length;
  }
  return out;
}

export function wrap(text: string, columns: number): string[] {
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    let rest = word;
    while (width(rest) > columns) {
      if (line !== '') lines.push(line);
      line = '';
      lines.push([...rest].slice(0, columns).join(''));
      rest = [...rest].slice(columns).join('');
    }
    if (line === '') line = rest;
    else if (width(line) + 1 + width(rest) <= columns) line += ` ${rest}`;
    else {
      lines.push(line);
      line = rest;
    }
  }
  return [...lines, line];
}

export function paragraph(out: Output, text: string, indent = 2): string {
  const pad = ' '.repeat(indent);
  return wrap(text, Math.max(20, (out.columns || 80) - indent - 1)).map((line) => `${pad}${line}`).join('\n');
}

export function listed(items: readonly string[], last: 'and' | 'or'): string {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} ${last} ${items.at(-1)}`;
}

export function row(out: Output, s: Style, label: string, text: string, indent = 4, column = 10): string {
  const lines = wrap(text, Math.max(20, (out.columns || 80) - indent - column - 1));
  const pad = ' '.repeat(indent);
  return lines.map((line, i) => `${pad}${i === 0 ? s.dim(label.padEnd(column)) : ' '.repeat(column)}${line}`).join('\n');
}

export type Key = { name?: string; sequence?: string; ctrl?: boolean; meta?: boolean; shift?: boolean };

export type Keyboard = NodeJS.ReadableStream & { isTTY?: boolean; setRawMode?(raw: boolean): void; destroy?(): void };

export function keyboard(): Keyboard | null {
  if (process.stdin.isTTY) return process.stdin;
  try {
    return new tty.ReadStream(openSync('/dev/tty', 'r'));
  } catch {
    return null;
  }
}

export function openTerminal(): { keys: Keyboard; out: Output } | null {
  if (!process.stdout.isTTY) return null;
  const keys = keyboard();
  return keys === null ? null : { keys, out: process.stdout };
}

export function release(keys: Keyboard): void {
  keys.setRawMode?.(false);
  keys.pause();
  if (keys !== process.stdin) keys.destroy?.();
}

export function readKeys(
  keys: Keyboard,
  until: (key: Key, sequence: string) => boolean | Promise<boolean>,
  signal?: AbortSignal,
): Promise<void> {
  emitKeypressEvents(keys);
  keys.setRawMode?.(true);
  keys.resume();
  return new Promise((resolve, reject) => {
    let busy = Promise.resolve();
    const stop = () => {
      keys.off('keypress', onKey);
      signal?.removeEventListener('abort', stop);
      keys.setRawMode?.(false);
      keys.pause();
      resolve();
    };
    const onKey = (sequence: string | undefined, key: Key | undefined) => {
      busy = busy.then(async () => {
        if (await until(key ?? (sequence === undefined ? {} : { sequence }), sequence ?? key?.sequence ?? '')) stop();
      }).catch(reject);
    };
    keys.on('keypress', onKey);
    if (signal?.aborted) stop();
    else signal?.addEventListener('abort', stop);
  });
}

export function edit(text: string, key: Key, sequence: string): string | 'submit' | 'cancel' {
  if (key.ctrl && key.name === 'c') return 'cancel';
  if (key.name === 'return' || key.name === 'enter') return 'submit';
  if (key.name === 'backspace') return text.slice(0, -1);
  if (key.ctrl && key.name === 'u') return '';
  if (!key.ctrl && !key.meta && sequence.length > 0 && !sequence.startsWith('\x1b') && sequence >= ' ') return text + sequence;
  return text;
}

export async function textLine(
  keys: Keyboard,
  out: Output,
  s: Style,
  question: string,
  hint: string,
  options: { initial?: string; note?: string; check?: (answer: string) => string | null | Promise<string | null> } = {},
): Promise<string> {
  const columns = Math.max(20, (out.columns || 80) - 1);
  let typed = options.initial ?? '';
  let error: string | null = null;
  const draw = () => {
    const below = [
      ...(error === null ? [] : [s.red(error)]),
      ...(options.note === undefined ? [] : wrap(options.note, columns - 4).map(s.dim)),
    ].map((line) => `\n${truncate(`    ${line}`, columns)}`);
    out.write(`\r\x1b[J${below.join('')}${below.length > 0 ? `\x1b[${below.length}A` : ''}\r${truncate(`    ${s.accent('›')} ${typed}`, columns)}`);
  };
  let cancelled = false;
  const answered = readKeys(keys, async (key, sequence) => {
    const next = edit(typed, key, sequence);
    if (next === 'cancel') cancelled = true;
    else if (next === 'submit') {
      if (typed.trim() === '') return false;
      error = (await options.check?.(typed.trim())) ?? null;
      if (error === null) return true;
    } else {
      typed = next;
      error = null;
    }
    if (cancelled) return true;
    draw();
    return false;
  });
  out.write(`${truncate(`  ${s.accent('?')} ${s.bold(question)} ${s.dim(hint)}`, columns)}\n`);
  draw();
  await answered;
  out.write('\r\x1b[J\x1b[1A\x1b[2K');
  if (cancelled) throw new Cancelled();
  out.write(`${truncate(`  ${s.green('✓')} ${s.dim(question)}  ${typed.trim()}`, columns)}\n`);
  return typed.trim();
}

export async function select(keys: Keyboard, out: Output, s: Style, question: string, options: readonly string[]): Promise<number> {
  const columns = Math.max(20, (out.columns || 80) - 1);
  let at = 0;
  let drawn = 0;
  const draw = () => {
    const lines = [
      `  ${s.accent('?')} ${s.bold(question)} ${s.dim('↑↓ then Enter')}`,
      ...options.map((option, i) => (i === at ? `    ${s.accent('›')} ${s.accent(option)}` : `      ${option}`)),
    ];
    out.write(`${drawn > 0 ? `\x1b[${drawn}F` : ''}${lines.map((line) => `${truncate(line, columns)}\x1b[K\n`).join('')}`);
    drawn = lines.length;
  };
  let cancelled = false;
  const chosen = readKeys(keys, (key) => {
    if (key.ctrl && key.name === 'c') cancelled = true;
    else if (key.name === 'return' || key.name === 'enter') return true;
    else if (key.name === 'up' || key.name === 'k') at = (at - 1 + options.length) % options.length;
    else if (key.name === 'down' || key.name === 'j' || key.name === 'tab') at = (at + 1) % options.length;
    if (cancelled) return true;
    draw();
    return false;
  });
  draw();
  await chosen;
  out.write(`\x1b[${drawn}F\x1b[J`);
  if (cancelled) throw new Cancelled();
  out.write(`${truncate(`  ${s.green('✓')} ${s.dim(question)}  ${options[at]}`, columns)}\n`);
  return at;
}

export class Cancelled extends Error {
  constructor() {
    super('cancelled');
  }
}

export async function hiddenLine(keys: Keyboard, out: Output, s: Style, question: string, hint: string, exact = false): Promise<string> {
  const columns = Math.max(20, (out.columns || 80) - 1);
  let typed = '';
  const draw = () => {
    const count = typed.length > 0 ? s.dim(`  ${typed.length} characters`) : '';
    out.write(`\r\x1b[2K${truncate(`    ${s.accent('›')} ${'•'.repeat(typed.length)}`, columns - width(count))}${count}`);
  };
  let cancelled = false;
  const typedIn = readKeys(keys, (key, sequence) => {
    const next = edit(typed, key, sequence);
    if (next === 'cancel') cancelled = true;
    else if (next === 'submit') return true;
    else typed = next;
    if (cancelled) return true;
    draw();
    return false;
  });
  out.write(`${truncate(`  ${s.accent('?')} ${s.bold(question)}`, columns)}\n${truncate(`    ${s.dim(hint)}`, columns)}\n`);
  draw();
  await typedIn;
  out.write('\r\x1b[2K\x1b[1A\x1b[2K\x1b[1A\x1b[2K');
  if (cancelled) throw new Cancelled();
  return exact ? typed : typed.trim();
}

export async function yes(keys: Keyboard): Promise<boolean> {
  let answer = false;
  let cancelled = false;
  await readKeys(keys, (key) => {
    if (key.ctrl && key.name === 'c') cancelled = true;
    answer = key.name === 'y';
    return true;
  });
  if (cancelled) throw new Cancelled();
  return answer;
}
