import { spawn } from 'node:child_process';

export const CLEAR_AFTER_MS = 30_000;

type Tool = { copy: [string, ...string[]]; clear: [string, ...string[]]; paste: [string, ...string[]] };

export function systemTool(platform: NodeJS.Platform = process.platform, env: NodeJS.ProcessEnv = process.env): Tool | null {
  const windows: Tool = { copy: ['clip.exe'], clear: ['clip.exe'], paste: ['powershell.exe', '-NoProfile', '-Command', 'Get-Clipboard'] };
  if (platform === 'darwin') return { copy: ['pbcopy'], clear: ['pbcopy'], paste: ['pbpaste'] };
  if (platform === 'win32') return windows;
  if (platform !== 'linux') return null;
  if (env.WSL_DISTRO_NAME) return windows;
  if (env.WAYLAND_DISPLAY) return { copy: ['wl-copy'], clear: ['wl-copy', '--clear'], paste: ['wl-paste', '--no-newline'] };
  if (env.DISPLAY) {
    const xclip = ['xclip', '-selection', 'clipboard'] as const;
    return { copy: [...xclip], clear: [...xclip], paste: [...xclip, '-o'] };
  }
  return null;
}

export type Copied = 'system' | 'terminal';

export class Clipboard {
  #tool: Tool | null;
  readonly #terminal: (sequence: string) => void;
  #pending: { text: string; timer: NodeJS.Timeout } | null = null;
  readonly #onCleared: () => void;

  constructor(terminal: (sequence: string) => void, onCleared: () => void = () => {}, tool = systemTool()) {
    this.#tool = tool;
    this.#terminal = terminal;
    this.#onCleared = onCleared;
  }

  async copy(text: string): Promise<Copied> {
    if (this.#tool !== null) {
      try {
        await feed(this.#tool.copy, text);
        this.#schedule(text);
        return 'system';
      } catch {
        this.#tool = null;
      }
    }
    this.#terminal(`\x1b]52;c;${Buffer.from(text).toString('base64')}\x07`);
    return 'terminal';
  }

  async settle(): Promise<void> {
    const pending = this.#pending;
    if (pending === null) return;
    clearTimeout(pending.timer);
    this.#pending = null;
    await this.#clearIfHolds(pending.text);
  }

  #schedule(text: string): void {
    if (this.#pending !== null) clearTimeout(this.#pending.timer);
    const timer = setTimeout(() => {
      this.#pending = null;
      void this.#clearIfHolds(text).then(this.#onCleared);
    }, CLEAR_AFTER_MS);
    this.#pending = { text, timer };
  }

  async #clearIfHolds(text: string): Promise<void> {
    const tool = this.#tool;
    if (tool === null) return;
    try {
      if ((await read(tool.paste)) === text) await feed(tool.clear, '');
    } catch {
      return;
    }
  }
}

const TOOL_TIMEOUT_MS = 3_000;

function feed([command, ...args]: [string, ...string[]], input: string): Promise<void> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['pipe', 'ignore', 'ignore'], timeout: TOOL_TIMEOUT_MS });
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`${command} exited with ${code}`))));
    child.stdin.on('error', () => {});
    if (input === '') child.stdin.end();
    else child.stdin.end(input);
  });
}

function read([command, ...args]: [string, ...string[]]): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'ignore'], timeout: TOOL_TIMEOUT_MS });
    let out = '';
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => (out += chunk));
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve(out.replace(/\r?\n$/, '')) : reject(new Error(`${command} exited with ${code}`))));
  });
}
