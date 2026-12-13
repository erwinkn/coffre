import { parseJson, type JsonObject } from '@coffre/client';
import { spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';

export type Loaded = {
  heading: string | null;
  tab: string | null;
  cards: string[];
  text: string;
  href: string;
  dialog: string | null;
  answer: unknown;
  passkeys: VirtualCredential[];
  errors: string[];
};

export type VirtualCredential = JsonObject & { credentialId: string; rpId?: string };

const ANSWER_MS = 60_000;

const NAMES = ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'chrome'];
const MAC = ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/Applications/Chromium.app/Contents/MacOS/Chromium'];

export function findChrome(): string | null {
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    for (const name of NAMES) if (dir !== '' && existsSync(join(dir, name))) return join(dir, name);
  }
  for (const path of MAC) if (existsSync(path)) return path;
  const playwright = join(homedir(), '.cache', 'ms-playwright');
  if (existsSync(playwright)) {
    for (const dir of readdirSync(playwright).filter((name) => name.startsWith('chromium-')).sort().reverse()) {
      for (const build of ['chrome-linux64', 'chrome-linux']) {
        const path = join(playwright, dir, build, 'chrome');
        if (existsSync(path)) return path;
      }
    }
  }
  return null;
}

type Message = { id?: number; method?: string; params?: JsonObject; result?: JsonObject; error?: { message: string }; sessionId?: string };

async function waitAtMost(event: Promise<void>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout;
  const timeout = new Promise<void>((resolve) => (timer = setTimeout(resolve, ms)));
  try {
    await Promise.race([event, timeout]);
  } finally {
    clearTimeout(timer!);
  }
}

export class Chrome {
  readonly #process: ChildProcess;
  readonly #socket: WebSocket;
  readonly #profile: string;
  #next = 0;
  readonly #pending = new Map<number, { resolve: (result: JsonObject) => void; reject: (error: Error) => void }>();
  readonly #listeners = new Set<(message: Message) => void>();

  private constructor(process: ChildProcess, socket: WebSocket, profile: string) {
    this.#process = process;
    this.#socket = socket;
    this.#profile = profile;
    socket.addEventListener('message', (event) => {
      const message = parseJson(String(event.data)) as Message;
      if (message.id !== undefined) {
        const pending = this.#pending.get(message.id);
        this.#pending.delete(message.id);
        if (message.error !== undefined) pending?.reject(new Error(message.error.message));
        else pending?.resolve(message.result ?? {});
      } else {
        for (const listener of this.#listeners) listener(message);
      }
    });
  }

  static async using<T>(executable: string, run: (chrome: Chrome) => Promise<T>): Promise<T> {
    const chrome = await Chrome.open(executable);
    try {
      return await run(chrome);
    } finally {
      await chrome.close();
    }
  }

  static async open(executable: string): Promise<Chrome> {
    const profile = mkdtempSync(join(tmpdir(), 'coffre-chrome-'));
    const child = spawn(
      executable,
      [
        '--headless=new',
        '--remote-debugging-port=0',
        `--user-data-dir=${profile}`,
        '--no-first-run',
        '--password-store=basic',
        '--no-default-browser-check',
        '--disable-gpu',
        '--no-sandbox',
        'about:blank',
      ],
      { stdio: ['ignore', 'ignore', 'pipe'] },
    );
    const url = await new Promise<string>((resolve, reject) => {
      let output = '';
      const timer = setTimeout(() => reject(new Error(`Chrome did not start: ${output.trim().split('\n').slice(-3).join(' ')}`)), 30_000);
      child.stderr!.setEncoding('utf8').on('data', (chunk: string) => {
        output += chunk;
        const found = /DevTools listening on (ws:\/\/\S+)/.exec(output);
        if (found !== null) {
          clearTimeout(timer);
          resolve(found[1]!);
        }
      });
      child.on('error', (error) => {
        clearTimeout(timer);
        reject(error);
      });
      child.on('exit', (code) => {
        clearTimeout(timer);
        reject(new Error(`Chrome exited with ${code}: ${output.trim().split('\n').slice(-3).join(' ')}`));
      });
    });
    const socket = new WebSocket(url);
    await new Promise<void>((resolve, reject) => {
      socket.addEventListener('open', () => resolve(), { once: true });
      socket.addEventListener('error', () => reject(new Error(`could not reach Chrome at ${url}`)), { once: true });
    });
    return new Chrome(child, socket, profile);
  }

  #send(method: string, params: JsonObject = {}, sessionId?: string): Promise<JsonObject> {
    const id = ++this.#next;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.#pending.delete(id);
        reject(new Error(`Chrome did not answer ${method} within ${ANSWER_MS / 1000} s`));
      }, ANSWER_MS);
      const settled = <T>(then: (value: T) => void) => (value: T) => {
        clearTimeout(timer);
        then(value);
      };
      this.#pending.set(id, { resolve: settled(resolve), reject: settled(reject) });
      this.#socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }

  async load(
    url: string,
    cookies: [string, string][],
    settle = 2_000,
    then?: string,
    { passkeys, until }: { passkeys?: VirtualCredential[]; until?: string } = {},
  ): Promise<Loaded> {
    const { targetId } = (await this.#send('Target.createTarget', { url: 'about:blank' })) as { targetId: string };
    const { sessionId } = (await this.#send('Target.attachToTarget', { targetId, flatten: true })) as { sessionId: string };
    const errors: string[] = [];
    let loaded!: () => void;
    const load = new Promise<void>((resolve) => (loaded = resolve));
    const listener = (message: Message) => {
      if (message.sessionId !== sessionId) return;
      const params = message.params ?? {};
      if (message.method === 'Runtime.exceptionThrown') {
        const details = params.exceptionDetails as { text: string; exception?: { description?: string }; url?: string; lineNumber?: number };
        errors.push(`${details.exception?.description?.split('\n')[0] ?? details.text}${details.url ? ` (${details.url}:${(details.lineNumber ?? 0) + 1})` : ''}`);
      } else if (message.method === 'Runtime.consoleAPICalled' && params.type === 'error') {
        const args = params.args as { value?: unknown; description?: string }[];
        errors.push(`console.error: ${args.map((arg) => arg.description ?? String(arg.value)).join(' ')}`);
      } else if (message.method === 'Log.entryAdded') {
        const entry = params.entry as { level: string; text: string; url?: string };
        if (entry.level === 'error') errors.push(`${entry.text}${entry.url ? ` (${entry.url})` : ''}`);
      } else if (message.method === 'Page.loadEventFired') {
        loaded();
      }
    };
    this.#listeners.add(listener);
    try {
      for (const domain of ['Runtime', 'Log', 'Page', 'Network']) await this.#send(`${domain}.enable`, {}, sessionId);
      for (const [name, value] of cookies) await this.#send('Network.setCookie', { name, value, url }, sessionId);
      let authenticatorId: string | null = null;
      if (passkeys !== undefined) {
        await this.#send('WebAuthn.enable', { enableUI: false }, sessionId);
        const options = { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };
        ({ authenticatorId } = (await this.#send('WebAuthn.addVirtualAuthenticator', { options }, sessionId)) as { authenticatorId: string });
        for (const credential of passkeys) await this.#send('WebAuthn.addCredential', { authenticatorId, credential }, sessionId);
      }
      await this.#send('Page.navigate', { url }, sessionId);
      await waitAtMost(load, 30_000);
      await new Promise((resolve) => setTimeout(resolve, settle));
      let answer: unknown = null;
      if (then !== undefined) {
        const { result } = (await this.#send('Runtime.evaluate', { expression: then, awaitPromise: true, returnByValue: true }, sessionId)) as {
          result: { value?: unknown };
        };
        answer = result.value ?? null;
        if (until === undefined) await new Promise((resolve) => setTimeout(resolve, settle));
        else await this.#until(until, sessionId);
      }
      const expression = `({
        heading: document.querySelector('h1')?.textContent?.trim() || null,
        tab: document.querySelector('.tabs [aria-current=page]')?.textContent?.trim() || null,
        cards: [...document.querySelectorAll('h2.card-title')].map((title) => title.textContent.trim()),
        text: document.body.innerText,
        href: location.href,
        dialog: document.querySelector('[role=alertdialog], [role=dialog]')?.innerText ?? null,
      })`;
      const { result } = (await this.#send('Runtime.evaluate', { expression, returnByValue: true }, sessionId)) as {
        result: { value: { heading: string | null; tab: string | null; cards: string[]; text: string; href: string; dialog: string | null } };
      };
      const held = authenticatorId === null ? [] : ((await this.#send('WebAuthn.getCredentials', { authenticatorId }, sessionId)) as { credentials: VirtualCredential[] }).credentials;
      return { ...result.value, answer, passkeys: held, errors };
    } finally {
      this.#listeners.delete(listener);
      await Promise.allSettled([this.#send('Target.closeTarget', { targetId })]);
    }
  }

  async #until(expression: string, sessionId: string): Promise<void> {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      const held = await this.#send('Runtime.evaluate', { expression: `Boolean(${expression})`, returnByValue: true }, sessionId).then(
        (answer) => (answer as { result: { value?: unknown } }).result.value === true,
        () => false,
      );
      if (held) return;
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
  }

  async close(): Promise<void> {
    await Promise.allSettled([this.#send('Browser.close')]);
    this.#socket.close();
    if (this.#process.exitCode === null) {
      await waitAtMost(new Promise<void>((resolve) => this.#process.once('exit', () => resolve())), 5_000);
      this.#process.kill('SIGKILL');
    }
    rmSync(this.#profile, { recursive: true, force: true });
  }
}
