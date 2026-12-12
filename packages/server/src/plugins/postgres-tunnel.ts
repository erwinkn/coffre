import { fromBase64, urlComponent } from '@coffre/client';
import type { Connect, Pipe, Socket } from '../plugins.ts';

export type Database = { host: string; port: number; user: string; password: string; database: string; tls: 'require' | 'disable' };

const SSL_REQUEST = 80877103;
const GSS_REQUEST = 80877104;
const CANCEL_REQUEST = 80877102;
const PROTOCOL_3 = 196608;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function database(url: string): Database {
  const parsed = new URL(url);
  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') throw new Error('a Postgres URL starts postgres://');
  const canonical = new URL(`http://${parsed.host}`).hostname;
  return {
    host: canonical.replace(/^\[|\]$/g, ''),
    port: Number(parsed.port || 5432),
    user: urlComponent(parsed.username),
    password: urlComponent(parsed.password),
    database: urlComponent(parsed.pathname.slice(1)) || urlComponent(parsed.username),
    tls: parsed.searchParams.get('sslmode') === 'disable' ? 'disable' : 'require',
  };
}

class Reader {
  #reader: ReadableStreamDefaultReader<Uint8Array>;
  #chunks: Uint8Array[] = [];
  #offset = 0;
  #size = 0;
  constructor(stream: ReadableStream<Uint8Array>) {
    this.#reader = stream.getReader();
  }
  async take(length: number): Promise<Uint8Array> {
    while (this.#size < length) {
      const { done, value } = await this.#reader.read();
      if (done) throw new Error('the connection closed');
      if (value.length === 0) continue;
      this.#chunks.push(value);
      this.#size += value.length;
    }
    const out = new Uint8Array(length);
    let at = 0;
    while (at < length) {
      const chunk = this.#chunks[0]!;
      const part = Math.min(length - at, chunk.length - this.#offset);
      out.set(chunk.subarray(this.#offset, this.#offset + part), at);
      at += part;
      this.#offset += part;
      if (this.#offset === chunk.length) {
        this.#chunks.shift();
        this.#offset = 0;
      }
    }
    this.#size -= length;
    return out;
  }
  async message(max: number): Promise<{ type: string; body: Uint8Array }> {
    const head = await this.take(5);
    const length = view(head).getInt32(1);
    if (length < 4 || length - 4 > max) throw new Error('a message longer than this step of the startup takes');
    return { type: String.fromCharCode(head[0]!), body: await this.take(length - 4) };
  }
  held(): number {
    return this.#size;
  }
  rest(): ReadableStream<Uint8Array> {
    const held = this.#chunks.map((chunk, i) => (i === 0 ? chunk.subarray(this.#offset) : chunk));
    const reader = this.#reader;
    return new ReadableStream({
      start(controller) {
        for (const chunk of held) if (chunk.length > 0) controller.enqueue(chunk);
      },
      async pull(controller) {
        const { done, value } = await reader.read();
        if (done) controller.close();
        else controller.enqueue(value);
      },
      cancel: (reason) => reader.cancel(reason),
    });
  }
  release(): void {
    this.#reader.releaseLock();
  }
}

class Writer {
  #writer: WritableStreamDefaultWriter<Uint8Array>;
  constructor(stream: WritableStream<Uint8Array>) {
    this.#writer = stream.getWriter();
  }
  write(bytes: Uint8Array): Promise<void> {
    return this.#writer.write(bytes);
  }
  message(type: string, body: Uint8Array): Promise<void> {
    const out = new Uint8Array(5 + body.length);
    out[0] = type.charCodeAt(0);
    view(out).setInt32(1, body.length + 4);
    out.set(body, 5);
    return this.write(out);
  }
  release(): void {
    this.#writer.releaseLock();
  }
}

const view = (bytes: Uint8Array) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
};
const int32 = (value: number) => {
  const out = new Uint8Array(4);
  view(out).setInt32(0, value);
  return out;
};
const cstring = (text: string) => concat(encoder.encode(text), new Uint8Array([0]));

function errorResponse(code: string, message: string): Uint8Array {
  const fields = concat(encoder.encode('S'), cstring('FATAL'), encoder.encode('V'), cstring('FATAL'), encoder.encode('C'), cstring(code), encoder.encode('M'), cstring(message), new Uint8Array([0]));
  const out = new Uint8Array(5 + fields.length);
  out[0] = 'E'.charCodeAt(0);
  view(out).setInt32(1, fields.length + 4);
  out.set(fields, 5);
  return out;
}

function parameters(body: Uint8Array): Map<string, string> {
  const parts = decoder.decode(body).split('\0');
  const out = new Map<string, string>();
  for (let i = 0; i + 1 < parts.length; i += 2) if (parts[i] !== '') out.set(parts[i]!, parts[i + 1]!);
  return out;
}

export type TunnelSession = {
  handle: string | null;
  group: string;
  database: Database;
  stands(): Promise<boolean>;
  watch(end: () => void): () => void;
  connect: Connect;
};

const STARTUP_MS = 30_000;
const MAX_STARTUP = 10_000;
const MAX_LOGIN = 65_536;
const CANCEL_MS = 5_000;

const cancels = new Map<string, { processId: number; secret: number; group: string; database: Database }>();

export async function tunnel(client: Pipe, session: TunnelSession): Promise<void> {
  const from = new Reader(client.readable);
  const to = new Writer(client.writable);
  let upstream: Socket | Pipe | null = null;
  let key: string | null = null;
  let ended = false;
  const dialing = new AbortController();
  const own = (pipe: Pipe) => {
    upstream = pipe;
    if (ended) pipe.close();
  };
  const end = () => {
    ended = true;
    unwatch();
    dialing.abort();
    if (key !== null) cancels.delete(key);
    for (const pipe of [client, upstream]) {
      try {
        pipe?.close();
      } catch {
        continue;
      }
    }
  };
  const deadline = setTimeout(end, STARTUP_MS);
  const unwatch = session.watch(end);
  void client.closed.then(end, end);
  const step = <T,>(work: Promise<T>): Promise<T> =>
    ended
      ? (work.catch(() => undefined), Promise.reject(new Error('the session ended')))
      : Promise.race([work, client.closed.then(() => Promise.reject(new Error('the app went away')))]);
  try {
    let startup: Map<string, string> | null = null;
    let negotiations = 0;
    while (startup === null) {
      const length = view(await step(from.take(4))).getInt32(0);
      if (length < 8 || length > MAX_STARTUP) throw new Error('not a Postgres startup');
      const body = await step(from.take(length - 4));
      const code = view(body).getInt32(0);
      if (code === SSL_REQUEST || code === GSS_REQUEST) {
        if (++negotiations > 2) throw new Error('a startup asks for encryption once each');
        await to.write(encoder.encode('N'));
        continue;
      }
      if (code === CANCEL_REQUEST) {
        if (body.length !== 12) throw new Error('not a cancel request');
        await step(cancel(session, `${view(body).getInt32(4)}:${view(body).getInt32(8)}`, own, dialing.signal));
        return;
      }
      if (code !== PROTOCOL_3) {
        await to.write(errorResponse('0A000', 'coffre tunnels protocol 3.0 only'));
        return;
      }
      startup = parameters(body.slice(4));
    }
    if (session.handle !== null) {
      await to.message('R', int32(3));
      const password = await step(from.message(MAX_STARTUP));
      if (password.type !== 'p' || decoder.decode(password.body).replace(/\0$/, '') !== session.handle) {
        await to.write(errorResponse('28P01', 'coffre: the password is the handle `coffre run` gave your app, in DATABASE_URL'));
        return;
      }
    }
    if (!(await step(session.stands()))) {
      await to.write(errorResponse('28P01', 'coffre: the handle ended: run the app with `coffre run` again'));
      return;
    }

    const db = session.database;
    const socket = await step(open(session, db, own, dialing.signal));
    const up = new Writer(socket.writable);
    const down = new Reader(socket.readable);
    startup.set('user', db.user);
    startup.set('database', db.database);
    const fields = [...startup].flatMap(([name, value]) => [cstring(name), cstring(value)]);
    const body = concat(int32(PROTOCOL_3), ...fields, new Uint8Array([0]));
    await up.write(concat(int32(body.length + 4), body));
    await step(authenticate(up, down, db));

    await to.message('R', int32(0));
    for (;;) {
      const { type, body: said } = await step(down.message(MAX_LOGIN));
      if (type === 'K' && said.length === 8) {
        const mine = { processId: view(said).getInt32(0), secret: view(said).getInt32(4) };
        const given = crypto.getRandomValues(new Int32Array(2));
        key = `${given[0]}:${given[1]}`;
        cancels.set(key, { ...mine, group: session.group, database: db });
        await to.message('K', concat(int32(given[0]!), int32(given[1]!)));
        continue;
      }
      await to.message(type, said);
      if (type === 'E') return;
      if (type === 'Z') break;
    }
    clearTimeout(deadline);
    up.release();
    to.release();
    await Promise.race([
      relay(down.rest(), client.writable).catch(() => undefined),
      relay(from.rest(), socket.writable).catch(() => undefined),
      client.closed,
    ]);
  } catch (error) {
    try {
      if (!ended) await to.write(errorResponse('08006', `coffre: ${error instanceof Error ? error.message : 'the tunnel failed'}`));
    } catch {
      return;
    }
  } finally {
    clearTimeout(deadline);
    end();
  }
}

async function relay(from: ReadableStream<Uint8Array>, to: WritableStream<Uint8Array>): Promise<void> {
  const reader = from.getReader();
  const writer = to.getWriter();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return writer.close();
    await writer.write(value);
  }
}

async function open(session: TunnelSession, db: Database, own: (pipe: Pipe) => void, signal: AbortSignal): Promise<Socket | Pipe> {
  const socket = await session.connect(db.host, db.port, signal);
  own(socket);
  if (db.tls === 'disable') return socket;
  const writer = new Writer(socket.writable);
  await writer.write(concat(int32(8), int32(SSL_REQUEST)));
  writer.release();
  const reader = new Reader(socket.readable);
  const answer = await reader.take(1);
  const extra = reader.held();
  reader.release();
  if (answer[0] !== 'S'.charCodeAt(0)) {
    socket.close();
    throw new Error(`${db.host} does not take TLS, which the tunnel requires: sslmode=disable for a local database`);
  }
  if (extra > 0) {
    socket.close();
    throw new Error(`${db.host} sent bytes before TLS began`);
  }
  const secure = await socket.startTls(db.host);
  own(secure);
  return secure;
}

async function cancel(session: TunnelSession, given: string, own: (pipe: Pipe) => void, signal: AbortSignal): Promise<void> {
  const target = cancels.get(given);
  if (target === undefined || target.group !== session.group) return;
  const socket = await open(session, target.database, own, signal);
  const writer = new Writer(socket.writable);
  await writer.write(concat(int32(16), int32(CANCEL_REQUEST), int32(target.processId), int32(target.secret)));
  writer.release();
  const reader = socket.readable.getReader();
  let late: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([
    (async () => {
      while (!(await reader.read()).done);
    })(),
    new Promise<void>((resolve) => (late = setTimeout(resolve, CANCEL_MS))),
  ]).catch(() => undefined);
  clearTimeout(late);
  socket.close();
}

async function authenticate(up: Writer, down: Reader, db: Database): Promise<void> {
  let scram: Scram | null = null;
  let verified = false;
  for (;;) {
    const { type, body } = await down.message(MAX_LOGIN);
    if (type === 'E') throw new Error(`the database refused the login: ${fieldsOf(body).get('M') ?? 'no reason given'}`);
    if (type !== 'R') throw new Error(`the database sent ${type} before the login ended`);
    const code = view(body).getInt32(0);
    if (code === 0) {
      if (scram !== null && !verified) throw new Error("the database ended SCRAM without proving it knows the password: it is not the database the URL names");
      return;
    }
    if (code === 3) await up.message('p', cstring(db.password));
    else if (code === 10) {
      const mechanisms = decoder.decode(body.slice(4)).split('\0');
      if (!mechanisms.includes('SCRAM-SHA-256')) throw new Error(`the database offers ${mechanisms.filter(Boolean).join(', ')}, and the tunnel speaks SCRAM-SHA-256`);
      scram = await Scram.start(db.password);
      const first = encoder.encode(scram.clientFirst);
      await up.message('p', concat(cstring('SCRAM-SHA-256'), int32(first.length), first));
    } else if (code === 11 && scram !== null && !scram.answered()) await up.message('p', encoder.encode(await scram.clientFinal(decoder.decode(body.slice(4)))));
    else if (code === 12 && scram !== null && scram.answered() && !verified) {
      if (!(await scram.verify(decoder.decode(body.slice(4))))) throw new Error("the database's SCRAM signature does not verify: it is not the database the URL names");
      verified = true;
    } else throw new Error(code === 5 ? 'the database asks for MD5, which the tunnel does not speak: set password_encryption to scram-sha-256' : `the database asks for authentication ${code}`);
  }
}

function fieldsOf(body: Uint8Array): Map<string, string> {
  const out = new Map<string, string>();
  for (const field of decoder.decode(body).split('\0')) if (field.length > 1) out.set(field[0]!, field.slice(1));
  return out;
}

const base64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const unbase64 = (text: string) => Uint8Array.from(fromBase64(text), (char) => char.charCodeAt(0));
async function hmac(key: Uint8Array<ArrayBuffer>, data: string): Promise<Uint8Array<ArrayBuffer>> {
  const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', imported, encoder.encode(data)));
}

const MAX_ITERATIONS = 100_000;

class Scram {
  readonly clientFirst: string;
  #bare: string;
  #password: string;
  #serverKey: Uint8Array<ArrayBuffer> | null = null;
  answered(): boolean {
    return this.#serverKey !== null;
  }
  #authMessage = '';
  private constructor(password: string, nonce: string) {
    this.#password = password;
    this.#bare = `n=,r=${nonce}`;
    this.clientFirst = `n,,${this.#bare}`;
  }
  static async start(password: string): Promise<Scram> {
    return new Scram(password, base64(crypto.getRandomValues(new Uint8Array(18))));
  }
  async clientFinal(serverFirst: string): Promise<string> {
    const fields = new Map(serverFirst.split(',').map((part) => [part[0], part.slice(2)] as const));
    const nonce = fields.get('r')!;
    if (!nonce.startsWith(this.#bare.slice('n=,r='.length))) throw new Error("the database's SCRAM nonce is not ours");
    const salt = unbase64(fields.get('s')!);
    const iterations = Number(fields.get('i'));
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_ITERATIONS) throw new Error(`the database asks for ${fields.get('i')} SCRAM iterations, past the ${MAX_ITERATIONS} the tunnel computes`);
    const key = await crypto.subtle.importKey('raw', encoder.encode(saslprep(this.#password)), 'PBKDF2', false, ['deriveBits']);
    const salted = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256));
    const clientKey = await hmac(salted, 'Client Key');
    const storedKey = new Uint8Array(await crypto.subtle.digest('SHA-256', clientKey));
    const withoutProof = `c=biws,r=${nonce}`;
    this.#authMessage = `${this.#bare},${serverFirst},${withoutProof}`;
    const signature = await hmac(storedKey, this.#authMessage);
    const proof = clientKey.map((byte, i) => byte ^ signature[i]!);
    this.#serverKey = await hmac(salted, 'Server Key');
    return `${withoutProof},p=${base64(proof)}`;
  }
  async verify(serverFinal: string): Promise<boolean> {
    const expected = base64(await hmac(this.#serverKey!, this.#authMessage));
    return serverFinal.startsWith('v=') && serverFinal.slice(2) === expected;
  }
}

const rtl = /[\u05BE\u05C0\u05C3\u05D0-\u05EA\u05F0-\u05F4\u061B\u061F\u0621-\u063A\u0640-\u064A\u066D-\u066F\u0671-\u06D5\u06DD\u06E5\u06E6\u06FA-\u06FE\u0700-\u070D\u0710\u0712-\u072C\u0780-\u07A5\u07B1\u200F\uFB1D\uFB1F-\uFB28\uFB2A-\uFB36\uFB38-\uFB3C\uFB3E\uFB40\uFB41\uFB43\uFB44\uFB46-\uFBB1\uFBD3-\uFD3D\uFD50-\uFD8F\uFD92-\uFDC7\uFDF0-\uFDFC\uFE70-\uFE74\uFE76-\uFEFC]/;

export function saslprep(password: string): string {
  const mapped = password
    .replace(/[\u00A0\u1680\u2000-\u200B\u202F\u205F\u3000]/g, ' ')
    .replace(/[\u00AD\u034F\u1806\u180B-\u180D\u200C-\u200D\u2060\uFE00-\uFE0F\uFEFF]/g, '')
    .normalize('NFKC');
  const prohibited = /[\u0000-\u001F\u007F-\u009F\u06DD\u070F\u180E\u200E\u200F\u2028-\u202E\u2FF0-\u2FFB\u2060-\u2063\u206A-\u206F\uE000-\uF8FF\uFDD0-\uFDEF\uFFF9-\uFFFF\u{1D173}-\u{1D17A}\u{E0001}\u{E0020}-\u{E007F}\u{F0000}-\u{10FFFF}\u{1FFFE}\u{1FFFF}\u{2FFFE}\u{2FFFF}]|\p{Cs}/u;
  if (mapped === '' || prohibited.test(mapped) || /\p{Cn}/u.test(mapped)) return password;
  const chars = [...mapped];
  if (chars.some((char) => rtl.test(char))) {
    if (chars.some((char) => /\p{L}/u.test(char) && !rtl.test(char)) || !rtl.test(chars[0]!) || !rtl.test(chars.at(-1)!)) return password;
  }
  return mapped;
}
