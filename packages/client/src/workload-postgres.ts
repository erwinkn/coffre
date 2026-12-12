import { Buffer } from 'node:buffer';
import { Duplex } from 'node:stream';

import { upgradeHeaders, upgradeRefused, type Workload } from './workload.ts';

export type TunnelSocket = {
  binaryType: string;
  readonly readyState: number;
  readonly bufferedAmount: number;
  send(data: Uint8Array | string): void;
  close(): void;
  addEventListener(type: 'open' | 'close' | 'error' | 'message', listener: (event: object) => void): void;
  pause?(): void;
  resume?(): void;
  terminate?(): void;
};

export type WebSocketClass = new (url: string, options: { headers: Record<string, string> }) => TunnelSocket;

const FLOW = 'coffre-tunnel-flow';
const WINDOW = 1024 * 1024;
const COUNT_EVERY = 128 * 1024;
const HIGH_WATER = 1024 * 1024;
const FRAME = 64 * 1024;
const KEEPALIVE_MS = 30_000;

export function connect(coffre: Workload, name: string, options: { WebSocket?: WebSocketClass } = {}): TunnelStream {
  const WebSocketImpl = options.WebSocket ?? (globalThis as typeof globalThis & { WebSocket?: WebSocketClass }).WebSocket;
  if (WebSocketImpl === undefined) throw new Error("this runtime has no WebSocket of its own (Node 20): connect(coffre, name, { WebSocket }) with the ws package's");
  return new TunnelStream(coffre, tunnelUrl(coffre, name), WebSocketImpl);
}

export function tunnelUrl(coffre: Workload, name: string): string {
  const url = new URL(coffre.url(name));
  if (coffre.places.length === 1) url.pathname = `/use/${[...coffre.places[0]!.split('/'), name].map(encodeURIComponent).join('/')}`;
  return url.href.replace(/^http/, 'ws');
}

export class TunnelStream extends Duplex {
  #ws: TunnelSocket | null = null;
  #pacing: boolean | null = null;
  #uncounted = 0;
  #taken = 0;
  #owed = 0;
  #held = 0;
  #waiting: (() => void) | null = null;
  #keepalive: ReturnType<typeof setInterval> | undefined;
  #opened = false;

  constructor(coffre: Workload, url: string, WebSocketImpl: WebSocketClass) {
    super();
    void upgradeHeaders(coffre, url).then(
      (headers) => {
        if (this.destroyed || this.writableEnded) return void (this.destroyed || this.destroy());
        const ws = new WebSocketImpl(url, { headers: { ...headers, [FLOW]: 'credit' } });
        ws.binaryType = 'arraybuffer';
        this.#ws = ws;
        ws.addEventListener('open', () => {
          this.#opened = true;
          this.emit('connect');
          this.emit('ready');
          this.#keepalive = setInterval(() => this.#count(), KEEPALIVE_MS);
          (this.#keepalive as { unref?: () => void }).unref?.();
          this.#release();
        });
        ws.addEventListener('message', (event) => this.#message((event as { data: ArrayBuffer | string }).data));
        ws.addEventListener('close', () => {
          clearInterval(this.#keepalive);
          this.push(null);
          this.destroy();
        });
        ws.addEventListener('error', () => {
          if (ws.readyState !== 1 && !this.#opened) upgradeRefused(coffre);
          this.destroy(new Error(`the tunnel to ${url} was refused or cut`));
        });
      },
      (error: unknown) => this.destroy(error as Error),
    );
  }

  get readyState(): 'opening' | 'open' | 'readOnly' | 'writeOnly' | 'closed' {
    if (this.destroyed) return 'closed';
    if (!this.#opened) return 'opening';
    if (this.readable && this.writable) return 'open';
    return this.readable ? 'readOnly' : this.writable ? 'writeOnly' : 'closed';
  }

  connect(): this {
    return this;
  }
  setNoDelay(): this {
    return this;
  }
  setKeepAlive(): this {
    return this;
  }
  ref(): this {
    return this;
  }
  unref(): this {
    return this;
  }

  #open(): boolean {
    return this.#ws !== null && this.#ws.readyState === 1;
  }

  #full(): boolean {
    return !this.#open() || this.#ws!.bufferedAmount >= HIGH_WATER || (this.#pacing !== false && this.#uncounted >= WINDOW);
  }

  #release(): void {
    if (this.#waiting === null) return;
    if (!this.#full()) {
      const go = this.#waiting;
      this.#waiting = null;
      go();
      return;
    }
    if (this.#open() && this.#ws!.bufferedAmount >= HIGH_WATER) setTimeout(() => this.#release(), 10);
  }

  #count(): void {
    if (!this.#open()) return;
    this.#ws!.send(String(this.#taken));
    this.#owed -= this.#taken;
    this.#taken = 0;
  }

  #message(data: ArrayBuffer | string): void {
    if (typeof data === 'string') {
      const counted = Number(data);
      if (this.#pacing === false || !/^\d{1,10}$/.test(data) || counted > this.#uncounted) {
        this.destroy(new Error('the tunnel broke its flow'));
        return;
      }
      this.#pacing = true;
      this.#uncounted -= counted;
      this.#release();
      return;
    }
    if (this.#pacing === null) {
      this.#pacing = false;
      this.#release();
    }
    this.#owed += data.byteLength;
    if (this.#pacing === true && this.#owed > 2 * WINDOW) {
      this.destroy(new Error('the tunnel sent past its window'));
      return;
    }
    if (this.push(Buffer.from(data))) this.#took(data.byteLength);
    else {
      this.#held += data.byteLength;
      if (this.#pacing === false) this.#ws!.pause?.();
    }
  }

  #took(bytes: number): void {
    this.#taken += bytes;
    if (this.#taken >= COUNT_EVERY) this.#count();
  }

  override _read(): void {
    const held = this.#held;
    this.#held = 0;
    if (held > 0) this.#took(held);
    if (this.#pacing === false) this.#ws?.resume?.();
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    let offset = 0;
    const next = () => {
      while (offset < chunk.length) {
        if (this.#full()) {
          if (this.#ws !== null && this.#ws.readyState > 1) return callback(new Error('the tunnel is closed'));
          this.#waiting = next;
          return this.#release();
        }
        const frame = chunk.subarray(offset, offset + FRAME);
        offset += frame.length;
        this.#uncounted += frame.length;
        this.#ws!.send(frame);
      }
      callback();
    };
    next();
  }

  override _final(callback: (error?: Error | null) => void): void {
    this.#ws?.close();
    callback();
  }

  override _destroy(error: Error | null, callback: (error?: Error | null) => void): void {
    clearInterval(this.#keepalive);
    if (this.#ws !== null && this.#ws.readyState <= 1) {
      if (this.#ws.terminate !== undefined) this.#ws.terminate();
      else this.#ws.close();
    }
    this.#waiting = null;
    callback(error);
  }
}
