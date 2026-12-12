import type { Buffer } from 'node:buffer';
import type { ConnectionOptions } from 'node:tls';

export interface Socket {
  readonly readyState?: string;
  on(event: 'data', listener: (chunk: Buffer) => void): unknown;
  on(event: 'error', listener: (error: Error) => void): unknown;
  on(event: 'close', listener: (hadError?: boolean) => void): unknown;
  on(event: 'connect' | 'secureConnect' | 'drain', listener: () => void): unknown;
  once(event: 'data', listener: (chunk: Buffer) => void): unknown;
  once(event: 'close', listener: () => void): unknown;
  removeListener(event: 'data', listener: (chunk: Buffer) => void): unknown;
  removeListener(event: 'connect', listener: () => void): unknown;
  removeAllListeners(): unknown;
  write(data: Uint8Array, callback?: () => void): boolean;
  end(data: Uint8Array): unknown;
  destroy(): unknown;
  setKeepAlive?(enable: boolean, delay: number): unknown;
  ref?(): unknown;
  unref?(): unknown;
}

export type Address = { readonly host: string; readonly port: number; readonly tls: boolean } | { readonly path: string };

export type TlsOptions = Omit<ConnectionOptions, 'socket'>;

export interface Platform {
  tcp(to: Address, connected: () => void): Socket;
  startTls(socket: Socket, options: TlsOptions): Socket;
  isIP(host: string): number;
  setImmediate(fn: () => void): unknown;
  clearImmediate(handle: unknown): void;
  nextTask(fn: () => void): unknown;
  cancelTask(handle: unknown): void;
  now(): number;
  randomBytes(length: number): Buffer;
  pbkdf2(password: string, salt: Buffer, iterations: number, length: number): Promise<Buffer>;
  hmac(key: Uint8Array, text: string): Promise<Buffer>;
  sha256(data: Uint8Array): Promise<Buffer>;
  md5(data: string | Uint8Array): Promise<string>;
}
