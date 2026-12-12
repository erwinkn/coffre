import type { Buffer } from 'node:buffer';
import type { ConnectionOptions } from 'node:tls';

export interface Socket {
  readonly readyState?: string;
  on(event: 'data', listener: (chunk: Buffer) => void): void;
  on(event: 'error', listener: (error: Error) => void): void;
  on(event: 'close', listener: (hadError?: boolean) => void): void;
  on(event: 'connect' | 'secureConnect' | 'drain', listener: () => void): void;
  once(event: 'data', listener: (chunk: Buffer) => void): void;
  once(event: 'close', listener: () => void): void;
  removeListener(event: 'data', listener: (chunk: Buffer) => void): void;
  removeListener(event: 'connect', listener: () => void): void;
  removeAllListeners(): void;
  write(data: Uint8Array, callback?: () => void): boolean;
  end(data: Uint8Array): void;
  destroy(): void;
  setKeepAlive?(enable: boolean, delay: number): void;
  ref?(): void;
  unref?(): void;
}

export type Address = { readonly host: string; readonly port: number; readonly tls: boolean } | { readonly path: string };

export type TlsOptions = Omit<ConnectionOptions, 'socket'>;

export interface Platform {
  tcp(to: Address, connected: () => void): Socket;
  startTls(socket: Socket, options: TlsOptions): Socket;
  isIP(host: string): number;
  setImmediate(fn: () => void): object | number;
  clearImmediate(handle: unknown): void;
  nextTask(fn: () => void): object | number;
  cancelTask(handle: unknown): void;
  now(): number;
  randomBytes(length: number): Buffer;
  pbkdf2(password: string, salt: Buffer, iterations: number, length: number): Promise<Buffer>;
  hmac(key: Uint8Array, text: string): Promise<Buffer>;
  sha256(data: Uint8Array): Promise<Buffer>;
  md5(data: string | Uint8Array): Promise<string>;
}
