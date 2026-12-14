import { createHash } from 'node:crypto';

import { asSha256Hex, type Sha256Hex } from './brands.ts';

export function toBase64Url(bytes: Uint8Array | string): string {
  return (typeof bytes === 'string' ? Buffer.from(bytes, 'utf8') : Buffer.from(bytes)).toString('base64url');
}

export function fromBase64Url(text: string): Buffer {
  return Buffer.from(text, 'base64url');
}

export function sha256Bytes(data: Uint8Array | string): Buffer {
  return createHash('sha256').update(data).digest();
}

export function sha256Hex(data: Uint8Array | string): Sha256Hex {
  return asSha256Hex(createHash('sha256').update(data).digest('hex'));
}

export function sha256Base64Url(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('base64url');
}
