import { Buffer } from 'node:buffer';

export const N = '\0';

const SIZE = 256;

class Writer {
  #buffer = Buffer.allocUnsafe(SIZE);
  i = 0;

  typed(type: string): this {
    this.#buffer[0] = type.charCodeAt(0);
    this.i = 5;
    return this;
  }

  untyped(): this {
    this.i = 0;
    return this;
  }

  inc(n: number): this {
    this.i += n;
    return this;
  }

  str(x: string): this {
    const length = Buffer.byteLength(x);
    this.#fit(length);
    this.i += this.#buffer.write(x, this.i, length, 'utf8');
    return this;
  }

  i16(x: number): this {
    this.#fit(2);
    this.#buffer.writeUInt16BE(x, this.i);
    this.i += 2;
    return this;
  }

  i32(x: number, at?: number): this {
    if (at !== undefined) {
      this.#buffer.writeUInt32BE(x, at);
      return this;
    }
    this.#fit(4);
    this.#buffer.writeUInt32BE(x, this.i);
    this.i += 4;
    return this;
  }

  z(n: number): this {
    this.#fit(n);
    this.#buffer.fill(0, this.i, this.i + n);
    this.i += n;
    return this;
  }

  end(at = 1): Buffer {
    this.#buffer.writeUInt32BE(this.i - at, at);
    const out = this.#buffer.subarray(0, this.i);
    this.i = 0;
    this.#buffer = Buffer.allocUnsafe(SIZE);
    return out;
  }

  #fit(n: number): void {
    if (this.#buffer.length - this.i < n) {
      const prev = this.#buffer;
      this.#buffer = Buffer.allocUnsafe(prev.length + (prev.length >> 1) + n);
      prev.copy(this.#buffer);
    }
  }
}

export const b = new Writer();
