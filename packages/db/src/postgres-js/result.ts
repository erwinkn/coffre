import type { Statement } from './query.ts';

export interface Backend {
  pid: number | null;
  secret: number | null;
}

export interface Column {
  name: string;
  parser: ((text: string) => unknown) | undefined;
  table: number;
  number: number;
  type: number;
}

export class Result extends Array<unknown> {
  declare count: number | null;
  declare state: Backend | null;
  declare command: string | null;
  declare columns: Column[] | null;
  declare statement: Statement | null;

  constructor() {
    super();
    Object.defineProperties(this, {
      count: { value: null, writable: true },
      state: { value: null, writable: true },
      command: { value: null, writable: true },
      columns: { value: null, writable: true },
      statement: { value: null, writable: true },
    });
  }

  static override get [Symbol.species](): ArrayConstructor {
    return Array;
  }
}
