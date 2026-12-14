import type { GateAdmission, GateCount } from '@coffre/core/identity';

import { FLUSH_MS, GateState, type Count, type Gates } from './gate.ts';

export type GatesNamespace<Id = unknown> = {
  idFromName(name: string): Id;
  get(id: Id): { fetch(request: Request): Promise<Response> };
};

type GateObjectState = {
  storage: {
    list<T>(options: { prefix: string }): Promise<Map<string, T>>;
    put<T>(entries: Record<string, T>): Promise<void>;
    setAlarm(scheduledTime: number): Promise<void>;
  };
  blockConcurrencyWhile<T>(callback: () => Promise<T>): Promise<T>;
};

type GateCall = { op: 'nonce' } | { op: 'admit'; replay?: { jti: string; nonce: string }; counts?: GateCount[] };

const COUNT = 'count:';

export function workersGates(namespace: GatesNamespace): Gates {
  return (principal) => {
    const gate = namespace.get(namespace.idFromName(`gate:${principal}`));
    const ask = async <T>(call: GateCall): Promise<T> => {
      const response = await gate.fetch(new Request('https://gate/', { method: 'POST', body: JSON.stringify(call) }));
      if (!response.ok) throw new Error(`the workload gate failed: ${response.status} ${await response.text()}`);
      return (await response.json()) as T;
    };
    return {
      nonce: async () => (await ask<{ nonce: string }>({ op: 'nonce' })).nonce,
      admit: ({ replay, counts }) => ask<GateAdmission>({
        op: 'admit',
        ...(replay === undefined ? {} : { replay: { jti: replay.jti, nonce: replay.nonce } }),
        ...(counts === undefined ? {} : { counts: [...counts] }),
      }),
    };
  };
}

export class CoffreGates {
  readonly #storage: GateObjectState['storage'];
  readonly #gate = new GateState(Date.now(), { durable: true });
  #alarm: number | null = null;

  constructor(state: GateObjectState, _env: unknown) {
    this.#storage = state.storage;
    void state.blockConcurrencyWhile(async () => {
      const stored = await this.#storage.list<Count>({ prefix: COUNT });
      this.#gate.restore([...stored].map(([name, count]) => [name.slice(COUNT.length), count]));
    });
  }

  async fetch(request: Request): Promise<Response> {
    const call = (await request.json()) as GateCall;
    const now = Date.now();
    const answer = call.op === 'nonce' ? { nonce: this.#gate.nonce(now) } : this.#gate.admit(call, now);
    if (this.#gate.dirty() && (this.#alarm === null || this.#alarm > now + FLUSH_MS)) {
      await this.#storage.setAlarm(now + FLUSH_MS);
      this.#alarm = now + FLUSH_MS;
    }
    return Response.json(answer);
  }

  async alarm(): Promise<void> {
    this.#alarm = null;
    const changed = this.#gate.flush();
    if (changed.length === 0) return;
    try {
      await this.#storage.put(Object.fromEntries(changed.map(([id, count]) => [COUNT + id, count])));
    } catch (error) {
      this.#gate.unwritten(changed.map(([id]) => id));
      throw error;
    }
  }
}
