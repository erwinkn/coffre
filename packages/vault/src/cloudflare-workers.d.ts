declare module 'cloudflare:workers' {
  export abstract class WorkerEntrypoint<Env = unknown> {
    protected env: Env;
    protected ctx: { readonly props?: unknown; waitUntil(promise: Promise<unknown>): void };
    constructor(ctx: unknown, env: Env);
  }
  export type DurableObjectState = {
    id: { readonly name?: string };
    storage: import('./signer-host.ts').Storage & { deleteAlarm(): Promise<void> };
    blockConcurrencyWhile<T>(run: () => Promise<T>): Promise<T>;
  };
  export abstract class DurableObject<Env = unknown> {
    protected env: Env;
    protected ctx: DurableObjectState;
    constructor(ctx: DurableObjectState, env: Env);
  }
}
