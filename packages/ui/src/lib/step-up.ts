import { Unreachable, type Me, type Transport } from '@coffre/client';
import { isFresh } from '@coffre/core/passkey-policy';

export type StepUpReason = 'fresh_check_required' | 'add_passkey';

export function stepUpReason(body: unknown): StepUpReason | null {
  if (typeof body !== 'object' || body === null || !('reason' in body)) return null;
  const { reason } = body;
  return reason === 'fresh_check_required' || reason === 'add_passkey' ? reason : null;
}

export class StepUp {
  #open: { reason: StepUpReason; answer: Promise<boolean>; settle: (confirmed: boolean) => void } | null = null;
  readonly #listeners = new Set<() => void>();

  ask(reason: StepUpReason): Promise<boolean> {
    if (this.#open !== null) return this.#open.answer;
    let settle!: (confirmed: boolean) => void;
    const answer = new Promise<boolean>((resolve) => (settle = resolve));
    this.#open = {
      reason,
      answer,
      settle: (confirmed) => {
        this.#open = null;
        this.#emit();
        settle(confirmed);
      },
    };
    this.#emit();
    return answer;
  }

  readonly current = (): StepUpReason | null => this.#open?.reason ?? null;

  settle(confirmed: boolean): void {
    this.#open?.settle(confirmed);
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  };

  #emit() {
    for (const listener of this.#listeners) listener();
  }
}

export const stepUp = new StepUp();

export function stepUpTransport(origin: string, prompt: StepUp = stepUp, send: typeof fetch = fetch): Transport {
  const sent = async (request: Request) => {
    try {
      return await send(request);
    } catch (error) {
      throw new Unreachable(origin, error);
    }
  };
  return async (request) => {
    if (request.method === 'GET' || request.method === 'HEAD') return sent(request);
    const again = request.clone();
    const response = await sent(request);
    const reason = response.status === 403 ? stepUpReason(await response.clone().json().catch(() => null)) : null;
    if (reason === null || !(await prompt.ask(reason))) {
      void again.body?.cancel();
      return response;
    }
    void response.body?.cancel();
    return sent(again);
  };
}

export function freshBeforehand(passkeys: Me['passkeys'], now = Date.now(), prompt: StepUp = stepUp): Promise<boolean> {
  if (passkeys === null || passkeys.policy === 'off') return Promise.resolve(true);
  if (passkeys.confirmedAt !== null && isFresh(Date.parse(passkeys.confirmedAt), now)) return Promise.resolve(true);
  return prompt.ask(passkeys.enrolled ? 'fresh_check_required' : 'add_passkey');
}
