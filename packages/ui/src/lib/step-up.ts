// "Confirm it's you": a change the vault guards with a passkey, asked of a
// browser session whose last touch is over 30 minutes old, is refused with
// `fresh_check_required`, or with `add_passkey` for someone who has none
// yet where passkeys are optional. The browser's API client (`router.tsx`)
// sends its requests through `stepUpTransport`, which on such a refusal asks
// for a touch (`<PasskeyStepUp>`, mounted once by `<CoffreProvider>`), then
// sends the same request again, once. So every guarded change, whichever
// page makes it, gets the prompt and its retry; and calls refused while the
// prompt is open wait on the same one, one touch for all of them.
import { Unreachable, type Me, type Transport } from '@coffre/client';
import { isFresh } from '@coffre/core/passkey-policy';

export type StepUpReason = 'fresh_check_required' | 'add_passkey';

/** The step-up an API error body asks for, if any. */
export function stepUpReason(body: unknown): StepUpReason | null {
  const reason = (body as { reason?: unknown } | null)?.reason;
  return reason === 'fresh_check_required' || reason === 'add_passkey' ? reason : null;
}

/** The one prompt open at a time, and the calls waiting on it. */
export class StepUp {
  #open: { reason: StepUpReason; answer: Promise<boolean>; settle: (confirmed: boolean) => void } | null = null;
  readonly #listeners = new Set<() => void>();

  /** Ask for a touch: true once it is given, false when the person cancels. A prompt already open answers this call too. */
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

  /** What the open prompt asks for; null when none is open. */
  readonly current = (): StepUpReason | null => this.#open?.reason ?? null;

  /** End the open prompt: confirmed, and the waiting calls go again; or cancelled, and they fail as refused. */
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

/** The browser's prompt: a page has one. */
export const stepUp = new StepUp();

/**
 * `fetch`, as the API client's transport, with the step-up: a request
 * refused for a passkey goes again once the touch is given, and only once.
 * A cancelled prompt leaves the refusal as it was, for the page to word.
 */
export function stepUpTransport(origin: string, prompt: StepUp = stepUp, send: typeof fetch = fetch): Transport {
  const sent = async (request: Request) => {
    try {
      return await send(request);
    } catch (error) {
      throw new Unreachable(origin, error);
    }
  };
  return async (request) => {
    // A read is never guarded; a change keeps a copy of its body, to send again.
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

/**
 * Before a guarded change that leaves the page, such as linking an account,
 * which no retry can catch: ask for the touch now, when `/me` says this
 * session's is stale. True when the change may go ahead.
 */
export function freshBeforehand(passkeys: Me['passkeys'], now = Date.now(), prompt: StepUp = stepUp): Promise<boolean> {
  if (passkeys === null || passkeys.policy === 'off') return Promise.resolve(true);
  if (passkeys.confirmedAt !== null && isFresh(Date.parse(passkeys.confirmedAt), now)) return Promise.resolve(true);
  return prompt.ask(passkeys.enrolled ? 'fresh_check_required' : 'add_passkey');
}
