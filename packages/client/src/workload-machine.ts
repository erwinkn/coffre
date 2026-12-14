export type ClientTimer = ReturnType<typeof setTimeout>;

export type ClientRuntimeEnv = {
  readonly clock: () => number;
  readonly rng: () => number;
  readonly scheduler: {
    readonly setTimeout: (fn: () => void, ms: number) => ClientTimer;
    readonly clearTimeout: (handle: ClientTimer | undefined) => void;
  };
};

export const defaultClientEnv: ClientRuntimeEnv = {
  clock: () => Date.now(),
  rng: () => Math.random(),
  scheduler: {
    setTimeout: (fn, ms) => setTimeout(fn, ms),
    clearTimeout: (handle) => clearTimeout(handle),
  },
};

export const FRESH_NONCE_MS = 100_000;
export const FULL_MS = 5 * 60_000;
export const PENDING_MS = 10 * 60_000;
export const ENROLLMENT_RENEW_MS = 30_000;
export const EXPIRY_MARGIN_MS = 5000;

export type WorkloadSession = {
  readonly token: string;
  readonly expiresAt: number;
  readonly notAfter: number;
  readonly places: readonly string[];
  readonly issuedAt: number;
};

export type NonceState = {
  readonly value: string | undefined;
  readonly at: number;
  readonly seq: number;
  readonly sent: number;
};

export type WorkloadMachineConfig = {
  readonly service: string;
  readonly enrolled: boolean;
  readonly proofName: string;
  readonly singleUse: boolean;
  readonly fixedCode: boolean;
};

export type WorkloadPhase =
  | { readonly kind: 'exchanging'; readonly startedAt: number }
  | { readonly kind: 'active'; readonly session: WorkloadSession; readonly renewAt: number; readonly reproveAt: number | null }
  | { readonly kind: 'renewing'; readonly session: WorkloadSession; readonly reproveAt: number | null }
  | { readonly kind: 'pending_wait'; readonly startedAt: number; readonly resumeAt: number }
  | { readonly kind: 'full_wait'; readonly startedAt: number; readonly resumeAt: number }
  | { readonly kind: 'backoff'; readonly retryAt: number; readonly tries: number; readonly error: unknown }
  | { readonly kind: 'terminal'; readonly error: unknown }
  | { readonly kind: 'closed' };

export type WorkloadMachineState = {
  readonly config: WorkloadMachineConfig;
  readonly phase: WorkloadPhase;
  readonly session: WorkloadSession | null;
  readonly places: readonly string[];
  readonly roots: readonly WorkloadSession[];
  readonly exchanging: boolean;
  readonly exchangeStartedAt: number | null;
  readonly exchangeSaid: ReadonlySet<string>;
  readonly renewingToken: string | null;
  readonly failure: { readonly error: unknown; readonly terminal: boolean } | null;
  readonly tries: number;
  readonly toldToWait: number;
  readonly nonces: NonceState;
};

export type WorkloadMachineEvent =
  | { readonly type: 'exchange_start' }
  | { readonly type: 'exchange_wait_check'; readonly status: number; readonly reason: string | undefined; readonly retryAfterMs: number }
  | { readonly type: 'exchange_succeeded'; readonly session: WorkloadSession }
  | { readonly type: 'exchange_failed'; readonly error: unknown; readonly reason: string | undefined; readonly retryAfterMs: number; readonly jitter1: number; readonly jitter2: number }
  | { readonly type: 'renew_start' }
  | { readonly type: 'renew_succeeded'; readonly token: string; readonly expiresAt: number }
  | { readonly type: 'renew_failed'; readonly token: string; readonly unauthorized: boolean }
  | { readonly type: 'lose_session' }
  | { readonly type: 'nonce_dispatch' }
  | { readonly type: 'nonce_received'; readonly seq: number; readonly sentAt: number; readonly nonce: string | null }
  | { readonly type: 'nonce_invalidate' }
  | { readonly type: 'close' };

export type WorkloadMachineEffect =
  | { readonly type: 'schedule_renew'; readonly at: number }
  | { readonly type: 'clear_renew' }
  | { readonly type: 'schedule_prove'; readonly at: number }
  | { readonly type: 'clear_prove' }
  | { readonly type: 'start_prove' }
  | { readonly type: 'wait_exchange'; readonly delayMs: number; readonly deadline: number }
  | { readonly type: 'log'; readonly line: string }
  | { readonly type: 'logout'; readonly tokens: readonly string[] }
  | { readonly type: 'abort' };

export type WorkloadMachineStep = {
  readonly state: WorkloadMachineState;
  readonly effects: readonly WorkloadMachineEffect[];
};

export type CurrentDecision =
  | { readonly kind: 'closed' }
  | { readonly kind: 'session'; readonly session: WorkloadSession }
  | { readonly kind: 'await_exchange' }
  | { readonly kind: 'error'; readonly error: unknown }
  | { readonly kind: 'need_prove' };

export function computeRenewalAt(session: WorkloadSession, enrolled: boolean, now: number): number {
  return enrolled ? now + ENROLLMENT_RENEW_MS : now + Math.max(1000, (session.expiresAt - now) / 2);
}

export function computeReproveAt(session: WorkloadSession, enrolled: boolean): number | null {
  return enrolled ? null : session.notAfter - (session.notAfter - session.issuedAt) / 10;
}

export function computeBackoffMs(tries: number, toldToWait: number, jitter1: number, jitter2: number): number {
  const base = Math.min(60_000, 1000 * 2 ** tries) * (0.75 + jitter1 / 2);
  const hinted = toldToWait * (1 + jitter2 / 2);
  return Math.max(base, hinted);
}

export function shouldRefreshNonce(nonces: NonceState, now: number): boolean {
  return now - nonces.at > FRESH_NONCE_MS;
}

export function createWorkloadState(config: WorkloadMachineConfig, now: number): WorkloadMachineState {
  return {
    config,
    phase: { kind: 'exchanging', startedAt: now },
    session: null,
    places: [],
    roots: [],
    exchanging: false,
    exchangeStartedAt: null,
    exchangeSaid: new Set(),
    renewingToken: null,
    failure: null,
    tries: 0,
    toldToWait: 0,
    nonces: { value: undefined, at: 0, seq: 0, sent: 0 },
  };
}

export function selectCurrent(state: WorkloadMachineState, now: number): CurrentDecision {
  if (state.phase.kind === 'closed') return { kind: 'closed' };
  if (state.session !== null && now < state.session.expiresAt - EXPIRY_MARGIN_MS) return { kind: 'session', session: state.session };
  if (state.exchanging) return { kind: 'await_exchange' };
  if (state.failure !== null) return { kind: 'error', error: state.failure.error };
  return { kind: 'need_prove' };
}

function loseSession(state: WorkloadMachineState): WorkloadMachineStep {
  if (state.phase.kind === 'closed') return { state, effects: [] };
  if (state.failure?.terminal === true) {
    return {
      state: {
        ...state,
        phase: { kind: 'terminal', error: state.failure.error },
        session: null,
        renewingToken: null,
      },
      effects: [{ type: 'clear_renew' }],
    };
  }
  return {
    state: {
      ...state,
      session: null,
      renewingToken: null,
    },
    effects: [{ type: 'clear_renew' }, { type: 'start_prove' }],
  };
}

export function stepWorkload(state: WorkloadMachineState, event: WorkloadMachineEvent, now: number): WorkloadMachineStep {
  const effects: WorkloadMachineEffect[] = [];

  switch (event.type) {
    case 'nonce_dispatch': {
      return {
        state: { ...state, nonces: { ...state.nonces, sent: state.nonces.sent + 1 } },
        effects,
      };
    }

    case 'nonce_received': {
      if (event.nonce === null || event.nonce === '' || event.seq <= state.nonces.seq) {
        return { state, effects };
      }
      return {
        state: { ...state, nonces: { ...state.nonces, value: event.nonce, at: event.sentAt, seq: event.seq } },
        effects,
      };
    }

    case 'nonce_invalidate': {
      return {
        state: { ...state, nonces: { ...state.nonces, at: 0 } },
        effects,
      };
    }

    case 'exchange_start': {
      if (state.phase.kind === 'closed' || state.exchanging || state.failure?.terminal === true) {
        return { state, effects };
      }
      effects.push({ type: 'clear_prove' });
      return {
        state: {
          ...state,
          phase: { kind: 'exchanging', startedAt: now },
          exchanging: true,
          exchangeStartedAt: now,
          exchangeSaid: new Set(),
          toldToWait: 0,
        },
        effects,
      };
    }

    case 'exchange_wait_check': {
      if (state.phase.kind === 'closed') return { state, effects };
      const pending = event.status === 202;
      const full = event.status === 429 && event.reason === 'full';
      if (pending || full) {
        const delay = event.retryAfterMs > 0 ? event.retryAfterMs : pending ? 5000 : 30_000;
        const startedAt = state.exchangeStartedAt ?? now;
        const deadline = startedAt + (pending ? PENDING_MS : FULL_MS);
        if (now + delay <= deadline) {
          const line = pending
            ? `coffre: ${state.config.service}'s session waits for a person to approve it in coffre`
            : `coffre: ${state.config.service}'s enrollment code holds all the sessions it admits; waiting for one to end, up to 5 minutes`;
          const exchangeSaid = new Set(state.exchangeSaid);
          if (!exchangeSaid.has(line)) {
            exchangeSaid.add(line);
            effects.push({ type: 'log', line });
          }
          effects.push({ type: 'wait_exchange', delayMs: delay, deadline });
          return {
            state: {
              ...state,
              phase: pending
                ? { kind: 'pending_wait', startedAt, resumeAt: now + delay }
                : { kind: 'full_wait', startedAt, resumeAt: now + delay },
              exchangeSaid,
            },
            effects,
          };
        }
      }
      return {
        state: { ...state, toldToWait: event.retryAfterMs },
        effects,
      };
    }

    case 'exchange_succeeded': {
      if (state.phase.kind === 'closed') {
        effects.push({ type: 'logout', tokens: [event.session.token] });
        return { state: { ...state, exchanging: false, exchangeStartedAt: null }, effects };
      }
      const next = event.session;
      const roots = [...state.roots.filter((root) => root.notAfter > now), next];
      const renewAt = computeRenewalAt(next, state.config.enrolled, now);
      const reproveAt = computeReproveAt(next, state.config.enrolled);
      effects.push({ type: 'clear_prove' });
      effects.push({ type: 'schedule_renew', at: renewAt });
      if (reproveAt !== null) effects.push({ type: 'schedule_prove', at: reproveAt });
      return {
        state: {
          ...state,
          phase: { kind: 'active', session: next, renewAt, reproveAt },
          session: next,
          places: next.places,
          roots,
          exchanging: false,
          exchangeStartedAt: null,
          exchangeSaid: new Set(),
          failure: null,
          tries: 0,
          toldToWait: 0,
        },
        effects,
      };
    }

    case 'exchange_failed': {
      if (state.phase.kind === 'closed') {
        return { state: { ...state, exchanging: false, exchangeStartedAt: null }, effects };
      }
      const spent = event.reason === 'replayed' && state.config.singleUse;
      if (spent) {
        effects.push({
          type: 'log',
          line: `coffre: ${state.config.service}'s ${state.config.proofName} proof was spent, and it gives no fresh one: the session ends at its expiry`,
        });
      }
      const expired = state.config.enrolled && state.config.fixedCode && event.reason === 'expired';
      const terminal = spent || expired || event.reason === 'superseded';
      const failure = { error: event.error, terminal };
      if (terminal) {
        effects.push({ type: 'clear_prove' });
        return {
          state: {
            ...state,
            phase: { kind: 'terminal', error: event.error },
            exchanging: false,
            exchangeStartedAt: null,
            failure,
          },
          effects,
        };
      }
      const waitMs = Math.max(event.retryAfterMs, state.toldToWait);
      const retryAt = now + computeBackoffMs(state.tries, waitMs, event.jitter1, event.jitter2);
      effects.push({ type: 'schedule_prove', at: retryAt });
      return {
        state: {
          ...state,
          phase: { kind: 'backoff', retryAt, tries: state.tries + 1, error: event.error },
          exchanging: false,
          exchangeStartedAt: null,
          failure,
          tries: state.tries + 1,
        },
        effects,
      };
    }

    case 'renew_start': {
      if (state.phase.kind === 'closed' || state.session === null || state.renewingToken === state.session.token) {
        return { state, effects };
      }
      const reproveAt = computeReproveAt(state.session, state.config.enrolled);
      return {
        state: {
          ...state,
          phase: { kind: 'renewing', session: state.session, reproveAt },
          renewingToken: state.session.token,
        },
        effects,
      };
    }

    case 'renew_succeeded': {
      if (state.phase.kind === 'closed') return { state: { ...state, renewingToken: null }, effects };
      const clearing = state.renewingToken === event.token ? null : state.renewingToken;
      if (state.session === null || state.session.token !== event.token) {
        return { state: { ...state, renewingToken: clearing }, effects };
      }
      const updated: WorkloadSession = { ...state.session, expiresAt: event.expiresAt };
      const renewAt = computeRenewalAt(updated, state.config.enrolled, now);
      const reproveAt = computeReproveAt(updated, state.config.enrolled);
      const roots = state.roots.map((root) => (root.token === event.token ? updated : root));
      effects.push({ type: 'schedule_renew', at: renewAt });
      return {
        state: {
          ...state,
          phase: { kind: 'active', session: updated, renewAt, reproveAt },
          session: updated,
          roots,
          renewingToken: clearing,
        },
        effects,
      };
    }

    case 'renew_failed': {
      const clearing = state.renewingToken === event.token ? null : state.renewingToken;
      if (state.phase.kind === 'closed' || state.session === null || state.session.token !== event.token) {
        return { state: { ...state, renewingToken: clearing }, effects };
      }
      if (event.unauthorized || now >= state.session.expiresAt) {
        return loseSession({ ...state, renewingToken: clearing });
      }
      const retryAt = Math.min(now + (state.config.enrolled ? 5000 : 30_000), state.session.expiresAt);
      const reproveAt = computeReproveAt(state.session, state.config.enrolled);
      effects.push({ type: 'schedule_renew', at: retryAt });
      return {
        state: {
          ...state,
          phase: { kind: 'active', session: state.session, renewAt: retryAt, reproveAt },
          renewingToken: clearing,
        },
        effects,
      };
    }

    case 'lose_session':
      return loseSession(state);

    case 'close': {
      if (state.phase.kind === 'closed') return { state, effects };
      const tokens = state.roots.filter((root) => root.notAfter > now).map((root) => root.token);
      effects.push({ type: 'abort' });
      effects.push({ type: 'clear_renew' });
      effects.push({ type: 'clear_prove' });
      if (tokens.length > 0) effects.push({ type: 'logout', tokens });
      return {
        state: {
          ...state,
          phase: { kind: 'closed' },
          session: null,
          renewingToken: null,
        },
        effects,
      };
    }
  }
}
