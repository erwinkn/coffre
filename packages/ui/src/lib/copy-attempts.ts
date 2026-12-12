import { copyText } from './clipboard.ts';

export type CopyResult = { outcome: 'copied' } | { outcome: 'failed'; failure: unknown } | { outcome: 'superseded' };

export type CopyFeedback = 'idle' | 'pending' | 'copied' | 'failed';

export type Copier = {
  run(text: string | Promise<string>): Promise<CopyResult>;
  feedback(): CopyFeedback;
  subscribe(listener: () => void): () => void;
};

const SUPERSEDED = new Error('A newer copy began.');

let latest = 0;
let owner: { drop(): void } | null = null;

export function createCopier({
  copy = copyText,
  copiedMs = 1400,
  failedMs = 3000,
}: { copy?: typeof copyText; copiedMs?: number; failedMs?: number } = {}): Copier {
  let feedback: CopyFeedback = 'idle';
  let timer: ReturnType<typeof setTimeout> | null = null;
  const listeners = new Set<() => void>();

  function show(next: CopyFeedback) {
    if (feedback === next) return;
    feedback = next;
    for (const listener of listeners) listener();
  }

  function stopTimer() {
    if (timer !== null) clearTimeout(timer);
    timer = null;
  }

  const self = {
    drop() {
      stopTimer();
      show('idle');
    },
  };

  return {
    feedback: () => feedback,
    subscribe(listener) {
      listeners.add(listener);
      return () => void listeners.delete(listener);
    },
    async run(text) {
      const attempt = ++latest;
      if (owner !== null && owner !== self) owner.drop();
      owner = self;
      stopTimer();
      show('pending');
      const gated =
        typeof text === 'string'
          ? text
          : text.then((value) => {
              if (attempt !== latest) throw SUPERSEDED;
              return value;
            });
      let result: CopyResult = { outcome: 'copied' };
      try {
        await copy(gated);
      } catch (failure) {
        result = { outcome: 'failed', failure };
      }
      if (attempt !== latest) return { outcome: 'superseded' };
      show(result.outcome === 'copied' ? 'copied' : 'failed');
      timer = setTimeout(() => show('idle'), result.outcome === 'copied' ? copiedMs : failedMs);
      return result;
    },
  };
}
