import type { McpLimits, RateLimiter } from '@coffre/core/identity';

export function processLimits(options: { perSource?: number; perConnection?: number; total?: number } = {}): McpLimits {
  return {
    perSource: windowed(options.perSource ?? 30),
    perConnection: windowed(options.perConnection ?? 120),
    total: windowed(options.total ?? 300),
  };
}

const WINDOW_MS = 60 * 1000;
const MAX_KEYS = 10_000;

function windowed(limit: number): RateLimiter {
  if (!Number.isInteger(limit) || limit < 1) throw new Error('a limit is a whole number of requests a minute, at least 1');
  const windows = new Map<string, { start: number; count: number }>();
  return {
    async limit({ key }) {
      const now = Date.now();
      let window = windows.get(key);
      if (window === undefined || now - window.start >= WINDOW_MS) {
        windows.delete(key);
        window = { start: now, count: 0 };
        windows.set(key, window);
        while (windows.size > MAX_KEYS) windows.delete(windows.keys().next().value!);
      }
      window.count++;
      return { success: window.count <= limit };
    },
  };
}
