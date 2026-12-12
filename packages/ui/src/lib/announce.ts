export type Announcement = { text: string; id: number };

type Heard = { polite: Announcement | null; urgent: Announcement | null };

let heard: Heard = { polite: null, urgent: null };
let next = 0;
const listeners = new Set<() => void>();

export function announce(text: string, { urgent = false }: { urgent?: boolean } = {}): void {
  const said = { text, id: next++ };
  heard = urgent ? { ...heard, urgent: said } : { ...heard, polite: said };
  for (const listener of listeners) listener();
}

export function subscribeAnnouncements(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function announcements(): Heard {
  return heard;
}

const nobody: Heard = { polite: null, urgent: null };

export function serverAnnouncements(): Heard {
  return nobody;
}
