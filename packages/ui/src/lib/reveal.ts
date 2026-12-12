export type Reveal = {
  value: string;
  version: number | null;
  from: string | null;
  at: number;
};

export function revealIsCurrent(
  reveal: Reveal | null,
  currentVersion: number | null,
  currentFrom: string | null,
): reveal is Reveal {
  return reveal !== null && reveal.from !== null && reveal.version === currentVersion && reveal.from === currentFrom;
}

export type Read = { value: string; version: number | null; from: string | null };

export async function stampedRead(
  row: { version: number | null; from: string | null },
  read: () => Promise<Read>,
  refetch: () => Promise<unknown>,
): Promise<Reveal> {
  const { value, version, from } = await read();
  if (version !== row.version || from !== row.from) await refetch();
  return { value, version, from, at: Date.now() };
}
