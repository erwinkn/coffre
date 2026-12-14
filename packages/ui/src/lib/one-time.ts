import type { JsonObject } from '@coffre/client';
import { useEffect, useState } from 'react';
import { useNavigate } from '@tanstack/react-router';

export function useOneTime<T extends Record<string, unknown>, K extends keyof T & string>(search: T, names: readonly K[]): Partial<Pick<T, K>> {
  const [kept] = useState<Partial<Pick<T, K>>>(() => {
    const out: Partial<Pick<T, K>> = {};
    for (const name of names) out[name] = search[name];
    return out;
  });
  const navigate = useNavigate();
  const present = names.some((name) => search[name] !== undefined);
  const key = names.join('\0');
  useEffect(() => {
    if (!present) return;
    const strip = key.split('\0');
    void navigate({
      to: '.',
      search: (previous: JsonObject) => Object.fromEntries(Object.entries(previous).filter(([name]) => !strip.includes(name))),
      replace: true,
    });
  }, [present, key, navigate]);
  return kept;
}
