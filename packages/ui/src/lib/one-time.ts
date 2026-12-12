import type { JsonObject } from '@coffre/client';
import { useEffect, useState } from 'react';
import { useNavigate } from '@tanstack/react-router';

export function useOneTime<T extends Record<string, unknown>, K extends keyof T & string>(search: T, names: readonly K[]): Pick<T, K> {
  const [kept] = useState(() => Object.fromEntries(names.map((name) => [name, search[name]])) as Pick<T, K>);
  const navigate = useNavigate();
  const present = names.some((name) => search[name] !== undefined);
  useEffect(() => {
    if (!present) return;
    void navigate({
      to: '.',
      search: (previous: JsonObject) => Object.fromEntries(Object.entries(previous).filter(([name]) => !(names as readonly string[]).includes(name))),
      replace: true,
    });
  }, []);
  return kept;
}
