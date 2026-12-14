import { useCallback, useEffect, useState } from 'react';
import { useCoffre } from './coffre';
import { answered, lookupable, lookupFailure, lookupKey, lookupOf, type GitHubIds, type GitHubLookup, type GitHubLookups } from './bindings';

export const LOOKUP_PAUSE_MS = 700;

export function useGitHubLookup(target: { kind: 'repository' | 'owner'; name: string }): {
  lookup: GitHubLookup | null;
  settle: () => void;
  remember: (...found: GitHubIds[]) => void;
} {
  const coffre = useCoffre();
  const [known, setKnown] = useState<GitHubLookups>(new Map());
  const key = lookupKey(target.name);
  const valid = lookupable(target);
  const lookup = lookupOf(known, target);
  const missing = lookup === null;

  const record = useCallback((name: string, answer: GitHubLookup) => setKnown((current) => answered(current, name, answer)), []);

  const remember = useCallback((...found: GitHubIds[]) => {
    setKnown((current) => {
      const next = new Map(current);
      for (const ids of found) next.set(lookupKey(ids.github), { state: 'found', ids });
      return next;
    });
  }, []);

  const ask = useCallback((name: string) => {
    record(name, { state: 'looking' });
    coffre.bindings.lookup({ github: name }).then(
      (ids) => {
        if (!('github' in ids)) return;
        remember(ids);
        if ('repositoryId' in ids) remember({ github: ids.github.split('/')[0] ?? ids.github, ownerId: ids.ownerId });
      },
      (failure: unknown) => record(name, lookupFailure(name, failure)),
    );
  }, [coffre, record, remember]);

  useEffect(() => {
    if (!valid || !missing) return;
    const timer = setTimeout(() => ask(target.name), LOOKUP_PAUSE_MS);
    return () => clearTimeout(timer);
  }, [key, valid, missing, target.name, ask]);

  return {
    lookup,
    settle: () => {
      if (valid && (lookup === null || lookup.state === 'failed')) ask(target.name);
    },
    remember,
  };
}
