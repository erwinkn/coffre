import type { Pair } from '@coffre/core/recipe';

import { secretKeyProblem } from './validation.ts';

export function pairLabel(pair: Pair): string {
  return pair.algorithm === 'Ed25519' ? pair.algorithm : `${pair.algorithm}, ${pair.curve}`;
}

export function pairNameProblem(privateName: string, publicName: string): string | null {
  const names = [privateName.trim(), publicName.trim()];
  if (names.includes('')) return 'Give each key a name.';
  for (const name of names) {
    const problem = secretKeyProblem(name);
    if (problem !== null) return `${name}: ${problem}`;
  }
  return names[0] === names[1] ? 'The two keys need different names.' : null;
}
