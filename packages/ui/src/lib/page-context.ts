import type { CoffreClient } from '@coffre/client';
import { NO_MIDDLEWARE } from '@coffre/core/pages';
import { getGlobalStartContext } from '@tanstack/react-start';

import type { Preferences } from './preferences';

export type PageContext = { cspNonce: string; client: CoffreClient; preferences: Preferences };

export const DEFAULT_PREFERENCES: Preferences = { theme: 'system', sidebar: 'expanded' };

export function requestPage(): PageContext | undefined {
  let context: Partial<PageContext> | undefined;
  try {
    context = getGlobalStartContext() as Partial<PageContext> | undefined;
  } catch {
    return undefined;
  }
  if (context === undefined) return undefined;
  if (context.client === undefined) throw new Error(NO_MIDDLEWARE);
  return context as PageContext;
}
