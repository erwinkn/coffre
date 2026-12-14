import type { CoffreClient } from '@coffre/client';
import { NO_MIDDLEWARE } from '@coffre/core/pages';
import { getGlobalStartContext } from '@tanstack/react-start';

import type { Preferences } from './preferences';

export type PageContext = { cspNonce: string; client: CoffreClient; preferences: Preferences };

export const DEFAULT_PREFERENCES: Preferences = { theme: 'system', sidebar: 'expanded' };

const isPreferences = (value: unknown): value is Preferences =>
  typeof value === 'object' && value !== null
  && 'theme' in value && (value.theme === 'system' || value.theme === 'light' || value.theme === 'dark')
  && 'sidebar' in value && (value.sidebar === 'expanded' || value.sidebar === 'collapsed');

const isClient = (value: unknown): value is CoffreClient =>
  typeof value === 'object' && value !== null && 'me' in value && typeof value.me === 'function';

export function requestPage(): PageContext | undefined {
  let context: unknown;
  try {
    context = getGlobalStartContext();
  } catch {
    return undefined;
  }
  if (typeof context !== 'object' || context === null) return undefined;
  if (!('client' in context) || !isClient(context.client)) throw new Error(NO_MIDDLEWARE);
  const cspNonce = 'cspNonce' in context && typeof context.cspNonce === 'string' ? context.cspNonce : '';
  const preferences = 'preferences' in context && isPreferences(context.preferences) ? context.preferences : DEFAULT_PREFERENCES;
  return { cspNonce, client: context.client, preferences };
}
