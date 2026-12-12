export type Preferences = { theme: 'system' | 'light' | 'dark'; sidebar: 'expanded' | 'collapsed' };

export const PREFERENCE_COOKIES = { theme: 'coffre-theme', sidebar: 'coffre-sidebar' } as const;

export const PROJECT_PAGES = ['users', 'service-accounts', 'settings'] as const;

export function preferencesIn(cookies: string | null): Preferences {
  const value = (name: string) => {
    for (const pair of (cookies ?? '').split(';')) {
      const at = pair.indexOf('=');
      if (at !== -1 && pair.slice(0, at).trim() === name) return pair.slice(at + 1).trim();
    }
    return undefined;
  };
  const theme = value(PREFERENCE_COOKIES.theme);
  return {
    theme: theme === 'light' || theme === 'dark' ? theme : 'system',
    sidebar: value(PREFERENCE_COOKIES.sidebar) === 'collapsed' ? 'collapsed' : 'expanded',
  };
}

export const NO_MIDDLEWARE =
  "coffre's request middleware is not installed: add coffreMiddleware, from @coffre/server/start, to " +
  "createStart(() => ({ requestMiddleware: [coffreMiddleware] })) in the app's src/start.ts";
