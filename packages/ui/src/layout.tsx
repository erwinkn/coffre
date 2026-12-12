import { useMemo, useRef, useState, type ReactNode } from 'react';
import { Outlet, useRouter } from '@tanstack/react-router';
import { Toaster } from 'sonner';
import { Brand, Shell } from './components/shell';
import { TooltipProvider } from './components/ui';
import { ThemeToggle } from './components/theme';
import { PreferencesContext, rememberSidebar, rememberTheme, type Preferences, type Theme } from './lib/preferences';
import type { RouterContext } from './router';
import { LiveRegion } from './components/row-state';
import { PasskeyStepUp } from './components/passkey-confirm';
import { useShell } from './lib/use-shell';

function Toasts() {
  return (
    <Toaster
      position="bottom-right"
      gap={10}
      offset={20}
      toastOptions={{
        duration: 4200,
        unstyled: true,
        classNames: {
          toast: 'toast',
          title: 'toast-title',
          description: 'toast-description',
          actionButton: 'toast-action',
          success: 'toast-success',
          error: 'toast-error',
        },
      }}
    />
  );
}

export function CoffreProvider({ children }: { children: ReactNode }) {
  const initial = (useRouter().options.context as RouterContext).preferences;
  const [theme, setThemeState] = useState(initial.theme);
  const [sidebar, setSidebarState] = useState(initial.sidebar);
  const portal = useRef<HTMLDivElement>(null);
  const preferences = useMemo(
    () => ({
      theme,
      sidebar,
      setTheme: (next: Theme) => {
        rememberTheme(next);
        setThemeState(next);
      },
      setSidebar: (next: Preferences['sidebar']) => {
        rememberSidebar(next);
        setSidebarState(next);
      },
      portal,
    }),
    [theme, sidebar],
  );
  return (
    <PreferencesContext.Provider value={preferences}>
      <div
        ref={portal}
        className="coffre"
        data-theme={theme === 'system' ? undefined : theme}
        data-sidebar={sidebar === 'collapsed' ? 'collapsed' : undefined}
      >
        <TooltipProvider>
          {children}
          <Toasts />
          <LiveRegion />
          <PasskeyStepUp />
        </TooltipProvider>
      </div>
    </PreferencesContext.Provider>
  );
}

export function ShellLayout() {
  const { principal, instanceRole, projects, capabilities } = useShell();
  return (
    <>
      <a className="skip-link" href="#content">
        Skip to content
      </a>
      <Shell projects={projects} principal={principal} instanceRole={instanceRole} capabilities={capabilities}>
        <Outlet />
      </Shell>
    </>
  );
}

export function SoloLayout() {
  return (
    <div className="solo">
      <div className="solo-top">
        <Brand />
        <ThemeToggle />
      </div>
      <main className="solo-main" id="content">
        <Outlet />
      </main>
    </div>
  );
}
