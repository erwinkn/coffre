import { Children, type ReactNode } from 'react';

export function PageTabs({ label, children }: { label: string; children: ReactNode }) {
  if (Children.toArray(children).length < 2) return null;
  return (
    <nav className="tabs" aria-label={label}>
      {children}
    </nav>
  );
}
