import type { ReactNode } from 'react';
import { ErrorLine } from './ui';

export function SoloCard({ id, title, lead, children }: {
  id: string;
  title: ReactNode;
  lead?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="card signin" aria-labelledby={id}>
      <div className="signin-head">
        <h1 className="signin-title" id={id}>{title}</h1>
        {lead !== undefined && <p className="signin-lede">{lead}</p>}
      </div>
      {children}
    </section>
  );
}

export function SoloError({ error, children }: { error: string | null; children?: ReactNode }) {
  return error === null ? null : (
    <div className="signin-error">
      <ErrorLine error={error} />
      {children}
    </div>
  );
}
