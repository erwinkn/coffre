import { useReducer, type ReactNode } from 'react';
import { failureMessage, statusOf } from '../lib/coffre';
import { Link } from './icons';
import { ErrorLine, Spinner } from './ui';

type Answer = { pending: 'approve' | 'deny'; error: null } | { pending: null; error: string | null };

export function useDecision(send: (approve: boolean) => Promise<void>, offline: string, unknownCode?: string) {
  const [answer, set] = useReducer((_: Answer, next: Answer) => next, { pending: null, error: null });
  async function decide(approve: boolean) {
    set({ pending: approve ? 'approve' : 'deny', error: null });
    try {
      await send(approve);
    } catch (failure) {
      const status = statusOf(failure);
      const error = status === undefined ? offline : status === 404 && unknownCode ? unknownCode : failureMessage(failure);
      set({ pending: null, error });
    }
  }
  return { ...answer, decide };
}

export function DecisionActions({ answer, disabled, label = 'Approve', children }: {
  answer: ReturnType<typeof useDecision>; disabled?: boolean; label?: string; children?: ReactNode;
}) {
  const { pending, decide } = answer;
  return (
    <div className="device-actions">
      {children}
      <button className="btn" disabled={pending !== null} onClick={() => void decide(false)}>
        {pending === 'deny' && <Spinner />}Deny
      </button>
      <button className="btn btn-primary" disabled={pending !== null || disabled} onClick={() => void decide(true)}>
        {pending === 'approve' && <Spinner />}{label}
      </button>
    </div>
  );
}

export function ConsentClient({ client, explain = false }: {
  client: { host: string | null; name: string; registration: string }; explain?: boolean;
}) {
  const unverified = client.registration === 'dcr';
  return (
    <div className="consent-client">
      <Link size={16} />
      <span className="cell-stack">
        <span className={client.host === null ? 'consent-host' : 'consent-host mono'}>{client.host ?? client.name}</span>
        <span>
          {client.host !== null && <>{client.name} </>}
          {unverified && <span className="tag tag-amber">Unverified</span>}
          {unverified && explain && <small> It registered itself: its name is its own claim.</small>}
        </span>
      </span>
    </div>
  );
}

export function SignInCard({ id, title, lead, children }: { id: string; title: ReactNode; lead?: ReactNode; children: ReactNode }) {
  return (
    <section className="card signin" aria-labelledby={id}>
      <div className="signin-head">
        <h1 className="signin-title" id={id}>{title}</h1>
        {lead && <p className="signin-lede">{lead}</p>}
      </div>
      {children}
    </section>
  );
}

export function SignInError({ error, children }: { error: string | null; children?: ReactNode }) {
  return error === null ? null : <div className="signin-error"><ErrorLine error={error} />{children}</div>;
}
