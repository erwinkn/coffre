import { ConsentClient, DecisionActions, useDecision } from '../components/consent';
import { SoloCard } from '../components/solo-card';
import { useState } from 'react';
import type { ApprovalView, Decision } from '@coffre/client';

import { settled } from '../lib/approval';
import { useCoffre } from '../lib/coffre';
import { ClosedDoor, Fact } from '../components/page';
import { CopyButton, ErrorLine, Notice, Timestamp } from '../components/ui';
import { CheckCircle, SlashCircle } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import type { approval } from '../options';

const Route = pageRoute<typeof approval>();

export function ApprovalPage() {
  const loaded = Route.useLoaderData();
  const [decided, setDecided] = useState<Decision | null>(null);

  if (decided !== null) return <Decided decision={decided} reveal={loaded.ok && loaded.approval.kind === 'reveal'} />;
  if (!loaded.ok) {
    return (
      <ClosedDoor icon={<SlashCircle size={18} />} label="Approve a change" title="This approval can't be shown">
        <p>{loaded.error}</p>
      </ClosedDoor>
    );
  }
  const view = loaded.approval;
  if (view.status !== 'pending') return <Settled view={view} />;
  return <Approve view={view} onDecided={setDecided} />;
}

function Settled({ view }: { view: ApprovalView }) {
  const { title, text } = settled(view);
  return (
    <ClosedDoor
      icon={view.status === 'approved' ? <CheckCircle size={18} /> : <SlashCircle size={18} />}
      label="Approve a change"
      title={title}
    >
      <p>
        {view.client.name} asked to {view.summary}. {text}
      </p>
    </ClosedDoor>
  );
}

function Decided({ decision, reveal }: { decision: Decision; reveal: boolean }) {
  const done = decision.status === 'approved';
  return (
    <ClosedDoor
      icon={done ? <CheckCircle size={18} /> : <SlashCircle size={18} />}
      label={reveal ? 'Show a value' : 'Approve a change'}
      title={done ? (reveal ? 'The value' : 'Done') : decision.status === 'denied' ? 'Denied' : reveal ? 'It could not be shown' : 'The change failed'}
    >
      {!(reveal && done) && <p>{decision.outcome.text}</p>}
      {decision.shown.length > 0 && (
        <>
          <Notice tone="warn">{reveal ? 'Shown only to you, here. The app does not get it.' : 'Shown once, here only: copy it now. The app does not get it.'}</Notice>
          <dl className="facts device-facts">
            {decision.shown.map((line) => (
              <Fact key={line.label} label={line.label} className="cell-account">
                <span className="mono approval-shown">{line.value}</span>
                <CopyButton value={line.value} label={`Copy ${line.label.toLowerCase()}`} />
              </Fact>
            ))}
          </dl>
        </>
      )}
      <p>You can close this tab and go back to the app.</p>
    </ClosedDoor>
  );
}

function Approve({ view, onDecided }: { view: ApprovalView; onDecided: (decision: Decision) => void }) {
  const coffre = useCoffre();
  const [value, setValue] = useState('');
  const { client } = view;
  const asksValue = view.asks?.value ?? null;
  const reveal = view.kind === 'reveal';

  const answer = useDecision(async (approve) => {
    onDecided(await coffre.approvals.decide(view.id, {
      approve, digest: view.digest, basis: view.basis,
      ...(approve && asksValue !== null ? { value } : {}),
    }));
  }, 'The answer could not be sent. Nothing changed.');

  return (
    <SoloCard id="approval-title" title={reveal ? 'Show this value?' : 'Approve this change?'}
      lead={<>
        {client.name} asks to <strong>{view.summary}</strong>.{' '}
        {reveal
          ? view.reveals
            ? 'Reveal shows it to you, here. The app holds Reveal values, so it can read it too.'
            : 'Reveal shows it only to you, here. The app never gets it.'
          : 'Nothing changes until you approve.'}
      </>}>
      <ConsentClient client={client} />

      <dl className="facts device-facts">
        {view.details.map((line) => (
          <Fact key={line.label} label={line.label}>
            <span className={line.kind === 'mono' ? 'mono' : undefined}>
              {line.kind === 'time' ? <Timestamp iso={line.value} /> : line.value}
            </span>
            {line.note !== undefined && <small className={line.warn === true ? 'approval-note approval-warn' : 'approval-note'}>{line.note}</small>}
          </Fact>
        ))}
        <Fact label="Expires (UTC)"><Timestamp iso={view.expiresAt} /></Fact>
      </dl>

      {asksValue !== null && (
        <label className="field approval-field">
          <span className="label">{asksValue.label}</span>
          <textarea
            className="input mono approval-value"
            name="value"
            rows={3}
            autoComplete="off"
            spellCheck={false}
            value={value}
            disabled={answer.pending !== null}
            onChange={(event) => setValue(event.target.value)}
          />
          <small>{asksValue.note}</small>
        </label>
      )}

      <div className="consent-notices">
        {!view.ready && (
          <Notice tone="warn">coffre couldn't read what this change replaces, so it can't be approved yet. Reload to try again.</Notice>
        )}
        {client.registration === 'dcr' && (
          <Notice tone="warn">This app registered itself: its name is its own claim. Approve only what you asked it to do.</Notice>
        )}
        <ErrorLine error={answer.error} />
      </div>

      <DecisionActions answer={answer} label={reveal ? 'Reveal' : 'Approve'} disabled={!view.ready || (asksValue !== null && value === '')} />
    </SoloCard>
  );
}
