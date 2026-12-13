import { DecisionActions, useDecision } from '../components/consent';
import { SoloCard, SoloError } from '../components/solo-card';
import { useState } from 'react';
import { Link, useNavigate } from '@tanstack/react-router';
import { useCoffre } from '../lib/coffre';

import { ClosedDoor, Fact } from '../components/page';
import { Form, TextField, Timestamp } from '../components/ui';
import { CheckCircle, SlashCircle, Terminal } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import type { deviceLogin } from '../options';

const Route = pageRoute<typeof deviceLogin>();

export function DevicePage() {
  const loaded = Route.useLoaderData();
  const [decided, setDecided] = useState<'approved' | 'denied' | null>(null);

  if (decided === 'approved') {
    return (
      <ClosedDoor icon={<CheckCircle size={18} />} label="coffre CLI" title="Your terminal is signed in">
        <p>You can close this tab and go back to the terminal.</p>
      </ClosedDoor>
    );
  }
  if (decided === 'denied') {
    return (
      <ClosedDoor icon={<SlashCircle size={18} />} label="coffre CLI" title="Sign-in refused">
        <p>
          The terminal gets nothing. If you did not run <span className="mono">coffre login</span>{' '}
          yourself, someone may be trying to get you to approve theirs.
        </p>
      </ClosedDoor>
    );
  }

  if (loaded === null) return <CodeEntry />;
  if (!loaded.ok) return <CodeEntry error={loaded.error} />;
  if (loaded.request === null) {
    return <CodeEntry error="That code is unknown, already used, or expired. Run coffre login again for a new one." />;
  }
  return <Approve request={loaded.request} sessionDays={loaded.sessionDays} onDecided={setDecided} />;
}

function CodeEntry({ error = null }: { error?: string | null }) {
  const navigate = useNavigate();
  const [code, setCode] = useState('');
  return (
    <SoloCard id="device-title" title="Sign in the coffre CLI"
      lead={<>
        Enter the code your terminal shows after <span className="mono">coffre login</span>.
      </>}>
      <Form className="signin-form" onSubmit={() => {
        void navigate({ to: '/auth/device', search: { code: code.trim() } });
      }}>
        <TextField label="Code" className="input mono device-code-input" name="code" autoComplete="off"
          autoCapitalize="characters" spellCheck={false} placeholder="XXXX-XXXX" maxLength={16} value={code} onChange={setCode} />
        <button className="btn btn-primary" type="submit" style={{ height: '2.125rem' }} disabled={code.trim() === ''}>
          Continue
        </button>
      </Form>
      <SoloError error={error} />
    </SoloCard>
  );
}

function Approve({
  request,
  sessionDays,
  onDecided,
}: {
  request: { userCode: string; clientLabel: string | null; clientIp: string | null; createdAt: string };
  sessionDays: number;
  onDecided: (decision: 'approved' | 'denied') => void;
}) {
  const coffre = useCoffre();
  const answer = useDecision(async (approve) => {
    await coffre.deviceLogins.decide(request.userCode, approve);
    onDecided(approve ? 'approved' : 'denied');
  }, 'The decision could not be sent. Nothing was approved.', 'That code is unknown, already used, or expired. Run coffre login again.');

  return (
    <SoloCard id="device-title" title="Approve this terminal?"
      lead={<>
        Only if you just ran <span className="mono">coffre login</span> yourself and it shows
        this code. It gets your access for {sessionDays} days.
      </>}>

      <p className="device-code" aria-label="Code">
        {request.userCode}
      </p>

      <dl className="facts device-facts">
        <Fact label="Client">
          <span className="cell-account">
            <Terminal size={14} />
            {request.clientLabel ?? 'coffre CLI'}
          </span>
        </Fact>
        <Fact label="Requested from" className="mono">{request.clientIp ?? 'an unknown address'}</Fact>
        <Fact label="Requested (UTC)"><Timestamp iso={request.createdAt} /></Fact>
      </dl>

      <SoloError error={answer.error} />

      <DecisionActions answer={answer}>
        <Link className="btn btn-quiet" to="/projects">Cancel</Link>
      </DecisionActions>
    </SoloCard>
  );
}
