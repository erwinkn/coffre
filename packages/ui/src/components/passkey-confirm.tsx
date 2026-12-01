import { createClient } from '@coffre/client';
import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';

import { failureMessage } from '../lib/coffre';
import { addPasskey, confirmSession, useWebAuthnSupported } from '../lib/passkeys';
import { affects, refresh } from '../lib/queries';
import { stepUp, type StepUpReason } from '../lib/step-up';
import { Passkey } from './icons';
import { ErrorLine, Modal, Spinner } from './ui';

const WORDS: Record<StepUpReason, { title: string; body: string; action: string }> = {
  fresh_check_required: {
    title: 'Confirm it’s you',
    body: 'This change needs your passkey. One touch covers sensitive changes for 30 minutes, and the time restarts while you stay active.',
    action: 'Confirm with passkey',
  },
  add_passkey: {
    title: 'Add a passkey to continue',
    body: 'This change needs a passkey, and you have none yet. Add one now, unlocked by your fingerprint, face or PIN: it then confirms sensitive changes for 30 minutes at a time, and signs you in alongside your account.',
    action: 'Add passkey',
  },
};

/**
 * The prompt a guarded change opens (`lib/step-up.ts`): one touch, then the
 * change goes again by itself. Mounted once, by `<CoffreProvider>`.
 */
export function PasskeyStepUp() {
  const reason = useSyncExternalStore(stepUp.subscribe, stepUp.current, () => null);
  const queryClient = useQueryClient();
  // The ceremony's own calls go straight to the API: a refusal of theirs is an error to show, not another prompt to wait on.
  const client = useMemo(() => createClient({ url: typeof window === 'undefined' ? 'http://coffre.invalid' : window.location.origin }), []);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // What the prompt said, kept while it closes.
  const shown = useRef<StepUpReason>('fresh_check_required');
  if (reason !== null) shown.current = reason;
  const words = WORDS[shown.current];

  const supported = useWebAuthnSupported();
  // Each prompt starts clean.
  useEffect(() => setError(null), [reason]);

  async function touch() {
    setPending(true);
    setError(null);
    try {
      if (shown.current === 'add_passkey') await addPasskey(client);
      else await confirmSession(client);
      // A touch dates this session's confirmation and the passkey's last use, as an added one does its list.
      await refresh(queryClient, affects.passkeys()).catch(() => {});
      stepUp.settle(true);
    } catch (failure) {
      setError(failureMessage(failure));
    } finally {
      setPending(false);
    }
  }

  return (
    <Modal
      prompt
      open={reason !== null}
      onOpenChange={(open) => {
        if (!open && !pending) stepUp.settle(false);
      }}
      title={words.title}
      description={words.body}
    >
      <ErrorLine error={supported ? error : 'This browser cannot use passkeys here. Use a current browser, with coffre opened over HTTPS.'} />
      <div className="dialog-actions">
        <button type="button" className="btn" disabled={pending} onClick={() => stepUp.settle(false)}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" disabled={pending || !supported} onClick={() => void touch()}>
          {pending ? <Spinner /> : <Passkey size={14} />}
          {words.action}
        </button>
      </div>
    </Modal>
  );
}
