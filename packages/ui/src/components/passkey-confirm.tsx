import { createClient } from '@coffre/client';
import { useQueryClient } from '@tanstack/react-query';
import { useMemo, useState, useSyncExternalStore } from 'react';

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

export function PasskeyStepUp() {
  const reason = useSyncExternalStore(stepUp.subscribe, stepUp.current, () => null);
  const queryClient = useQueryClient();
  const client = useMemo(() => createClient({ url: typeof window === 'undefined' ? 'http://coffre.invalid' : window.location.origin }), []);
  const [state, setState] = useState<{ pending: boolean; error: string | null; forReason: StepUpReason | null; lastReason: StepUpReason }>({
    pending: false,
    error: null,
    forReason: null,
    lastReason: 'fresh_check_required',
  });
  const activeReason = reason ?? state.lastReason;
  const words = WORDS[activeReason];
  const error = state.forReason === reason ? state.error : null;
  const { pending } = state;

  const supported = useWebAuthnSupported();

  async function touch() {
    setState((current) => ({ ...current, pending: true, error: null, forReason: reason, lastReason: activeReason }));
    try {
      if (activeReason === 'add_passkey') await addPasskey(client);
      else await confirmSession(client);
      await Promise.allSettled([refresh(queryClient, affects.passkeys())]);
      stepUp.settle(true);
    } catch (failure) {
      setState((current) => ({ ...current, error: failureMessage(failure), forReason: reason }));
    } finally {
      setState((current) => ({ ...current, pending: false }));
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
