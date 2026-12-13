import { MAX_PASSKEYS, isPasskeyAlgorithm } from '@coffre/core/passkey-policy';
import type { Me, RouteOutput } from '@coffre/client';
import { Link } from '@tanstack/react-router';
import { useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { toast } from 'sonner';

import { useCoffre } from '../lib/coffre';
import { addPasskey, useWebAuthnSupported } from '../lib/passkeys';
import { affects, keys, queries } from '../lib/queries';
import { freshBeforehand } from '../lib/step-up';
import { useAction } from '../lib/use-action';
import { ALGORITHM_NAMES } from '../lib/webauthn';
import { Passkey, Pencil, Plus, X } from './icons';
import { Card } from './page';
import { AccountCell, col, ResourceSection, timeCol, type ResourceColumn } from './resource-section';
import { ActionModal } from './reviewed-modal';
import { ConfirmButton, ErrorLine, Notice, Spinner, TextField, Timestamp } from './ui';

type Passkeys = NonNullable<Me['passkeys']>;
type Listed = RouteOutput<'GET /passkeys'>;
type PasskeyItem = Listed['passkeys'][number];

const DESCRIPTION: Record<Passkeys['policy'], string> = {
  off: 'Passkeys are off on this instance: you sign in with your account alone. Remove one you no longer use.',
  optional:
    'A passkey signs you in beside your account and confirms sensitive changes. One touch covers 30 minutes, renewed while you stay active.',
  required:
    'This instance asks for a passkey at every sign-in, beside your account, and to confirm sensitive changes. One touch covers 30 minutes, renewed while you stay active.',
};

const COLUMNS: readonly ResourceColumn<PasskeyItem>[] = [
  col('Name', (key) => (
    <AccountCell
      icon={<Passkey size={15} />}
      title={key.name}
      detail={isPasskeyAlgorithm(key.algorithm) ? ALGORITHM_NAMES[key.algorithm] : `algorithm ${key.algorithm}`}
    />
  )),
  timeCol('Added (UTC)', (key) => key.createdAt, { display: 'absolute', label: true }),
  timeCol('Last used', (key) => key.lastTouchedAt, { label: true }),
];

function useAddPasskey(count: number) {
  const client = useCoffre();
  const queryClient = useQueryClient();
  const action = useAction();
  const [checking, setChecking] = useState(false);
  async function add() {
    if (checking || action.pending) return;
    setChecking(true);
    try {
      const me = await queryClient.fetchQuery({ ...queries.me(client), staleTime: 0 }).catch(() => null);
      const passkeys = me?.registered ? me.passkeys : null;
      if (passkeys?.enrolled && !(await freshBeforehand(passkeys))) return;
      await action.run(() => addPasskey(client, { index: count + 1 }), {
        affects: affects.passkeys(),
        onSuccess: ({ name }) => toast.success(`${name} added`),
      });
    } finally {
      setChecking(false);
    }
  }
  return { ...action, pending: checking || action.pending, add };
}

export function PasskeysCard({ passkeys, listed }: { passkeys: Passkeys; listed: Listed }) {
  const client = useCoffre();
  const adding = useAddPasskey(listed.passkeys.length);
  const removal = useAction();
  const [removing, setRemoving] = useState<string | null>(null);
  const error = adding.error ?? removal.error;
  const full = listed.passkeys.length >= MAX_PASSKEYS;
  const last = passkeys.policy === 'required' && listed.passkeys.length === 1;
  const supported = useWebAuthnSupported();

  const remove = ({ id, name }: { id: string; name: string }) => {
    adding.setError(null);
    setRemoving(id);
    void removal
      .run(() => client.passkeys.remove(id), { affects: affects.passkeys(), onSuccess: () => toast.success(`${name} removed`) })
      .finally(() => setRemoving(null));
  };

  return (
    <ResourceSection
      id="passkeys"
      title="Passkeys"
      description={DESCRIPTION[passkeys.policy]}
      cardActions={
        passkeys.policy !== 'off' && (
          <button
            type="button"
            className="btn"
            disabled={adding.pending || full || !supported}
            title={full ? `coffre keeps at most ${MAX_PASSKEYS} passkeys a person` : !supported ? 'This browser cannot use passkeys here' : undefined}
            onClick={() => {
              removal.setError(null);
              void adding.add();
            }}
          >
            {adding.pending ? <Spinner /> : <Plus size={14} />}
            Add passkey
          </button>
        )
      }
      banner={
        (listed.resetNotice !== null || error !== null) && (
          <div className="card-body">
            {listed.resetNotice !== null && (
              <Notice tone="warn">
                <span className="mono">{listed.resetNotice.by.replace(/^user:/, '')}</span> reset your passkeys on{' '}
                <Timestamp iso={listed.resetNotice.at} />.{passkeys.policy === 'off' ? '' : ' Add one to use passkeys again.'}
              </Notice>
            )}
            <ErrorLine error={error} />
          </div>
        )
      }
      items={listed.passkeys}
      idOf={(key) => key.id}
      tableClassName="dt stacks stacks-inline"
      columns={COLUMNS}
      empty={{
        title: 'No passkeys',
        body: passkeys.policy === 'off'
          ? 'You have none here.'
          : 'Add one from this device: your fingerprint, face or PIN then unlocks it, here or in your password manager.',
      }}
      actions={(key) => (
        <>
          <RenamePasskey id={key.id} name={key.name} />
          <ConfirmButton
            trigger={
              <button
                type="button"
                className="act"
                disabled={removing !== null || last}
                title={last ? 'This instance requires a passkey: add another before you remove this one' : undefined}
              >
                {removing === key.id ? <Spinner size={13} /> : <X size={13} />}
                Remove
              </button>
            }
            disabled={removing !== null || last}
            title={`Remove ${key.name}?`}
            body="It stops signing you in and confirming changes here. Your other browsers are signed out; this one stays signed in."
            confirmLabel="Remove passkey"
            onConfirm={() => remove(key)}
          />
        </>
      )}
    />
  );
}

function RenamePasskey({ id, name }: { id: string; name: string }) {
  const client = useCoffre();
  return (
    <ActionModal
      initial={name}
      trigger={(open) => (
        <button type="button" className="act" onClick={open}>
          <Pencil size={13} />
          Rename
        </button>
      )}
      title="Rename passkey"
      description="A name you will recognize it by, such as the device it is on."
      submitLabel="Rename"
      disabled={(value) => value.trim() === '' || value.trim() === name}
      affects={[keys.passkeys]}
      run={(value) => client.passkeys.rename(id, value.trim())}
    >
      {(value, setValue) => (
        <TextField label="Name" name="name" autoComplete="off" maxLength={64} value={value} onChange={setValue} />
      )}
    </ActionModal>
  );
}

export function MemberPasskeys({ member, email, count, resets }: { member: string; email: string; count: number; resets: boolean }) {
  const client = useCoffre();
  const { run, pending, error } = useAction();
  return (
    <Card
      labelledBy="member-passkeys"
      title="Passkeys"
      description={count === 0 ? 'None added.' : `${count} passkey${count === 1 ? '' : 's'}.`}
      actions={
        resets && count > 0 && (
          <ConfirmButton
            trigger={<button type="button" className="btn" disabled={pending}>{pending && <Spinner />}Reset passkeys…</button>}
            title={`Reset ${email}’s passkeys?`}
            body="Every passkey they added is removed, and their browsers are signed out. They sign in again with their account, and add a passkey where the instance asks for one. Do this for someone who lost their device."
            confirmLabel="Reset passkeys"
            onConfirm={() =>
              void run(() => client.passkeys.reset(member), {
                affects: [keys.directory, keys.report(member)],
                onSuccess: () => toast.success(`${email}’s passkeys reset`),
              })
            }
          />
        )
      }
    >
      {error !== null && <div className="card-body"><ErrorLine error={error} /></div>}
    </Card>
  );
}

export function PasskeyPrompt() {
  const { add, pending, error } = useAddPasskey(0);
  const supported = useWebAuthnSupported();
  return (
    <div className="report-notice">
      <Notice tone="info">
        <p><strong>Add a passkey.</strong> It confirms sensitive changes with a touch, and signs you in beside your account.</p>
        <div className="form-actions notice-actions">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            disabled={pending || !supported}
            title={supported ? undefined : 'This browser cannot use passkeys here'}
            onClick={() => void add()}
          >
            {pending ? <Spinner /> : <Passkey size={14} />}
            Add passkey
          </button>
          <Link className="btn btn-sm btn-quiet" to="/account/passkeys">Manage passkeys</Link>
        </div>
        <ErrorLine error={error} />
      </Notice>
    </div>
  );
}
