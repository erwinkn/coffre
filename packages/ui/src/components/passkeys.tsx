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
import { Card } from './page';
import { Passkey, Pencil, Plus, X } from './icons';
import { ConfirmButton, EmptyState, ErrorLine, Modal, Notice, Spinner, Timestamp } from './ui';

type Passkeys = NonNullable<Me['passkeys']>;
type Listed = RouteOutput<'GET /passkeys'>;

const DESCRIPTION: Record<Passkeys['policy'], string> = {
  off: 'Passkeys are off on this instance: you sign in with your account alone. Remove one you no longer use.',
  optional:
    'A passkey signs you in beside your account and confirms sensitive changes. One touch covers 30 minutes, renewed while you stay active.',
  required:
    'This instance asks for a passkey at every sign-in, beside your account, and to confirm sensitive changes. One touch covers 30 minutes, renewed while you stay active.',
};

/**
 * Add a passkey from this device. A second one, like any guarded change,
 * needs a fresh touch first: asked before the device makes the new one, so
 * a cancelled confirmation leaves nothing behind on it.
 */
function useAddPasskey(count: number) {
  const client = useCoffre();
  const queryClient = useQueryClient();
  const action = useAction();
  // Busy from the click: the check before the ceremony, then the ceremony and its call, so a second click starts no second one.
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

/** Account › Passkeys: yours, to add, rename and remove; and who reset them, when someone did. */
export function PasskeysCard({ passkeys, listed }: { passkeys: Passkeys; listed: Listed }) {
  const client = useCoffre();
  const adding = useAddPasskey(listed.passkeys.length);
  const { pending } = adding;
  // A removal's refusal shows above the list, not in the row's narrow actions; the last action's, add or remove.
  const removal = useAction();
  const [removing, setRemoving] = useState<string | null>(null);
  const add = () => {
    removal.setError(null);
    void adding.add();
  };
  const remove = ({ id, name }: { id: string; name: string }) => {
    adding.setError(null);
    setRemoving(id);
    void removal
      .run(() => client.passkeys.remove(id), { affects: affects.passkeys(), onSuccess: () => toast.success(`${name} removed`) })
      .finally(() => setRemoving(null));
  };
  const error = adding.error ?? removal.error;
  const full = listed.passkeys.length >= MAX_PASSKEYS;
  const last = passkeys.policy === 'required' && listed.passkeys.length === 1;
  const supported = useWebAuthnSupported();

  return (
    <Card
      labelledBy="passkeys"
      title="Passkeys"
      description={DESCRIPTION[passkeys.policy]}
      actions={
        passkeys.policy !== 'off' && (
          <button
            type="button"
            className="btn"
            disabled={pending || full || !supported}
            title={full ? `coffre keeps at most ${MAX_PASSKEYS} passkeys a person` : !supported ? 'This browser cannot use passkeys here' : undefined}
            onClick={() => void add()}
          >
            {pending ? <Spinner /> : <Plus size={14} />}
            Add passkey
          </button>
        )
      }
    >
      {(listed.resetNotice !== null || error !== null) && (
        <div className="card-body">
          {listed.resetNotice !== null && (
            <Notice tone="warn">
              <span className="mono">{listed.resetNotice.by.replace(/^user:/, '')}</span> reset your passkeys on{' '}
              <Timestamp iso={listed.resetNotice.at} />.{passkeys.policy === 'off' ? '' : ' Add one to use passkeys again.'}
            </Notice>
          )}
          <ErrorLine error={error} />
        </div>
      )}
      {listed.passkeys.length === 0 ? (
        <EmptyState title="No passkeys">
          {passkeys.policy === 'off'
            ? 'You have none here.'
            : 'Add one from this device: your fingerprint, face or PIN then unlocks it, here or in your password manager.'}
        </EmptyState>
      ) : (
        <div className="dt-wrap">
          <table className="dt stacks stacks-inline">
            <thead>
              <tr>
                <th>Name</th>
                <th className="col-shrink">Added (UTC)</th>
                <th className="col-shrink">Last used</th>
                <th className="col-actions">
                  <span className="visually-hidden">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {listed.passkeys.map((key) => (
                <tr key={key.id}>
                  <td>
                    <span className="cell-account">
                      <Passkey size={15} />
                      <span className="cell-stack">
                        <span>{key.name}</span>
                        <small>{isPasskeyAlgorithm(key.algorithm) ? ALGORITHM_NAMES[key.algorithm] : `algorithm ${key.algorithm}`}</small>
                      </span>
                    </span>
                  </td>
                  <td className="nowrap" data-label="Added (UTC)">
                    <Timestamp iso={key.createdAt} />
                  </td>
                  <td className="nowrap cell-muted" data-label="Last used">
                    {key.lastTouchedAt === null ? 'Never' : <Timestamp iso={key.lastTouchedAt} display="relative" />}
                  </td>
                  <td className="col-actions">
                    <RenamePasskey id={key.id} name={key.name} />
                    <RemovePasskey name={key.name} last={last} pending={removing === key.id} disabled={removing !== null} onRemove={() => remove(key)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function RenamePasskey({ id, name }: { id: string; name: string }) {
  const client = useCoffre();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState(name);
  const { run, pending, error, setError } = useAction();
  const trimmed = value.trim();
  return (
    <>
      <button
        type="button"
        className="act"
        onClick={() => {
          setValue(name);
          setError(null);
          setOpen(true);
        }}
      >
        <Pencil size={13} />
        Rename
      </button>
      <Modal open={open} onOpenChange={setOpen} title="Rename passkey" description="A name you will recognize it by, such as the device it is on.">
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            void run(() => client.passkeys.rename(id, trimmed), { affects: [keys.passkeys], onSuccess: () => setOpen(false) });
          }}
        >
          <label className="field">
            <span className="label">Name</span>
            <input className="input" name="name" autoComplete="off" maxLength={64} value={value} onChange={(event) => setValue(event.target.value)} />
          </label>
          <ErrorLine error={error} />
          <div className="dialog-actions">
            <button type="button" className="btn" onClick={() => setOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={pending || trimmed === '' || trimmed === name}>
              {pending && <Spinner />}
              Rename
            </button>
          </div>
        </form>
      </Modal>
    </>
  );
}

function RemovePasskey({ name, last, pending, disabled, onRemove }: { name: string; last: boolean; pending: boolean; disabled: boolean; onRemove: () => void }) {
  return (
    <ConfirmButton
      trigger={
        <button type="button" className="act" disabled={disabled || last} title={last ? 'This instance requires a passkey: add another before you remove this one' : undefined}>
          {pending ? <Spinner size={13} /> : <X size={13} />}
          Remove
        </button>
      }
      disabled={disabled || last}
      title={`Remove ${name}?`}
      body="It stops signing you in and confirming changes here. Your other browsers are signed out; this one stays signed in."
      confirmLabel="Remove passkey"
      onConfirm={onRemove}
    />
  );
}

/**
 * A person's passkeys, on their page, for whoever runs the instance: how
 * many, and for an Owner, a reset, which removes every one and signs out
 * their browsers, for someone who lost their device.
 */
export function MemberPasskeys({ member, email, count, resets }: { member: string; email: string; count: number; resets: boolean }) {
  const client = useCoffre();
  const { run, pending, error } = useAction();
  return (
    <Card
      labelledBy="member-passkeys"
      title="Passkeys"
      description={count === 0 ? 'None added.' : `${count} passkey${count === 1 ? '' : 's'}.`}
      actions={
        resets &&
        count > 0 && (
          <ConfirmButton
            trigger={
              <button type="button" className="btn" disabled={pending}>
                {pending && <Spinner />}
                Reset passkeys…
              </button>
            }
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
      {error !== null && (
        <div className="card-body">
          <ErrorLine error={error} />
        </div>
      )}
    </Card>
  );
}

/** On Projects, while passkeys are optional and you have none: an invitation, once, to add one. */
export function PasskeyPrompt() {
  const { add, pending, error } = useAddPasskey(0);
  const supported = useWebAuthnSupported();
  return (
    <div className="report-notice">
      <Notice tone="info">
        <p>
          <strong>Add a passkey.</strong> It confirms sensitive changes with a touch, and signs you in beside your account.
        </p>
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
          <Link className="btn btn-sm btn-quiet" to="/account/passkeys">
            Manage passkeys
          </Link>
        </div>
        <ErrorLine error={error} />
      </Notice>
    </div>
  );
}
