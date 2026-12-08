import { CoffreError, type PendingPasskeyInfo } from '@coffre/client';
import { useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { useState } from 'react';

import { ClosedDoor } from '../components/page';
import { Clock, Passkey } from '../components/icons';
import { ErrorLine, Spinner } from '../components/ui';
import { failureMessage, statusOf, useCoffre } from '../lib/coffre';
import { pageRoute } from '../lib/page-route';
import { queries } from '../lib/queries';
import { assertPasskey, createPasskey } from '../lib/webauthn';
import type { passkeySignin } from '../options';

const Route = pageRoute<typeof passkeySignin>();

type Pending = NonNullable<PendingPasskeyInfo['pending']>;

/**
 * A sign-in's second step, where the instance asks for a passkey: the
 * provider has said who you are, and the server holds that, sealed in a
 * cookie, for five minutes. Touch your passkey (`assert`), or add your
 * first (`enroll`), and the session starts.
 */
export function PasskeySigninPage() {
  const loaded = Route.useLoaderData();
  if (!loaded.ok) {
    return (
      <ClosedDoor icon={<Passkey size={18} />} label="Sign-in" title="Sign-in could not continue" actions={<StartAgain />}>
        <p>{loaded.error}</p>
      </ClosedDoor>
    );
  }
  if (loaded.pending === null) {
    return (
      <ClosedDoor icon={<Clock size={18} />} label="Sign-in" title="Your sign-in session expired" actions={<StartAgain />}>
        <p>A passkey must finish a sign-in within five minutes of choosing your account. Start again from the sign-in page.</p>
      </ClosedDoor>
    );
  }
  return <PasskeyStep pending={loaded.pending} />;
}

function StartAgain() {
  return (
    <Link className="btn btn-primary" to="/login">
      Sign in again
    </Link>
  );
}

/** Where the sign-in resumes, as a path on this origin: the server's `next`, which it has checked, checked again before the browser leaves. */
function sameOrigin(next: string): string {
  if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) return '/projects';
  try {
    const url = new URL(next, window.location.origin);
    // A path that resolves to `//host`, such as `/.//host`, leaves the origin once assigned.
    if (url.origin !== window.location.origin || url.pathname.startsWith('//')) return '/projects';
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return '/projects';
  }
}

function PasskeyStep({ pending }: { pending: Pending }) {
  const client = useCoffre();
  const provider = useSuspenseQuery(queries.auth(client)).data.signin?.providers.find((entry) => entry.id === pending.provider)?.label ?? pending.provider;
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; final: boolean } | null>(null);
  const enroll = pending.step === 'enroll';

  async function finish() {
    setBusy(true);
    setError(null);
    try {
      const { next } = enroll
        ? await client.passkeys.signin({ passkey: await createPasskey({ ...pending, name }) })
        : await client.passkeys.signin({ touch: await assertPasskey(pending) });
      // A full load: the new session's pages, from the server, with nothing cached of the signed-out ones.
      window.location.assign(sameOrigin(next));
    } catch (failure) {
      // The server keeps the sign-in for a passkey it could not verify, or when it could not answer, so those are retried here; anything else starts over.
      const kept = failure instanceof CoffreError ? failure.reason === 'touch_failed' || failure.status === 503 : true;
      setError({ message: statusOf(failure) === 400 ? 'This sign-in expired. Start again from the sign-in page.' : failureMessage(failure), final: !kept });
      setBusy(false);
    }
  }

  return (
    <section className="card signin" aria-labelledby="passkey-title">
      <div className="signin-head">
        <h1 className="signin-title" id="passkey-title">
          {enroll ? 'Add a passkey to finish signing in' : 'Confirm with your passkey'}
        </h1>
        <p className="signin-lede">
          {enroll ? (
            <>
              This coffre asks for a passkey as well as your {provider} account. Add one now, unlocked by your fingerprint, face
              or PIN: it stays on this device or in your password manager, signs you in beside {provider}, and confirms sensitive
              changes.
            </>
          ) : (
            <>
              {provider} says you are <span className="mono">{pending.userName}</span>. Touch your passkey to finish signing in.
            </>
          )}
        </p>
      </div>

      <form
        className="signin-form"
        onSubmit={(event) => {
          event.preventDefault();
          void finish();
        }}
      >
        {enroll && (
          <label className="field">
            <span className="label">Name (optional)</span>
            <input
              className="input"
              name="name"
              autoComplete="off"
              maxLength={64}
              placeholder="Named after your device"
              value={name}
              onChange={(event) => setName(event.target.value)}
            />
          </label>
        )}
        <button className="btn btn-primary" type="submit" style={{ height: '2.125rem' }} disabled={busy || error?.final === true}>
          {busy ? <Spinner /> : <Passkey size={14} />}
          {enroll ? 'Add passkey' : 'Use passkey'}
        </button>
      </form>

      {error !== null && (
        <div className="signin-error">
          <ErrorLine error={error.message} />
          {error.final && (
            <p>
              <Link to="/login">Start again</Link>
            </p>
          )}
        </div>
      )}
    </section>
  );
}
