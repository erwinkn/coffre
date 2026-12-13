import { useState } from 'react';

import { useShell } from '../lib/use-shell';
import { signinErrorMessage } from '../lib/signin-errors';
import { useOneTime } from '../lib/one-time';
import { Spinner } from '../components/ui';
import { ClosedDoor } from '../components/page';
import { SoloCard, SoloError } from '../components/solo-card';
import { Lock, ProviderMark, ShieldCheck } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import type { login } from '../options';

const Route = pageRoute<typeof login>();

export function LoginPage() {
  const { signin, access } = useShell().auth;
  if (signin !== null) return <ProviderLoginPage {...signin} />;
  return access?.assertion ? (
    <ClosedDoor icon={<ShieldCheck size={18} />} label="Cloudflare Access" title="Your identity could not be confirmed">
      <p>coffre could not verify the identity Cloudflare Access sent. Your Access session may have expired.</p>
      <p>Reopen coffre through its Access-protected hostname. If this keeps happening, tell whoever runs coffre.</p>
    </ClosedDoor>
  ) : (
    <ClosedDoor icon={<Lock size={18} />} label="Cloudflare Access" title="Open coffre through Access">
      <p>Cloudflare Access signs you in to coffre, and this request did not come through it. Open coffre at its Access-protected hostname.</p>
    </ClosedDoor>
  );
}

function ProviderLoginPage({ title, note, providers }: {
  title: string;
  note: string | null;
  providers: { id: string; label: string; brand: string }[];
}) {
  const search = Route.useSearch();
  const { error } = useOneTime(search, ['error']);
  const [leaving, setLeaving] = useState<string | null>(null);
  const query = search.next === undefined ? '' : `?next=${encodeURIComponent(search.next)}`;

  return (
    <SoloCard
      id="signin-title"
      title={title}
      lead={note ?? 'Sign in with your organization’s account. Only people an admin has invited can get in.'}
    >
      <SoloError error={signinErrorMessage(error)} />

      {providers.length === 0 ? (
        <p className="signin-empty">
          No sign-in provider is configured. Whoever runs coffre lists them in{' '}
          <span className="mono">signin({'{'} providers {'}'})</span>.
        </p>
      ) : (
        <ul className="providers">
          {providers.map((provider) => (
            <li key={provider.id}>
              <a
                className="btn provider"
                href={`/auth/signin/${encodeURIComponent(provider.id)}${query}`}
                aria-busy={leaving === provider.id}
                onClick={() => setLeaving(provider.id)}
              >
                <span className="provider-mark" aria-hidden>
                  {leaving === provider.id ? <Spinner /> : <ProviderMark brand={provider.brand} />}
                </span>
                Continue with {provider.label}
              </a>
            </li>
          ))}
        </ul>
      )}
    </SoloCard>
  );
}
