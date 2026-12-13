import { useEffect, useState } from 'react';
import type { IdentityRow, SessionRow } from '@coffre/client';
import { isFresh } from '@coffre/core/passkey-policy';
import { useQueryClient, useSuspenseQuery } from '@tanstack/react-query';
import { Link, Outlet } from '@tanstack/react-router';
import { disconnectApp, endSession, revokeCredential, unlinkIdentity } from '../lib/changes';
import { memberRef, useCoffre } from '../lib/coffre';
import { useMounted } from '../lib/mounted';
import { useOneTime } from '../lib/one-time';
import { pageRoute } from '../lib/page-route';
import { queries } from '../lib/queries';
import { signinErrorMessage } from '../lib/signin-errors';
import { freshBeforehand } from '../lib/step-up';
import { useChange } from '../lib/use-change';
import { useShell } from '../lib/use-shell';
import type { accountProfile } from '../options';
import { ConnectedAppsCard } from '../components/connected-apps';
import { InstanceRole } from '../components/directory';
import { Link as LinkIcon, Monitor, Passkey, ProviderMark, SignOut, Sun, Terminal, User } from '../components/icons';
import { Card, Fact, PageHeader } from '../components/page';
import { PasskeysCard } from '../components/passkeys';
import { PersonalTokensCard } from '../components/personal-tokens';
import { AccountCell, col, ResourceSection, timeCol, type ResourceColumn } from '../components/resource-section';
import { PageTabs } from '../components/tabs';
import { ThemeCards } from '../components/theme';
import { ConfirmButton, CopyButton, ErrorLine, Notice, Timestamp } from '../components/ui';

const Route = pageRoute<typeof accountProfile>();

export function AccountPage() {
  const { principal, auth, features, passkeys } = useShell();
  const mounted = useMounted();
  const person = principal?.type === 'user';

  return (
    <>
      <PageHeader title="Account" actions={principal !== null && <SignOutButton />} />
      <PageTabs label="Account sections">
        {[
          <Link key="profile" to="/account" activeOptions={{ exact: true, includeSearch: false }}><User size={15} />Profile</Link>,
          person && auth.signin !== null && mounted('/account/sessions') && (
            <Link key="sessions" to="/account/sessions"><Monitor size={15} />Sessions</Link>
          ),
          passkeys !== null && mounted('/account/passkeys') && (
            <Link key="passkeys" to="/account/passkeys"><Passkey size={15} />Passkeys</Link>
          ),
          person && features.mcp && mounted('/account/apps') && (
            <Link key="apps" to="/account/apps"><LinkIcon size={15} />Connected apps</Link>
          ),
          mounted('/account/appearance') && (
            <Link key="appearance" to="/account/appearance"><Sun size={15} />Appearance</Link>
          ),
        ]}
      </PageTabs>
      <Outlet />
    </>
  );
}

export function AccountProfilePage() {
  const { principal, instanceRole, scope, auth } = useShell();
  if (principal === null) return null;
  return (
    <>
      <Card labelledBy="identity" title="Identity">
        <dl className="facts">
          <Fact label={principal.type === 'user' ? 'Email' : 'Name'}><span className="mono">{principal.id}</span></Fact>
          <Fact label="Kind">{principal.type === 'user' ? 'User' : 'Token'}</Fact>
          {principal.type === 'user' && (
            <Fact label="Role">
              <InstanceRole principal={{ principalType: 'user', principalId: principal.id, instanceRole: instanceRole ?? 'member', scope }} />
            </Fact>
          )}
        </dl>
      </Card>

      {auth.signin !== null && principal.type === 'user' && (
        <SigninAccounts email={principal.id} providers={auth.signin.providers} />
      )}
    </>
  );
}

export function AccountSessionsPage() {
  const { auth, principal, passkeys } = useShell();
  const { data: sessions } = useSuspenseQuery(queries.sessions(useCoffre()));
  if (!sessions.ok) return <ErrorLine error={sessions.error} />;
  return (
    <>
      <Sessions sessions={sessions.sessions} providers={auth.signin?.providers ?? []} passkeys={passkeys !== null && passkeys.policy !== 'off'} />
      {principal?.type === 'user' && <PersonalTokens email={principal.id} />}
    </>
  );
}

export function AccountPasskeysPage() {
  const { passkeys } = useShell();
  const { data: listed } = useSuspenseQuery(queries.passkeys(useCoffre(), passkeys !== null));
  if (passkeys === null || listed === null) return null;
  if (!listed.ok) return <ErrorLine error={listed.error} />;
  return <PasskeysCard passkeys={passkeys} listed={listed} />;
}

function PersonalTokens({ email }: { email: string }) {
  const client = useCoffre();
  const member = memberRef('user', email);
  const { data: tokens } = useSuspenseQuery(queries.credentials(client, member, true));
  return (
    <PersonalTokensCard
      tokens={tokens === null ? [] : tokens.ok ? tokens.tokens : { error: tokens.error }}
      change={revokeCredential(client, member)}
      description="Tokens that act as you, for a script or an agent, within what each reaches and never beyond what you hold. Every entry one makes names it."
      empty="Make one with the CLI, for an hour unless told:"
      emptyActions={<CopyLine value="coffre tokens issue --label cursor-agent --scope <project>/<environment>=viewer --expires-in 4h" label="Copy the command" />}
    />
  );
}

export function AccountAppsPage() {
  const { features } = useShell();
  return (
    <>
      {features.mcp !== null && <ConnectAnApp url={features.mcp} />}
      <ConnectedApps />
    </>
  );
}

export function AccountAppearancePage() {
  return <ThemeCards />;
}

function SignOutButton() {
  return (
    <form method="post" action="/auth/signout">
      <button className="btn" type="submit"><SignOut size={14} />Sign out</button>
    </form>
  );
}

type Provider = { id: string; label: string; brand: string };

function providerLabel(providers: Provider[], id: string | null) {
  return providers.find((provider) => provider.id === id)?.label ?? id ?? 'unknown';
}

function SigninAccounts({ email, providers }: { email: string; providers: Provider[] }) {
  const { data } = useSuspenseQuery(queries.identities(useCoffre()));
  if (!data.ok) return <ErrorLine error={data.error} />;
  return <SigninAccountsCard email={email} providers={providers} identities={data.identities} />;
}

function SigninAccountsCard({ email, providers, identities }: {
  email: string;
  providers: Provider[];
  identities: IdentityRow[];
}) {
  const { linked, error } = useOneTime(Route.useSearch(), ['linked', 'error']);
  const message = signinErrorMessage(error);
  const client = useCoffre();
  const queryClient = useQueryClient();
  const change = unlinkIdentity(client);
  const unlink = useChange(change);

  async function linkWhenFresh(): Promise<boolean> {
    const me = await queryClient.fetchQuery({ ...queries.me(client), staleTime: 0 }).catch(() => null);
    return freshBeforehand(me?.registered ? me.passkeys : null);
  }

  const columns: ResourceColumn<IdentityRow>[] = [
    col('Account', (identity) => {
      const label = providerLabel(providers, identity.provider);
      const brand = providers.find((p) => p.id === identity.provider)?.brand ?? 'oidc';
      return <AccountCell icon={<ProviderMark brand={brand} />} title={label} detailClassName="mono" detail={identity.email} />;
    }),
    timeCol('Linked (UTC)', (i) => i.createdAt, { display: 'absolute', label: true }),
    timeCol('Last sign-in', (i) => i.lastSignInAt, { label: true }),
  ];

  return (
    <ResourceSection
      id="signin-accounts"
      title="Sign-in accounts"
      description="You can sign in with any of these. Link another below."
      banner={
        (linked !== undefined || message !== null) && (
          <div className="card-body">
            {linked !== undefined && <Notice tone="good">{providerLabel(providers, linked)} account linked.</Notice>}
            <ErrorLine error={message} />
          </div>
        )
      }
      items={identities}
      idOf={(identity) => identity.id}
      queryKey={change.list.queryKey}
      tableClassName="dt stacks stacks-inline"
      columns={columns}
      empty={{
        title: 'No account linked',
        body: <>Your next sign-in with a verified <span className="mono">{email}</span> links that account.</>,
      }}
      actions={(identity) => {
        const label = providerLabel(providers, identity.provider);
        return (
          <ConfirmButton
            trigger="Unlink"
            title={`Unlink this ${label} account?`}
            body={
              <>
                It stops signing you in, and every session it opened ends now, this one included if you signed in with it.
                {identities.length === 1 && (
                  <> Your next sign-in with any account whose verified email is <span className="mono">{email}</span> links that account instead.</>
                )}
              </>
            }
            confirmLabel="Unlink"
            onConfirm={() => unlink({ ...identity, label })}
          />
        );
      }}
      tableActions={
        providers.length > 0 && (
          <>
            <span className="hint">Link another account</span>
            {providers.map((provider) => (
              <a
                key={provider.id}
                className="btn"
                href={`/auth/signin/${encodeURIComponent(provider.id)}?link=1`}
                onClick={(event) => {
                  event.preventDefault();
                  const href = event.currentTarget.href;
                  void linkWhenFresh().then((go) => go && window.location.assign(href));
                }}
              >
                <ProviderMark brand={provider.brand} size={14} />
                {provider.label}
              </a>
            ))}
          </>
        )
      }
    />
  );
}

function Sessions({ sessions, providers, passkeys }: {
  sessions: SessionRow[];
  providers: Provider[];
  passkeys: boolean;
}) {
  const change = endSession(useCoffre());
  const end = useChange(change);

  const columns: ResourceColumn<SessionRow>[] = [
    col('Where', (session) => (
      <AccountCell
        icon={session.kind === 'cli' ? <Terminal size={15} /> : <Monitor size={15} />}
        title={
          <>
            {session.label ?? (session.kind === 'cli' ? 'Command line' : 'Browser')}{' '}
            {session.current && <span className="tag tag-blue">This browser</span>}
          </>
        }
        detail={
          <>
            {session.kind === 'cli' ? 'coffre login' : `via ${providerLabel(providers, session.provider)}`}
            {passkeys && session.kind === 'browser' && <PasskeyConfirmation confirmedAt={session.confirmedAt} />}
            {session.lastUsedIp !== null && <>{' · '}<span className="mono">{session.lastUsedIp}</span></>}
          </>
        }
      />
    )),
    timeCol('Last active', (s) => s.lastUsedAt ?? s.createdAt, { label: true }),
    timeCol('Expires', (s) => s.expiresAt, { label: true }),
  ];

  return (
    <ResourceSection
      id="sessions"
      title="Sessions"
      description="Browsers and command lines signed in as you."
      items={sessions}
      idOf={(session) => session.id}
      queryKey={change.list.queryKey}
      tableClassName="dt stacks stacks-inline"
      columns={columns}
      empty={{ title: 'No sessions', body: 'Nothing is signed in as you right now.' }}
      actions={(session) =>
        session.current ? (
          <form method="post" action="/auth/signout">
            <button className="act" type="submit"><SignOut size={13} />Sign out</button>
          </form>
        ) : (
          <ConfirmButton
            trigger="End"
            title={`End this ${session.kind === 'cli' ? 'command line' : 'browser'} session?`}
            body={
              <>
                {session.label ?? (session.kind === 'cli' ? 'The command line' : 'The browser')}
                {session.lastUsedIp !== null && <> at <span className="mono">{session.lastUsedIp}</span></>}
                , last active <Timestamp iso={session.lastUsedAt ?? session.createdAt} display="relative" />, will be signed out.
              </>
            }
            confirmLabel="End session"
            onConfirm={() => end(session)}
          />
        )
      }
    />
  );
}

function PasskeyConfirmation({ confirmedAt }: { confirmedAt: string | null }) {
  const [now, setNow] = useState<number | null>(null);
  useEffect(() => setNow(Date.now()), [confirmedAt]);
  if (confirmedAt === null) return <>{' · no passkey yet'}</>;
  return (
    <>
      {' · '}
      <span suppressHydrationWarning>{isFresh(Date.parse(confirmedAt), now ?? Date.now()) ? 'passkey confirmed ' : 'passkey last confirmed '}</span>
      <Timestamp iso={confirmedAt} display="relative" />
    </>
  );
}

function ConnectAnApp({ url }: { url: string }) {
  return (
    <Card labelledBy="connect" title="Connect an app" description="Claude, or any other MCP client, connects at this address once you approve it.">
      <dl className="facts">
        <Fact label="MCP URL"><CopyLine value={url} label="Copy the URL" /></Fact>
        <Fact label="Claude Code">
          <CopyLine value={`claude mcp add --transport http coffre ${url}`} label="Copy the command" />
          <span className="hint">Then run <span className="mono">/mcp</span> in Claude Code to sign in.</span>
        </Fact>
        <Fact label="claude.ai"><span>In Customize › Connectors, choose Add custom connector, then paste the URL.</span></Fact>
      </dl>
    </Card>
  );
}

function CopyLine({ value, label }: { value: string; label: string }) {
  return (
    <div className="copy-line">
      <code className="mono">{value}</code>
      <CopyButton value={value} label={label} />
    </div>
  );
}

function ConnectedApps() {
  const client = useCoffre();
  const { data: apps } = useSuspenseQuery(queries.apps(client));
  return (
    <ConnectedAppsCard
      apps={apps.ok ? apps.apps : { error: apps.error }}
      change={disconnectApp(client)}
      description="Every call an app makes is in the audit log."
      empty="Apps you connect show here."
    />
  );
}
