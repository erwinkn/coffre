import { ConsentClient, DecisionActions, useDecision } from '../components/consent';
import { SoloCard } from '../components/solo-card';
import { useState } from 'react';
import type { AuthorizationView, RouteInput } from '@coffre/client';
import { MCP_SCOPE_INFO, MCP_SCOPES, supersedes, type McpScope } from '@coffre/core/mcp';

import { useCoffre } from '../lib/coffre';
import { ClosedDoor, Fact } from '../components/page';
import { ErrorLine, Notice } from '../components/ui';
import { ArrowRight, SlashCircle } from '../components/icons';
import { pageRoute } from '../lib/page-route';
import type { oauthAuthorize } from '../options';

const Route = pageRoute<typeof oauthAuthorize>();

type Ready = Extract<AuthorizationView, { status: 'ready' }>;

export function OauthAuthorizePage() {
  const loaded = Route.useLoaderData();
  const [leaving, setLeaving] = useState(false);

  function leave(redirect: string) {
    setLeaving(true);
    location.assign(redirect);
  }

  if (leaving) {
    return (
      <ClosedDoor icon={<ArrowRight size={18} />} label="Connect an app" title="Sending you back to the app">
        <p>You can close this tab if the app has already opened.</p>
      </ClosedDoor>
    );
  }
  if (!loaded.result.ok) return <CannotConnect message={loaded.result.error} />;
  const view = loaded.result;
  if (view.status === 'invalid') return <CannotConnect message={view.message} />;
  if (view.status === 'refused') {
    return (
      <ClosedDoor
        icon={<SlashCircle size={18} />}
        label="Connect an app"
        title="This request can't be approved"
        actions={
          <button type="button" className="btn" onClick={() => leave(view.redirect)}>
            Back to the app
          </button>
        }
      >
        <p>{view.message}. Nothing was granted.</p>
      </ClosedDoor>
    );
  }
  return <Approve view={view} email={loaded.email} request={loaded.request} onLeave={leave} />;
}

function CannotConnect({ message }: { message: string }) {
  return (
    <ClosedDoor icon={<SlashCircle size={18} />} label="Connect an app" title="This app can't connect">
      <p>{message}</p>
      <p>Nothing was sent to it. If you were trying to connect it, tell whoever makes it.</p>
    </ClosedDoor>
  );
}

function Approve({
  view,
  email,
  request,
  onLeave,
}: {
  view: Ready;
  email: string;
  request: RouteInput<'GET /oauth/authorizations'>;
  onLeave: (redirect: string) => void;
}) {
  const coffre = useCoffre();
  const [chosen, setChosen] = useState<ReadonlySet<McpScope>>(() => new Set(view.scopes));
  const { client } = view;
  const granted = MCP_SCOPES.filter((scope) => chosen.has(scope));
  const replaced = view.connections.filter((held) => supersedes(granted, held)).length;
  const kept = view.connections.length - replaced;

  const answer = useDecision(async (approve) => {
    const { redirect } = await coffre.oauth.decide({ request, approve, scopes: [...chosen] });
    onLeave(redirect);
  }, 'The answer could not be sent. Nothing was approved.');

  function toggle(scope: McpScope, on: boolean) {
    const next = new Set(chosen);
    if (on) next.add(scope);
    else next.delete(scope);
    setChosen(next);
  }

  return (
    <SoloCard id="consent-title" title={<>Connect {client.name} to coffre?</>}>

      <ConsentClient client={client} explain />

      <dl className="facts device-facts">
        <Fact label="As" className="mono">{email}</Fact>
        <Fact label="Answer goes to" className="mono">{view.redirectHost}</Fact>
        <Fact label="For">{view.days} days</Fact>
      </dl>

      <fieldset className="consent-scopes">
        <legend className="label">
          It may <span className="hint">· to add a scope later, you connect it again</span>
        </legend>
        {MCP_SCOPES.map((scope) => {
          const { label, description } = MCP_SCOPE_INFO[scope];
          const locked = scope === 'read';
          return (
            <label key={scope} className="consent-scope">
              <input
                type="checkbox"
                checked={chosen.has(scope)}
                disabled={locked || answer.pending !== null}
                onChange={(event) => toggle(scope, event.target.checked)}
              />
              <span className="cell-stack">
                <span>
                  {label}
                  {locked && <span className="hint"> · always</span>}
                </span>
                <small>{description}</small>
              </span>
            </label>
          );
        })}
      </fieldset>

      <div className="consent-notices">
        {chosen.has('reveal') && (
          <Notice tone="bad">
            Values will be sent to {client.name}, into the conversation. Anyone who can read that
            conversation, wherever {client.name} stores it, has them.
          </Notice>
        )}
        {view.loopbackOnly && (
          <Notice tone="warn">
            The answer goes to a program on this computer, <span className="mono">{view.redirectHost}</span>.
            Any program running here could be it. Approve only if you just started {client.name} yourself.
          </Notice>
        )}
        {replaced > 0 && (
          <Notice tone="info">
            This replaces your earlier connection{replaced === 1 ? '' : 's'} of {client.name}.
          </Notice>
        )}
        {kept > 0 && (
          <Notice tone="info">
            You have connected {client.name} {kept === 1 ? 'once' : `${kept} times`} already.
            This adds another connection.
          </Notice>
        )}
        <ErrorLine error={answer.error} />
      </div>

      <DecisionActions answer={answer} />
    </SoloCard>
  );
}
