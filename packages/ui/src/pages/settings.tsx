import type { RouteOutput } from '@coffre/client';
import { scopeInWords, unscoped, type Scope } from '@coffre/core/access';
import { useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { toast } from 'sonner';
import { useCoffre } from '../lib/coffre';
import { affects, queries } from '../lib/queries';
import { useShell } from '../lib/use-shell';
import { Info, Pencil } from '../components/icons';
import { Card, Fact, PageHeader } from '../components/page';
import { ActionModal } from '../components/reviewed-modal';
import { RolesSettings } from '../components/role-editor';
import { ScopeField } from '../components/role-field';
import { Toggletip } from '../components/ui';
import { KeyVerifier } from '../components/verify-key';

export function SettingsPage() {
  const { auth, capabilities } = useShell();
  const client = useCoffre();
  const { data: directory } = useSuspenseQuery(queries.directory(client, capabilities.canManageGrants));
  const { data: keys } = useSuspenseQuery(queries.auditKeys(client, capabilities.runsInstance));
  const { data: settings } = useSuspenseQuery(queries.settings(client, capabilities.runsInstance));
  const providers = auth?.signin?.providers.map((provider) => provider.label) ?? [];

  const principals = directory?.ok === true ? directory.principals : null;
  const users = principals?.filter((entry) => entry.principalType === 'user').length ?? 0;
  const tokens = principals?.filter((entry) => entry.principalType === 'service').length ?? 0;

  return (
    <>
      <PageHeader title="Settings" />

      <Card labelledBy="instance" title="Instance" description="Set in the deployment's configuration, not here.">
        <dl className="facts">
          <Fact label="Sign-in">
            <span>
              {auth?.signin ? providers.join(', ') : 'Cloudflare Access'}
              <Toggletip
                label={
                  auth?.signin
                    ? 'coffre’s own sign-in. Only invited members get in.'
                    : 'Cloudflare Access signs people in, and coffre verifies each request.'
                }
              >
                <button type="button" className="fact-tip" aria-label="About sign-in">
                  <Info size={14} />
                </button>
              </Toggletip>
            </span>
          </Fact>
          {principals !== null && (
            <Fact label="Directory">
              <span>
                <Link to="/users">{users} user{users === 1 ? '' : 's'}</Link>
                {' · '}
                <Link to="/service-accounts">{tokens} service account{tokens === 1 ? '' : 's'}</Link>
              </span>
            </Fact>
          )}
        </dl>
      </Card>

      <RolesSettings />
      {settings?.ok === true && <ServiceSetup scope={settings.serviceAccounts} />}
      {keys?.ok === true && <Keys keys={keys} />}
    </>
  );
}

function ServiceSetup({ scope }: { scope: Scope }) {
  const client = useCoffre();
  return (
    <Card
      labelledBy="service-setup"
      title="Service accounts"
      description="Anyone who holds access sets up service accounts for CI where this lets them: the account, its tokens and its OIDC trust, giving it at most what they hold. Elsewhere, an Admin whose scope reaches it does."
      actions={
        <ActionModal
          initial={scope}
          trigger={(open) => (
            <button className="btn" type="button" onClick={open}>
              <Pencil size={14} />
              Edit
            </button>
          )}
          title="Who sets up service accounts"
          description="People set up service accounts, and give them what they hold, in these projects and environments. All except prod keeps prod's to Admins."
          submitLabel="Save"
          affects={affects.settings()}
          run={(draft) => client.settings.set({ serviceAccounts: draft })}
          onSuccess={() => { toast.success('Saved where people set up service accounts'); }}
        >
          {(draft, setDraft) => <ScopeField legend="Where" scope={draft} onChange={setDraft} />}
        </ActionModal>
      }
    >
      <dl className="facts">
        <Fact label="Set up by people in">
          <span>{unscoped(scope) ? 'Every project and environment' : scopeInWords(scope)}</span>
        </Fact>
      </dl>
    </Card>
  );
}

function Keys({ keys }: { keys: RouteOutput<'GET /audit/keys'> }) {
  const { kek, previous } = keys;
  return (
    <Card
      labelledBy="keys"
      title="Keys"
      description={
        <>
          To check the vault key you keep, or the signing key you gave the vault, run <code>coffre verify keys</code>.
          It reads the key on your machine and sends it nowhere.
        </>
      }
    >
      <dl className="facts">
        <Fact label="Vault ID"><span className="mono">{kek.id}</span></Fact>
        <Fact label="Vault key">
          <span>
            Held by <span className="mono">{kek.provider}</span>
            {previous.length > 0 && `; ${previous.length} earlier vault key${previous.length === 1 ? '' : 's'} still unwrapping what ${previous.length === 1 ? 'it' : 'they'} wrapped`}
          </span>
        </Fact>
      </dl>
      <KeyVerifier keys={keys} />
    </Card>
  );
}
