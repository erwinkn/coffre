import type { TokenRow } from '@coffre/client';
import { TokenTable } from './personal-tokens';
import { useForm } from '../lib/form';
import { useQuery } from '@tanstack/react-query';
import { useState } from 'react';
import { revokeCredential } from '../lib/changes';
import { memberRef, useCoffre } from '../lib/coffre';
import { affects, queries } from '../lib/queries';
import { withheldInWords } from '../lib/service-setup';
import { useAction } from '../lib/use-action';
import { Card } from './page';
import { ScopePicker, wholeScope, type HeldGrant } from './scope-picker';
import { Choice, CopyButton, EmptyState, ErrorLine, Form, FormActions, Modal, Notice, TextField, Timestamp } from './ui';
import { Plus } from './icons';

const LIFETIMES = [30, 90, 180, 365] as const;

export function ServiceTokens({ serviceId, tokens, grants }: { serviceId: string; tokens: TokenRow[]; grants: HeldGrant[] }) {
  const change = revokeCredential(useCoffre(), memberRef('service', serviceId));
  return (
    <>
      <Card labelledBy="service-tokens" title="Bearer tokens">
        {tokens.length === 0 ? (
          <EmptyState title="No bearer tokens" />
        ) : (
          <TokenTable tokens={tokens} change={change} service />
        )}
      </Card>
      <div className="table-actions">
        <IssueToken serviceId={serviceId} grants={grants} />
      </div>
    </>
  );
}

function IssueToken({ serviceId, grants }: { serviceId: string; grants: HeldGrant[] }) {
  type Stage = { kind: 'closed' | 'editing' } | { kind: 'issued'; token: string; expiresAt: string };
  const [stage, show] = useState<Stage>({ kind: 'closed' });
  const issued = stage.kind === 'issued' ? stage : null;
  const open = stage.kind !== 'closed';
  const [{ label, days, scope }, edit] = useForm({ label: '', days: 90, scope: wholeScope(grants) });
  const coffre = useCoffre();
  const { pending, error, setError, run } = useAction();
  const member = memberRef('service', serviceId);
  const plan = useQuery({ ...queries.tokenPlan(coffre, member, scope), enabled: open && issued === null && Object.keys(scope).length > 0 });
  const unread = withheldInWords(plan.data?.withheld, 'token');

  function close() {
    show({ kind: 'closed' });
    edit({ label: '', scope: wholeScope(grants) });
    setError(null);
  }

  return (
    <>
      <button className="btn" onClick={() => show({ kind: 'editing' })}>
        <Plus size={14} />
        Issue token
      </button>
      <Modal
        open={open}
        onOpenChange={(next) => (next ? show({ kind: 'editing' }) : close())}
        title={issued === null ? 'Issue a token' : 'Copy the token now'}
      >
        {issued === null ? (
          <Form onSubmit={() => {
            run(
              () =>
                coffre.tokens.issue(member, {
                  label: label.trim() === '' ? null : label.trim(),
                  expiresInDays: days,
                  scope,
                }),
              {
                affects: affects.credentials(member),
                onSuccess: (credential) => show({ kind: 'issued', token: credential.token, expiresAt: credential.expiresAt }),
              },
            );
          }}>
            <div className="form-row">
              <TextField label="Label" value={label} maxLength={120} placeholder="GitHub Actions deploy" onChange={(label) => edit({ label })} />
              <Choice label="Expires after" style={{ flex: '0 0 9rem' }} value={days} onChange={(days) => edit({ days })}
                options={LIFETIMES.map((id) => ({ id, name: `${id} days` }))} />
            </div>
            <ScopePicker grants={grants} value={scope} onChange={(scope) => edit({ scope })} />
            {unread !== null && <Notice tone="warn">{unread}</Notice>}
            {plan.isError && <Notice tone="warn">Coffre could not check which sensitive values this token would read.</Notice>}
            <ErrorLine error={error} />
            <FormActions cancel={close} pending={pending} disabled={Object.keys(scope).length === 0}>Issue token</FormActions>
          </Form>
        ) : (
          <div className="form">
            <Notice tone="info">
              This is the only time the value is shown. Store it where the service keeps its
              secrets; a CI run signs the CLI in with it, piped to{' '}
              <span className="mono">coffre login &lt;url&gt; --token</span>.
            </Notice>
            <div className="copy-line">
              <code className="mono">{issued.token}</code>
              <CopyButton value={issued.token} label="Copy token" />
            </div>
            <p className="hint">
              Expires <Timestamp iso={issued.expiresAt} />. Send it as{' '}
              <span className="mono">Authorization: Bearer …</span>
            </p>
            <div className="dialog-actions">
              <button className="btn btn-primary" type="button" onClick={close}>
                Done
              </button>
            </div>
          </div>
        )}
      </Modal>
    </>
  );
}
