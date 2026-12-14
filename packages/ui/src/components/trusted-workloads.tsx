import type { BindingPlan, BindingView, CoffreClient, KeysPlan } from '@coffre/client';
import { credentialScopeInWords } from '@coffre/core/access';
import { claimValues, EVENT_EXPOSURE, githubEventsAt, GITLAB_PIPELINE_SOURCES } from '@coffre/core/workloads';
import { useQuery } from '@tanstack/react-query';
import { useEffect, useId, useRef } from 'react';
import {
  askedScope, bindingOf, claimRows, EMPTY_FORM, githubTarget, keySetOf, listedIds, listingGap,
  notAscii, planned, reached, summary,
  type ClaimField, type ClaimMatch, type Form as BindingForm, type GitHubIds, type GitHubLookup,
  type KeySet, type RefKind, type ScopeChoice,
} from '../lib/bindings';
import { removeBinding } from '../lib/changes';
import { memberRef, statusOf, useCoffre } from '../lib/coffre';
import { affects, queries } from '../lib/queries';
import { withheldInWords } from '../lib/service-setup';
import { useAction } from '../lib/use-action';
import { useChange } from '../lib/use-change';
import { useGitHubLookup } from '../lib/use-github-lookup';
import { GitHubPicker, type Listed } from './github-picker';
import { CheckCircle, GitHub, Key, Link, Plus, X } from './icons';
import { MultiCombobox } from './multi-combobox';
import { AccountCell, col, ResourceSection, timeCol, type ResourceColumn } from './resource-section';
import { ReviewedModal } from './reviewed-modal';
import { ScopePicker, wholeScope, type HeldGrant } from './scope-picker';
import { Choice, ConfirmButton, ErrorLine, Notice, Spinner, TextField, Timestamp } from './ui';

export function TrustedWorkloads({ serviceId, bindings, grants }: { serviceId: string; bindings: BindingView[]; grants: HeldGrant[] }) {
  const change = removeBinding(useCoffre(), serviceId);
  const remove = useChange(change);

  const columns: ResourceColumn<BindingView>[] = [
    col('Workload', (binding) => {
      const { title, detail } = summary(binding);
      return (
        <AccountCell
          icon={binding.profile.startsWith('github') ? <GitHub size={15} /> : <Link size={15} />}
          title={
            <>
              {binding.label ?? title}
              {binding.policy?.repeats === true && (
                <span className="tag tag-amber" style={{ marginInlineStart: '0.5rem' }}>repeating tokens</span>
              )}
            </>
          }
          detailClassName="verbatim"
          detail={binding.label === null ? detail : `${title} · ${detail}`}
          extra={
            <details className="claims">
              <summary>Claims</summary>
              <Claims binding={binding} />
              {binding.keys !== null && <ReplaceKeys serviceId={serviceId} issuer={binding.issuer} bindings={bindings} />}
            </details>
          }
        />
      );
    }),
    col('Reaches', (binding) => reached(binding.scope)),
    timeCol('Added (UTC)', (b) => b.createdAt, { display: 'absolute', below: (b) => <small>by {b.createdBy}</small> }),
    timeCol('Last used', (b) => b.lastUsedAt),
  ];

  return (
    <ResourceSection
      id="trusted-workloads"
      title="Sign in with OIDC"
      items={bindings}
      idOf={(binding) => binding.id}
      queryKey={change.list.queryKey}
      columns={columns}
      empty={{ title: 'No trust bindings' }}
      tableActions={<TrustWorkload serviceId={serviceId} grants={grants} bindings={bindings} />}
      actions={(binding) => {
        const { title, detail } = summary(binding);
        return (
          <ConfirmButton
            trigger="Remove"
            title={<>Stop trusting {binding.label ?? title}?</>}
            body={
              <>
                Runs of <strong>{title}</strong> ({detail}) can no longer sign in as{' '}
                <span className="mono">service:{serviceId}</span>, and credentials they hold stop working at once.{' '}
                {binding.lastUsedAt === null ? 'It was never used.' : <>It was last used <Timestamp iso={binding.lastUsedAt} display="relative" />.</>}{' '}
                To trust these runs again, add a new binding.
              </>
            }
            confirmLabel="Remove binding"
            onConfirm={() => remove(binding)}
          />
        );
      }}
    />
  );
}

function claimLabel(claim: ClaimField, index: number): string {
  return index === 0 ? 'sub' : claim.name.trim() === '' ? `claim ${index + 1}` : claim.name.trim();
}

function Claims({ binding }: { binding: Pick<BindingPlan, 'issuer' | 'jwksUri' | 'keys' | 'claims' | 'policy'> }) {
  return (
    <table className="claims-table">
      <tbody>
        {claimRows(binding).map((row) => (
          <tr key={row.key}>
            <th className={row.match === undefined ? undefined : 'mono'}>{row.name}</th>
            <td className={row.words ? undefined : 'mono'}>
              {row.match !== undefined && <span className="claim-match">{row.match} </span>}
              {row.value}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function ReplaceKeys({ serviceId, issuer, bindings }: { serviceId: string; issuer: string; bindings: BindingView[] }) {
  const coffre = useCoffre();
  const member = memberRef('service', serviceId);
  const on = bindings.filter((binding) => binding.issuer === issuer).length;

  return (
    <ReviewedModal<{ text: string }, { plan: KeysPlan; jwks: KeySet }>
      initial={{ text: '' }}
      trigger={(open) => (
        <button className="act" type="button" onClick={open}>
          <Key size={13} />
          Replace keys
        </button>
      )}
      title={(preview) => (preview === null ? 'Replace keys' : 'Review the keys')}
      applyLabel="Save keys"
      affects={affects.bindings(member)}
      weigh={async ({ text }) => {
        const jwks = keySetOf(text);
        if (jwks === undefined) throw new Error("Paste the issuer's key set");
        return { plan: await coffre.bindings.previewKeys(member, { issuer, jwks }), jwks };
      }}
      apply={({ jwks }) => coffre.bindings.replaceKeys(member, { issuer, jwks })}
      renderForm={({ draft, edit }) => (
        <>
          <p>
            The {on === 1 ? 'binding' : `${on} bindings`} of <span className="mono">service:{serviceId}</span> on{' '}
            <span className="mono">{issuer}</span> will verify tokens with these keys alone. While the issuer rotates, paste a set that
            holds the old key and the new, and tokens signed with either sign in.
          </p>
          <label className="field">
            <span className="label">Keys</span>
            <textarea
              className="input mono"
              rows={6}
              value={draft.text}
              spellCheck={false}
              placeholder='{ "keys": [ … ] }'
              onChange={(event) => edit({ text: event.target.value })}
            />
            <span className="hint">
              From a Kubernetes cluster: <span className="mono">kubectl get --raw /openid/v1/jwks</span>
            </span>
          </label>
        </>
      )}
      renderPreview={({ plan }) => {
        const unread = withheldInWords(plan.withheld, 'binding');
        return (
          <>
            <p>
              {plan.replaces.length === 1 ? 'Its binding' : `Its ${plan.replaces.length} bindings`} on <span className="mono">{issuer}</span>{' '}
              {plan.replaces.length === 1 ? 'is' : 'are'} replaced by {plan.replaces.length === 1 ? 'one' : 'ones'} the same but for these keys.
              Credentials {plan.replaces.length === 1 ? 'it' : 'they'} issued, five minutes each at most, end at once.
            </p>
            <table className="claims-table">
              <tbody>
                {plan.keys.map((key) => (
                  <tr key={key.thumbprint}>
                    <th className="mono">{key.alg}</th>
                    <td className="mono">{key.kid ?? key.thumbprint}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {unread !== null && <Notice tone="warn">{unread}</Notice>}
          </>
        );
      }}
    />
  );
}

function exposureNote(event: string) {
  return EVENT_EXPOSURE[event] === undefined ? null : <span className="tag tag-amber">unreviewed code</span>;
}

function GitHubFound({ lookup, kind }: { lookup: GitHubLookup | null; kind: 'repository' | 'owner' }) {
  if (lookup === null) return null;
  if (lookup.state === 'looking') {
    return <p className="lookup" role="status"><Spinner size={13} />Looking it up on GitHub…</p>;
  }
  if (lookup.state === 'found') {
    const { github, repositoryId, ownerId } = lookup.ids;
    return (
      <p className="lookup lookup-found" role="status">
        <CheckCircle size={14} />
        <span>
          <span className="mono lookup-name">{github}</span>
          {kind === 'repository' ? ` · ID ${repositoryId}, owned by ${github.split('/')[0]} (ID ${ownerId})` : ` · ID ${ownerId}`}
        </span>
      </p>
    );
  }
  return <p className="lookup lookup-failed" role="status">{lookup.message}</p>;
}

function Listing({ listing, owner }: { listing: { data?: Awaited<ReturnType<CoffreClient['bindings']['repositories']>> | undefined; error: unknown }; owner: boolean }) {
  if (listing.error !== null && listing.error !== undefined) {
    const why = statusOf(listing.error) === 503 ? `: ${(listing.error as Error).message}` : '. Type the name: it is still looked up.';
    return <p className="hint">The GitHub App's repositories could not be listed{why}</p>;
  }
  const listed = listing.data;
  if (listed === undefined || !('repositories' in listed)) return null;
  const install = (words: string) => <a href={listed.app.installUrl} target="_blank" rel="noreferrer">{words}</a>;
  switch (listingGap(listed, owner)) {
    case 'partial':
      return <p className="hint">Only some of {listed.app.name}'s repositories are listed: type any other by name.</p>;
    case 'not_installed':
      return <p className="hint">{listed.app.name} is installed on no account yet: {install('install it')} on yours to pick its repositories here.</p>;
    case 'no_repositories':
      return <p className="hint">{listed.app.name} reaches no repository yet: {install('choose some')} to pick them here.</p>;
    case null:
      return null;
  }
}

function Exposure({ events }: { events: string[] }) {
  const exposed = events.filter((event) => EVENT_EXPOSURE[event] !== undefined);
  if (exposed.length === 0) return null;
  return (
    <Notice tone="warn">
      {exposed.map((event) => (
        <p key={event}><span className="mono">{event}</span>: {EVENT_EXPOSURE[event]}</p>
      ))}
      <p>Give this service account only the secrets CI needs.</p>
    </Notice>
  );
}

function Reached({ plan, bindings }: { plan: BindingPlan; bindings: BindingView[] }) {
  const before = [...new Set(plan.replaces.flatMap((replaced) => {
    const scope = bindings.find((binding) => binding.id === replaced.id)?.scope;
    return scope === undefined ? [] : [reached(scope)];
  }))];
  if (before.every((words) => words === credentialScopeInWords(plan.scope))) {
    return <> This one reaches what {plan.replaces.length === 1 ? 'it' : 'they'} did.</>;
  }
  return <> {plan.replaces.length === 1 ? 'It' : 'They'} reached {before.join('; ')}: this one reaches what it says above.</>;
}

type TrustDraft = BindingForm & { choice: ScopeChoice };
type BindingRequest = Parameters<CoffreClient['bindings']['preview']>[1];

function TrustWorkload({ serviceId, grants, bindings }: { serviceId: string; grants: HeldGrant[]; bindings: BindingView[] }) {
  const coffre = useCoffre();
  const member = memberRef('service', serviceId);
  const foundRef = useRef<GitHubIds | null>(null);

  return (
    <ReviewedModal<TrustDraft, { plan: BindingPlan; request: BindingRequest }>
      initial={{ ...EMPTY_FORM, choice: { scope: wholeScope(grants), chosen: false } }}
      trigger={(open) => (
        <button type="button" className="btn" onClick={open}>
          <Plus size={14} />
          Trust a workload
        </button>
      )}
      title={(preview) => (preview === null ? 'Trust a workload' : 'Review the binding')}
      applyLabel="Save binding"
      reviewDisabled={(draft) => Object.keys(draft.choice.scope).length === 0}
      onBack={(draft, { plan }) => ({ choice: planned(draft.choice, plan) })}
      onReset={() => { foundRef.current = null; }}
      affects={affects.bindings(member)}
      weigh={async (form) => {
        const request: BindingRequest = {
          ...bindingOf(form, foundRef.current),
          ...askedScope(form.choice),
          label: form.label.trim() === '' ? null : form.label.trim(),
          replaces: [],
        };
        return { plan: await coffre.bindings.preview(member, request), request };
      }}
      apply={({ plan, request }) => coffre.bindings.create(member, { ...request, scope: plan.scope })}
      renderForm={({ draft, edit, found, setError }) => (
        <TrustWorkloadForm form={draft} set={edit} applyIds={found} setError={setError} grants={grants} foundRef={foundRef} />
      )}
      renderPreview={({ plan }) => {
        const unread = withheldInWords(plan.withheld, 'binding');
        return (
          <>
            <p>
              {plan.policy === null ? 'Runs' : 'Workloads'} whose ID token matches these claims sign in as <span className="mono">service:{serviceId}</span>
              {plan.policy === null ? '' : ', for key-bound sessions,'} and reach {credentialScopeInWords(plan.scope)}, as long as the account holds it.
            </p>
            <Claims binding={plan} />
            <Exposure events={claimValues(plan.claims.event_name)} />
            {unread !== null && <Notice tone="warn">{unread}</Notice>}
            {plan.replaces.length > 0 && (
              <Notice tone="info">
                This replaces {plan.replaces.length === 1 ? 'a binding' : `${plan.replaces.length} bindings`}
                {plan.replaces.some((replaced) => replaced.why === 'keys_moved') ? ', since the issuer moved its keys' : ''}.
                <Reached plan={plan} bindings={bindings} />
              </Notice>
            )}
          </>
        );
      }}
    />
  );
}

function TrustWorkloadForm({ form, set, applyIds, setError, grants, foundRef }: {
  form: TrustDraft;
  set: (patch: Partial<TrustDraft>) => void;
  applyIds: (patch: Partial<TrustDraft>) => void;
  setError: (error: string | null) => void;
  grants: HeldGrant[];
  foundRef: { current: GitHubIds | null };
}) {
  const coffre = useCoffre();
  const lookup = useAction();
  const target = githubTarget(form);
  const github = useGitHubLookup(form.typedIds ? { ...target, name: '' } : target);
  const foundIds = github.lookup?.state === 'found' ? github.lookup.ids : null;
  useEffect(() => {
    foundRef.current = foundIds;
  }, [foundRef, foundIds]);
  const listing = useQuery({ ...queries.githubRepositories(coffre), enabled: form.platform === 'github' });
  const listed = listing.data !== undefined && 'repositories' in listing.data ? listing.data : null;
  const { remember } = github;
  useEffect(() => {
    if (listed !== null) remember(...listedIds(listed.repositories));
  }, [listed, remember]);

  const claimsHint = useId();
  const prefixHint = useId();
  const repeatsHint = useId();
  const setClaim = (index: number, changes: Partial<ClaimField>) =>
    set({ claims: form.claims.map((claim, at) => (at === index ? { ...claim, ...changes } : claim)) });
  const asciiOnly = (event: { preventDefault: () => void }, text: string) => {
    const refused = notAscii(text);
    if (refused === null) return;
    event.preventDefault();
    setError(`Not pasted: ${refused}.`);
  };

  type TextKey = { [K in keyof BindingForm]: BindingForm[K] extends string ? K : never }[keyof BindingForm];
  const field = (label: string, key: TextKey, { mono, ...props }: { placeholder?: string; mono?: boolean; hint?: string; onBlur?: () => void } = {}) => (
    <TextField label={label} value={form[key]} {...props} className={mono ? 'input mono' : 'input'}
      spellCheck={mono ? false : undefined} onChange={(value) => set({ [key]: value })} />
  );

  const owner = target.kind === 'owner';
  const lookedUp = github.lookup;
  const named = owner
    ? { label: 'Organization', key: 'owner' as const, placeholder: 'acme' }
    : { label: 'Repository', key: 'repository' as const, placeholder: 'acme/api' };

  const githubIds = (
    <div className="lookup-group">
      <GitHubPicker
        label={named.label}
        value={form[named.key]}
        onChange={(name) => set({ [named.key]: name })}
        onPick={(name) => set({ [named.key]: name, typedIds: false, repositoryId: '', ownerId: '' })}
        onBlur={github.settle}
        options={
          listed === null ? null
            : owner ? listed.installations.map((name): Listed => ({ name }))
              : listed.repositories.map((each): Listed => ({ name: each.github, private: each.private }))
        }
        placeholder={named.placeholder}
        empty={listed === null ? '' : `None of ${listed.app.name}'s ${owner ? 'accounts' : 'repositories'} match: type the whole name.`}
      />
      <Listing listing={listing} owner={owner} />
      {!form.typedIds && <GitHubFound lookup={lookedUp} kind={target.kind} />}
      {(form.typedIds || lookedUp?.state === 'missing' || lookedUp?.state === 'failed') && (
        <details className="disclosure" open={form.typedIds} onToggle={(event) => set({ typedIds: event.currentTarget.open })}>
          <summary>{owner ? 'Enter its ID' : 'Private repository? Enter IDs'}</summary>
          <div className="disclosure-body">
            <div className="form-row">
              {!owner && field('Repository ID', 'repositoryId', { mono: true })}
              {field('Owner ID', 'ownerId', { mono: true })}
            </div>
            <p className="hint">
              Bindings use IDs, since a name can pass to someone else. Get them with{' '}
              <span className="mono">
                {owner ? `gh api users/${target.name || 'acme'} --jq .id` : `gh api repos/${target.name || 'acme/api'} --jq '.id, .owner.id'`}
              </span>
            </p>
          </div>
        </details>
      )}
    </div>
  );

  const ref = (
    <div className="form-row">
      <Choice<RefKind> label="At" style={{ flex: '0 0 8rem' }} value={form.refKind}
        options={[{ id: 'branch', name: 'Branch' }, { id: 'tag', name: 'Tag' }]}
        onChange={(refKind) => set({ refKind, events: form.events.filter((each) => githubEventsAt(refKind).includes(each)) })} />
      {field(form.refKind === 'branch' ? 'Branch' : 'Tag', 'refName', { mono: true })}
    </div>
  );

  return (
    <>
      <nav className="segmented" aria-label="Platform">
        {(['github', 'gitlab', 'other'] as const).map((platform) => (
          <button key={platform} type="button" aria-pressed={form.platform === platform} onClick={() => set({ platform })}>
            {platform === 'github' ? 'GitHub Actions' : platform === 'gitlab' ? 'GitLab' : 'Other issuer'}
          </button>
        ))}
      </nav>

      {form.platform === 'github' && (
        <>
          <nav className="segmented" aria-label="Workflow">
            <button type="button" aria-pressed={!form.reusable} onClick={() => set({ reusable: false })}>A workflow of the repository</button>
            <button type="button" aria-pressed={form.reusable} onClick={() => set({ reusable: true })}>A reusable workflow</button>
          </nav>
          {form.reusable ? (
            <>
              {field('Called workflow', 'called', { placeholder: 'acme/deploy/.github/workflows/release.yml@refs/heads/main', mono: true })}
              {field("Its commit", 'sha', { placeholder: 'the full SHA it is trusted at', mono: true, hint: 'A new version of the workflow needs a new binding.' })}
              <label className="check">
                <input type="checkbox" checked={form.anyRepository} onChange={(event) => set({ anyRepository: event.target.checked })} />
                Called from any repository of the organization
              </label>
              {githubIds}
              {!form.anyRepository && field('Calling workflow (optional)', 'workflow', { placeholder: 'deploy.yml', mono: true, hint: 'Left out, every workflow of the repository at the ref below may call it.' })}
            </>
          ) : (
            <>
              {githubIds}
              {field('Workflow file', 'workflow', { placeholder: 'deploy.yml', mono: true })}
            </>
          )}
          {ref}
          <MultiCombobox
            label="Events"
            options={githubEventsAt(form.refKind)}
            value={form.events}
            onChange={(events) => set({ events })}
            placeholder="push, workflow_dispatch…"
            note={exposureNote}
            mono
            hint={form.events.includes('pull_request') ? `A pull request matches by the branch it merges into: ${form.refName.trim() || 'main'}.` : undefined}
          />
          {field('GitHub environment (optional)', 'environment', {
            placeholder: 'production',
            mono: true,
            hint: 'Only jobs that run in this environment sign in, once its protection rules, such as required reviewers, let them.',
          })}
          <Exposure events={form.events} />
        </>
      )}

      {form.platform === 'gitlab' && (
        <>
          {field('GitLab', 'gitlabUrl', { placeholder: 'https://gitlab.com', hint: 'Left empty, gitlab.com.' })}
          <div className="form-row">
            {field('Project', 'project', { placeholder: 'acme/api', mono: true })}
            <div className="field" style={{ flex: '0 0 auto', alignSelf: 'end' }}>
              <button
                className="btn"
                type="button"
                disabled={lookup.pending || form.project.trim() === ''}
                onClick={() =>
                  void lookup.run(
                    () => coffre.bindings.lookup({ gitlab: form.project.trim(), ...(form.gitlabUrl.trim() === '' ? {} : { gitlabUrl: form.gitlabUrl.trim() }) }),
                    { affects: [], onSuccess: (ids) => 'projectId' in ids && applyIds({ projectId: ids.projectId, namespaceId: ids.namespaceId }) },
                  )
                }
              >
                {lookup.pending && <Spinner />}
                Look up IDs
              </button>
            </div>
          </div>
          <div className="form-row">
            {field('Project ID', 'projectId', { mono: true })}
            {field('Namespace ID', 'namespaceId', { mono: true })}
          </div>
          <ErrorLine error={lookup.error} />
          {ref}
          <MultiCombobox
            label="Pipeline sources"
            options={GITLAB_PIPELINE_SOURCES}
            value={form.sources}
            onChange={(sources) => set({ sources })}
            placeholder="push, web, schedule"
            mono
            hint="Merge-request pipelines are never trusted: they name another project."
          />
        </>
      )}

      {form.platform === 'other' && (
        <>
          {field('Issuer', 'issuer', {
            placeholder: 'https://idp.example.com',
            ...(form.jwks.trim() === '' ? {} : { hint: 'Exactly as its tokens name it in iss: with its keys pasted below, coffre asks it nothing.' }),
          })}
          <fieldset className="field claim-fields">
            <legend className="label">Claims its tokens carry</legend>
            {form.claims.map((claim, index) => (
              <div className="claim-field" key={claim.id ?? (index === 0 ? 'sub' : claim.name)}>
                {index === 0 ? (
                  <span className="claim-field-name mono">sub</span>
                ) : (
                  <input
                    className="input mono claim-field-name"
                    aria-label={`Claim ${index + 1}'s name`}
                    value={claim.name}
                    placeholder="name"
                    spellCheck={false}
                    onChange={(event) => setClaim(index, { name: event.target.value })}
                    onPaste={(event) => asciiOnly(event, event.clipboardData.getData('text'))}
                    onDrop={(event) => asciiOnly(event, event.dataTransfer.getData('text'))}
                  />
                )}
                <select
                  className="select"
                  aria-label={`How ${claimLabel(claim, index)} matches`}
                  value={claim.match}
                  onChange={(event) => setClaim(index, { match: event.target.value as ClaimMatch })}
                >
                  <option value="exact">is exactly</option>
                  <option value="prefix">starts with</option>
                </select>
                <input
                  className="input mono claim-value"
                  aria-label={`${claim.match === 'prefix' ? 'Prefix' : 'Value'} of ${claimLabel(claim, index)}`}
                  aria-describedby={claim.match === 'prefix' ? prefixHint : claimsHint}
                  value={claim.value}
                  placeholder={claim.match === 'prefix' ? 'org/<org>/project/<project>/' : undefined}
                  spellCheck={false}
                  onChange={(event) => setClaim(index, { value: event.target.value })}
                  onPaste={(event) => asciiOnly(event, event.clipboardData.getData('text'))}
                  onDrop={(event) => asciiOnly(event, event.dataTransfer.getData('text'))}
                />
                {index > 0 && (
                  <button
                    className="btn btn-quiet btn-sm btn-icon"
                    type="button"
                    aria-label={`Remove ${claimLabel(claim, index)}`}
                    onClick={() => set({ claims: form.claims.filter((_, at) => at !== index) })}
                  >
                    <X size={14} />
                  </button>
                )}
              </div>
            ))}
            <div>
              <button className="btn btn-sm" type="button" onClick={() => set({ claims: [...form.claims, { id: crypto.randomUUID(), name: '', match: 'exact', value: '' }] })}>
                <Plus size={14} />
                Add a claim
              </button>
            </div>
            <span className="hint" id={claimsHint}>
              You vouch for what this issuer's subject means: an account's, a job's or a run's ID. Pin what else it must be with other
              claims; a nested one goes by its path, its names joined by dots. Names and values are printable ASCII.
            </span>
            {form.claims.some((claim) => claim.match === 'prefix') && (
              <span className="hint" id={prefixHint}>
                A prefix ends with <span className="mono">/</span>, <span className="mono">:</span>, <span className="mono">|</span> or <span className="mono">.</span> to mark the boundary of an ID:{' '}
                <span className="mono">org/&lt;org&gt;/project/&lt;project&gt;/</span> takes{' '}
                <span className="mono">org/&lt;org&gt;/project/&lt;project&gt;/run/&lt;run&gt;</span> and everything else under it, but not
                the prefix alone: a value must go on past it.
              </span>
            )}
          </fieldset>
          <label className="field">
            <span className="label">Keys (optional)</span>
            <textarea
              className="input mono"
              rows={3}
              value={form.jwks}
              spellCheck={false}
              placeholder='{ "keys": [ … ] }'
              onChange={(event) => set({ jwks: event.target.value })}
            />
            <span className="hint">
              Left empty, coffre fetches the issuer's keys. Paste them for one it cannot reach, such as a private Kubernetes cluster:{' '}
              <span className="mono">kubectl get --raw /openid/v1/jwks</span>
            </span>
          </label>
          <label className="check">
            <input type="checkbox" aria-describedby={repeatsHint} checked={form.repeats} onChange={(event) => set({ repeats: event.target.checked })} />
            The issuer hands out the same token again until it expires
          </label>
          <p className="hint" id={repeatsHint}>
            A copied token then signs in again, for any key, until it expires, an hour at most. Its sessions are key-bound, for{' '}
            <span className="mono">coffre run --proof oidc:&lt;file&gt;</span>, and each ends at the token's <span className="mono">exp</span>.
          </p>
        </>
      )}

      <ScopePicker grants={grants} value={form.choice.scope} onChange={(scope) => set({ choice: { scope, chosen: true } })} />
      {field('Label (optional)', 'label', { placeholder: 'Deploys to production' })}
    </>
  );
}
