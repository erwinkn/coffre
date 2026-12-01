import { useState, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { toast } from 'sonner';

import { Refusal, uiResult, useCoffre } from '../lib/coffre';
import {
  changeFailure,
  draftOf,
  EMPTY_DRAFT,
  ENCODINGS,
  factsOf,
  hasOptions,
  HTTP_METHODS,
  INJECT_LABEL,
  INJECTS,
  KIND_HINT,
  KIND_LABEL,
  KINDS,
  saveRoute,
  savedByInWords,
  summaryOf,
  type Draft,
  type Encoding,
  type InjectKind,
  type Kind,
  type ProxyListing,
  type ProxyRoute,
} from '../lib/proxy-routes';
import { affects, queries } from '../lib/queries';
import { useAction } from '../lib/use-action';
import { Eye, Lock, Pencil, Plus, Trash, X } from './icons';
import { MultiCombobox } from './multi-combobox';
import { Card } from './page';
import { EmptyState, ErrorLine, Modal, Notice, Spinner, Timestamp } from './ui';

// Settings › Proxy routes: what /use and /compute serve, those the
// deployment's code configures, read-only here, and those an Owner of the
// whole instance saved, which they edit and delete. Each change is made
// against the list as it was read (its digest): one made meanwhile by
// someone else refuses it, and the page offers to read the list again.

export type Open = { action: 'add' } | { action: 'edit' | 'view' | 'delete'; route: ProxyRoute };

/** The proxy's routes, for an Owner of the whole instance. */
export function ProxyRoutes({ listing }: { listing: ProxyListing }) {
  const [open, setOpen] = useState<Open | null>(null);
  const close = () => setOpen(null);
  return (
    <Card
      labelledBy="proxy-routes"
      title="Proxy routes"
      description={
        <>
          What <code>/use/&lt;name&gt;</code> and <code>/compute</code> serve: the routes the deployment’s code configures, which
          only a deploy changes, and those saved here, which take effect without one.
        </>
      }
      actions={
        <button className="btn" type="button" onClick={() => setOpen({ action: 'add' })}>
          <Plus size={14} />
          Add route
        </button>
      }
    >
      <RouteList routes={listing.routes} onOpen={setOpen} />
      {open?.action === 'add' && <RouteEditor initial={EMPTY_DRAFT} editing={false} digest={listing.digest} onClose={close} />}
      {open?.action === 'edit' && (
        <RouteEditor initial={draftOf(open.route.definition)} editing digest={listing.digest} onClose={close} />
      )}
      {open?.action === 'view' && <ViewRoute route={open.route} onClose={close} />}
      {open?.action === 'delete' && <DeleteRoute route={open.route} digest={listing.digest} onClose={close} />}
    </Card>
  );
}

/** The routes, by name: each its kind, what it does in a line, where it is set, and what may be done to it. */
export function RouteList({ routes, onOpen }: { routes: ProxyRoute[]; onOpen: (open: Open) => void }) {
  if (routes.length === 0) {
    return (
      <EmptyState title="No proxy routes">
        Add one to give apps an API key, a database, a signing key or a cipher they use without holding.
      </EmptyState>
    );
  }
  const sorted = [...routes].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return (
    <div className="dt-wrap">
      <table className="dt">
        <thead>
          <tr>
            <th>Route</th>
            <th className="col-shrink">Kind</th>
            <th className="col-shrink">Source</th>
            <th className="col-actions">
              <span className="visually-hidden">Actions</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((route) => (
            <tr key={route.name}>
              <td>
                <span className="cell-stack">
                  <span className="mono">{route.name}</span>
                  <small className="verbatim" style={{ overflowWrap: 'anywhere' }}>
                    {summaryOf(route.definition)}
                  </small>
                </span>
              </td>
              <td className="nowrap">
                <span className="tag">{KIND_LABEL[route.kind]}</span>
              </td>
              <td className="nowrap">
                {route.source === 'code' ? (
                  <span className="tag tag-outline">
                    <Lock size={11} />
                    Code
                  </span>
                ) : (
                  <span className="cell-stack">
                    <span>
                      Saved {route.savedAt === null ? '' : <Timestamp iso={route.savedAt} display="relative" />}
                    </span>
                    {route.savedBy !== null && <small>by {savedByInWords(route.savedBy)}</small>}
                  </span>
                )}
              </td>
              <td className="col-actions">
                <div className="acts">
                  {route.source === 'code' ? (
                    <button className="act" type="button" aria-label={`View ${route.name}`} onClick={() => onOpen({ action: 'view', route })}>
                      <Eye size={13} />
                      View
                    </button>
                  ) : (
                    <>
                      <button className="act" type="button" aria-label={`Edit ${route.name}`} onClick={() => onOpen({ action: 'edit', route })}>
                        <Pencil size={13} />
                        Edit
                      </button>
                      <button
                        className="act act-danger"
                        type="button"
                        aria-label={`Delete ${route.name}`}
                        onClick={() => onOpen({ action: 'delete', route })}
                      >
                        <Trash size={13} />
                        Delete
                      </button>
                    </>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * A change to the stored routes, made against the list's digest as the
 * dialog opened on it. When someone else changed the list meanwhile, the
 * server refuses it (409 `stale`), and Reload reads the list again and
 * makes the next try against it, the form as the person left it.
 */
function useRouteChange(listed: string) {
  const coffre = useCoffre();
  const queryClient = useQueryClient();
  const [digest, setDigest] = useState(listed);
  const [stale, setStale] = useState(false);
  const [reloaded, setReloaded] = useState(false);
  const [reloading, setReloading] = useState(false);
  const action = useAction();

  function run<T>(change: (digest: string) => Promise<T>, onSuccess: (result: T) => unknown) {
    setStale(false);
    setReloaded(false);
    return action.run(
      async () => {
        try {
          return await change(digest);
        } catch (error) {
          const failure = changeFailure(error);
          setStale(failure.stale);
          throw new Refusal(failure.message);
        }
      },
      { affects: affects.proxy(), onSuccess },
    );
  }

  async function reload() {
    setReloading(true);
    // Read directly, not through the query: a failed read would replace the
    // list the page shows with its failure, and the card, this dialog and its
    // draft with it. Only a list read whole goes into the cache.
    const fresh = await uiResult(() => coffre.proxy.list());
    setReloading(false);
    if (!fresh.ok) {
      action.setError(`The proxy routes could not be read again. ${fresh.error}`);
      return;
    }
    queryClient.setQueryData(queries.proxy(coffre, true).queryKey, fresh);
    setDigest(fresh.digest);
    setStale(false);
    setReloaded(true);
    action.setError(null);
  }

  const status: ReactNode = stale ? (
    <Notice tone="warn">
      <p role="alert">{action.error}</p>
      <p>
        <button className="btn btn-sm" type="button" onClick={() => void reload()} disabled={reloading || action.pending}>
          {reloading && <Spinner />}
          Reload routes
        </button>
      </p>
    </Notice>
  ) : reloaded ? (
    <p className="hint" role="status">
      Reloaded. Check the route, then try again: it is now made against the current list.
    </p>
  ) : (
    <ErrorLine error={action.error} />
  );

  return { pending: action.pending || reloading, run, status };
}

function RouteEditor({ initial, editing, digest, onClose }: { initial: Draft; editing: boolean; digest: string; onClose: () => void }) {
  const coffre = useCoffre();
  const [draft, setDraft] = useState(initial);
  const change = useRouteChange(digest);
  const set = (changes: Partial<Draft>) => setDraft((current) => ({ ...current, ...changes }));
  return (
    <Modal
      open
      wide
      onOpenChange={(next) => !next && onClose()}
      title={editing ? <>Edit <span className="mono">{initial.name}</span></> : 'Add proxy route'}
      description={editing ? `${KIND_LABEL[initial.kind]}. Saved, it is served at once.` : 'Saved, it is served at once, beside the routes in the deployment’s code.'}
    >
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          void change.run(
            (against) => saveRoute(coffre, draft, against),
            (saved) => {
              toast.success(`Saved ${saved.name}`);
              onClose();
            },
          );
        }}
      >
        <RouteFields draft={draft} set={set} editing={editing} />
        {change.status}
        <div className="dialog-actions">
          <button className="btn" type="button" onClick={onClose}>
            Cancel
          </button>
          <button className="btn btn-primary" type="submit" disabled={change.pending}>
            {change.pending && <Spinner />}
            {editing ? 'Save' : 'Add route'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

/* -------------------------------------------------------------------------- */
/* The form                                                                    */
/* -------------------------------------------------------------------------- */

type Set = (changes: Partial<Draft>) => void;

/** One text field of the draft. */
function TextField({
  label,
  value,
  onChange,
  placeholder,
  hint,
  mono = false,
  disabled = false,
  numeric = false,
}: {
  label: ReactNode;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  hint?: ReactNode;
  mono?: boolean;
  disabled?: boolean;
  numeric?: boolean;
}) {
  return (
    <label className="field">
      <span className="label">{label}</span>
      <input
        className={`input${mono ? ' mono' : ''}`}
        value={value}
        placeholder={placeholder}
        disabled={disabled}
        spellCheck={mono ? false : undefined}
        autoComplete="off"
        inputMode={numeric ? 'numeric' : undefined}
        onChange={(event) => onChange(event.target.value)}
      />
      {hint !== undefined && <span className="hint">{hint}</span>}
    </label>
  );
}

/** A list typed one per line. */
function Lines({ label, value, onChange, placeholder, hint }: { label: ReactNode; value: string; onChange: (value: string) => void; placeholder: string; hint: ReactNode }) {
  return (
    <label className="field">
      <span className="label">{label}</span>
      <textarea
        className="textarea"
        style={{ minHeight: '4.5rem' }}
        value={value}
        placeholder={placeholder}
        spellCheck={false}
        onChange={(event) => onChange(event.target.value)}
      />
      <span className="hint">{hint}</span>
    </label>
  );
}

function Choice<T extends string>({
  label,
  value,
  options,
  onChange,
  disabled = false,
  hint,
}: {
  label: ReactNode;
  value: T;
  options: readonly (readonly [T, string])[];
  onChange: (value: T) => void;
  disabled?: boolean;
  hint?: ReactNode;
}) {
  return (
    <label className="field">
      <span className="label">{label}</span>
      <select className="select" value={value} disabled={disabled} onChange={(event) => onChange(event.target.value as T)}>
        {options.map(([option, words]) => (
          <option key={option} value={option}>
            {words}
          </option>
        ))}
      </select>
      {hint !== undefined && <span className="hint">{hint}</span>}
    </label>
  );
}

const optional = (label: string) => (
  <>
    {label} <span className="label-note">(optional)</span>
  </>
);

const encodings = ENCODINGS.map((encoding) => [encoding, encoding] as const);

/** Every field of a route, as its kind takes them; `editing` locks its name and kind, which a save never changes. */
export function RouteFields({ draft, set, editing }: { draft: Draft; set: Set; editing: boolean }) {
  return (
    <>
      <div className="form-row">
        <TextField
          label="Name"
          value={draft.name}
          onChange={(name) => set({ name })}
          placeholder={draft.kind === 'tunnel' ? 'db' : draft.kind === 'credential' ? 'stripe' : 'yousign-webhooks'}
          mono
          disabled={editing}
        />
        <Choice<Kind>
          label="Kind"
          value={draft.kind}
          options={KINDS.map((kind) => [kind, KIND_LABEL[kind]] as const)}
          onChange={(kind) => set({ kind })}
          disabled={editing}
        />
      </div>
      <p className="hint" style={{ marginTop: '-0.5rem' }}>
        {KIND_HINT[draft.kind]}
      </p>
      {draft.kind === 'credential' && <CredentialFields draft={draft} set={set} />}
      {draft.kind === 'tunnel' && <TunnelFields draft={draft} set={set} />}
      {(draft.kind === 'signer' || draft.kind === 'verifier') && <HmacFields draft={draft} set={set} />}
      {draft.kind === 'cipher' && <CipherFields draft={draft} set={set} />}
    </>
  );
}

/** What a route keeps folded until wanted: open from the start when the route sets any of it. */
function Options({ draft, title, children }: { draft: Draft; title: string; children: ReactNode }) {
  const [open, setOpen] = useState(() => hasOptions(draft));
  return (
    <details className="disclosure" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{title}</summary>
      <div className="disclosure-body">{children}</div>
    </details>
  );
}

function Limits({ draft, set }: { draft: Draft; set: Set }) {
  return (
    <div className="form-row">
      <TextField label={optional('Uses per minute')} value={draft.perMinute} onChange={(perMinute) => set({ perMinute })} placeholder="No limit" numeric />
      <TextField
        label={optional('Uses per day')}
        value={draft.perDay}
        onChange={(perDay) => set({ perDay })}
        placeholder="No limit"
        numeric
        hint="Each workload’s, counted apart; a person’s coffre run is not counted."
      />
    </div>
  );
}

function CredentialFields({ draft, set }: { draft: Draft; set: Set }) {
  const setUpstream = (index: number, changes: Partial<Draft['upstreams'][number]>) =>
    set({ upstreams: draft.upstreams.map((row, at) => (at === index ? { ...row, ...changes } : row)) });
  const setRule = (index: number, changes: Partial<Draft['rules'][number]>) =>
    set({ rules: draft.rules.map((rule, at) => (at === index ? { ...rule, ...changes } : rule)) });
  const methods = [...HTTP_METHODS, ...draft.methods.filter((method) => !HTTP_METHODS.includes(method))];
  return (
    <>
      <fieldset className="field claim-fields">
        <legend className="label">Upstream</legend>
        <nav className="segmented" aria-label="Upstream" style={{ alignSelf: 'flex-start' }}>
          <button type="button" aria-pressed={draft.upstreamMode === 'single'} onClick={() => set({ upstreamMode: 'single' })}>
            Single URL
          </button>
          <button type="button" aria-pressed={draft.upstreamMode === 'environments'} onClick={() => set({ upstreamMode: 'environments' })}>
            Per environment
          </button>
        </nav>
        {draft.upstreamMode === 'single' ? (
          <>
            <input
              className="input mono"
              aria-label="Upstream URL"
              value={draft.upstream}
              placeholder="https://api.stripe.com/v1"
              spellCheck={false}
              autoComplete="off"
              onChange={(event) => set({ upstream: event.target.value })}
            />
            <span className="hint">
              <span className="mono">/use/{draft.name.trim() || '<name>'}/&lt;path&gt;</span> goes to <span className="mono">&lt;upstream&gt;/&lt;path&gt;</span>, and
              nowhere else.
            </span>
          </>
        ) : (
          <>
            {draft.upstreams.map((row, index) => (
              // Rows only grow at the end or lose one: their index keys them, and their fields hold what the draft does.
              <div className="claim-field" key={index} style={{ gridTemplateColumns: '8rem minmax(0, 1fr) 1.75rem' }}>
                <input
                  className="input mono"
                  aria-label={`Environment ${index + 1}`}
                  value={row.environment}
                  placeholder="prod"
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(event) => setUpstream(index, { environment: event.target.value })}
                />
                <input
                  className="input mono"
                  aria-label={`${row.environment.trim() || `Environment ${index + 1}`}’s upstream URL`}
                  value={row.url}
                  placeholder="https://api.example.com/v1"
                  spellCheck={false}
                  autoComplete="off"
                  onChange={(event) => setUpstream(index, { url: event.target.value })}
                />
                <button
                  className="btn btn-quiet btn-sm btn-icon"
                  type="button"
                  aria-label={`Remove ${row.environment.trim() || `environment ${index + 1}`}`}
                  onClick={() => set({ upstreams: draft.upstreams.filter((_, at) => at !== index) })}
                >
                  <X size={14} />
                </button>
              </div>
            ))}
            <button
              className="btn btn-sm"
              type="button"
              style={{ alignSelf: 'flex-start' }}
              onClick={() => set({ upstreams: [...draft.upstreams, { environment: '', url: '' }] })}
            >
              <Plus size={13} />
              Add environment
            </button>
            <span className="hint">
              A request goes to its environment’s upstream, a personal config’s to the one it comes from; one from an environment not
              listed is refused, so a key never reaches another environment’s host.
            </span>
          </>
        )}
      </fieldset>

      <Choice<InjectKind>
        label="Key goes in"
        value={draft.inject}
        options={INJECTS.map((inject) => [inject, INJECT_LABEL[inject]] as const)}
        onChange={(inject) => set({ inject })}
      />
      <InjectFields draft={draft} set={set} />

      <Options draft={draft} title="Restrictions and options">
        <div className="form-row">
          <Choice<Draft['placeholder']>
            label="Placeholder"
            value={draft.placeholder}
            options={[
              ['none', 'The handle as it is'],
              ['prefix', 'Starts with a prefix'],
              ['jwt', 'Shaped as a JWT'],
            ]}
            onChange={(placeholder) => set({ placeholder })}
          />
          {draft.placeholder === 'prefix' && (
            <TextField label="Prefix" value={draft.prefix} onChange={(prefix) => set({ prefix })} placeholder="sk_test_" mono />
          )}
          {draft.placeholder === 'jwt' && (
            <TextField label={optional('Claims copied')} value={draft.claims} onChange={(claims) => set({ claims })} placeholder="iss, sub" mono />
          )}
        </div>
        <p className="hint" style={{ marginTop: '-0.5rem' }}>
          What the app holds in place of the key, for an SDK that checks its shape. Only for a header, query, form, JSON or path key.
        </p>
        <MultiCombobox
          label={optional('Allowed methods')}
          options={methods}
          value={draft.methods}
          onChange={(chosen) => set({ methods: chosen })}
          placeholder="Any method"
          mono
        />
        <Lines
          label={optional('Allowed path prefixes')}
          value={draft.paths}
          onChange={(paths) => set({ paths })}
          placeholder={'/v1/charges\n/v1/customers'}
          hint="One per line, under the upstream. Left empty, any path."
        />
        <fieldset className="field claim-fields">
          <legend className="label">{optional('Rules')}</legend>
          {draft.rules.map((rule, index) => (
            <div className="claim-field rule-field" key={index}>
              <select
                className="select"
                aria-label={`Rule ${index + 1}’s verdict`}
                value={rule.verdict}
                onChange={(event) => setRule(index, { verdict: event.target.value as 'allow' | 'deny' })}
              >
                <option value="allow">Allow</option>
                <option value="deny">Deny</option>
              </select>
              <input
                className="input mono"
                aria-label={`Rule ${index + 1}’s methods`}
                value={rule.methods}
                placeholder="GET or *"
                spellCheck={false}
                autoComplete="off"
                onChange={(event) => setRule(index, { methods: event.target.value })}
              />
              <input
                className="input mono"
                aria-label={`Rule ${index + 1}’s path`}
                value={rule.path}
                placeholder="/v1/charges/**"
                spellCheck={false}
                autoComplete="off"
                onChange={(event) => setRule(index, { path: event.target.value })}
              />
              <button
                className="btn btn-quiet btn-sm btn-icon"
                type="button"
                aria-label={`Remove rule ${index + 1}`}
                onClick={() => set({ rules: draft.rules.filter((_, at) => at !== index) })}
              >
                <X size={14} />
              </button>
            </div>
          ))}
          <button
            className="btn btn-sm"
            type="button"
            style={{ alignSelf: 'flex-start' }}
            onClick={() => set({ rules: [...draft.rules, { verdict: 'allow', methods: 'GET', path: '' }] })}
          >
            <Plus size={13} />
            Add rule
          </button>
          <span className="hint">
            In order: the first rule a request matches decides, and one no rule matches is refused. A segment is as the app sends it,{' '}
            <span className="mono">*</span>, <span className="mono">{'{uuid}'}</span>, or <span className="mono">**</span> last.
          </span>
        </fieldset>
        <Limits draft={draft} set={set} />
      </Options>
    </>
  );
}

const KEY_HINT = (
  <>
    Write each key in braces, as the environment names it: <span className="mono">{'{STRIPE_API_KEY}'}</span>. The proxy puts its value
    there on the way out.
  </>
);

function InjectFields({ draft, set }: { draft: Draft; set: Set }) {
  const value = (label: string, placeholder: string) => (
    <TextField label={label} value={draft.template} onChange={(template) => set({ template })} placeholder={placeholder} mono />
  );
  switch (draft.inject) {
    case 'header':
      return (
        <>
          <div className="form-row">
            <TextField label="Header" value={draft.field} onChange={(field) => set({ field })} placeholder="authorization" mono />
            {value('Value', 'Bearer {STRIPE_API_KEY}')}
          </div>
          <p className="hint" style={{ marginTop: '-0.5rem' }}>
            {KEY_HINT}
          </p>
        </>
      );
    case 'form':
    case 'json':
    case 'query':
      return (
        <>
          <div className="form-row">
            <TextField
              label={draft.inject === 'query' ? 'Parameter' : 'Field'}
              value={draft.field}
              onChange={(field) => set({ field })}
              placeholder={draft.inject === 'query' ? 'api_key' : 'client_secret'}
              mono
            />
            {value('Value', '{API_KEY}')}
          </div>
          <p className="hint" style={{ marginTop: '-0.5rem' }}>
            {KEY_HINT}
          </p>
        </>
      );
    case 'path':
      return (
        <TextField
          label="Path segment"
          value={draft.template}
          onChange={(template) => set({ template })}
          placeholder="bot{TELEGRAM_BOT_TOKEN}"
          mono
          hint="One segment of the path, naming one key once."
        />
      );
    case 'basic':
      return (
        <>
          <div className="form-row">
            <TextField label="Username" value={draft.user} onChange={(user) => set({ user })} placeholder="{TWILIO_ACCOUNT_SID}" hint="Left empty, the password alone." mono />
            <TextField label="Password" value={draft.password} onChange={(password) => set({ password })} placeholder="{TWILIO_AUTH_TOKEN}" mono />
          </div>
          <p className="hint" style={{ marginTop: '-0.5rem' }}>
            The password is one key in braces, <span className="mono">{'{TWILIO_AUTH_TOKEN}'}</span>: coffre stores no password typed here.
            The username is text, or a key in braces.
          </p>
        </>
      );
    case 'sigv4':
      return (
        <>
          <div className="form-row">
            <TextField label="Access key ID" value={draft.accessKeyId} onChange={(accessKeyId) => set({ accessKeyId })} placeholder="{AWS_ACCESS_KEY_ID}" mono />
            <TextField
              label="Secret access key"
              value={draft.secretAccessKey}
              onChange={(secretAccessKey) => set({ secretAccessKey })}
              placeholder="{AWS_SECRET_ACCESS_KEY}"
              mono
            />
          </div>
          <div className="form-row">
            <TextField label={optional('Session token')} value={draft.sessionToken} onChange={(sessionToken) => set({ sessionToken })} placeholder="{AWS_SESSION_TOKEN}" mono />
            <TextField label="Region" value={draft.region} onChange={(region) => set({ region })} placeholder="eu-west-3" mono />
            <TextField label="Service" value={draft.service} onChange={(service) => set({ service })} placeholder="s3" mono />
          </div>
          <p className="hint" style={{ marginTop: '-0.5rem' }}>
            The secret access key and the session token are each one key in braces, <span className="mono">{'{AWS_SECRET_ACCESS_KEY}'}</span>:
            coffre stores no secret typed here.
          </p>
        </>
      );
  }
}

function TunnelFields({ draft, set }: { draft: Draft; set: Set }) {
  return (
    <>
      <TextField
        label="Database URL key"
        value={draft.key}
        onChange={(key) => set({ key })}
        placeholder="DATABASE_URL"
        mono
        hint="The secret whose value is the database’s postgres:// URL, password included. The app never holds it."
      />
      <Lines
        label={optional('Hosts')}
        value={draft.hosts}
        onChange={(hosts) => set({ hosts })}
        placeholder="db.acme.example"
        hint="One per line: the only hosts the URL may name. Left empty, the URL names its host by address."
      />
    </>
  );
}

const KEY_ENCODINGS: readonly (readonly [Encoding | '', string])[] = [['', 'UTF-8 text'], ...encodings];

function HmacFields({ draft, set }: { draft: Draft; set: Set }) {
  const signer = draft.kind === 'signer';
  const hmac = !signer || draft.signer === 'hmac';
  return (
    <>
      <div className="form-row">
        {signer && (
          <Choice<Draft['signer']>
            label="Type"
            value={draft.signer}
            options={[
              ['hmac', 'HMAC-SHA256'],
              ['private-key', 'Private key'],
            ]}
            onChange={(next) => set({ signer: next })}
          />
        )}
        <TextField
          label={hmac ? 'Secret key' : 'Private key'}
          value={draft.key}
          onChange={(key) => set({ key })}
          placeholder={signer ? (hmac ? 'PARTNER_SIGNING_SECRET' : 'DFNS_PRIVATE_KEY') : 'YOUSIGN_WEBHOOK_SECRET'}
          mono
        />
        {hmac && <Choice<Encoding> label="Signature encoding" value={draft.encoding} options={encodings} onChange={(encoding) => set({ encoding })} />}
      </div>
      <p className="hint" style={{ marginTop: '-0.5rem' }}>
        The secret’s key, as the environment names it. The app never holds its value.
      </p>
      <Options draft={draft} title="Options">
        {hmac && (
          <>
            <div className="form-row">
              <Choice<Encoding | ''>
                label="Key encoding"
                value={draft.keyEncoding}
                options={KEY_ENCODINGS}
                onChange={(keyEncoding) => set({ keyEncoding })}
              />
              <TextField
                label={optional('Signature prefix')}
                value={draft.signaturePrefix}
                onChange={(signaturePrefix) => set({ signaturePrefix })}
                placeholder="sha256="
                mono
              />
              <TextField
                label={optional('Largest message (bytes)')}
                value={draft.maxBytes}
                onChange={(maxBytes) => set({ maxBytes })}
                placeholder="65536"
                numeric
              />
            </div>
            <p className="hint" style={{ marginTop: '-0.5rem' }}>
              The key is the value’s UTF-8 bytes, or the bytes it writes in hex or base64. A signature is written after its prefix,{' '}
              <span className="mono">sha256=</span> for Yousign’s.
            </p>
          </>
        )}
        <Limits draft={draft} set={set} />
      </Options>
    </>
  );
}

function CipherFields({ draft, set }: { draft: Draft; set: Set }) {
  return (
    <>
      <div className="form-row">
        <TextField label="Key" value={draft.key} onChange={(key) => set({ key })} placeholder="BILLING_TOKEN_KEY" mono />
        <Choice<Encoding> label="Key encoding" value={draft.cipherEncoding} options={encodings} onChange={(cipherEncoding) => set({ cipherEncoding })} />
      </div>
      <p className="hint" style={{ marginTop: '-0.5rem' }}>
        The secret whose value writes the key’s 32 bytes in this encoding. The app never holds it.
      </p>
      <Options draft={draft} title="Options">
        <TextField
          label={optional('Largest message (bytes)')}
          value={draft.maxBytes}
          onChange={(maxBytes) => set({ maxBytes })}
          placeholder="65536"
          numeric
          hint="The longest plaintext with its AAD: 64 KiB unless set, 1 MiB at most."
        />
        <Limits draft={draft} set={set} />
      </Options>
    </>
  );
}

/* -------------------------------------------------------------------------- */
/* View and delete                                                             */
/* -------------------------------------------------------------------------- */

/** A route the deployment's code configures, as it is: only a deploy changes it. */
export function RouteFacts({ route }: { route: ProxyRoute }) {
  return (
    <dl className="role-columns">
      {factsOf(route.definition).map((fact, index) => (
        <div key={index}>
          <dt>{fact.label}</dt>
          <dd className={fact.mono === true ? 'mono' : undefined} style={{ overflowWrap: 'anywhere' }}>
            {fact.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}

function ViewRoute({ route, onClose }: { route: ProxyRoute; onClose: () => void }) {
  return (
    <Modal
      open
      wide
      onOpenChange={(next) => !next && onClose()}
      title={<span className="mono">{route.name}</span>}
      description={
        <>
          Configured in the deployment’s code, <code>createCoffre({'{ proxy }'})</code>: change it there, then deploy.
        </>
      }
    >
      <RouteFacts route={route} />
      <div className="dialog-actions">
        <button className="btn" type="button" onClick={onClose}>
          Close
        </button>
      </div>
    </Modal>
  );
}

/** Where apps reach a route, which deleting it closes. */
function reachedAt(route: ProxyRoute): ReactNode {
  return route.kind === 'credential' || route.kind === 'tunnel' ? (
    <code>/use/{route.name}</code>
  ) : (
    <>
      <code>/compute</code> with <code>{route.name}</code>
    </>
  );
}

function DeleteRoute({ route, digest, onClose }: { route: ProxyRoute; digest: string; onClose: () => void }) {
  const coffre = useCoffre();
  const change = useRouteChange(digest);
  return (
    <Modal
      open
      onOpenChange={(next) => !next && onClose()}
      title={
        <>
          Delete <span className="mono">{route.name}</span>?
        </>
      }
      description={
        <>
          Apps and workloads that call {reachedAt(route)} fail from now on. The secrets it reads stay as they are.
        </>
      }
    >
      {change.status}
      <div className="dialog-actions">
        <button className="btn" type="button" onClick={onClose}>
          Cancel
        </button>
        <button
          className="btn btn-danger"
          type="button"
          disabled={change.pending}
          onClick={() =>
            void change.run(
              (against) => coffre.proxy.remove(route.name, { digest: against }),
              () => {
                toast.success(`Deleted ${route.name}`);
                onClose();
              },
            )
          }
        >
          {change.pending && <Spinner />}
          Delete route
        </button>
      </div>
    </Modal>
  );
}
