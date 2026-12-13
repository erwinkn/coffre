import { useId, useReducer, useRef } from 'react';
import { verifyKey, type KeyMaterial, type Verdict } from '../lib/verify-key';
import { AlertTriangle, Check } from './icons';
import { ErrorLine, Form, Spinner, TextField } from './ui';

type State =
  | { phase: 'closed' }
  | { phase: 'open'; vaultId: string; pending: boolean; verdict: Verdict | null; error: string | null };

type Action =
  | { type: 'toggle'; open: boolean }
  | { type: 'vault-id'; value: string }
  | { type: 'edited' }
  | { type: 'start' }
  | { type: 'done'; verdict: Verdict }
  | { type: 'failed'; error: string };

const OPENED: State = { phase: 'open', vaultId: '', pending: false, verdict: null, error: null };

function reduce(state: State, action: Action): State {
  if (action.type === 'toggle') return action.open ? (state.phase === 'open' ? state : OPENED) : { phase: 'closed' };
  if (state.phase === 'closed') return state;
  switch (action.type) {
    case 'vault-id':
      return { ...state, vaultId: action.value, verdict: null, error: null };
    case 'edited':
      return state.verdict === null && state.error === null ? state : { ...state, verdict: null, error: null };
    case 'start':
      return { ...state, pending: true, verdict: null, error: null };
    case 'done':
      return { ...state, pending: false, verdict: action.verdict };
    case 'failed':
      return { ...state, pending: false, error: action.error };
  }
}

const TONE = {
  ok: 'good',
  previous: 'warn',
  vault_id_mismatch: 'warn',
  wrong: 'bad',
  malformed: 'bad',
} as const satisfies Record<Verdict['kind'], string>;

function sentence(text: string): string {
  return `${text.charAt(0).toUpperCase()}${text.slice(1)}.`;
}

export function KeyVerifier({ keys }: { keys: KeyMaterial }) {
  const [state, dispatch] = useReducer(reduce, { phase: 'closed' });
  const input = useRef<HTMLInputElement>(null);
  const runs = useRef(0);
  const id = useId();

  async function verify(vaultId: string) {
    const field = input.current;
    if (field === null) return;
    const text = field.value.trim();
    field.value = '';
    runs.current += 1;
    const run = runs.current;
    dispatch({ type: 'start' });
    try {
      const verdict = await verifyKey(text, keys, vaultId.trim() || undefined);
      if (run === runs.current) dispatch({ type: 'done', verdict });
    } catch {
      if (run === runs.current) {
        dispatch({ type: 'failed', error: 'This browser cannot check keys on this page: WebCrypto needs HTTPS. Run coffre verify keys instead.' });
      }
    }
  }

  return (
    <div className="card-body">
      <details
        className="disclosure"
        open={state.phase === 'open'}
        onToggle={(event) => {
          const open = event.currentTarget.open;
          if (!open) runs.current += 1;
          dispatch({ type: 'toggle', open });
        }}
      >
        <summary>Verify a key</summary>
        {state.phase === 'open' && (
          <Form className="form disclosure-body" onSubmit={() => void verify(state.vaultId)}>
            <div className="form-row">
              <label className="field" htmlFor={`${id}-key`}>
                <span className="label">Vault key or signing key</span>
                <input
                  ref={input}
                  id={`${id}-key`}
                  className="input mono"
                  type="password"
                  name="key"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  autoCapitalize="off"
                  autoCorrect="off"
                  onInput={() => dispatch({ type: 'edited' })}
                />
              </label>
              <TextField
                label="Vault ID"
                className="input mono"
                value={state.vaultId}
                onChange={(value) => dispatch({ type: 'vault-id', value })}
                placeholder={keys.kek.id}
                autoComplete="off"
                spellCheck={false}
                hint="Optional: the ID kept with the key."
              />
            </div>
            <p className="hint">
              Checked locally in your browser via WebCrypto: your key is never sent over the network. For zero-browser
              verification, use <code>coffre verify keys</code>.
            </p>
            <div>
              <button className="btn btn-primary" type="submit" disabled={state.pending}>
                {state.pending && <Spinner />}Verify
              </button>
            </div>
            <div role="status">
              {state.verdict !== null && <VerdictNotice verdict={state.verdict} />}
            </div>
            <ErrorLine error={state.error} />
          </Form>
        )}
      </details>
    </div>
  );
}

function VerdictNotice({ verdict }: { verdict: Verdict }) {
  const tone = TONE[verdict.kind];
  return (
    <div className={`notice notice-${tone}`}>
      {tone === 'good' ? <Check size={16} /> : <AlertTriangle size={16} />}
      <div>{sentence(verdict.detail)}</div>
    </div>
  );
}
