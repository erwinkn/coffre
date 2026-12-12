import { useEffect, useId, useMemo, useState } from 'react';
import {
  DEFAULT_RECIPE,
  ENCODINGS,
  encodedLength,
  formatRecipe,
  generate,
  MAX_BYTES,
  MIN_BYTES,
  PAIRS,
  publicKeyName,
  type AesSize,
  type Encoding,
  type Generated,
  type Recipe,
} from '@coffre/core/recipe';
import { useForm } from '../lib/form';
import { pairLabel, pairNameProblem } from '../lib/generate';
import type { Companion } from '../lib/secret-edit-batch';
import { secretKeyProblem } from '../lib/validation';
import { Eye, EyeOff, Shuffle } from './icons';
import { MaskedInput } from './masked';
import { Choice, ErrorLine, Form, Modal } from './ui';

export type GeneratedUse = { value: string; name: string; recipe: string; companion?: Companion };

type Kind = Recipe['kind'];

const KINDS: { id: Kind; name: string }[] = [
  { id: 'random', name: 'Random value' },
  { id: 'aes', name: 'AES-GCM key' },
  { id: 'pair', name: 'Key pair' },
];

export function GenerateValue({ name, renamable, companion, onUse, onOpenChange }: {
  name: string; renamable: boolean; companion: Companion | undefined;
  onUse: (use: GeneratedUse) => void; onOpenChange: (open: boolean) => void;
}) {
  const pendingPublicName = companion?.key;
  const onCancel = () => onOpenChange(false);
  const id = useId();
  const [{ kind, encoding, bytes, bytesText, size, pair, round, privateName, publicName }, edit] = useForm({
    kind: pendingPublicName === undefined ? DEFAULT_RECIPE.kind : 'pair' as Kind,
    encoding: 'base62' as Encoding, bytes: 32, bytesText: '32', size: 256 as AesSize, pair: 0, round: 0,
    privateName: name, publicName: pendingPublicName ?? null,
  });
  type Result = { recipe: Recipe } & ({ made: Generated & { recipe: string } } | { error: string });
  const [result, finish] = useState<Result | null>(null);

  const recipe = useMemo<Recipe>(() =>
    kind === 'random'
      ? { kind, encoding, bytes }
      : kind === 'aes'
        ? { kind, size }
        : { kind, ...PAIRS[pair]! },
    [kind, encoding, bytes, size, pair, round],
  );
  const current = result?.recipe === recipe ? result : null;
  const generated = current && 'made' in current ? current.made : null;
  const error = current && 'error' in current ? current.error : null;

  useEffect(() => {
    let active = true;
    generate(recipe).then(
      (made) => active && finish({ recipe, made: { ...made, recipe: formatRecipe(recipe) } }),
      (failure: unknown) => active && finish({ recipe, error: failure instanceof Error ? failure.message : 'The browser made no value.' }),
    );
    return () => { active = false; };
  }, [recipe]);

  const publicKey = publicName ?? publicKeyName(privateName);
  const nameProblem = kind === 'pair' ? pairNameProblem(privateName, publicKey) : null;
  const ready = generated !== null && nameProblem === null;

  function use() {
    if (!ready) return;
    onUse(
      kind === 'pair' && generated.publicKey !== undefined
        ? {
            value: generated.value,
            name: privateName.trim(),
            recipe: generated.recipe,
            companion: { key: publicKey.trim(), value: generated.publicKey },
          }
        : { value: generated.value, name, recipe: generated.recipe },
    );
    onCancel();
  }

  return (
    <Modal open onOpenChange={onOpenChange} title="Generate a value" description="Made in this browser. It is sent only when you save the row.">
      <Form className="form generate" onSubmit={use}>
        <div className="form-row">
          <Choice label="Type" value={kind} options={KINDS} onChange={(kind) => edit({ kind })} />
          {kind === 'random' ? (
            <Choice label="Characters" value={encoding} options={ENCODINGS} onChange={(encoding) => edit({ encoding })} />
          ) : kind === 'aes' ? (
            <Choice<AesSize> label="Size" value={size} onChange={(size) => edit({ size })}
              options={[{ id: 256, name: '256-bit' }, { id: 128, name: '128-bit' }]} />
          ) : (
            <Choice label="Algorithm" value={pair} onChange={(pair) => edit({ pair })}
              options={PAIRS.map((each, id) => ({ id, name: pairLabel(each) }))} />
          )}
        </div>

        {kind === 'random' && (
          <div className="field">
            <label className="label" htmlFor={`${id}-bytes`}>
              Length
            </label>
            <div className="generate-length">
              <input
                className="range"
                type="range"
                aria-label="Length in bytes"
                aria-valuetext={`${bytes} bytes`}
                min={MIN_BYTES}
                max={MAX_BYTES}
                value={bytes}
                onChange={(event) => {
                  edit({ bytes: Number(event.target.value), bytesText: event.target.value });
                }}
              />
              <input
                id={`${id}-bytes`}
                className="input generate-bytes"
                type="number"
                inputMode="numeric"
                min={MIN_BYTES}
                max={MAX_BYTES}
                value={bytesText}
                aria-describedby={`${id}-entropy`}
                onChange={(event) => {
                  edit({ bytesText: event.target.value });
                  const typed = Number(event.target.value);
                  if (Number.isInteger(typed) && typed >= MIN_BYTES && typed <= MAX_BYTES) edit({ bytes: typed });
                }}
                onBlur={() => edit({ bytesText: String(bytes) })}
              />
              <span className="generate-unit">bytes</span>
            </div>
            <p className="hint" id={`${id}-entropy`}>
              {encodedLength(encoding, bytes)} characters{encoding === 'base62' ? ', A–Z, a–z and 0–9' : ''}, {bytes * 8} bits of entropy.
            </p>
          </div>
        )}

        {kind === 'pair' ? (
          <>
            <NamedValue
              label="Private key"
              format="PKCS #8, base64"
              name={privateName}
              onName={renamable ? (privateName) => edit({ privateName }) : undefined}
              value={generated?.value ?? null}
              describedBy={`${id}-names`}
            />
            <NamedValue
              label="Public key"
              format="SPKI, base64"
              name={publicKey}
              onName={(publicName) => edit({ publicName })}
              value={generated?.publicKey ?? null}
              describedBy={`${id}-names`}
            />
            <p className="hint" id={`${id}-names`}>
              {nameProblem ?? 'The public key is saved with this row, as a secret of its own.'}
            </p>
          </>
        ) : (
          <NamedValue
            label="Value"
            format={kind === 'aes' ? `the raw key, base64, ${size === 256 ? 44 : 24} characters` : undefined}
            value={generated?.value ?? null}
          />
        )}

        <p className="hint">
          Saved with its recipe, <span className="mono">{formatRecipe(recipe)}</span>, so Regenerate makes the next one alike.
        </p>

        <ErrorLine error={error} />

        <div className="dialog-actions generate-actions">
          <button className="btn btn-quiet" type="button" onClick={() => edit({ round: round + 1 })}>
            <Shuffle size={14} />
            Generate again
          </button>
          <button className="btn" type="button" onClick={onCancel}>
            Cancel
          </button>
          <button className="btn btn-primary" type="submit" disabled={!ready}>
            {kind === 'pair' ? 'Use keys' : 'Use value'}
          </button>
        </div>
      </Form>
    </Modal>
  );
}

function NamedValue({
  label,
  format,
  name,
  onName,
  value,
  describedBy,
}: {
  label: string;
  format?: string;
  name?: string;
  onName?: (name: string) => void;
  value: string | null;
  describedBy?: string;
}) {
  const id = useId();
  const [shown, setShown] = useState(false);
  const problem = name === undefined || name.trim() === '' ? null : secretKeyProblem(name.trim());
  return (
    <div className="field">
      <label className="label" htmlFor={`${id}-value`}>
        {label}
        {format !== undefined && <span className="label-note"> · {format}</span>}
      </label>
      {name !== undefined && (
        <input
          className="input input-mono"
          aria-label={`Name of the ${label.toLowerCase()}`}
          aria-invalid={problem !== null}
          aria-describedby={describedBy}
          placeholder="NAME_OF_SECRET"
          spellCheck={false}
          autoComplete="off"
          value={name}
          disabled={onName === undefined}
          onChange={(event) => onName?.(event.target.value)}
        />
      )}
      <div className="input-group">
        <MaskedInput
          id={`${id}-value`}
          className="input input-mono"
          masked={!shown}
          readOnly
          value={value ?? ''}
          placeholder={value === null ? 'Generating…' : undefined}
        />
        <button
          type="button"
          className="btn btn-quiet btn-sm btn-icon input-addon"
          aria-label={shown ? `Mask the ${label.toLowerCase()}` : `Show the ${label.toLowerCase()}`}
          aria-pressed={shown}
          onClick={() => setShown((current) => !current)}
        >
          {shown ? <EyeOff size={14} /> : <Eye size={14} />}
        </button>
      </div>
    </div>
  );
}
