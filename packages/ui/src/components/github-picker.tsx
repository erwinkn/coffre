import { Autocomplete } from '@base-ui/react/autocomplete';
import { useId, useState } from 'react';
import { usePreferences } from '../lib/preferences';

const LIMIT = 50;

export type Listed = { name: string; private?: boolean };

export function GitHubPicker({
  label,
  value,
  onChange,
  onPick,
  onBlur,
  options,
  placeholder,
  empty,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  onPick: (value: string) => void;
  onBlur: () => void;
  options: readonly Listed[] | null;
  placeholder?: string;
  empty: string;
}) {
  const { portal } = usePreferences();
  const id = useId();
  const labelId = useId();
  const [open, setOpen] = useState(false);
  const hidden = new Set((options ?? []).filter((option) => option.private === true).map((option) => option.name));
  return (
    <Autocomplete.Root
      items={(options ?? []).map((option) => option.name)}
      value={value}
      onValueChange={(next, details) => (details.reason === 'item-press' ? onPick(next) : onChange(next))}
      open={open && options !== null}
      onOpenChange={setOpen}
      openOnInputClick
      limit={LIMIT}
    >
      <div className="field">
        <label className="label" id={labelId} htmlFor={id}>
          {label}
        </label>
        <Autocomplete.Input id={id} aria-labelledby={labelId} className="input mono" placeholder={placeholder} spellCheck={false} onBlur={onBlur} />
      </div>
      <Autocomplete.Portal container={portal}>
        <Autocomplete.Positioner className="menu-positioner" sideOffset={4} align="start">
          <Autocomplete.Popup className="menu combo-popup">
            <Autocomplete.Empty className="combo-empty">{empty}</Autocomplete.Empty>
            <Autocomplete.List>
              {(name: string) => (
                <Autocomplete.Item key={name} value={name} className="menu-item mono">
                  <span className="combo-option">{name}</span>
                  {hidden.has(name) && <span className="tag">private</span>}
                </Autocomplete.Item>
              )}
            </Autocomplete.List>
          </Autocomplete.Popup>
        </Autocomplete.Positioner>
      </Autocomplete.Portal>
    </Autocomplete.Root>
  );
}
