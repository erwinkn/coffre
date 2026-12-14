import { useId, useRef, useState, useSyncExternalStore, type CSSProperties, type ComponentProps, type ComponentType, type ReactElement, type ReactNode } from 'react';
import { AlertDialog } from '@base-ui/react/alert-dialog';
import { Dialog } from '@base-ui/react/dialog';
import { Menu } from '@base-ui/react/menu';
import { Popover } from '@base-ui/react/popover';
import { Tooltip } from '@base-ui/react/tooltip';
import { AlertCircle, AlertTriangle, Check, Copy, Info, Loader, MoreHorizontal, Plus, X } from './icons';
import { createCopier, type Copier } from '../lib/copy-attempts';
import { usePreferences } from '../lib/preferences';
import { stepUp } from '../lib/step-up';

type Side = 'top' | 'right' | 'bottom' | 'left';

export function TooltipProvider({ children }: { children: ReactNode }) {
  return <Tooltip.Provider delay={400} timeout={300}>{children}</Tooltip.Provider>;
}

export function Tip({ label, side, children }: { label: ReactNode; side?: Side; children: ReactElement }) {
  const { portal } = usePreferences();
  return (
    <Tooltip.Root>
      <Tooltip.Trigger render={children} />
      <Tooltip.Portal container={portal}>
        <Tooltip.Positioner className="tooltip-positioner" side={side} sideOffset={6} collisionPadding={8}>
          <Tooltip.Popup className="tooltip">{label}</Tooltip.Popup>
        </Tooltip.Positioner>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

export function Toggletip({ label, side, align, children }: { label: ReactNode; side?: Side; align?: 'start' | 'center' | 'end'; children: ReactElement }) {
  const { portal } = usePreferences();
  const [open, setOpen] = useState(false);
  const mouse = useRef(false);
  const hover = (next: boolean) => (event: { pointerType: string }) => { if (event.pointerType === 'mouse') setOpen(next); };
  return (
    <Popover.Root open={open} onOpenChange={(next, { reason }) => {
      const clicked = reason === 'trigger-press' && mouse.current;
      mouse.current = false;
      if (!clicked) setOpen(next);
    }}>
      <Popover.Trigger render={children} onPointerEnter={hover(true)} onPointerLeave={hover(false)} onPointerDown={(event) => { mouse.current = event.pointerType === 'mouse'; }} />
      <Popover.Portal container={portal}>
        <Popover.Positioner className="tooltip-positioner" side={side} align={align} sideOffset={6} collisionPadding={16}>
          <Popover.Popup className="tooltip" initialFocus={false} finalFocus={false}>{label}</Popover.Popup>
        </Popover.Positioner>
      </Popover.Portal>
    </Popover.Root>
  );
}

export function MenuAction({ icon: Icon, onClick, danger, disabled, children }: {
  icon: ComponentType<{ size: number }>; onClick: () => void; danger?: boolean; disabled?: boolean; children: ReactNode;
}) {
  return (
    <Menu.Item className={danger ? 'menu-item menu-item-danger' : 'menu-item'} onClick={onClick} disabled={disabled}>
      <Icon size={14} />{children}
    </Menu.Item>
  );
}

export function MenuPopup({ side, align, className, children }: { side?: 'top' | 'bottom'; align: 'start' | 'end'; className?: string; children: ReactNode }) {
  const { portal } = usePreferences();
  return (
    <Menu.Portal container={portal}>
      <Menu.Positioner className="menu-positioner" side={side} align={align} sideOffset={6}>
        <Menu.Popup className={className === undefined ? 'menu' : `menu ${className}`}>{children}</Menu.Popup>
      </Menu.Positioner>
    </Menu.Portal>
  );
}

export function RowMenu({ label, className = 'act act-icon act-quiet', disabled, pending, children }: {
  label: string; className?: string; disabled?: boolean; pending?: boolean; children: ReactNode;
}) {
  return (
    <Menu.Root>
      <Menu.Trigger className={className} aria-label={label} disabled={disabled || pending}>
        {pending ? <Spinner size={13} /> : <MoreHorizontal size={16} />}
      </Menu.Trigger>
      <MenuPopup align="end">{children}</MenuPopup>
    </Menu.Root>
  );
}

export function Spinner({ size = 14 }: { size?: number }) {
  return <Loader size={size} className="spinner" />;
}

export function TextField({ label, value, onChange, hint, problem, options, hintId, ...props }: {
  label: ReactNode; value: string; onChange: (value: string) => void; hint?: ReactNode; problem?: string | null;
  options?: readonly string[]; hintId?: string;
} & Omit<ComponentProps<'input'>, 'onChange' | 'value'>) {
  const id = useId();
  return (
    <label className="field" htmlFor={props.id}>
      <span className="label">{label}</span>
      <input className="input" {...props} list={options ? id : undefined} value={value}
        aria-invalid={problem === undefined ? undefined : problem !== null} aria-describedby={hintId}
        onChange={(event) => onChange(event.target.value)} />
      {options && <datalist id={id}>{options.map((name) => <option key={name} value={name} />)}</datalist>}
      {(hint !== undefined || problem != null) && (
        <span id={hintId} className={problem == null ? 'hint' : 'hint edit-note-error'}>{problem ?? hint}</span>
      )}
    </label>
  );
}

export function Choice<T extends string | number>({ label, value, options, onChange, hint, style }: {
  label: string; value: T; options: readonly { id: T; name: string }[]; onChange: (value: T) => void; hint?: ReactNode; style?: CSSProperties;
}) {
  return (
    <label className="field" style={style}>
      <span className="label">{label}</span>
      <select className="select" value={value} onChange={(event) => {
        const picked = options.find((option) => String(option.id) === event.target.value);
        if (picked) onChange(picked.id);
      }}>
        {options.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
      </select>
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}

export function Form({ onSubmit, children, className = 'form' }: { onSubmit: () => void; children: ReactNode; className?: string }) {
  return <form className={className} onSubmit={(event) => { event.preventDefault(); onSubmit(); }}>{children}</form>;
}

export function FormDialog({ open, onOpenChange, title, description, wide, action, disabled, submit, children }: {
  open: boolean; onOpenChange: (open: boolean) => void; title: ReactNode; description?: ReactNode; wide?: boolean | undefined;
  action: ReactNode; disabled?: boolean | undefined; submit: () => void; children: ReactNode;
}) {
  const close = () => onOpenChange(false);
  return (
    <Modal open={open} onOpenChange={onOpenChange} title={title} description={description} wide={wide}>
      <Form onSubmit={() => { if (disabled) return; submit(); close(); }}>
        {children}
        <FormActions cancel={close} disabled={disabled}>{action}</FormActions>
      </Form>
    </Modal>
  );
}

export function AddDialog({ trigger, title = trigger, description, wide, action, disabled, submit, reset, children }: {
  trigger: string; title?: ReactNode; description?: ReactNode; wide?: boolean; action: string; disabled: boolean;
  submit: () => void; reset?: () => void; children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" className="btn btn-primary" onClick={() => setOpen(true)}><Plus size={14} />{trigger}</button>
      <FormDialog open={open} onOpenChange={(next) => { setOpen(next); if (!next) reset?.(); }} title={title} description={description} wide={wide} action={action} disabled={disabled} submit={submit}>
        {children}
      </FormDialog>
    </>
  );
}

export function FormActions({ cancel, cancelLabel = 'Cancel', pending, disabled, submit, danger, icon, children }: {
  cancel: () => void; cancelLabel?: string | undefined; pending?: boolean | undefined; disabled?: boolean | undefined;
  submit?: (() => void) | undefined; danger?: boolean | undefined; icon?: ReactNode; children: ReactNode;
}) {
  return (
    <div className="dialog-actions">
      <button className="btn" type="button" onClick={cancel}>{cancelLabel}</button>
      <button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} type={submit ? 'button' : 'submit'} disabled={pending || disabled} onClick={submit}>
        {pending ? <Spinner /> : icon}{children}
      </button>
    </div>
  );
}

export function ErrorLine({ error }: { error: string | null }) {
  if (error === null) return null;
  return <p className="error-line" role="alert"><AlertCircle size={14} /><span>{error}</span></p>;
}

const NOTICE_ICON = { info: Info, good: Check, bad: AlertTriangle, warn: AlertTriangle, neutral: Info } as const;

export function Notice({ tone = 'neutral', children }: { tone?: keyof typeof NOTICE_ICON; children: ReactNode }) {
  const Icon = NOTICE_ICON[tone];
  return (
    <div className={`notice${tone === 'neutral' ? '' : ` notice-${tone}`}`} role={tone === 'bad' ? 'alert' : undefined}>
      <Icon size={16} /><div>{children}</div>
    </div>
  );
}

export function EmptyState({ title, children, actions }: { title: string; children?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="empty">
      <p className="empty-title">{title}</p>
      {children !== undefined && <p className="empty-body">{children}</p>}
      {actions !== undefined && <div className="empty-actions">{actions}</div>}
    </div>
  );
}

export function breakAfterUnderscores(text: string): ReactNode {
  const nodes: ReactNode[] = [];
  let offset = 0;
  for (const part of text.split('_')) {
    if (offset > 0) nodes.push('_', <wbr key={offset} />);
    nodes.push(part);
    offset += part.length + 1;
  }
  return nodes;
}

export function CopyButton({ label = 'Copy', variant = 'icon', ...source }: {
  label?: string; variant?: 'icon' | 'act';
} & ({ value: string; copier?: undefined; onCopy?: undefined } | { value?: undefined; copier: Copier; onCopy: () => void })) {
  const [own] = useState(() => createCopier());
  const copier = source.copier ?? own;
  const state = useSyncExternalStore(copier.subscribe, copier.feedback, copier.feedback);
  const text = state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : label;
  return (
    <Tip label={text}>
      <button type="button" className={variant === 'act' ? 'act act-icon' : 'btn btn-quiet btn-sm btn-icon'}
        aria-label={label} aria-busy={state === 'pending'}
        onClick={() => { if (source.copier !== undefined) source.onCopy(); else void own.run(source.value); }}>
        {state === 'pending' ? <Spinner size={13} />
          : state === 'copied' ? <Check size={14} className="copied" />
          : state === 'failed' ? <AlertCircle size={14} className="copy-failed" />
          : <Copy size={14} />}
        <span className="visually-hidden" aria-live="polite">
          {state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy failed' : ''}
        </span>
      </button>
    </Tip>
  );
}

export function CopyLine({ value, label }: { value: string; label: string }) {
  return (
    <div className="copy-line">
      <code className="mono">{value}</code>
      <CopyButton value={value} label={label} />
    </div>
  );
}

type ConfirmProps = {
  title: ReactNode; body: ReactNode; detail?: ReactNode; confirmLabel: string;
  destructive?: boolean | undefined; confirmDisabled?: boolean | undefined; onConfirm: () => void;
};

function ConfirmContent({ title, body, detail, confirmLabel, destructive, confirmDisabled, onConfirm }: ConfirmProps) {
  const { portal } = usePreferences();
  return (
    <AlertDialog.Portal container={portal}>
      <AlertDialog.Backdrop className="overlay" />
      <AlertDialog.Popup className="dialog dialog-confirm">
        <AlertDialog.Title className="dialog-title">{title}</AlertDialog.Title>
        <AlertDialog.Description className="dialog-body">{body}</AlertDialog.Description>
        {detail}
        <div className="dialog-actions">
          <AlertDialog.Close className="btn">Cancel</AlertDialog.Close>
          <AlertDialog.Close className={`btn ${destructive === false ? 'btn-primary' : 'btn-danger'}`} onClick={onConfirm} disabled={confirmDisabled}>
            {confirmLabel}
          </AlertDialog.Close>
        </div>
      </AlertDialog.Popup>
    </AlertDialog.Portal>
  );
}

export function ConfirmButton({ trigger, disabled, ...confirm }: ConfirmProps & { trigger: ReactElement | string; disabled?: boolean }) {
  return (
    <AlertDialog.Root onOpenChange={underPrompt}>
      <AlertDialog.Trigger disabled={disabled} render={typeof trigger === 'string' ? <button type="button" className="act"><X size={13} />{trigger}</button> : trigger} />
      <ConfirmContent {...confirm} />
    </AlertDialog.Root>
  );
}

function underPrompt(next: boolean, details: { cancel: () => void }): boolean {
  if (next || stepUp.current() === null) return false;
  details.cancel();
  return true;
}

const hydrated = () => true;
const serverRender = () => false;
const unchanging = () => () => {};
const useHydrated = (open: boolean): boolean => useSyncExternalStore(unchanging, hydrated, serverRender) || open;

export function ConfirmDialog({ open, onOpenChange, ...confirm }: ConfirmProps & { open: boolean; onOpenChange: (open: boolean) => void }) {
  if (!useHydrated(open)) return null;
  return (
    <AlertDialog.Root open={open} onOpenChange={(next, details) => underPrompt(next, details) || onOpenChange(next)}>
      <ConfirmContent {...confirm} />
    </AlertDialog.Root>
  );
}

export function Modal({ open, onOpenChange, title, description, wide = false, prompt = false, children }: {
  open: boolean; onOpenChange: (open: boolean) => void; title: ReactNode; description?: ReactNode;
  wide?: boolean | undefined; prompt?: boolean | undefined; children: ReactNode;
}) {
  const { portal } = usePreferences();
  if (!useHydrated(open)) return null;
  return (
    <Dialog.Root open={open} onOpenChange={(next, details) => {
      if (!prompt) return underPrompt(next, details) || onOpenChange(next);
      if (!next) details.event?.stopImmediatePropagation();
      onOpenChange(next);
    }}>
      <Dialog.Portal container={portal}>
        <Dialog.Backdrop className={`overlay${prompt ? ' overlay-prompt' : ''}`} />
        <Dialog.Popup className={`dialog${wide ? ' dialog-wide' : ''}${prompt ? ' dialog-prompt' : ''}`}>
          <div className="dialog-head">
            <Dialog.Title className="dialog-title">{title}</Dialog.Title>
            <Dialog.Close className="btn btn-quiet btn-sm btn-icon" aria-label="Close"><X size={15} /></Dialog.Close>
          </div>
          {description !== undefined && <Dialog.Description className="dialog-body">{description}</Dialog.Description>}
          {children}
        </Dialog.Popup>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

const RELATIVE_STEPS: [limit: number, divisor: number, unit: Intl.RelativeTimeFormatUnit][] = [
  [60, 1, 'second'], [3600, 60, 'minute'], [86400, 3600, 'hour'],
  [2592000, 86400, 'day'], [31536000, 2592000, 'month'], [Infinity, 31536000, 'year'],
];
const RELATIVE = {
  long: new Intl.RelativeTimeFormat('en', { numeric: 'auto', style: 'long' }),
  narrow: new Intl.RelativeTimeFormat('en', { numeric: 'auto', style: 'narrow' }),
};

export const plural = (count: number, one: string, many = `${one}s`): string => `${count} ${count === 1 ? one : many}`;
export const ofAll = (listed: number, total: number | null): string =>
  total === null || total <= listed ? '' : ` (${listed.toLocaleString('en-US')} of ${total.toLocaleString('en-US')})`;
export const absolute = (iso: string, precise: boolean): string => iso.replace('T', ' ').replace('Z', '').slice(0, precise ? 23 : 19);

function relative(iso: string, now: number, style: 'long' | 'narrow' = 'long'): string {
  const delta = (new Date(iso).getTime() - now) / 1000;
  const magnitude = Math.abs(delta);
  const [, divisor, unit] = RELATIVE_STEPS.find(([limit]) => magnitude < limit) ?? [Infinity, 31536000, 'year' as const];
  return RELATIVE[style].format(Math.round(delta / divisor), unit);
}

export function Timestamp({ iso, precise = false, display = 'absolute' }: { iso: string; precise?: boolean; display?: 'absolute' | 'relative' }) {
  const mounted = useHydrated(false);
  const [now] = useState(() => Date.now());
  if (display === 'relative') {
    return <Tip label={`${absolute(iso, precise)} UTC`}><time dateTime={iso} suppressHydrationWarning>{relative(iso, now, 'narrow')}</time></Tip>;
  }
  const body = <time className="mono" dateTime={iso}>{absolute(iso, precise)}</time>;
  return mounted ? <Tip label={relative(iso, now)}>{body}</Tip> : body;
}
