import { useEffect, useRef, useState, type ReactNode } from 'react';
import type { QueryKey } from '@tanstack/react-query';
import { CoffreError } from '@coffre/client';

import { useReview } from '../lib/review';
import { useAction } from '../lib/use-action';
import { ConfirmDialog, ErrorLine, Form, FormActions, Modal } from './ui';

type OpenControl =
  | { trigger: (open: () => void) => ReactNode; open?: undefined; onClose?: undefined }
  | { trigger?: undefined; open: boolean; onClose: () => void };

function useModalOpen(control: OpenControl) {
  const [internal, setInternal] = useState(false);
  const open = control.trigger !== undefined ? internal : control.open;
  const show = () => {
    if (control.trigger !== undefined) setInternal(true);
  };
  const hide = () => {
    if (control.trigger !== undefined) setInternal(false);
    else control.onClose();
  };
  return { open, show, hide, trigger: control.trigger?.(show) };
}

type ConfirmSpec = { title: ReactNode; body: ReactNode; detail?: ReactNode; confirmLabel: string; destructive?: boolean };

type FormRenderCtx<Draft, Action> = {
  draft: Draft;
  edit: (patch: Partial<Draft>) => void;
  found: (patch: Partial<Draft>) => void;
  weigh: (action: Action) => void;
  pending: boolean;
  weighing: boolean;
  error: string | null;
  setError: (error: string | null) => void;
  close: () => void;
};

type ReviewedModalProps<Draft, Preview, Action = void, Applied = unknown> = OpenControl & {
  initial: Draft;
  title: ReactNode | ((preview: Preview | null) => ReactNode);
  description?: ReactNode | ((preview: Preview | null) => ReactNode);
  wide?: boolean;
  weigh: (draft: Draft, action: Action, again: boolean) => Promise<Preview>;
  apply: (preview: Preview) => Promise<Applied>;
  affects: QueryKey[] | ((preview: Preview) => QueryKey[]);
  retryOn?: string;
  onApplied?: (preview: Preview) => void;
  onReset?: () => void;
  onBack?: (draft: Draft, preview: Preview) => Partial<Draft>;
  reviewLabel?: string;
  reviewDisabled?: (draft: Draft) => boolean;
  applyLabel?: string | ((preview: Preview) => string);
  customActions?: boolean;
  renderForm: (ctx: FormRenderCtx<Draft, Action>) => ReactNode;
  renderPreview?: (preview: Preview) => ReactNode;
  confirm?: (preview: Preview) => ConfirmSpec;
};

export function ReviewedModal<Draft, Preview, Action = void, Applied = unknown>(props: ReviewedModalProps<Draft, Preview, Action, Applied>) {
  const modal = useModalOpen(props);
  const { draft, preview, edit, reset, found, reviewed } = useReview<Draft, Preview>(props.initial);
  const weighAction = useAction();
  const applyAction = useAction();
  const [lastAction, setLastAction] = useState<{ set: false } | { set: true; value: Action }>({ set: false });
  const busy = weighAction.pending || applyAction.pending;
  const error = weighAction.error ?? applyAction.error;
  const clearErrors = () => {
    weighAction.setError(null);
    applyAction.setError(null);
  };

  function openModal() {
    reset(props.initial);
    clearErrors();
    modal.show();
  }

  function close() {
    modal.hide();
    reset(props.initial);
    clearErrors();
    props.onReset?.();
  }

  function ask(action: Action, again = false) {
    setLastAction({ set: true, value: action });
    applyAction.setError(null);
    void weighAction.run(() => props.weigh(draft, action, again), { affects: [], onSuccess: reviewed });
  }

  const latestAsk = useRef(ask);
  useEffect(() => {
    latestAsk.current = ask;
  });

  function confirmApply(current: Preview) {
    weighAction.setError(null);
    void applyAction.run(
      async () => {
        try {
          await props.apply(current);
          return true;
        } catch (failure) {
          if (props.retryOn !== undefined && failure instanceof CoffreError && failure.reason === props.retryOn) return false;
          throw failure;
        }
      },
      {
        affects: typeof props.affects === 'function' ? props.affects(current) : props.affects,
        onSuccess: (saved) => {
          if (!saved && lastAction.set) {
            latestAsk.current(lastAction.value, true);
            return;
          }
          props.onApplied?.(current);
          close();
        },
      },
    );
  }

  const back = () => {
    if (preview === null) return;
    edit(props.onBack ? props.onBack(draft, preview) : {});
    clearErrors();
  };

  const title = typeof props.title === 'function' ? props.title(preview) : props.title;
  const description = typeof props.description === 'function' ? props.description(preview) : props.description;
  const confirmSpec = props.confirm !== undefined && preview !== null ? props.confirm(preview) : null;

  return (
    <>
      {props.trigger?.(openModal)}
      <Modal open={modal.open} onOpenChange={(next) => (next ? openModal() : !busy && close())} title={title} description={description} wide={props.wide}>
        {props.renderPreview !== undefined && preview !== null ? (
          <div className="form">
            {props.renderPreview(preview)}
            <ErrorLine error={error} />
            <FormActions cancel={back} cancelLabel="Back" pending={applyAction.pending} submit={() => confirmApply(preview)}>
              {typeof props.applyLabel === 'function' ? props.applyLabel(preview) : (props.applyLabel ?? 'Save')}
            </FormActions>
          </div>
        ) : (
          <Form onSubmit={() => ask(undefined as Action)}>
            {props.renderForm({
              draft,
              edit: (patch) => { edit(patch); clearErrors(); },
              found,
              weigh: (action) => ask(action),
              pending: busy,
              weighing: weighAction.pending,
              error,
              setError: weighAction.setError,
              close,
            })}
            {!props.customActions && (
              <>
                <ErrorLine error={error} />
                <FormActions cancel={close} pending={weighAction.pending} disabled={props.reviewDisabled?.(draft)}>
                  {props.reviewLabel ?? 'Review'}
                </FormActions>
              </>
            )}
          </Form>
        )}
        {props.confirm !== undefined && (
          <ConfirmDialog
            open={confirmSpec !== null}
            onOpenChange={(next) => !next && back()}
            title={confirmSpec?.title ?? ''}
            body={confirmSpec?.body ?? ''}
            detail={confirmSpec?.detail}
            confirmLabel={confirmSpec?.confirmLabel ?? 'Confirm'}
            destructive={confirmSpec?.destructive}
            onConfirm={() => preview !== null && confirmApply(preview)}
          />
        )}
      </Modal>
    </>
  );
}

type ActionModalProps<Draft, Result = unknown> = OpenControl & {
  initial: Draft;
  title: ReactNode;
  description?: ReactNode;
  wide?: boolean;
  beforeForm?: ReactNode;
  submitLabel: string;
  danger?: boolean;
  submitIcon?: ReactNode;
  disabled?: (draft: Draft) => boolean;
  affects: QueryKey[] | ((result: Result, draft: Draft) => QueryKey[]);
  run: (draft: Draft) => Promise<Result>;
  onSuccess?: (result: Result, draft: Draft) => void | Promise<void>;
  children: (draft: Draft, setDraft: (next: Draft | ((current: Draft) => Draft)) => void) => ReactNode;
};

export function ActionModal<Draft, Result = unknown>(props: ActionModalProps<Draft, Result>) {
  const modal = useModalOpen(props);
  return (
    <>
      {modal.trigger}
      <Modal open={modal.open} onOpenChange={(next) => (next ? modal.show() : modal.hide())} title={props.title} description={props.description} wide={props.wide}>
        {modal.open && <ActionModalBody {...props} onCloseModal={modal.hide} />}
      </Modal>
    </>
  );
}

function ActionModalBody<Draft, Result = unknown>(props: ActionModalProps<Draft, Result> & { onCloseModal: () => void }) {
  const [draft, setDraft] = useState<Draft>(props.initial);
  const { pending, error, setError, run } = useAction();

  function close() {
    props.onCloseModal();
    setDraft(props.initial);
    setError(null);
  }

  return (
    <>
      {props.beforeForm}
      <Form onSubmit={() => {
        if (props.disabled?.(draft)) return;
        void run(() => props.run(draft), {
          affects: (result) => (typeof props.affects === 'function' ? props.affects(result, draft) : props.affects),
          onSuccess: async (result) => {
            close();
            await props.onSuccess?.(result, draft);
          },
        });
      }}>
        {props.children(draft, setDraft)}
        <ErrorLine error={error} />
        <FormActions cancel={close} pending={pending} disabled={props.disabled?.(draft)} danger={props.danger} icon={props.submitIcon}>
          {props.submitLabel}
        </FormActions>
      </Form>
    </>
  );
}
