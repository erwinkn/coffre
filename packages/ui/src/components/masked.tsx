import { useSyncExternalStore, type ComponentProps, type InputHTMLAttributes } from 'react';

export function MaskedInput({
  masked,
  className = '',
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> & { masked: boolean }) {
  const cssMask = useCssMask();
  return (
    <input
      {...props}
      type={masked && !cssMask ? 'password' : 'text'}
      className={`${className}${masked && cssMask ? ' is-masked' : ''}`}
      autoComplete="off"
      spellCheck={false}
      data-1p-ignore
      data-lpignore="true"
      data-bwignore
    />
  );
}

const noopSubscribe = () => () => {};
const supportsCssMask = () => typeof CSS !== 'undefined' && CSS.supports('-webkit-text-security', 'disc');

function useCssMask(): boolean {
  return useSyncExternalStore(noopSubscribe, supportsCssMask, () => false);
}

export function MaskedTextarea({
  masked,
  className = '',
  ...props
}: ComponentProps<'textarea'> & { masked: boolean }) {
  const cssMask = useCssMask();
  return (
    <textarea
      {...props}
      className={`${className}${masked ? (cssMask ? ' is-masked' : ' is-masked-fallback') : ''}`}
      autoComplete="off"
      spellCheck={false}
      data-1p-ignore
      data-lpignore="true"
      data-bwignore
    />
  );
}
