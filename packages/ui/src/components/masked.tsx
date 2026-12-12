import { useEffect, useState, type ComponentProps, type InputHTMLAttributes } from 'react';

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

function useCssMask(): boolean {
  const [cssMask, setCssMask] = useState(false);
  useEffect(() => {
    setCssMask(typeof CSS !== 'undefined' && CSS.supports('-webkit-text-security', 'disc'));
  }, []);
  return cssMask;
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
