import type { ComponentType, ReactNode } from 'react';

export function Column({ icon: Icon, className, children }: {
  icon: ComponentType<{ size: number }>; className?: string; children: ReactNode;
}) {
  return <th className={className}><span className="th"><Icon size={14} />{children}</span></th>;
}

export function Table({ className = 'dt', headings, actions, children }: {
  className?: string; headings: ReactNode; actions?: string; children: ReactNode;
}) {
  return (
    <table className={className}>
      <thead>
        <tr>
          {headings}
          {actions && <th className="col-actions"><span className="visually-hidden">{actions}</span></th>}
        </tr>
      </thead>
      <tbody>{children}</tbody>
    </table>
  );
}
