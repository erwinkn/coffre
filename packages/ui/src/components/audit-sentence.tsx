import { serviceName, shownMember } from '@coffre/client';
import { Fragment } from 'react';
import { Link } from '@tanstack/react-router';
import type { Part } from '../lib/audit-sentences';
import { breakAfterUnderscores } from './ui';

export function Sentence({ parts }: { parts: Part[] }) {
  const seen = new Map<string, number>();
  return (
    <>
      {parts.map((part) => {
        const base = typeof part === 'string' ? `t:${part}` : 'place' in part ? `p:${part.place}` : `m:${part.member}`;
        const n = seen.get(base) ?? 0;
        seen.set(base, n + 1);
        return (
          <Fragment key={`${base}#${n}`}>
            {typeof part === 'string' ? (
              part
            ) : 'place' in part ? (
              <PlaceLink path={part.place} />
            ) : (
              <MemberLink member={part.member} />
            )}
          </Fragment>
        );
      })}
    </>
  );
}

function PlaceLink({ path }: { path: string }) {
  const [project, environment] = path.split('/') as [string, string | undefined];
  const text = <span className="mono">{breakAfterUnderscores(path)}</span>;
  return environment === undefined ? (
    <Link to="/projects/$project" params={{ project }}>
      {text}
    </Link>
  ) : (
    <Link to="/projects/$project/$environment" params={{ project, environment }}>
      {text}
    </Link>
  );
}

function MemberLink({ member }: { member: string }) {
  return member.startsWith('token:') ? (
    <Link to="/service-accounts/$account" params={{ account: serviceName(member) }}>
      {shownMember(member)}
    </Link>
  ) : (
    <Link to="/users/$user" params={{ user: memberName(member) }}>
      {memberName(member)}
    </Link>
  );
}

export function memberName(member: string): string {
  return member.startsWith('user:') ? member.slice('user:'.length) : shownMember(member);
}
