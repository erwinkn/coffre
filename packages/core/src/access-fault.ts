import type { GrantPlace } from './access.ts';

export type AccessFault =
  | { kind: 'unadmitted-change'; seq: number; principal: string }
  | { kind: 'unlogged-member'; principal: string }
  | { kind: 'missing-member'; principal: string }
  | { kind: 'member-differs'; principal: string; fields: string[] }
  | { kind: 'unlogged-grant'; grant: FaultGrant }
  | { kind: 'missing-grant'; grant: FaultGrant }
  | { kind: 'tampered-member'; principal: string; why: 'mac' | 'stale' };

export type FaultGrant = GrantPlace & { environmentSlug?: string | null; principal: string; role: string };

export type FaultNames = {
  principal?: (principal: string) => string;
  place?: (projectId: string, environmentId: string | null) => string;
};

export function describeAccessFault(fault: AccessFault, names: FaultNames = {}): string {
  const who = names.principal ?? ((principal: string) => principal);
  const where =
    names.place ??
    ((projectId: string, environmentId: string | null) =>
      environmentId === null ? projectId : `${projectId}/${environmentId}`);
  const grant = (held: FaultGrant) => {
    const { principal, projectId, environmentId, environmentSlug, role } = held;
    const everyProject = projectId === null && environmentId === null;
    const place = everyProject ? (environmentSlug == null ? '*' : `*/${environmentSlug}`) : where(projectId ?? 'no project', environmentId);
    return `${who(principal)} as ${role} on ${place}`;
  };
  switch (fault.kind) {
    case 'unadmitted-change':
      return `entry ${fault.seq} changes ${who(fault.principal)}, whom the log never admitted`;
    case 'unlogged-member':
      return `the store has ${who(fault.principal)} as a member, whom the log never admitted`;
    case 'missing-member':
      return `the log admits ${who(fault.principal)}, whom the store does not have`;
    case 'member-differs':
      return `the store's ${who(fault.principal)} differs from the log's in ${fault.fields.join(', ')}`;
    case 'unlogged-grant':
      return `the store holds a grant the log never gave: ${grant(fault.grant)}`;
    case 'missing-grant':
      return `the log gives a grant the store does not hold: ${grant(fault.grant)}`;
    case 'tampered-member':
      return fault.why === 'mac'
        ? `the store's ${who(fault.principal)}, or their grants, were changed outside the vault`
        : `the store's ${who(fault.principal)} is older than the log's last change to them: it was put back`;
  }
}
