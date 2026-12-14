import type { RoleView } from '@coffre/client';
import { credentialScopeInWords, type Role } from '@coffre/core/access';

import { roleNameOf } from '../lib/roles';
import { useRoles } from '../lib/use-roles';

export type HeldGrant = { project: string; environment: string | null; role: Role };

export type ScopeByPath = Record<string, Role>;

const pathOf = (grant: HeldGrant) => (grant.environment === null ? grant.project : `${grant.project}/${grant.environment}`);

export function wholeScope(grants: readonly HeldGrant[]): ScopeByPath {
  return Object.fromEntries(grants.map((grant) => [pathOf(grant), grant.role]));
}

function within(grant: HeldGrant, roles: readonly RoleView[]): Role[] {
  const held: readonly string[] = roles.find((role) => role.id === grant.role)?.permissions ?? [];
  const smaller = roles
    .filter((role) => (grant.environment === null || role.assignableToEnvironment) && role.permissions.every((permission) => held.includes(permission)))
    .map((role) => role.id);
  return smaller.includes(grant.role) ? smaller : [grant.role, ...smaller];
}

export function ScopePicker({ grants, value, onChange }: { grants: readonly HeldGrant[]; value: ScopeByPath; onChange: (scope: ScopeByPath) => void }) {
  const { roles } = useRoles();
  if (grants.length === 0) {
    return <p className="hint">The account holds nothing yet: give it a grant first, since nothing it is given later reaches a token or binding made before.</p>;
  }
  const set = (path: string, role: Role | null) => {
    const { [path]: _, ...rest } = value;
    const next: ScopeByPath = role === null ? rest : { ...rest, [path]: role };
    onChange(Object.fromEntries(grants.map(pathOf).flatMap((each) => {
      const picked = next[each];
      return picked === undefined ? [] : [[each, picked]];
    })));
  };
  return (
    <fieldset className="field checks">
      <legend className="label">Reaches</legend>
      {grants.map((grant) => {
        const path = pathOf(grant);
        const chosen = value[path];
        return (
          <div key={path} className="form-row">
            <label className="check mono">
              <input type="checkbox" checked={chosen !== undefined} onChange={(event) => set(path, event.target.checked ? grant.role : null)} />
              {path}
            </label>
            <select
              className="select"
              aria-label={`Role on ${path}`}
              value={chosen ?? grant.role}
              disabled={chosen === undefined}
              onChange={(event) => {
                const picked = within(grant, roles).find((role) => role === event.target.value);
                if (picked !== undefined) set(path, picked);
              }}
            >
              {within(grant, roles).map((role) => (
                <option key={role} value={role}>
                  {roleNameOf(roles, role)}
                </option>
              ))}
            </select>
          </div>
        );
      })}
      <span className="hint">
        {Object.keys(value).length === 0 ? 'Choose at least one.' : `${credentialScopeInWords(value)}.`} At most what the account holds; nothing it is given
        later reaches it, and to change it, make another and remove this one.
      </span>
    </fieldset>
  );
}
