import type { RolesView } from '@coffre/client';
import { useQuery } from '@tanstack/react-query';

import { useCoffre } from './coffre';
import { queries } from './queries';
import { SHIPPED_ROLES } from './roles';

export function useRoles(): RolesView {
  const { data } = useQuery({ ...queries.roles(useCoffre()), placeholderData: { ok: true as const, ...SHIPPED_ROLES } });
  return data?.ok === true ? data : SHIPPED_ROLES;
}
