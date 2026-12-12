import { useSuspenseQuery } from '@tanstack/react-query';

import { useCoffre } from './coffre';
import { projectOf, queries } from './queries';

export function useProject(slug: string) {
  const found = projectOf(useSuspenseQuery(queries.projects(useCoffre())).data, slug);
  if (!found.ok) throw new Error(`no project "${slug}" for this tab`);
  return found;
}
