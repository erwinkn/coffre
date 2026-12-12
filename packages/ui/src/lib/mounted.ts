import { useRouter } from '@tanstack/react-router';

export function useMounted(): (path: string) => boolean {
  const { routesByPath } = useRouter();
  return (path) => Object.hasOwn(routesByPath, path) || Object.hasOwn(routesByPath, `${path}/`);
}
