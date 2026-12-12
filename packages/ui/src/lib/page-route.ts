import { useLoaderData, useParams, useSearch } from '@tanstack/react-router';

type PageOptions = { loader?: (context: never) => unknown; validateSearch?: (search: never) => unknown };

type Params<TOptions extends PageOptions> = Parameters<NonNullable<TOptions['loader']>>[0] extends { params: infer P } ? P : object;

const read = (value: unknown) => value;

export function pageRoute<TOptions extends PageOptions>() {
  return {
    useLoaderData: () => read(useLoaderData({ strict: false })) as Awaited<ReturnType<NonNullable<TOptions['loader']>>>,
    useParams: () => read(useParams({ strict: false })) as Params<TOptions>,
    useSearch: () => read(useSearch({ strict: false })) as ReturnType<NonNullable<TOptions['validateSearch']>>,
  };
}
