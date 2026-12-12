import { createMiddleware } from '@tanstack/react-start';

import { coffreOf } from './wiring.ts';

export const coffreMiddleware = createMiddleware({ type: 'request' }).server(async ({ request, context, next }) => {
  const coffre = coffreOf(context);
  let result: Awaited<ReturnType<typeof next>> | undefined;
  const response = await coffre.respond(request, async (page) => {
    result = await next({ context: { ...page, coffreMiddleware: true } });
    return result.response;
  });
  return { ...result, response } as Awaited<ReturnType<typeof next>>;
});
