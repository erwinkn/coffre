import { ApiError } from '../errors.ts';
import { route } from '../route.ts';

const unserved = <const Key extends string>(key: Key, what: string) =>
  route(key, {
    run: async () => {
      throw new ApiError('not_implemented', `${what} is not served yet`);
    },
  });

export const unservedRoutes = {
  ...unserved('POST /members/:member/tokens/:id/approve', 'approving a token'),
};
