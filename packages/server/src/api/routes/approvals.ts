import { z } from 'zod';

import { decide, viewApproval, type ApprovalView, type Decision } from '../../mcp/approvals.ts';
import { route } from '../route.ts';
import { secretValue } from './secrets.ts';

export type { ApprovalView, Decision } from '../../mcp/approvals.ts';

const SHA256 = /^[0-9a-f]{64}$/;

export const approvalRoutes = {
  ...route('GET /approvals/:id', {
    run: async (ctx, { params }): Promise<{ approval: ApprovalView }> => ({ approval: await viewApproval(ctx, params.id) }),
  }),
  ...route('POST /approvals/:id', {
    input: z.object({
      approve: z.boolean(),
      digest: z.string().regex(SHA256),
      basis: z.string().regex(SHA256).nullable().optional(),
      value: secretValue.optional(),
    }).strict(),
    run: (ctx, { params, input }): Promise<Decision> => decide(ctx, params.id, input),
  }),
};
