import { z } from 'zod';

import { decide, viewApproval, type ApprovalView, type Decision } from '../../mcp/approvals.ts';
import { route, sha256Hex } from '../route.ts';
import { secretValue } from './secrets.ts';

export type { ApprovalView, Decision } from '../../mcp/approvals.ts';

const decision = z.object({
  approve: z.boolean(),
  digest: sha256Hex,
  basis: sha256Hex.nullable().optional(),
  value: secretValue.optional(),
}).strict();

export type Decide = z.output<typeof decision>;

export const approvalRoutes = {
  ...route('GET /approvals/:id', {
    run: async (ctx, { params }): Promise<{ approval: ApprovalView }> => ({ approval: await viewApproval(ctx, params.id) }),
  }),
  ...route('POST /approvals/:id', {
    input: decision,
    run: (ctx, { params, input }): Promise<Decision> => decide(ctx, params.id, input),
  }),
};
