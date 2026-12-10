import { generateToken, hashToken, tokenHint } from '@coffre/core/identity';
import { z } from 'zod';

import { enrollmentList } from '../../db/queries/bindings.ts';
import { changed } from '../change.ts';
import { ApiError, refusal } from '../errors.ts';
import { route } from '../route.ts';
import { serviceIn, visibleBindings, workloadsOf } from './bindings.ts';

export const enrollmentRoutes = {
  ...route('GET /members/:member/bindings/:id/enrollments', {
    run: async (ctx, { params }) => {
      workloadsOf(ctx);
      const member = serviceIn(params.member);
      const { bindings } = await visibleBindings(ctx, member);
      const binding = bindings.find(row => row.id === params.id);
      if (binding?.profile !== 'enrollment') throw refusal('unknown_binding', member);
      return { enrollments: await enrollmentList(ctx.db, binding.id) };
    },
  }),
  ...route('POST /members/:member/bindings/:id/enrollments', {
    input: z.object({
      expiresInSeconds: z.number().int().positive().max(90 * 86400).optional(),
      expiresAt: z.iso.datetime({ offset: true }).optional(),
    }).strict().refine(input => input.expiresAt === undefined || input.expiresInSeconds === undefined, 'give one expiry'),
    run: async (ctx, { params, input }) => {
      workloadsOf(ctx);
      const member = serviceIn(params.member);
      const code = generateToken('enrollment');
      const expiresAt = input.expiresInSeconds === undefined ? input.expiresAt : new Date(Date.now() + input.expiresInSeconds * 1000).toISOString();
      try {
        const { id, scope, createdAt, expiresAt: end, codeHint: hint } = await changed<'enrollment.mint'>(ctx, {
          op: 'enrollment.mint', member, binding: params.id, codeHash: hashToken(code).toString('hex'), codeHint: tokenHint(code), expiresAt,
        }, member);
        return { id, code, hint, scope, createdAt, expiresAt: end };
      } catch (error) {
        if (error instanceof ApiError && error.reason === 'invalid') throw new ApiError('bad_request', "the code needs a future expiry within the binding's sessionDays", 'invalid');
        throw error;
      }
    },
  }),
  ...route('POST /members/:member/bindings/:id/enrollments/:enrollment/promote', {
    input: z.object({}).strict(),
    run: async (ctx, { params }) => {
      workloadsOf(ctx);
      const member = serviceIn(params.member);
      try {
        return await changed<'enrollment.promote'>(ctx, { op: 'enrollment.promote', member, binding: params.id, enrollment: params.enrollment }, member);
      } catch (error) {
        if (error instanceof ApiError && error.reason === 'expired') throw new ApiError('conflict', 'the enrollment code or the authority to promote it has expired', 'expired');
        throw error;
      }
    },
  }),
};
