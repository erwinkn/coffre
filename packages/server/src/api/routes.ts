import type { z } from 'zod';

import { approvalRoutes } from './routes/approvals.ts';
import { auditRoutes } from './routes/audit.ts';
import { bindingRoutes } from './routes/bindings.ts';
import { enrollmentRoutes } from './routes/enrollments.ts';
import { freezeRoutes } from './routes/freezes.ts';
import { keyRoutes } from './routes/keys.ts';
import { meRoutes } from './routes/me.ts';
import { memberRoutes } from './routes/members.ts';
import { oauthRoutes } from './routes/oauth.ts';
import { placeRoutes } from './routes/places.ts';
import { proxyManagementRoutes } from './routes/proxy.ts';
import { roleRoutes } from './routes/roles.ts';
import { secretRoutes } from './routes/secrets.ts';
import { settingsRoutes } from './routes/settings.ts';
import { passkeyRoutes } from './routes/passkeys.ts';
import { signinRoutes } from './routes/signin.ts';
import { tokenRoutes } from './routes/tokens.ts';
import { unservedRoutes } from './routes/unserved.ts';
import { workloadRoutes } from './routes/workloads.ts';

export const routes = { ...unservedRoutes, ...meRoutes, ...placeRoutes, ...secretRoutes, ...keyRoutes, ...memberRoutes, ...bindingRoutes, ...enrollmentRoutes, ...workloadRoutes, ...roleRoutes, ...settingsRoutes, ...proxyManagementRoutes, ...freezeRoutes, ...signinRoutes, ...passkeyRoutes, ...tokenRoutes, ...oauthRoutes, ...auditRoutes, ...approvalRoutes };

export type Routes = typeof routes;
export type RouteKey = keyof Routes;

type InputSchema<K extends RouteKey> = NonNullable<Routes[K]['input']>;

export type RouteInput<K extends RouteKey> = [InputSchema<K>] extends [never]
  ? undefined
  : InputSchema<K> extends z.ZodType
    ? z.input<InputSchema<K>>
    : never;

export type RouteOutput<K extends RouteKey> = Awaited<ReturnType<Routes[K]['run']>>;
