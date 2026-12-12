import { passkeyOperations } from './passkeys.ts';
import type { Answers, Asked, Change } from '@coffre/core/vault';

import type { Operation, Parts } from '../change.ts';
import type { Deciding } from '../vault.ts';
import { accessOperations } from './access.ts';
import { bindingOperations } from './bindings.ts';
import { enrollmentOperations } from './enrollment.ts';
import { freezeOperations } from './freezes.ts';
import { mcpOperations } from './mcp.ts';
import { proxySave } from './proxy.ts';
import { placeOperations } from './places.ts';
import { secretOperations } from './secrets.ts';
import { signinOperations } from './signin.ts';
import { workloadOperations } from './workloads.ts';

export type Operations<C extends Change> = { [K in C['op']]: (input: Asked<K>, vault: Deciding) => Operation<Parts, Answers[K], unknown> };

export const OPERATIONS: Operations<Change> = { ...passkeyOperations, 'proxy.save': proxySave, ...secretOperations, ...placeOperations, ...accessOperations, ...signinOperations, ...workloadOperations, ...bindingOperations, ...enrollmentOperations, ...freezeOperations, ...mcpOperations };
