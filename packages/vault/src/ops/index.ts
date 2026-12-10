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

/**
 * Changes by the name their log entry has: what each reads, and its
 * decision (change.ts). An operation checks its own input, and is given
 * nothing of the vault but what a decision needs of its configuration.
 */
export type Operations<C extends Change> = { [K in C['op']]: (input: Asked<K>, vault: Deciding) => Operation<Parts, Answers[K], unknown> };

/** Every change the vault makes: each area's are in a file of its own. */
export const OPERATIONS: Operations<Change> = { ...passkeyOperations, 'proxy.save': proxySave, ...secretOperations, ...placeOperations, ...accessOperations, ...signinOperations, ...workloadOperations, ...bindingOperations, ...enrollmentOperations, ...freezeOperations, ...mcpOperations };
