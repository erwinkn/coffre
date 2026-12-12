import { test } from 'node:test';
import assert from 'node:assert/strict';

import { REFUSAL_ERRORS, REFUSAL_REASONS } from '@coffre/client/workload';
import type { GateAdmission, ProofReason, WorkloadRefusal } from '@coffre/core/identity';
import type { RefusalCode } from '@coffre/core/vault';

import { ERROR_STATUS, REFUSALS, type ErrorCode } from '../src/api/errors.ts';
import type { SignInReason } from '../src/exchange.ts';
import type { ProxyReason } from '../src/plugins/credential-proxy.ts';

type Kept = (typeof REFUSAL_REASONS)[number];
type Named = RefusalCode | ProofReason | WorkloadRefusal | Extract<GateAdmission, { ok: false }>['reason'] | SignInReason | ProxyReason | ErrorCode;
const missing: Exclude<Named, Kept> extends never ? true : Exclude<Named, Kept> = true;
const codes: Exclude<ErrorCode, (typeof REFUSAL_ERRORS)[number]> extends never ? true : Exclude<ErrorCode, (typeof REFUSAL_ERRORS)[number]> = true;

const GIVEN = ['bound', 'browsers_only', 'handle', 'workload', 'pending', 'narrowed', 'no_reads', 'source', 'no_gate', 'overloaded', 'limit', 'use_dpop_nonce', 'frozen'];

test('a read keeps every code and reason coffre answers with', () => {
  assert.equal(missing, true);
  assert.equal(codes, true);
  const kept = new Set<string>(REFUSAL_REASONS);
  assert.deepEqual(Object.keys(REFUSALS).filter((reason) => !kept.has(reason)), [], "the vault's refusals the API words");
  assert.deepEqual(GIVEN.filter((reason) => !kept.has(reason)), [], "the API's own reasons");
  assert.deepEqual(Object.keys(ERROR_STATUS).filter((code) => !(REFUSAL_ERRORS as readonly string[]).includes(code)), [], "the API's codes");
});
