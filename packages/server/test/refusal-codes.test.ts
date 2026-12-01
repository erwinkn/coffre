// What a workload's read keeps of a refusal: its code and its reason, but only those coffre names, never another
// string, which could be a value (@coffre/client's `read`). So its lists must hold every code and reason coffre
// answers, or a real refusal (a proof's clock, `iat`; a vault still `adopting`) reaches the reader as a bare status.
// The types hold the unions coffre's packages name; the tests the vault's codes the API words, and the reasons the
// API's own errors give, whose type is open.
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
// `never` unless a reason coffre names is missing from the list: the type error then names it.
const missing: Exclude<Named, Kept> extends never ? true : Exclude<Named, Kept> = true;
const codes: Exclude<ErrorCode, (typeof REFUSAL_ERRORS)[number]> extends never ? true : Exclude<ErrorCode, (typeof REFUSAL_ERRORS)[number]> = true;

/** The reasons the API's own errors give (`new ApiError(code, message, reason)`): sessions', the gate's, Access's and a service binding's. */
const GIVEN = ['bound', 'browsers_only', 'handle', 'workload', 'pending', 'narrowed', 'no_reads', 'source', 'no_gate', 'overloaded', 'limit', 'use_dpop_nonce', 'frozen'];

test('a read keeps every code and reason coffre answers with', () => {
  assert.equal(missing, true);
  assert.equal(codes, true);
  const kept = new Set<string>(REFUSAL_REASONS);
  assert.deepEqual(Object.keys(REFUSALS).filter((reason) => !kept.has(reason)), [], "the vault's refusals the API words");
  assert.deepEqual(GIVEN.filter((reason) => !kept.has(reason)), [], "the API's own reasons");
  assert.deepEqual(Object.keys(ERROR_STATUS).filter((code) => !(REFUSAL_ERRORS as readonly string[]).includes(code)), [], "the API's codes");
});
