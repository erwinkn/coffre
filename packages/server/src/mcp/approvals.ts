import { parseJson } from '@coffre/client';
import type { JsonObject } from '@coffre/client';
import { createHash } from 'node:crypto';

import { APPROVAL_SECONDS, MAX_ASK_ARGUMENTS, MAX_PENDING } from '@coffre/core/mcp';

import { changed } from '../api/change.ts';
import type { ApiContext } from '../api/context.ts';
import { ApiError, badRequest, conflict, forbidden, notFound, refusal } from '../api/errors.ts';
import { findApproval, pendingAsk, type ApprovalRow, type FoundApproval } from '../db/queries/approvals.ts';
import { clientOf } from '../db/queries/mcp.ts';
import type { Detail, Replaced, Viewing } from './changes.ts';
import { TOOL_BY_NAME, type Tool } from './tools.ts';

export { APPROVAL_SECONDS, MAX_PENDING };
export const OUTCOME_SECONDS = 10 * 60;
export const approvalWait = { ms: 25_000 };

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'cancelled' | 'failed' | 'expired';

export type Outcome = { text: string; result?: JsonObject; error?: string };

export type ApprovalView = {
  id: string;
  status: ApprovalStatus;
  client: { name: string; host: string | null; registration: 'cimd' | 'dcr' };
  tool: string;
  summary: string;
  details: Detail[];
  asks: { value: { label: string; note: string } } | null;
  kind: 'change' | 'reveal';
  reveals: boolean;
  digest: string;
  basis: string | null;
  ready: boolean;
  createdAt: string;
  expiresAt: string;
  outcome: Outcome | null;
};

export type Decision = { status: ApprovalStatus; outcome: Outcome; shown: Detail[] };

export type Decide = { approve: boolean; digest: string; basis?: string | null; value?: string };

export function callDigest(tool: string, args: unknown): string {
  return createHash('sha256').update(canonical([tool, args])).digest('hex');
}

function basisOf(replaced: Replaced): string {
  return createHash('sha256').update(canonical(replaced.state)).digest('hex');
}

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    return `{${Object.keys(value)
      .sort()
      .filter((key) => (value as JsonObject)[key] !== undefined)
      .map((key) => `${JSON.stringify(key)}:${canonical((value as JsonObject)[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

export function statusOf(row: ApprovalRow): ApprovalStatus {
  return row.status === 'pending' && row.expiresAt <= row.now ? 'expired' : row.status;
}

export function outcomeOf(row: ApprovalRow, tool: Tool): Outcome | null {
  const status = statusOf(row);
  if (status === 'pending') return null;
  if (status === 'approved') return tool.change!.done(parseJson(row.arguments) as never, row.decidedAt ?? row.now);
  if (status === 'denied') return { text: 'The person denied this on coffre: nothing changed.' };
  return { text: `This approval ${status === 'expired' ? 'expired before the person decided it' : `is ${status}`}: nothing changed.` };
}

export const approvalUrl = (publicUrl: string, id: string) => `${publicUrl}/approvals/${id}`;

const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export function askable(args: JsonObject): string {
  const text = canonical(args);
  if (text.length > MAX_ASK_ARGUMENTS) throw badRequest(`this call's arguments are too long to ask for an approval: ${MAX_ASK_ARGUMENTS} characters as JSON at most, so name fewer places or claims at once`);
  return text;
}

export async function ask(ctx: ApiContext, connection: string, tool: Tool, args: JsonObject): Promise<{ id: string; expiresAt: Date; joined: boolean } | { full: true }> {
  const asked = askable(args);
  for (let attempt = 0; ; attempt += 1) {
    const answer = await ctx.vault.change<'mcp.ask'>({ ...ctx.shown, op: 'mcp.ask', tool: tool.name, arguments: asked, place: tool.change!.place(args as never) });
    if (!('refused' in answer)) return { id: answer.answer.approval, expiresAt: new Date(answer.answer.expiresAt), joined: false };
    if (answer.refused === 'full') return { full: true };
    if (answer.refused !== 'pending') throw refusal(answer.refused, tool.name);
    const joined = await pendingAsk(ctx.db, connection, callDigest(tool.name, args));
    if (joined !== null) return { ...joined, joined: true };
    if (attempt > 0) throw new ApiError('unavailable', 'the same change was asked at the same moment: try again');
  }
}

export async function named(ctx: ApiContext, connection: string, id: string, tool: Tool, args: unknown): Promise<FoundApproval | 'unknown' | 'other_call'> {
  const row = UUID.test(id) ? await findApproval(ctx.db, id, OUTCOME_SECONDS) : null;
  if (row === null || row.connectionId !== connection) return 'unknown';
  return row.digest === callDigest(tool.name, args) ? row : 'other_call';
}

export async function settle(ctx: ApiContext, row: FoundApproval, until: number): Promise<FoundApproval> {
  while (statusOf(row) === 'pending' && Date.now() + 1000 <= until) {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    row = (await findApproval(ctx.db, row.id, OUTCOME_SECONDS))!;
  }
  return row;
}

function clientShown(connection: NonNullable<FoundApproval['connection']>) {
  const client = clientOf(connection.client);
  return { name: connection.label ?? 'Unnamed app', host: client?.host ?? null, registration: client?.registration ?? 'cimd', scopes: client?.scopes ?? [] };
}

function ago(at: Date, now: Date): string {
  const minutes = Math.floor((now.getTime() - at.getTime()) / 60_000);
  return minutes < 1 ? 'less than a minute ago' : `${minutes} minute${minutes === 1 ? '' : 's'} ago`;
}

export async function viewApproval(ctx: ApiContext, id: string): Promise<ApprovalView> {
  const { row, tool, client } = await mine(ctx, id);
  const status = statusOf(row);
  const args = parseJson(row.arguments) as never;
  const change = tool.change!;
  const viewing: Viewing = { reveals: client.scopes.includes('reveal'), transport: ctx.transport };
  let details: Detail[] = [];
  let basis: string | null = null;
  if (status === 'pending') {
    let replaced: Replaced | null = null;
    let missing: Detail[] = [];
    try {
      replaced = (await change.replaces?.(ctx, args)) ?? null;
    } catch (error) {
      missing = unread(error);
    }
    try {
      details = await change.preview(ctx, args, viewing, replaced?.details ?? missing);
      basis = replaced === null ? null : basisOf(replaced);
    } catch (error) {
      details = unread(error);
    }
    if (row.approvedBefore !== null) details.unshift({ label: 'Asked before', value: `You approved this same request ${ago(row.approvedBefore, row.now)}.`, warn: true });
  }
  return {
    id: row.id,
    status,
    client: { name: client.name, host: client.host, registration: client.registration },
    tool: tool.name,
    summary: change.summary(args),
    details,
    asks: change.asks?.(viewing) ?? null,
    kind: change.reveal === true ? 'reveal' : 'change',
    reveals: viewing.reveals,
    digest: row.digest,
    basis,
    ready: change.replaces === undefined || basis !== null,
    createdAt: row.createdAt.toISOString(),
    expiresAt: row.expiresAt.toISOString(),
    outcome: outcomeOf(row, tool),
  };
}

function unread(error: unknown): Detail[] {
  if (!(error instanceof ApiError)) throw error;
  return [{ label: 'Note', value: `coffre could not read what this replaces: ${error.message}`, warn: true }];
}

export async function decide(ctx: ApiContext, id: string, input: Decide): Promise<Decision> {
  const { row, tool, client } = await mine(ctx, id);
  const change = tool.change!;
  const args = parseJson(row.arguments) as never;
  if (input.digest !== row.digest || row.digest !== callDigest(tool.name, args)) throw conflict('this change is not the one the page showed: open the approval again');
  const status = statusOf(row);
  if (status !== 'pending') throw conflict(`this approval is ${status} already`);
  if (!client.scopes.includes(tool.scope)) throw forbidden(`${client.name} no longer holds the ${tool.scope} scope`);
  const decided = (approve: boolean) => changed(ctx, { op: 'mcp.decide', approval: id, approve, digest: input.digest }, 'this approval');
  if (!input.approve) {
    await decided(false);
    return { status: 'denied', outcome: outcomeOf({ ...row, status: 'denied' }, tool)!, shown: [] };
  }
  if (change.asks !== undefined && (input.value === undefined || input.value === '')) throw badRequest('type the value to set first');

  if (change.reveal === true) {
    const { shown = [] } = await change.apply(ctx, args, {});
    try {
      await decided(true);
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      const now = await findApproval(ctx.db, id, OUTCOME_SECONDS);
      return { status: now === null ? 'expired' : statusOf(now), outcome: { text: `Shown to you, but coffre could not record the approval (${error.message}): the app is not told it was shown.`, error: error.code }, shown };
    }
    return { status: 'approved', outcome: change.done(args, new Date()), shown };
  }

  let replaced: Replaced | undefined;
  if (change.replaces !== undefined) {
    if (input.basis === undefined || input.basis === null) throw conflict('coffre could not read what this replaces when the page opened: reload it and try again');
    try {
      replaced = await change.replaces(ctx, args);
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      throw new ApiError('unavailable', 'coffre could not read what this replaces just now: try again');
    }
    if (basisOf(replaced) !== input.basis) throw conflict('this changed since you opened it: open the approval again');
  }
  try {
    const { shown = [] } = await change.apply({ ...ctx, via: { connection: row.connectionId, approval: id, digest: input.digest } }, args, { value: input.value, replaced });
    return { status: 'approved', outcome: change.done(args, new Date()), shown };
  } catch (error) {
    if (error instanceof ApiError && error.reason === 'stale') throw conflict(STALE);
    throw error;
  }
}

export const STALE = 'this changed since you were asked, so nothing was changed: open the approval again to see it as it is now';

async function mine(ctx: ApiContext, id: string): Promise<{ row: FoundApproval; tool: Tool; client: ReturnType<typeof clientShown> }> {
  if (ctx.crossSite) throw new ApiError('cross_origin', "an app's change is decided on coffre's own page");
  const who = await ctx.caller();
  if (who.credential.kind !== 'browser') throw forbidden("an app's change is decided on coffre's page, in the browser you signed in with");
  const row = await findApproval(ctx.db, id, OUTCOME_SECONDS);
  const tool = row === null ? undefined : TOOL_BY_NAME.get(row.tool);
  if (row?.connection == null || tool?.change === undefined) throw notFound('no such approval');
  if (row.connection.principal !== who.principal) throw forbidden('this approval is for someone else');
  const client = clientShown(row.connection);
  if (!row.connection.live) throw conflict(`${client.name} is disconnected: this approval can no longer be decided`);
  return { row, tool, client };
}
