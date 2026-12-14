import { apiMember, shownMember, type JsonObject } from '@coffre/client';
import { runsInstance, type Permission } from '@coffre/core/access';
import type { McpScope } from '@coffre/core/mcp';
import { ROW_ID, secretKey, slug } from '@coffre/core/schemas';
import type { Called, Presented } from '@coffre/core/vault';
import { z } from 'zod';

import { requireServiceManager } from '../api/authority.ts';
import type { ApiContext } from '../api/context.ts';
import { badRequest, conflict, forbidden } from '../api/errors.ts';
import { memberOf } from '../api/paths.ts';
import type { WorkloadTransport } from '../workloads/transport.ts';

export type Detail = { label: string; value: string; kind?: 'mono' | 'time'; note?: string; warn?: true };
export type Replaced<S = unknown> = { details: Detail[]; state: S };
export type Viewing = { reveals: boolean; transport: WorkloadTransport };
export type Applied = { shown?: Detail[] };
export type Ask = { value: { label: string; note: string } };
export type ToolResult = { structured: object; text?: string };
export type Connection = { called: Called; id: string; scopes: McpScope[]; shown: Presented };
export type ToolContext = { ctx: ApiContext; connection: Connection };
export type Need = 'anyone' | 'new-project' | 'services' | Permission;

export type Change<I extends z.ZodObject = z.ZodObject> = {
  summary: (args: z.infer<I>) => string;
  place: (args: z.infer<I>) => string | null;
  done: (args: z.infer<I>, at: Date) => { text: string; result: JsonObject };
  check?: (tool: ToolContext, args: z.infer<I>) => Promise<void>;
  replaces?: (ctx: ApiContext, args: z.infer<I>) => Promise<Replaced>;
  preview: (ctx: ApiContext, args: z.infer<I>, viewing: Viewing, replaced: Detail[]) => Promise<Detail[]>;
  asks?: (viewing: Viewing) => Ask;
  reveal?: true;
  apply: (ctx: ApiContext, args: z.infer<I>, given: { value?: string; replaced?: Replaced }) => Promise<Applied>;
};

type ToolBase<I extends z.ZodObject> = { name: string; title: string; description: string; needs: Need; input: I };

export type Tool<I extends z.ZodObject = z.ZodObject> = ToolBase<I> & {
  scope: McpScope;
  readOnly: boolean;
  idempotent: boolean;
  destructive: boolean;
  output: JsonObject;
  run?: (tool: ToolContext, args: z.infer<I>) => Promise<ToolResult>;
  change?: Change<I>;
};

export const secret = z.string().min(1).max(300).describe('A secret, as project/environment/KEY: market/prod/STRIPE_KEY');
export const environment = z.string().min(1).max(200).describe('An environment, as project/environment: market/prod');
export const member = z.string().min(1).max(320).describe('A member: user:ada@acme.example, or service:ci-deploy for a service account');
export const service = z.string().min(1).max(200).describe('A service account: service:ci-deploy, or ci-deploy');

export const APPROVED = 'Nothing changes until the person approves it on coffre.';
export const READABLE: Detail = { label: 'The app', value: 'holds Reveal values: it can read values you can read, this one included' };

export const mono = (label: string, value: string, extra?: Pick<Detail, 'note' | 'warn'>): Detail => ({ label, value, kind: 'mono', ...extra });
export const time = (label: string, value: string): Detail => ({ label, value, kind: 'time' });
export const objSchema = (properties: JsonObject, required = Object.keys(properties)): JsonObject => ({ type: 'object', properties, required });
export const LIST_SCHEMA = { type: 'array' };

export const trimPath = (raw: string): string => raw.trim().replace(/^\/+|\/+$/g, '');
export const canonicalMember = (raw: string): string => memberOf(apiMember(raw));
export const serviceMember = (name: string): string => apiMember(name.includes(':') ? name : `service:${name}`);
export const shownService = (name: string): string => shownMember(serviceMember(name));

export function splitPath(path: string, count: 2 | 3, shape: string): string[] {
  const parts = path.split('/');
  if (parts.length !== count || parts.some((part) => part === '')) throw badRequest(`${path} is no ${shape}`);
  return parts;
}

function splitChecked(path: string, schemas: readonly z.ZodType[], error: string): string[] {
  const parts = path.replace(/^\/+|\/+$/g, '').split('/');
  if (parts.length !== schemas.length || !schemas.every((schema, i) => schema.safeParse(parts[i]).success)) throw badRequest(error);
  return parts;
}

export function splitEnvironment(path: string): { project: string; environment: string } {
  const [project, environment] = splitChecked(path, [slug, slug], `"${path}" is not an environment: name one as project/environment`);
  return { project: project!, environment: environment! };
}

export function splitSecret(path: string): { project: string; environment: string; key: string } {
  const [project, environment, key] = splitChecked(path, [slug, slug, secretKey], `"${path}" is not a secret: name one as project/environment/KEY`);
  return { project: project!, environment: environment!, key: key! };
}

export const secretPlace = (path: string): string => {
  const { project, environment, key } = splitSecret(path);
  return `${project}/${environment}/${key}`;
};

export function instanceOnly({ connection }: ToolContext): void {
  if (!runsInstance(connection.called.holds)) throw forbidden('only an admin or owner of the whole instance can do this');
}

export async function managesServiceTool({ ctx }: ToolContext, raw: string): Promise<void> {
  const target = memberOf(raw);
  await requireServiceManager(ctx, target, `you do not manage ${shownMember(target)}: it holds something you do not, or the instance keeps it to admins`);
}

const CHANGE_OUTPUT = {
  type: 'object',
  properties: {
    status: { type: 'string', enum: ['pending', 'approved', 'denied', 'expired'] },
    message: { type: 'string' },
    approval: { type: 'object', properties: { id: { type: 'string' }, url: { type: 'string' }, expiresAt: { type: 'string' } } },
    result: { type: 'object' },
  },
  required: ['status', 'approval'],
};

const APPROVAL = z
  .string()
  .regex(ROW_ID)
  .optional()
  .describe("The approval's id from this tool's earlier answer, to hear what became of it: call again with the same arguments and this. Leave it out to ask anew.");

export type ReadSpec<I extends z.ZodObject> = ToolBase<I> & {
  scope?: McpScope;
  output: JsonObject;
  run: (tool: ToolContext, args: z.infer<I>) => Promise<ToolResult>;
};

export function readTool<I extends z.ZodObject>(spec: ReadSpec<I>): Tool {
  return {
    name: spec.name,
    needs: spec.needs,
    title: spec.title,
    description: spec.description,
    scope: spec.scope ?? 'read',
    readOnly: true,
    idempotent: true,
    destructive: false,
    input: spec.input,
    output: spec.output,
    run: (tool, args) => spec.run(tool, spec.input.parse(args)),
  };
}

export type ApprovedSpec<I extends z.ZodObject, S = undefined> = ToolBase<I> & {
  scope?: McpScope;
  readOnly?: boolean;
  idempotent?: boolean;
  destructive?: boolean;
  summary: (args: z.infer<I>) => string;
  place?: (args: z.infer<I>) => string | null;
  done: (args: z.infer<I>, at: Date) => { text: string; result: JsonObject };
  check?: (tool: ToolContext, args: z.infer<I>) => Promise<void> | void;
  snapshot?: (ctx: ApiContext, args: z.infer<I>) => Promise<Replaced<S>>;
  preview: (ctx: ApiContext, args: z.infer<I>, viewing: Viewing, replaced: Detail[]) => Promise<Detail[]> | Detail[];
  asks?: (viewing: Viewing) => Ask;
  reveal?: true;
  apply: (ctx: ApiContext, args: z.infer<I>, given: { value?: string | undefined; state: S }) => Promise<Applied | void>;
};

export function approvedTool<I extends z.ZodObject, S = undefined>(spec: ApprovedSpec<I, S>): Tool {
  const change: Change<I> = {
    summary: spec.summary,
    place: spec.place ?? (() => null),
    done: spec.done,
    ...(spec.check === undefined ? {} : { check: async (tool, args) => { await spec.check!(tool, args); } }),
    ...(spec.snapshot === undefined ? {} : { replaces: spec.snapshot }),
    preview: async (ctx, args, viewing, replaced) => spec.preview(ctx, args, viewing, replaced),
    ...(spec.asks === undefined ? {} : { asks: spec.asks }),
    ...(spec.reveal === undefined ? {} : { reveal: spec.reveal }),
    apply: async (ctx, args, given) => {
      if (spec.snapshot !== undefined && given.replaced === undefined) {
        throw conflict('coffre could not read what this replaces: open the approval again');
      }
      return (await spec.apply(ctx, args, { value: given.value, state: given.replaced?.state as S })) ?? {};
    },
  };
  // Safety: Each call validates arguments against this tool's extended input schema.
  return {
    name: spec.name,
    needs: spec.needs,
    title: spec.title,
    description: spec.description,
    scope: spec.scope ?? 'write',
    readOnly: spec.readOnly ?? false,
    idempotent: spec.idempotent ?? false,
    destructive: spec.destructive ?? false,
    input: spec.input.extend({ approval: APPROVAL }),
    output: CHANGE_OUTPUT,
    change,
  } as Tool;
}
