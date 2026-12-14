import type { CoffreClient } from '@coffre/client';

import { optionalFlag, parse, text, UsageError } from './flags.ts';
import type { Io } from './manage.ts';
import { serviceMember } from './trust.ts';

function seconds(text: string): number {
  const match = /^(\d+)([smhd])$/.exec(text);
  const unit: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400 };
  const value = match && Number(match[1]) * (unit[match[2] ?? ''] ?? 0);
  if (!value || !Number.isSafeInteger(value)) throw new UsageError('--expires takes a positive duration such as 30m, 4h or 2d');
  return value;
}

export async function enroll(connect: () => CoffreClient | Promise<CoffreClient>, args: string[], io: Io = { out: process.stdout, err: process.stderr }): Promise<void> {
  const { values, positionals: [name] } = parse(args, {
    binding: text, expires: text, promote: text, list: optionalFlag, json: optionalFlag,
  }, ['<service>']);
  if (values.list && values.promote !== undefined) throw new UsageError('choose --list or --promote');
  if (values.expires !== undefined && (values.list || values.promote !== undefined)) throw new UsageError('--expires applies when minting a code');
  const expiresInSeconds = values.expires === undefined ? undefined : seconds(values.expires);
  const member = serviceMember(name);
  const client = await connect();
  let binding = values.binding;
  if (binding === undefined) {
    const { bindings } = await client.bindings.list(member);
    const live = bindings.filter(row => row.profile === 'enrollment');
    const [only] = live;
    if (!only || live.length !== 1) throw new UsageError(`found ${live.length} enrollment bindings for ${name}; specify --binding <id>`);
    binding = only.id;
  }
  if (values.list) {
    const { enrollments } = await client.enrollments.list(member, binding);
    if (values.json) io.out.write(`${JSON.stringify(enrollments)}\n`);
    else {
      io.out.write('ID  HINT  CREATED  EXPIRES  SUPERSEDED  ACTIVE SESSIONS\n');
      for (const row of enrollments) io.out.write(`${row.id}  ${row.hint}  ${row.createdAt}  ${row.expiresAt}  ${row.supersededAt ?? '-'}  ${row.activeSessions}\n`);
    }
  } else if (values.promote !== undefined) {
    const promotion = await client.enrollments.promote(member, binding, values.promote);
    io.out.write(values.json ? `${JSON.stringify(promotion)}\n` : `Promoted ${promotion.promoted}. Superseded ${promotion.superseded.length} codes.\n`);
  } else {
    const { id, code, hint, expiresAt } = await client.enrollments.mint(member, binding, expiresInSeconds === undefined ? {} : { expiresInSeconds });
    io.out.write(values.json ? `${JSON.stringify({ id, code, hint, expiresAt })}\n` : `${code}\n`);
    if (!values.json) io.err.write(`Enrollment ${id} expires ${expiresAt}\n`);
  }
}
