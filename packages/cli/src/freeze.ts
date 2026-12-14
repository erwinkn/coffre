import { shownMember } from '@coffre/client';

import { text, UsageError } from './flags.ts';
import { command } from './registry.ts';

const shown = (target: string) => (target.startsWith('token:') ? shownMember(target) : target);

export const freeze = command({ flags: { reason: text }, args: { min: 0, names: ['<target>'] }, async run(values, [target], connect, io) {
  if (target === undefined) {
    if (values.reason !== undefined) throw new UsageError('--reason goes with a target: coffre freeze <target> --reason <text>');
    const { freezes } = await connect().freezes.list();
    if (freezes.length === 0) {
      io.line('Nothing is frozen');
      return;
    }
    for (const standing of freezes) io.line(`${shown(standing.target)}  frozen since ${standing.frozenAt}`);
    return;
  }
  if (values.reason === undefined || values.reason.trim() === '') throw new UsageError('say why, for the log: coffre freeze <target> --reason <text>');
  const frozen = await connect().freezes.freeze(target, values.reason);
  io.line(`froze ${shown(frozen.target)}: every use under it is refused from its next request, until \`coffre unfreeze ${shown(frozen.target)}\``);
} });

export const unfreeze = command({ flags: {}, args: ['<target>'], async run(_values, [target], connect, io) {
  const lifted = await connect().freezes.unfreeze(target);
  io.line(`unfroze ${shown(lifted.target)}`);
} });
