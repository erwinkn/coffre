import type { Api, AuditEntryView } from './api.ts';

type Page = Api['GET /audit']['output'];

export type ProofJudgment = {
  head: Page['head'];
  numbered: number;
  proven: number;
  failed: AuditEntryView[];
  misplaced: AuditEntryView[];
  missing: Page['holes'];
  racing: boolean;
};

export function judgeProofs(page: Page): ProofJudgment {
  const { head, entries } = page;
  const within = (entry: AuditEntryView) => head !== null && entry.seq < head.size;
  const numbered = entries.filter(within).length;
  const pruned = page.holes !== null && page.holes.length > 0 && page.holes.every((hole) => hole.kept === 0);
  return {
    head,
    numbered,
    proven: entries.filter((entry) => entry.proof === 'proven').length,
    failed: entries.filter((entry) => entry.proof === 'failed'),
    misplaced: entries.filter((entry) => entry.proof !== 'failed' && within(entry) !== (entry.proof === 'proven')),
    missing: page.holes,
    racing: numbered === 0 || pruned,
  };
}
