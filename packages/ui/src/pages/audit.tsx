import type { AuditEntryView } from '@coffre/client';
import { useState, type ReactNode } from 'react';
import { useSuspenseQuery } from '@tanstack/react-query';
import { Link } from '@tanstack/react-router';
import { proofOf, remember, shownProofs, type Head, type Proof, type Proved } from '../lib/audit-proofs';
import { decidedBy, describe, lines, perSecret, runLabel, who } from '../lib/audit-sentences';
import { useCoffre } from '../lib/coffre';
import { pageRoute } from '../lib/page-route';
import { queries } from '../lib/queries';
import type { audit } from '../options';
import { memberName, Sentence } from '../components/audit-sentence';
import { Activity, AlertTriangle, ChevronRight, Clock, Ledger, ShieldCheck, SlashCircle, User, X } from '../components/icons';
import { ClosedDoor, PageHeader } from '../components/page';
import { ResourceSection, type ResourceColumn } from '../components/resource-section';
import { absolute, Notice, Timestamp, Toggletip } from '../components/ui';

const Route = pageRoute<typeof audit>();

type Entry = AuditEntryView;
type Filters = { decision?: 'deny' | undefined; actorId?: string | undefined };
type AuditContext = { filters: Filters; detail?: '1' | undefined };

const AUDIT_COLUMNS: readonly ResourceColumn<Entry[]>[] = [
  { id: 'seq', header: '#', headerClassName: 'n', headerTitle: 'Sequence number in the log', render: () => null },
  { id: 'when', header: 'When (UTC)', icon: Clock, headerClassName: 'col-shrink', render: () => null },
  { id: 'who', header: 'Who', icon: User, headerClassName: 'col-shrink', render: () => null },
  { id: 'what', header: 'What they did', icon: Activity, render: () => null },
  { id: 'decided', header: 'Decided by', icon: ShieldCheck, headerClassName: 'col-shrink', render: () => null },
];

export function AuditPage() {
  const search = Route.useSearch();
  const client = useCoffre();
  const entries = useSuspenseQuery(queries.auditEntries(client, search));
  const result = entries.data;
  const [proved, setProved] = useState<Proved>(() => new Map());
  const proofs = result.ok ? shownProofs(proved, result.head, result.entries) : new Map<number, Proof>();
  if (result.ok) {
    const next = new Map(proved);
    if (remember(next, result.head, result.entries)) setProved(next);
  }
  const { decision, actorId } = search;
  const deniedOnly = decision === 'deny';

  if (!result.ok) {
    return (
      <ClosedDoor icon={<Ledger size={18} />} label="Audit" title="The audit log is closed to you">
        {result.error}
      </ClosedDoor>
    );
  }

  const proof = (entry: Entry) => proofs.get(entry.seq) ?? entry.proof;
  const failed = result.entries.filter((entry) => proof(entry) === 'failed');
  const counts = {
    failed: failed.length,
    unproven: result.entries.filter((entry) => proof(entry) === 'unproven').length,
    proven: result.entries.filter((entry) => proof(entry) === 'proven').length,
  };
  const signed = result.head === null ? null : `${absolute(result.head.signedAt, false)} UTC`;
  const holes = result.holes ?? [];
  const gone = (kind: 'kept' | 'aging') => {
    const found = holes.filter((hole) => hole[kind] > 0);
    const count = found.reduce((sum, hole) => sum + hole[kind], 0);
    const places = found.length === 1 ? where(found[0]!) : `, in ${found.length} places`;
    return { count, places, entries: `${count.toLocaleString('en')} ${count === 1 ? 'entry' : 'entries'}` };
  };
  const removed = gone('kept');
  const pruned = gone('aging');
  const shown = lines(result.entries);
  const filters = { decision, actorId };

  return (
    <>
      <PageHeader
        title="Audit"
        actions={
          <div className="chain-live" aria-live="polite" aria-atomic="true">
            <ProofStatus head={result.head} counts={counts} pruned={pruned.count > 0} checking={entries.isFetching} onCheck={() => void entries.refetch()} />
          </div>
        }
      />

      {failed.length > 0 && (
        <div style={{ marginBottom: '1.25rem' }}>
          <Notice tone="bad">
            <strong>Treat this as an incident.</strong>{' '}
            {failed.length === 1 ? `Entry ${failed[0]!.seq} is` : `${failed.length} entries below are`} not what the vault
            signed{signed === null ? '' : ` in the head it signed at ${signed}`}. Something with direct access to the
            database has changed what the log records, and {failed.length === 1 ? 'that entry' : 'those entries'} can’t be
            relied on until that is explained.
          </Notice>
        </div>
      )}

      {removed.count > 0 && (
        <div style={{ marginBottom: '1.25rem' }}>
          <Notice tone="bad">
            <strong>Treat this as an incident.</strong> The log lacks {removed.entries} the vault’s head numbers
            {removed.places}. Nothing prunes these entries: something with direct access to the database removed them.
          </Notice>
        </div>
      )}

      {pruned.count > 0 && (
        <div style={{ marginBottom: '1.25rem' }}>
          <Notice tone="warn">
            The log lacks {pruned.entries} the vault’s head numbers{pruned.places}, all of the kind it prunes with
            age. A prune while the page read the log does this, and checking again settles it; entries that stay missing
            were removed by something with direct access to the database.
          </Notice>
        </div>
      )}

      <div className="toolbar">
        <nav className="segmented" aria-label="Show">
          <Link to="/audit" search={{ actorId }} activeOptions={{ exact: true }}>Actions</Link>
          <Link to="/audit" search={{ actorId, detail: '1' }} activeOptions={{ exact: true }}>Everything</Link>
          <Link to="/audit" search={{ actorId, decision: 'deny', detail: '1' }} activeOptions={{ exact: true }}>
            <SlashCircle size={13} />Denials
          </Link>
        </nav>

        {actorId !== undefined && (
          <Link className="filter-chip" to="/audit" search={{ ...filters, actorId: undefined, detail: search.detail }} aria-label={`Stop filtering by ${actorId}`}>
            Actor <span className="mono">{actorId}</span>
            <X size={13} />
          </Link>
        )}
      </div>

      <ResourceSection
        wide
        ariaLabel="Audit entries"
        items={shown}
        idOf={(batch) => String(batch[0]!.seq)}
        tableClassName="dt audit events stacks"
        columns={AUDIT_COLUMNS}
        empty={{
          title: deniedOnly ? 'No denials recorded' : 'Nothing recorded yet',
          body: deniedOnly ? 'Nobody has been turned away.' : 'The log fills as people read and write secrets and change who has access.',
        }}
        renderBody={({ items }) =>
          items.map((batch) => <Line key={batch[0]!.seq} batch={batch} filters={filters} detail={search.detail} proof={proof} />)
        }
      />
    </>
  );
}

function Line({ batch, proof, ...context }: AuditContext & { batch: Entry[]; proof: (entry: Entry) => Proof }) {
  const proofs = batch.map(proof);
  const shown = proofOf(proofs);
  const [open, setOpen] = useState(shown === 'failed');
  const seqs = batch.map((entry) => entry.seq);
  const each = batch.flatMap(perSecret);
  const grouped = each.length > 1;
  const [unit, units] = each.length === batch.length ? ['entry', 'entries'] : ['secret', 'secrets'];
  const [first, last] = [Math.min(...seqs), Math.max(...seqs)];

  return (
    <>
      <Row
        {...context}
        batch={batch}
        seq={first === last ? String(first) : `${first}–${last}`}
        proof={shown}
        toggle={
          grouped ? (
            <button
              type="button"
              className="batch-toggle"
              aria-expanded={open}
              aria-label={open ? `Hide each ${unit}` : `Show each of ${each.length} ${units}`}
              onClick={() => setOpen(!open)}
            >
              <ChevronRight size={14} />
            </button>
          ) : undefined
        }
      />
      {grouped && open && each.map((entry) => (
        <Row key={entry.seq} {...context} batch={[entry]} seq={String(entry.seq)} proof={proof(entry)} child />
      ))}
    </>
  );
}

function Row({ batch, seq, filters, detail, proof, toggle, child }: AuditContext & {
  batch: Entry[]; seq: string; proof: Proof; toggle?: ReactNode; child?: boolean;
}) {
  const entry = batch[0]!;
  const { parts, refused } = describe(batch);
  const actor = who(entry);
  const classes = [
    refused && 'is-denied',
    proof === 'failed' && 'is-break',
    child && 'is-child',
    entry.detail && 'is-detail',
    entry.action === 'vault.tampered' && 'is-tampered',
  ].filter(Boolean);
  return (
    <tr className={classes.length === 0 ? undefined : classes.join(' ')} data-proof={proof}>
      <td className="n" data-label="Sequence">{seq}</td>
      <td className="nowrap cell-mono" data-label="When (UTC)"><Timestamp iso={entry.occurredAt} precise /></td>
      <td data-label="Who">
        <span className="actor">
          <Link to="/audit" search={{ ...filters, actorId: entry.actorId, detail }}>
            {typeof actor === 'string' ? actor : memberName(actor.member)}
          </Link>
        </span>
        {entry.run !== null && (
          <small className="actor-run" title={`Exchanged in entry ${entry.run.exchangeSeq}`}>{runLabel(entry.run)}</small>
        )}
        {entry.token != null && (
          <small className="actor-run" title={`Personal token ${entry.token.id}`}>via token “{entry.token.label}”</small>
        )}
      </td>
      <td className="cell-sentence" data-label="What they did">
        <span className="sentence">
          {toggle}
          {entry.action === 'vault.tampered' && <AlertTriangle size={13} />}
          <Sentence parts={parts} />
          {proof === 'failed' && <span className="break-mark"><AlertTriangle size={11} />not as signed</span>}
          {proof === 'unproven' && <span className="unproven-mark">not proven</span>}
        </span>
      </td>
      <td className="nowrap" data-label="Decided by">
        <span className={refused ? 'decided decided-refused' : 'decided'}>
          {refused && <SlashCircle size={13} />}
          {decidedBy(batch)}
          {refused && ', refused'}
        </span>
      </td>
    </tr>
  );
}

function where(hole: { above: number | null; below: number | null }): string {
  if (hole.above !== null && hole.below !== null) return ` between entries ${hole.below} and ${hole.above}`;
  if (hole.below !== null) return ` after entry ${hole.below}`;
  if (hole.above !== null) return ` before entry ${hole.above}`;
  return '';
}

function ProofStatus({ head, counts, pruned, checking, onCheck }: {
  head: Head;
  counts: Record<Proof, number>;
  pruned: boolean;
  checking: boolean;
  onCheck: () => void;
}) {
  const plural = (n: number) => `${n.toLocaleString('en')} ${n === 1 ? 'entry' : 'entries'}`;
  const again = (
    <button type="button" className="btn btn-sm" disabled={checking} onClick={onCheck}>Check again</button>
  );
  if (counts.failed > 0) {
    return (
      <div className="chain">
        <span className="chain-flag chain-flag-bad"><AlertTriangle size={14} />{plural(counts.failed)} not as signed</span>
        {(counts.unproven > 0 || pruned) && again}
      </div>
    );
  }
  if (head === null) {
    return (
      <div className="chain">
        <Toggletip align="end" label="The vault vouched for no head of the log: it has signed none yet, or the one in the database is not one it signed. No entry below is proven.">
          <button type="button" className="chain-flag chain-flag-warn"><AlertTriangle size={14} />Not proven</button>
        </Toggletip>
        {again}
      </div>
    );
  }
  const signed = `${absolute(head.signedAt, false)} UTC`;
  return (
    <div className="chain">
      {counts.unproven > 0 && (
        <>
          <Toggletip align="end" label={`Past the head the vault signed at ${signed}, of ${head.size.toLocaleString('en')} entries: signed since, or put there by something with direct access to the database. Checking again, against a newer head, settles the first.`}>
            <button type="button" className="chain-note">{plural(counts.unproven)} not proven</button>
          </Toggletip>
          {again}
        </>
      )}
      {pruned && counts.unproven === 0 && again}
      {counts.proven > 0 && (
        <Toggletip align="end" label={`Each entry below the vault’s head, signed at ${signed}, is proven against it: what it records is what the vault signed, where it signed it.`}>
          <button type="button" className="chain-seal"><ShieldCheck size={14} />Proven</button>
        </Toggletip>
      )}
    </div>
  );
}
