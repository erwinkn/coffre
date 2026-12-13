import { serviceName } from '@coffre/client';
import { credentialScopeInWords } from '@coffre/core/access';
import { Link } from '@tanstack/react-router';
import type { PrincipalReport, RemovedPrincipal } from '../shared/models';
import { ChevronRight, Key, User } from './icons';
import { PrincipalLink } from './principal';
import { referenceProblem } from './references';
import { col, ResourceSection, timeCol, type ResourceColumn } from './resource-section';
import { Notice, Timestamp, ofAll } from './ui';

export function PrincipalReportCards({ report }: { report: PrincipalReport }) {
  const person = report.principalType === 'user';
  return (
    <>
      {report.status === 'removed' && <ConsiderRotating report={report} person={person} />}
      {report.issuedTokens !== null && report.issuedTokens.length > 0 && <IssuedTokens tokens={report.issuedTokens} total={report.totals.issuedTokens} />}
      {report.references !== null && report.references.length > 0 && <MadeReferences references={report.references} total={report.totals.references} />}
    </>
  );
}

export function RemovedNotice({ report }: { report: PrincipalReport }) {
  const person = report.principalType === 'user';
  return (
    <div className="report-notice">
      <Notice>
        Removed
        {report.removedBy !== null && <> by <span className="mono">{report.removedBy}</span></>}
        {report.removedAt !== null && <> on <Timestamp iso={report.removedAt} /></>}.{' '}
        {person
          ? 'Their project access, sessions, CLI logins, personal tokens, linked sign-in accounts and connected apps were revoked, so adding them again starts from nothing.'
          : 'Its project access and every token issued to it were revoked, so adding it again starts from nothing.'}
      </Notice>
    </div>
  );
}

export function RemovedList({ principalType, removed }: {
  principalType: RemovedPrincipal['principalType'];
  removed: RemovedPrincipal[];
}) {
  const users = principalType === 'user';
  const rows = removed.filter((principal) => principal.principalType === principalType);
  if (rows.length === 0) return null;
  const label = users ? 'Email' : 'Name';
  const columns: ResourceColumn<RemovedPrincipal>[] = [
    col(label, (p) => <PrincipalLink type={p.principalType} id={p.principalId} stretch />, {
      icon: users ? User : Key, headerClassName: 'col-principal', cellClassName: 'col-lead', cellLabel: label,
    }),
    col('Consider rotating', (p) => (p.toRotate === 0 ? <span className="cell-muted">Nothing</span> : `${p.toRotate} ${p.toRotate === 1 ? 'value' : 'values'}`), {
      headerClassName: 'col-role', cellClassName: 'col-role', cellLabel: 'Consider rotating',
    }),
  ];

  return (
    <>
      <h2 className="section-title">Removed</h2>
      <ResourceSection
        ariaLabel={users ? 'Removed users' : 'Removed service accounts'}
        items={rows}
        idOf={(principal) => principal.principalId}
        tableClassName="dt directory stacks"
        columns={columns}
        numbered
        linkRow
        actionsLabel="Report"
        actionCellClassName="col-actions col-open cell-muted"
        actionsHidden
        actions={() => <ChevronRight size={16} />}
      />
    </>
  );
}

const EXPOSED_COLUMNS: readonly ResourceColumn<PrincipalReport['exposed'][number]>[] = [
  col('Secret', (secret) => (
    <Link className="cell-link mono" to="/projects/$project/$environment" params={{ project: secret.project, environment: secret.environment }} search={{ filter: secret.key }}>
      <span className="report-path">{secret.project}/{secret.environment}/</span>{secret.key}
    </Link>
  )),
  col('Version', (s) => `v${s.version}`, { headerClassName: 'col-shrink', cellClassName: 'col-shrink cell-mono cell-muted' }),
  col('Last seen', (s) => <>{s.how === 'wrote' ? 'Wrote' : 'Read'} <Timestamp iso={s.at} display="relative" /></>, {
    headerClassName: 'col-shrink', cellClassName: 'col-shrink nowrap',
  }),
];

function ConsiderRotating({ report, person }: { report: PrincipalReport; person: boolean }) {
  const they = person ? 'they' : 'it';
  return (
    <ResourceSection
      id="seen-values"
      title="Consider rotating"
      description={`Values ${they} read or wrote that nobody has changed since. Rotate each at its source, such as a new API key or database password, then save the new value here.`}
      cardActions={report.rotated > 0 && <span className="card-aside">{report.rotated} already rotated</span>}
      items={report.exposed}
      idOf={(s) => `${s.project}/${s.environment}/${s.key}`}
      tableClassName="dt report-values"
      columns={EXPOSED_COLUMNS}
      empty={{
        title: 'Nothing left to rotate',
        body: report.rotated > 0
          ? `Every value ${they} saw has had a new version since.`
          : `${person ? 'They have' : 'It has'} not read or written a value that is still current.`,
      }}
    />
  );
}

const REFERENCE_COLUMNS: readonly ResourceColumn<NonNullable<PrincipalReport['references']>[number]>[] = [
  col('Reference', (r) => r.holder, { cellClassName: 'mono', cellLabel: 'Reference' }),
  col('Reads', (r) => <><span className="mono">{r.source}</span>{r.state !== 'live' && <span className="cell-muted"> · {referenceProblem(r.state)}</span>}</>, { cellLabel: 'Reads' }),
  timeCol('Made', (r) => r.createdAt, { label: true, cellClassName: 'col-shrink nowrap' }),
];

function MadeReferences({ references, total }: { references: NonNullable<PrincipalReport['references']>; total: number | null }) {
  return (
    <ResourceSection
      id="made-references"
      title={`References they made${ofAll(references.length, total)}`}
      description="These stay after they leave, and whoever reads a reference's environment reads its source through it. Review them: the source's access managers, or whoever writes where one is held, can break it."
      items={references}
      idOf={(reference) => reference.id}
      tableClassName="dt stacks"
      columns={REFERENCE_COLUMNS}
    />
  );
}

const ISSUED_TOKEN_COLUMNS: readonly ResourceColumn<NonNullable<PrincipalReport['issuedTokens']>[number]>[] = [
  col('Token', (token) => (
    <span className="cell-stack">
      <Link className="cell-link mono" to="/service-accounts/$account" params={{ account: serviceName(token.service) }}>
        service:{serviceName(token.service)}
      </Link>
      <small>
        {token.label ?? 'No label'} · <span className="mono">{token.hint}</span> · reaches{' '}
        {token.scope === null ? 'all its account holds' : credentialScopeInWords(token.scope)}
      </small>
    </span>
  )),
  timeCol('Expires', (t) => t.expiresAt, { cellClassName: 'col-shrink nowrap' }),
  timeCol('Last used', (t) => t.lastUsedAt, {
    headerClassName: 'col-shrink col-hide-narrow',
    cellClassName: 'col-shrink col-hide-narrow nowrap',
    never: <span className="cell-muted">Never</span>,
  }),
];

function IssuedTokens({ tokens, total }: { tokens: NonNullable<PrincipalReport['issuedTokens']>; total: number | null }) {
  return (
    <ResourceSection
      id="issued-tokens"
      title={`Bearer tokens they issued${ofAll(tokens.length, total)}`}
      description="These still work, and they saw each one when it was issued. Revoke any they may have kept."
      items={tokens}
      idOf={(token) => token.id}
      tableClassName="dt report-tokens"
      columns={ISSUED_TOKEN_COLUMNS}
    />
  );
}
