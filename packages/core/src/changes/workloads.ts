import type { CredentialScope } from '../access.ts';
import type { CallerIdentity } from '../identity/aws.ts';
import type { VerifiedUnder } from '../identity/proofs.ts';
import type { BindingFields } from '../schemas.ts';
import type { Issued } from './signin.ts';

export type WorkloadChanges = EnrollmentChanges | TokenExchange | WorkloadSignin | WorkloadRenew | TokenBind | TokenUnbind;

export type EnrollmentChanges = EnrollmentMint | EnrollmentPromote | EnrollmentTripwire;
export type EnrollmentMint = { op: 'enrollment.mint'; member: string; binding: string; codeHash: string; codeHint: string; expiresAt?: string };
export type EnrollmentPromote = { op: 'enrollment.promote'; member: string; binding: string; enrollment: string };
export type EnrollmentTripwire = { op: 'enrollment.tripwire'; enrollment: string };

export type WorkloadAnswers = {
  'enrollment.mint': { id: string; binding: string; codeHint: string; scope: CredentialScope; createdAt: string; expiresAt: string };
  'enrollment.promote': { promoted: string; superseded: string[]; promotedAt: string };
  'enrollment.tripwire': { contended: boolean; frozen: boolean };
  'token.exchange': Exchanged;
  'workload.signin': Session;
  'workload.renew': Renewed;
  'token.bind': Bound;
  'token.unbind': { binding: string };
};

export type WorkloadsUnasked = 'token.exchange' | 'workload.signin' | 'enrollment.tripwire';

export type TokenExchange = { op: 'token.exchange'; service: string; token: string; under: VerifiedUnder; publicUrl: string; credential: string };

export type Exchanged = Issued & { binding: string };

export type WorkloadProof = { oidc: { token: string; under: VerifiedUnder } } | { aws: CallerIdentity } | { kind: 'enrollment'; codeHash: string };

export type WorkloadSignin = { op: 'workload.signin'; service: string; proof: WorkloadProof; key: string; publicUrl: string; credential: string };

export type Session = Issued & { binding: string; enrollmentId?: string; notAfter: string; places: string[] };

export type WorkloadRenew = { op: 'workload.renew' };

export type Renewed = { expiresAt: string } & ({ enrollmentId: string; binding: string } | { enrollmentId?: never; binding?: never });

export type NewBinding = {
  profile: string;
  issuer: string | null;
  claims: BindingFields;
  keys: { uri: string } | { jwks: unknown };
  policy: BindingFields | null;
  scope: Record<string, string> | null;
  label: string | null;
  replaces: string[];
  only?: boolean;
};

export type TokenBind = { op: 'token.bind'; member: string } & ({ binding: NewBinding } | { keys: { issuer: string; jwks: unknown } });

export type Bound = { bindings: { id: string; scope: Record<string, string>; withheld: string[] }[]; replaced: string[] };

export type TokenUnbind = { op: 'token.unbind'; member: string; binding: string };
