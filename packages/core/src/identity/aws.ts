import { oldestMatching, policyOf, type ExchangeRefused, type ProofBinding } from './proofs.ts';
import { PROFILE_URNS } from './workloads.ts';

export type CallerIdentity = { account: string; arn: string; userId: string };

export type AwsIdentity = { account: string; roleId: string; arn: string; role: string; session: string };

const ACCOUNT = /^\d{12}$/;
const ASSUMED_ROLE = /^arn:aws:sts::(\d{12}):assumed-role\/([\w+=,.@-]{1,64})\/([\w+=,.@-]{2,64})$/;
const ROLE_SESSION = /^(AROA[A-Z0-9]{8,124}):([\w+=,.@-]{2,64})$/;

export function assumedRole(identity: CallerIdentity): AwsIdentity | ExchangeRefused {
  if (!ACCOUNT.test(identity.account)) return { refused: 'malformed' };
  const role = ASSUMED_ROLE.exec(identity.arn);
  const session = ROLE_SESSION.exec(identity.userId);
  if (role === null || session === null) return { refused: 'no_match' };
  if (role[1] !== identity.account || session[2] !== role[3]) return { refused: 'malformed' };
  return { account: identity.account, roleId: session[1]!, arn: identity.arn, role: role[2]!, session: role[3]! };
}

export function awsClaims(identity: AwsIdentity): { account: string; role_id: string } {
  return { account: identity.account, role_id: identity.roleId };
}

export function matchAwsAnswer<B extends ProofBinding>(answer: CallerIdentity, bindings: readonly B[]): { binding: B; claims: Record<string, string> } | ExchangeRefused {
  const candidates = bindings.filter((binding) => binding.profile === 'aws' && binding.issuer === PROFILE_URNS.aws && policyOf(binding) != null);
  if (candidates.length === 0) return { refused: 'no_match' };
  const identity = assumedRole(answer);
  if ('refused' in identity) return identity;
  const binding = oldestMatching(candidates, awsClaims(identity));
  if (binding === null) return { refused: 'no_match' };
  return { binding, claims: { ...awsClaims(identity), arn: identity.arn, session: identity.session } };
}
