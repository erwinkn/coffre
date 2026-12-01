/**
 * What went wrong with a sign-in, in words. The callback redirects with a
 * code rather than a sentence so the URL stays short and nothing the provider
 * said is reflected into the page.
 */
const MESSAGES: Record<string, string> = {
  provider_denied: 'The sign-in was cancelled, or the provider refused it.',
  state_mismatch:
    'This sign-in expired or was started in another tab. Start again from this page.',
  invalid_response:
    'The provider answered in a way coffre could not verify. Try again; if it keeps happening, tell whoever runs coffre.',
  provider_unavailable: 'The provider could not be reached. Try again in a moment.',
  no_verified_email:
    'That account has no verified email address, so coffre cannot match it to an invitation.',
  wrong_domain: 'That account is outside the organization this instance belongs to.',
  not_in_organization:
    'That GitHub account is not a member of the required organization, or coffre cannot see its members. If it is a member, grant coffre access to the organization when GitHub asks, or ask whoever runs coffre to install its GitHub App there with the Members organization permission, read-only, and to approve that permission on the installation.',
  not_registered:
    'Nobody has invited that account’s email address. Ask an owner to add you under Users, then sign in again.',
  deactivated: 'Your access to this coffre was removed. Ask an owner if that is a mistake.',
  account_mismatch:
    'Your email already signs in with a different account. Use that one, then link this account from your account page.',
  already_linked: 'That account is already linked to someone else.',
  tampered:
    'Your access record failed coffre’s integrity check: it was changed outside coffre. An owner must remove you and add you again.',
  unknown_provider: 'That sign-in option is not configured here.',
  link_session: 'Your session changed while linking. Sign in again, then retry.',
  fresh_check_required: 'Linking an account needs a recent passkey check. Link it again, and confirm it’s you with your passkey when asked.',
  add_passkey: 'Linking an account needs a passkey. Link it again, and add a passkey when asked.',
};

export function signinErrorMessage(code: string | undefined): string | null {
  if (code === undefined) return null;
  return MESSAGES[code] ?? 'The sign-in did not complete. Try again.';
}

export type LoginSearch = { next?: string; error?: string };

/**
 * `/login`'s search: where to resume after signing in, same-origin paths
 * only, since an absolute URL accepted here would make the sign-in page an
 * open redirect; and the sign-in's `error`, shown once, then taken out of
 * the URL.
 */
export function loginSearch(search: Record<string, unknown>): LoginSearch {
  const out: LoginSearch = {};
  const { next, error } = search;
  if (typeof next === 'string' && next.startsWith('/') && !next.startsWith('//')) out.next = next;
  if (typeof error === 'string' && /^[a-z_]{1,40}$/.test(error)) out.error = error;
  return out;
}
