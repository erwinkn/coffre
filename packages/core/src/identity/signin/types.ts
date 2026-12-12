export type SigninProfile = {
  subject: string;
  emails: string[];
  name: string | null;
};

export type PendingSignin = {
  state: string;
  codeVerifier: string;
  nonce: string | null;
};

export type SigninErrorCode =
  | 'provider_denied'
  | 'state_mismatch'
  | 'invalid_response'
  | 'provider_unavailable'
  | 'no_verified_email'
  | 'wrong_domain'
  | 'not_in_organization';

export class SigninError extends Error {
  readonly code: SigninErrorCode;
  constructor(code: SigninErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export type ProviderOptions = {
  fetch?: typeof fetch;
};

export type SigninBrand = 'github' | 'google' | 'microsoft' | 'oidc';

export interface SigninProvider {
  readonly id: string;
  readonly issuer: string;
  readonly label: string;
  readonly brand: SigninBrand;
  start(redirectUri: string, options?: { loginHint?: string }): Promise<{
    url: URL;
    pending: PendingSignin;
  }>;
  finish(callbackUrl: URL, redirectUri: string, pending: PendingSignin): Promise<SigninProfile>;
}
