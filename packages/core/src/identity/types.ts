export type Principal =
  | {
      type: 'user';
      id: string;
      email: string;
      subject: string;
    }
  | {
      type: 'service';
      id: string;
      commonName: string;
    };

export interface IdentityVerifier {
  verify(token: string, request?: { sourceIp: string | null; recall?: boolean }): Promise<Principal>;
}

export const ACCESS_JWT_HEADER = 'cf-access-jwt-assertion';

export type AccessVerifierConfig = {
  issuer: string;
  jwksUrl: string;
  audience: string;
  clockToleranceSeconds?: number;
};
