import { defineSignin, lifetime, type McpOptions, type SigninConfig, type WorkloadsOptions } from './signin/config.ts';
import type { SigninProvider } from './signin/types.ts';
import type { AccessVerifierConfig } from './types.ts';

export type AuthConfig =
  | {
      mode: 'signin';
      signin: SigninConfig;
    }
  | {
      mode: 'cloudflare';
      access: AccessVerifierConfig;
      browserSessionHours: number;
    };

export type Auth = {
  resolve(publicUrl: string): AuthConfig;
};

function httpsOrigin(what: string, value: string): URL {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${what} must be an absolute URL`);
  }
  if (
    url.protocol !== 'https:' ||
    url.username !== '' ||
    url.password !== '' ||
    url.pathname !== '/' ||
    url.search !== '' ||
    url.hash !== ''
  ) {
    throw new Error(`${what} must be an HTTPS origin, with no path, query or credentials`);
  }
  return url;
}

function checkAudience(audience: string): string {
  if (audience.length === 0 || audience.length > 64 || /\s/.test(audience)) {
    throw new Error('the Access audience must be a non-whitespace Access AUD tag of at most 64 characters');
  }
  return audience;
}

export function cloudflareAccess(options: { teamDomain: string; audience: string; browserSessionHours?: number }): Auth {
  const domain = options.teamDomain.trim();
  const issuerUrl = httpsOrigin('the Access team domain', domain.includes('://') ? domain : `https://${domain}`);
  if (
    issuerUrl.port !== '' ||
    !issuerUrl.hostname.endsWith('.cloudflareaccess.com') ||
    issuerUrl.hostname === 'cloudflareaccess.com'
  ) {
    throw new Error('the Access team domain must be <team>.cloudflareaccess.com');
  }
  const issuer = issuerUrl.origin;
  const config: AuthConfig = {
    mode: 'cloudflare',
    access: {
      issuer,
      jwksUrl: `${issuer}/cdn-cgi/access/certs`,
      audience: checkAudience(options.audience.trim()),
    },
    browserSessionHours: lifetime(options.browserSessionHours, 'browserSessionHours', 12, 24 * 7),
  };
  return { resolve: () => config };
}

export type SigninOptions = {
  providers: SigninProvider[];
  title?: string;
  note?: string;
  browserSessionHours?: number;
  cliSessionDays?: number;
  workloads?: WorkloadsOptions;
  mcp?: McpOptions;
};

export function signin(options: SigninOptions): Auth {
  defineSignin({ ...toSignin(options), publicUrl: 'http://127.0.0.1' });
  return {
    resolve: (publicUrl) => ({ mode: 'signin', signin: defineSignin({ ...toSignin(options), publicUrl }) }),
  };
}

function toSignin(options: SigninOptions) {
  const page = {
    ...(options.title === undefined ? {} : { title: options.title }),
    ...(options.note === undefined ? {} : { note: options.note }),
  };
  return {
    providers: options.providers,
    ...(options.title === undefined && options.note === undefined ? {} : { page }),
    ...(options.browserSessionHours === undefined ? {} : { browserSessionHours: options.browserSessionHours }),
    ...(options.cliSessionDays === undefined ? {} : { cliSessionDays: options.cliSessionDays }),
    ...(options.workloads === undefined ? {} : { workloads: options.workloads }),
    ...(options.mcp === undefined ? {} : { mcp: options.mcp }),
  };
}
