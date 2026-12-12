export {
  cloudflareAccess,
  github,
  githubApp,
  google,
  microsoft,
  oidc,
  signin,
  SigninError,
  type Auth,
  type GitHubApp,
  type GitHubAppOptions,
  type PendingSignin,
  type RateLimiter,
  type WorkloadLimits,
  type WorkloadsOptions,
  type SigninBrand,
  type SigninErrorCode,
  type SigninOptions,
  type SigninProfile,
  type SigninProvider,
} from '@coffre/core/identity';
export type { Vault } from '@coffre/core/vault';
export type { ProxyOptions } from './proxy.ts';
export type { CoffreConfig } from './config.ts';
