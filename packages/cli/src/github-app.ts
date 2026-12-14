import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { isJsonObject } from '@coffre/client';

import { messageOf, portOf, responseObject } from './boundary.ts';
import { localCallback, openBrowser } from './browser.ts';
import type { Link } from './cloudflare.ts';
import type { Step } from './steps.ts';

export type GitHub = { web: string; api: string };

export const GITHUB: GitHub = { web: 'https://github.com', api: 'https://api.github.com' };

export type GitHubApp = { clientId: string; clientSecret: string; slug: string; url: string; settings: string };

const LOGO = fileURLToPath(new URL('../assets/github-app-logo.png', import.meta.url));

export function logoPath(dir: string): string {
  const pinned = join('node_modules', '@coffre', 'cli', 'assets', 'github-app-logo.png');
  return existsSync(join(dir, pinned)) ? pinned : LOGO;
}

export function appSettings(github: GitHub, slug: string, owner?: { login?: string; type?: string }): string {
  const under = owner?.type === 'Organization' && owner.login !== undefined ? `organizations/${owner.login}/` : '';
  return `${github.web}/${under}settings/apps/${slug}`;
}

const NAME_LIMIT = 34;

export function appName(address: string): string {
  return `coffre-${address.replace(/\./g, '-')}`.slice(0, NAME_LIMIT).replace(/-+$/, '');
}

export function appManifest(publicUrl: string, redirect: string) {
  return {
    name: appName(new URL(publicUrl).host),
    url: publicUrl,
    redirect_url: redirect,
    callback_urls: [`${publicUrl}/auth/callback/github`],
    public: false,
    default_permissions: { emails: 'read' },
    hook_attributes: { url: publicUrl, active: false },
  };
}

const escape = (text: string) => text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;');

function page(title: string, body: string): string {
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${title}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:20vh auto;padding:0 1.5rem;color:#1f2328}h1{font-size:1.25rem;font-weight:600}p{color:#59636e}button{font:inherit;padding:.4rem 1rem}</style>
${body}`;
}

export function manifestPage(github: GitHub, manifest: object, state: string): string {
  const action = `${github.web}/settings/apps/new?state=${encodeURIComponent(state)}`;
  return page(
    'coffre: to GitHub',
    `<h1>Taking you to GitHub</h1><p>to create coffre's GitHub App.</p>
<form method="post" action="${escape(action)}"><input type="hidden" name="manifest" value="${escape(JSON.stringify(manifest))}"><noscript><button>Continue to GitHub</button></noscript></form>
<script>document.forms[0].submit()</script>`,
  );
}

export function manifestAddress(github: GitHub, manifest: object, state: string): string {
  const action = `${github.web}/settings/apps/new?state=${encodeURIComponent(state)}`;
  const value = JSON.stringify(manifest).replace(/&/g, '&amp;').replace(/'/g, '&#39;');
  const html = `<form method=post action="${escape(action)}"><input type=hidden name=manifest value='${value}'></form><script>document.forms[0].submit()</script>`;
  return `data:text/html,${html.replace(/[%#\s]/g, (c) => encodeURIComponent(c))}`;
}

export async function convert(github: GitHub, code: string): Promise<GitHubApp> {
  const response = await fetch(`${github.api}/app-manifests/${encodeURIComponent(code)}/conversions`, {
    method: 'POST',
    headers: { accept: 'application/vnd.github+json', 'user-agent': 'coffre-setup', 'x-github-api-version': '2022-11-28' },
  });
  const made = await responseObject(response);
  if (!response.ok || typeof made?.client_id !== 'string' || typeof made.client_secret !== 'string') {
    throw new Error(`GitHub answered ${response.status}${typeof made?.message === 'string' ? `: ${made.message}` : ''}`);
  }
  const slug = typeof made.slug === 'string' ? made.slug : '';
  const owner = isJsonObject(made.owner) && typeof made.owner.login === 'string' && typeof made.owner.type === 'string'
    ? { login: made.owner.login, type: made.owner.type } : undefined;
  return { clientId: made.client_id, clientSecret: made.client_secret, slug, url: typeof made.html_url === 'string' ? made.html_url : '', settings: appSettings(github, slug, owner) };
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(portOf(server)));
  });
}

export async function createGitHubApp(step: Step, say: { aside: (text: string) => void; link: Link }, github: GitHub, publicUrl: string): Promise<GitHubApp> {
  const state = randomBytes(16).toString('base64url');
  const done = new AbortController();
  let app: GitHubApp | null = null;
  let manifest: object = {};
  const take = async (url: URL): Promise<string | null> => {
    if (app !== null) return null;
    if (url.searchParams.get('state') !== state) return 'that address is from another run of setup: create the app from this one';
    try {
      const code = url.searchParams.get('code');
      if (!code) return 'that address has no code';
      app = await convert(github, code);
    } catch (error) {
      return `GitHub did not take its code: ${messageOf(error)}`;
    }
    done.abort();
    return null;
  };
  const server = createServer((request, response) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    const send = (status: number, html: string) => response.writeHead(status, { 'content-type': 'text/html; charset=utf-8' }).end(html);
    if (url.pathname === '/') return send(200, manifestPage(github, manifest, state));
    if (url.pathname !== '/created') return send(404, page('coffre', '<h1>Not here</h1>'));
    void take(url).then((error) =>
      error === null
        ? send(200, page("coffre's GitHub App", "<h1>coffre's GitHub App is made</h1><p>Back to your terminal: setup carries on there.</p>"))
        : send(400, page('coffre', `<h1>Not made</h1><p>${escape(error)}</p>`)),
    );
    return undefined;
  });
  const port = await listen(server);
  try {
    const here = `http://127.0.0.1:${port}/`;
    manifest = appManifest(publicUrl, `${here}created`);
    say.aside("coffre's GitHub App may read the email addresses of whoever signs in with it, and nothing else.");
    say.link("If no browser opened, create it at", here);
    say.link('From a browser on another machine, open this address instead:', manifestAddress(github, manifest, state));
    openBrowser(here);
    step.note("GitHub: create coffre's app in your browser; its name is yours to change");
    await step.paste(
      'If your browser shows an error at a localhost address, paste that address here:',
      async (text) => {
        const url = localCallback(text, port, '/created', ['code', 'state']);
        return typeof url === 'string' ? url : take(url);
      },
      done.signal,
    );
    if (app === null) throw new Error('GitHub did not create an app');
    return app;
  } finally {
    server.closeAllConnections();
    server.close();
  }
}
