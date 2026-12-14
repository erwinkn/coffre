import { spawn } from 'node:child_process';

export function openBrowser(url: string, platform: NodeJS.Platform = process.platform): void {
  const [command, ...args]: [string, ...string[]] =
    platform === 'darwin' ? ['open', url] : platform === 'win32' ? ['cmd', '/c', 'start', '', url] : ['xdg-open', url];
  try {
    const child = spawn(command, args, { stdio: 'ignore', detached: true });
    child.on('error', () => {});
    child.unref();
  } catch {
    return;
  }
}

export function localCallback(text: string, port: number, path: string, params: readonly string[]): URL | string {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return 'that is not an address: paste the whole one your browser shows';
  }
  if (url.protocol !== 'http:' || (url.hostname !== 'localhost' && url.hostname !== '127.0.0.1')) {
    return `that is not a localhost address: paste the one that starts http://localhost:${port}`;
  }
  if (url.port !== String(port) || url.pathname !== path) return `that is not this step's address: it starts http://localhost:${port}${path}`;
  const missing = params.filter((param) => !url.searchParams.get(param));
  if (missing.length > 0) return `that address has no ${missing.join(' or ')}: paste it whole`;
  return url;
}
