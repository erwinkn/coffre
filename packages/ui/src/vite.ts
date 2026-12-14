import { parseJson, type JsonObject } from '@coffre/client';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { searchForWorkspaceRoot, type Plugin } from 'vite';

const isRecord = (value: unknown): value is JsonObject =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function versionDrift(root: string): string[] {
  const own = parseJson(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  const ownVersion = isRecord(own) && typeof own.version === 'string' ? own.version : '';
  const peers = isRecord(own) && isRecord(own.peerDependencies) ? own.peerDependencies : {};
  const from = createRequire(join(root, 'package.json'));
  return Object.entries(peers).flatMap(([name, wanted]) => {
    if (typeof wanted !== 'string') return [];
    let installed: string;
    try {
      const pkg = parseJson(readFileSync(from.resolve(`${name}/package.json`), 'utf8'));
      installed = isRecord(pkg) && typeof pkg.version === 'string' ? pkg.version : '';
    } catch {
      return [`${name} ${wanted} is not installed`];
    }
    return installed === wanted ? [] : [`${name} is ${installed}, and @coffre/ui ${ownVersion} is built for ${wanted}`];
  });
}

export function coffre(): Plugin {
  return {
    name: 'coffre',
    config(config) {
      return {
        server: { fs: { allow: [searchForWorkspaceRoot(resolve(config.root ?? '')), fileURLToPath(new URL('..', import.meta.url))] } },
        ssr: { noExternal: true },
        build: {
          assetsDir: '_coffre/assets',
          assetsInlineLimit: (file: string) => (/\.woff2?$/.test(file) ? false : undefined),
        },
      };
    },
    configResolved(config) {
      if (config.command !== 'build') return;
      const drift = versionDrift(config.root);
      if (drift.length > 0) {
        throw new Error(
          `coffre's pages need the versions they were built with: ${drift.join('; ')}. ` +
            '`coffre update` pins them all, or set them by hand, exactly, in package.json',
        );
      }
    },
  };
}
