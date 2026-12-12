import manifest from '../package.json' with { type: 'json' };

export const COFFRE_VERSION: string = manifest.version;
