import { parseArgs } from 'node:util';

import { migrateDatabase } from './migrate.ts';

const url = process.env.DATABASE_URL?.trim();
if (!url) throw new Error('DATABASE_URL is required');
const { values } = parseArgs({ options: { 'backup-login': { type: 'string' } }, strict: true });
const backupLogin = values['backup-login'];
await migrateDatabase(url, backupLogin === undefined ? {} : { backupLogin });
console.log('database schema is up to date');
