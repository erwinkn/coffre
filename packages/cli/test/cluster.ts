import { postgresClient, quoteIdentifier, type PostgresClient } from '@coffre/db/connect';

export const CLUSTER = process.env.COFFRE_TEST_SETUP_CLUSTER;
export const OTHER_CLUSTER = process.env.COFFRE_TEST_SETUP_OTHER_CLUSTER;
export const SMALL_CLUSTER = process.env.COFFRE_TEST_SETUP_SMALL_CLUSTER;
export const needsCluster = { skip: CLUSTER === undefined && 'needs a disposable cluster: scripts/test-setup.sh' };

export async function asSuperuser<T>(database: string, work: (client: PostgresClient) => Promise<T>, cluster = CLUSTER): Promise<T> {
  const client = postgresClient(`${cluster}/${database}`, { max: 1 });
  try {
    return await work(client);
  } finally {
    await client.end();
  }
}

export async function connects(url: string): Promise<boolean> {
  const client = postgresClient(url, { max: 1 });
  try {
    await client.unsafe('SELECT count(*) FROM principals');
    return true;
  } catch {
    return false;
  } finally {
    await Promise.allSettled([client.end()]);
  }
}

export async function emptyCluster(cluster = CLUSTER): Promise<void> {
  await asSuperuser('postgres', async (client) => {
    for (const { datname } of await client.unsafe<{ datname: string }[]>("SELECT datname FROM pg_database WHERE datname LIKE 'setup\\_%'")) {
      await client.unsafe(`DROP DATABASE ${quoteIdentifier(datname)} WITH (FORCE)`);
    }
    await client.unsafe('DROP ROLE IF EXISTS coffre_runtime, coffre_vault_runtime, coffre_app, coffre_vault, coffre_backup, coffre_backup_login, setup_owner, setup_deployer, setup_reporting');
  }, cluster);
}

export async function database(name: string, as: 'superuser' | 'owner'): Promise<string> {
  if (as === 'superuser') {
    await asSuperuser('postgres', (client) => client.unsafe(`CREATE DATABASE ${name}`));
    return `${CLUSTER}/${name}`;
  }
  await asSuperuser('postgres', (client) => client.unsafe("CREATE ROLE setup_owner LOGIN CREATEROLE CREATEDB PASSWORD 'owner-only-p4ss'"));
  const owner = new URL(CLUSTER!);
  owner.username = 'setup_owner';
  owner.password = 'owner-only-p4ss';
  const client = postgresClient(`${owner.href.replace(/\/$/, '')}/postgres`, { max: 1 });
  try {
    await client.unsafe(`CREATE DATABASE ${name}`);
  } finally {
    await client.end();
  }
  return `${owner.href.replace(/\/$/, '')}/${name}`;
}
