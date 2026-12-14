import type { PostgresClient } from '@coffre/db/connect';

const HELD_BACK = 3;

const HYPERDRIVE_CONNECTIONS = { fewest: 5, most: 20 } as const;

export type Connections = { max: number; reserved: number };

function share({ max, reserved }: Connections): number {
  return Math.floor((max - reserved - HELD_BACK) / 2);
}

export function hyperdriveLimit(connections: Connections): number | null {
  const each = share(connections);
  return each < HYPERDRIVE_CONNECTIONS.fewest ? null : Math.min(each, HYPERDRIVE_CONNECTIONS.most);
}

export function cappedLimit(current: number | null | undefined, limit: number): number | null {
  return current === null || current === undefined || current > limit ? limit : null;
}

export function limitReason(connections: Connections, limit: number): string {
  const each = share(connections);
  return (
    `max_connections ${connections.max}, ${connections.reserved} reserved, ${HELD_BACK} kept for the administrator and migrations: ` +
    `${each} each${each > limit ? `, capped at ${limit}` : ''}`
  );
}

export function tooFewConnections(connections: Connections): string {
  const needed = 2 * HYPERDRIVE_CONNECTIONS.fewest + HELD_BACK + connections.reserved;
  return (
    `the database's max_connections is ${connections.max}, ${connections.reserved} of them reserved; Hyperdrive takes at least ${HYPERDRIVE_CONNECTIONS.fewest} ` +
    `for each of coffre's two configs, and setup keeps ${HELD_BACK} for the administrator and migrations: raise max_connections to ${needed} or more, or move to a larger plan`
  );
}

export async function connectionsOf(client: PostgresClient): Promise<Connections> {
  const [row] = await client.unsafe<Connections[]>(
    `SELECT current_setting('max_connections')::int AS max,
            current_setting('superuser_reserved_connections')::int
              + coalesce(current_setting('reserved_connections', true), '0')::int AS reserved`,
  );
  if (!row) throw new Error('Postgres did not report its connection limits');
  return row;
}
