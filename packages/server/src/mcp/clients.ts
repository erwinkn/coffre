import { ClientInvalid, clientFromDocument, isClientIdUrl, type ClientMetadata } from '@coffre/core/mcp';

import { REGISTERED, type RegisteredClient } from '../db/queries/mcp.ts';
import { FetchRefused, type WorkloadTransport } from '../workloads/transport.ts';

const DOCUMENT_MS = 10 * 60 * 1000;
const MAX_DOCUMENTS = 200;

const documents = new Map<string, { at: number; client: ClientMetadata }>();

export type Fetching = { transport: WorkloadTransport; allowLoopback: boolean };

export function wouldFetch(clientId: string, allowLoopback: boolean, now = Date.now()): boolean {
  if (!isClientIdUrl(clientId, { allowLoopback })) return false;
  const kept = documents.get(clientId);
  return kept === undefined || now - kept.at >= DOCUMENT_MS;
}

export async function resolveClient(deps: Fetching, clientId: string, registered: RegisteredClient | null): Promise<ClientMetadata> {
  if (isClientIdUrl(clientId, { allowLoopback: deps.allowLoopback })) {
    const now = Date.now();
    const kept = documents.get(clientId);
    if (kept !== undefined && now - kept.at < DOCUMENT_MS) return kept.client;
    let document: unknown;
    try {
      document = await deps.transport.json(new URL(clientId));
    } catch (error) {
      if (error instanceof FetchRefused) throw new ClientInvalid(`the client's metadata document, ${error.message}`);
      throw error;
    }
    const client = clientFromDocument(clientId, document);
    documents.delete(clientId);
    documents.set(clientId, { at: now, client });
    while (documents.size > MAX_DOCUMENTS) documents.delete(documents.keys().next().value!);
    return client;
  }
  if (REGISTERED.test(clientId) && registered !== null) {
    return { clientId, name: registered.name, host: null, redirectUris: registered.redirectUris, registration: 'dcr' };
  }
  throw new ClientInvalid('the client_id is neither the HTTPS URL of a client metadata document nor a client registered here');
}

export function forgetDocuments(): void {
  documents.clear();
}
