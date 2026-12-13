import { createHash, randomBytes } from 'node:crypto';

import type { AuditEntryView, JsonObject } from '@coffre/client';

import { bearer, jsonRequest } from '../browser.ts';
import { using } from '../database.ts';
import type { Deployment } from '../harness.ts';
import { expect } from '../report.ts';
import { awaitAudit, expectMatrix, expectRefused, MCP_ENVELOPE, mcpClient, mcpRequest, readJson, sameJson } from './oracle.ts';
import { canary, DEV, deviceLogin, personaOn, PROD, PROJECT, valuesIn, type Canaries, type People, type Person } from './people.ts';
import { logBodies } from './storage.ts';

const NAME = 'Conformance MCP client';
const REDIRECT = 'http://127.0.0.1:33418/callback';
const STATE = '1e5';

type Tokens = { access_token: string; refresh_token: string; scope: string; token_type: string; expires_in: number };

const base64url = (bytes: Buffer) => bytes.toString('base64url');
const token = (deployment: Deployment, fields: Record<string, string>): Promise<Response> =>
  fetch(`${deployment.origin}/api/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields) });

async function register(deployment: Deployment): Promise<string> {
  return (await readJson(await fetch(`${deployment.origin}/api/oauth/register`, jsonRequest('POST', { client_name: NAME, redirect_uris: [REDIRECT] })))).client_id as string;
}

async function connect(deployment: Deployment, person: Person, clientId: string, scope = 'read', ticked = scope.split(' ')): Promise<{ code: string; verifier: string }> {
  const verifier = base64url(randomBytes(32));
  const request = {
    client_id: clientId, redirect_uri: REDIRECT, response_type: 'code',
    code_challenge: base64url(createHash('sha256').update(verifier).digest()), code_challenge_method: 'S256',
    state: STATE, scope, resource: `${deployment.origin}/mcp`,
  };
  const view = await person.api.oauth.describe(request);
  expect(view.status === 'ready', 'the consent page refused a good request', view);
  expect(view.client.registration === 'dcr' && view.client.name === NAME && view.scopes.join(' ') === scope && view.loopbackOnly, 'the consent page does not show the registered client as it is', view);
  const { redirect } = await person.api.oauth.decide({ request, approve: true, scopes: ticked });
  const back = new URL(redirect);
  expect(`${back.origin}${back.pathname}` === REDIRECT, `the answer went to ${back.origin}${back.pathname}, not the redirect`, redirect);
  expect(back.searchParams.get('state') === STATE && back.searchParams.get('iss') === deployment.origin, 'the answer does not carry the state as sent and the issuer', redirect);
  const code = back.searchParams.get('code');
  expect(code !== null, 'an approval carried no code', redirect);
  return { code, verifier };
}

async function redeem(deployment: Deployment, clientId: string, { code, verifier }: { code: string; verifier: string }): Promise<Tokens> {
  const answer = await token(deployment, { grant_type: 'authorization_code', code, code_verifier: verifier, redirect_uri: REDIRECT, client_id: clientId, resource: `${deployment.origin}/mcp` });
  const body = await readJson(answer);
  expect(answer.status === 200 && typeof body.access_token === 'string' && typeof body.refresh_token === 'string', `redeeming the code answered ${answer.status}`, body);
  expect(answer.headers.get('cache-control') === 'no-store', 'tokens were answered without cache-control: no-store');
  return body as Tokens;
}

async function invalidGrant(deployment: Deployment, what: string, fields: Record<string, string>): Promise<void> {
  const answer = await token(deployment, fields);
  const body = await readJson(answer);
  expect(answer.status === 400 && body.error === 'invalid_grant', `${what} answered ${answer.status}, not invalid_grant`, body);
}

export async function discovers(deployment: Deployment, access: string): Promise<boolean> {
  const { response, body } = await mcpClient(deployment, access).call('server/discover');
  if (response.status === 401) return false;
  expect(response.status === 200 && Array.isArray((body.result as { supportedVersions?: unknown } | undefined)?.supportedVersions), `server/discover answered ${response.status}`, body);
  return true;
}

async function crossSiteApproval(person: Person, path: string, body: JsonObject): Promise<void> {
  const response = await person.browser.fetch(path, jsonRequest('POST', body, { origin: 'https://attacker.example', 'sec-fetch-site': 'cross-site' }));
  expect(response.status === 403, `another site's approval answered ${response.status}, not 403`);
}

export async function connectedApp(deployment: Deployment, person: Person): Promise<string> {
  const clientId = await register(deployment);
  return (await redeem(deployment, clientId, await connect(deployment, person, clientId))).access_token;
}

export async function mcpConnect(deployment: Deployment, people: People): Promise<string> {
  const { origin } = deployment;
  const anonymous = await mcpRequest(deployment, {});
  const challenge = anonymous.headers.get('www-authenticate') ?? '';
  expect(anonymous.status === 401, `/mcp answered ${anonymous.status} without a token, not 401`);
  expect(challenge.includes(`resource_metadata="${origin}/.well-known/oauth-protected-resource/mcp"`) && challenge.includes('scope="read"'), "the 401's challenge does not name the resource metadata and Read", challenge);
  const resource = await readJson(await fetch(`${origin}/.well-known/oauth-protected-resource/mcp`));
  expect(resource.resource === `${origin}/mcp` && (resource.authorization_servers as unknown[] | undefined)?.[0] === origin, 'the protected resource metadata does not name /mcp and coffre as its issuer', resource);
  const server = await readJson(await fetch(`${origin}/.well-known/oauth-authorization-server`));
  expect(server.issuer === origin && server.authorization_endpoint === `${origin}/oauth/authorize`, 'the authorization server metadata is wrong', server);
  for (const [field, value] of [['code_challenge_methods_supported', 'S256'], ['token_endpoint_auth_methods_supported', 'none'], ['grant_types_supported', 'refresh_token']] as const) {
    expect((server[field] as unknown[] | undefined)?.includes(value), `the authorization server metadata leaves ${value} out of ${field}`, server);
  }
  expect(server.client_id_metadata_document_supported === true, 'the authorization server metadata does not offer metadata documents', server);

  const registered = await fetch(`${origin}/api/oauth/register`, jsonRequest('POST', { client_name: NAME, redirect_uris: [REDIRECT, 'conformance-app://callback'], token_endpoint_auth_method: 'none' }));
  const client = await readJson(registered);
  expect(registered.status === 201 && typeof client.client_id === 'string', `registering answered ${registered.status}`, client);
  expect(sameJson(client.redirect_uris, [REDIRECT]), 'the registration kept a redirect it should have left out', client);
  const clientId = client.client_id as string;

  const page = await people.reader.browser.fetch(`/oauth/authorize?${new URLSearchParams({ client_id: clientId, redirect_uri: REDIRECT })}`);
  expect(page.status === 200, `the consent page answered ${page.status}`);
  await crossSiteApproval(people.reader, '/api/oauth/authorizations', { request: { client_id: clientId, redirect_uri: REDIRECT }, approve: true });

  const first = await redeem(deployment, clientId, await connect(deployment, people.reader, clientId));
  expect(first.access_token.startsWith('coffre_mcp_') && first.refresh_token.startsWith('coffre_mcr_') && first.scope === 'read', 'the tokens are not the shapes and scope coffre issues', { scope: first.scope });
  expect(await discovers(deployment, first.access_token), 'a fresh access token was refused at /mcp');

  expect((await fetch(`${origin}/api/me`, { headers: { authorization: `Bearer ${first.access_token}` } })).status === 401, 'an MCP token at /api did not answer 401');
  expect((await mcpRequest(deployment, { authorization: `Bearer ${people.leaver.cliToken}` })).status === 401, 'a CLI session at /mcp did not answer 401');
  expect((await people.reader.browser.fetch('/mcp', jsonRequest('POST', { jsonrpc: '2.0', id: 1, method: 'server/discover' }, { origin }))).status === 401, "a browser's cookie at /mcp did not answer 401");
  expect((await mcpRequest(deployment, { authorization: `Bearer ${first.access_token}`, origin: 'https://attacker.example' })).status === 403, "/mcp did not answer 403 to another site's page");

  const rotated = await token(deployment, { grant_type: 'refresh_token', refresh_token: first.refresh_token, client_id: clientId });
  const next = (await readJson(rotated)) as Tokens;
  expect(rotated.status === 200 && next.refresh_token !== first.refresh_token, `refreshing answered ${rotated.status}, or the same refresh token`);
  expect(await discovers(deployment, next.access_token), 'a refreshed access token was refused');
  await invalidGrant(deployment, 'a replaced refresh token', { grant_type: 'refresh_token', refresh_token: first.refresh_token, client_id: clientId });
  await invalidGrant(deployment, 'the current refresh token, after a reuse', { grant_type: 'refresh_token', refresh_token: next.refresh_token, client_id: clientId });
  for (const started = Date.now(); await discovers(deployment, next.access_token); await new Promise((resolve) => setTimeout(resolve, 250))) {
    expect(Date.now() - started < 3000, `an access token outlived its connection, ended by a reused refresh token, by ${Date.now() - started} ms`);
  }

  const asked = await connect(deployment, people.reader, clientId);
  const second = await redeem(deployment, clientId, asked);
  await invalidGrant(deployment, 'a code redeemed already', { grant_type: 'authorization_code', code: asked.code, code_verifier: asked.verifier, redirect_uri: REDIRECT, client_id: clientId });
  expect(!(await discovers(deployment, second.access_token)), 'an access token outlived its connection, ended by a reused code');

  const third = await redeem(deployment, clientId, await connect(deployment, people.reader, clientId));
  const listed = (await people.reader.api.apps.list()).apps;
  expect(listed.length === 1 && listed[0]!.name === NAME && listed[0]!.registration === 'dcr', 'Connected apps does not list the one live connection', listed);
  await people.reader.api.apps.disconnect(listed[0]!.id);
  expect(!(await discovers(deployment, third.access_token)), 'an access token outlived its disconnection');
  expect((await people.reader.api.apps.list()).apps.length === 0, 'a disconnected app is still listed');

  let mine: AuditEntryView[] = [];
  let counts = {};
  const done = (entries: AuditEntryView[]) => {
    mine = entries.filter((entry) => entry.metadata.client === clientId);
    const count = (action: string) => mine.filter((entry) => entry.action === action && entry.decision === 'allow').length;
    const ended = entries.filter((entry) => entry.action === 'token.revoke' && entry.decision === 'allow' && entry.metadata.kind === 'mcp' && entry.metadata.credential === listed[0]!.id);
    counts = { connect: count('mcp.connect'), token: count('mcp.token'), disconnect: count('mcp.disconnect'), revoked: ended.length };
    return sameJson(counts, { connect: 3, token: 4, disconnect: 2, revoked: 1 });
  };
  const entries = await awaitAudit(people.admin.api, { detail: '1', limit: 500 }, 'the connections, tokens and disconnections on the log', done);
  expect(done(entries), 'the log does not hold each connection, token and disconnection', counts);
  const reasons = mine.filter((entry) => entry.action === 'mcp.disconnect').map((entry) => entry.metadata.reason).sort();
  expect(sameJson(reasons, ['code_reused', 'refresh_reused']), 'the disconnections do not say why', reasons);
  const reader = (entry: AuditEntryView) => entry.actorType === 'user' && entry.actorId === people.reader.email;
  const vault = (entry: AuditEntryView) => entry.actorType === 'system' && entry.actorId === 'vault';
  const counted = mine.filter((entry) => ['mcp.connect', 'mcp.token', 'mcp.disconnect'].includes(entry.action));
  const misnamed = [...counted, ...entries.filter((entry) => entry.action === 'token.revoke' && entry.metadata.credential === listed[0]!.id)]
    .filter((entry) => entry.decision === 'allow' && !(entry.action === 'mcp.disconnect' ? vault(entry) : reader(entry)));
  expect(misnamed.length === 0, "the log names someone else for the reader's connections, or someone for a reuse's disconnect", misnamed.map((e) => `${e.action} ${e.actorType}:${e.actorId}`));
  return '401 and both metadata documents; registered, approved, redeemed and discovered; only at /mcp, and only its token there; a reused refresh token, a reused code and a disconnection each end the connection, and the log says so';
}

type ToolAnswer = {
  resultType?: string;
  structuredContent?: { keys?: { key: string }[]; values?: Record<string, string>; status?: string; approval?: { id: string; url: string } };
  content?: { text?: string }[];
  isError?: boolean;
  inputRequests?: { approve?: { method: string; params: { mode: string; url: string; message: string } } };
  requestState?: string;
};

function tools(deployment: Deployment, canaries: Canaries) {
  const answers: string[] = [];
  const call = async (access: string, tool: string, args: JsonObject, more: JsonObject = {}, capabilities: JsonObject = {}) => {
    const { response, body } = await mcpClient(deployment, access).call('tools/call', { name: tool, arguments: args, ...more }, tool, capabilities);
    answers.push(JSON.stringify(body));
    return { body, status: response.status, challenge: response.headers.get('www-authenticate') ?? '', result: body.result as ToolAnswer | undefined, error: body.error as { code?: number } | undefined };
  };
  const checkAnswers = (message: string): void => {
    const leaked = Object.entries(canaries).filter(([, value]) => answers.some((answer) => answer.includes(value))).map(([path]) => path);
    expect(leaked.length === 0, message, leaked);
  };
  return { answers, call, checkAnswers };
}

export async function mcpRead(deployment: Deployment, people: People, canaries: Canaries): Promise<string> {
  const clientId = await register(deployment);
  const { access_token: access } = await redeem(deployment, clientId, await connect(deployment, people.reader, clientId));
  const { answers, call, checkAnswers } = tools(deployment, canaries);
  const client = mcpClient(deployment, access);

  const discovered = await client.call('server/discover');
  answers.push(JSON.stringify(discovered.body));
  expect(discovered.response.status === 200, `server/discover answered ${discovered.response.status}`, discovered.body);
  const listed = await client.call('tools/list');
  const result = listed.body.result as { tools?: { name: string }[]; cacheScope?: string; ttlMs?: number } | undefined;
  const names = result?.tools?.map((tool) => tool.name) ?? [];
  expect(names.includes('list_secrets') && !names.includes('run_with_secrets') && !names.includes('create_project') && !names.includes('read_audit_log') && result?.cacheScope === 'private' && typeof result.ttlMs === 'number' && result.ttlMs <= 600_000,
    "tools/list does not list the reader's tools alone, cached for them only and briefly", listed.body);
  const callTool = async (tool: string, args: JsonObject) => {
    const res = await call(access, tool, args);
    expect(res.status === 200, `tools/call ${tool} answered ${res.status}`, res.body);
    return res.result!;
  };
  const keys = ((await callTool('list_secrets', { environment: DEV })).structuredContent?.keys ?? []).map((key) => key.key);
  expect(['API_KEY', 'DATABASE_URL'].every((key) => keys.includes(key)), `list_secrets on ${DEV} does not list its keys`, keys);
  expect((await callTool('list_secrets', { environment: PROD })).isError === true, `the reader listed ${PROD}'s keys through MCP, which they cannot`);
  for (const tool of ['whoami', 'list_projects']) await callTool(tool, {});
  await callTool('secret_history', { secret: `${DEV}/API_KEY` });

  const mismatched = await mcpRequest(deployment, { authorization: `Bearer ${access}`, 'mcp-protocol-version': '2026-07-28', 'mcp-method': 'tools/call', 'mcp-name': 'list_projects' }, 'tools/call', { name: 'whoami', arguments: {}, _meta: MCP_ENVELOPE });
  const mismatch = await readJson(mismatched);
  expect(mismatched.status === 400 && (mismatch.error as { code?: number } | undefined)?.code === -32020, `a Mcp-Name naming another tool answered ${mismatched.status}`, mismatch);

  const initialized = await mcpRequest(deployment, { authorization: `Bearer ${access}` }, 'initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'coffre-conformance', version: '1' } });
  const init = await readJson(initialized);
  expect(initialized.status === 200 && (init.result as { protocolVersion?: string } | undefined)?.protocolVersion === '2025-11-25', `initialize for 2025-11-25 answered ${initialized.status}`, init);
  expect(initialized.headers.get('mcp-session-id') === null, 'initialize minted a session: coffre keeps none');
  const legacy = await mcpRequest(deployment, { authorization: `Bearer ${access}`, 'mcp-protocol-version': '2025-11-25' }, 'tools/call', { name: 'list_secrets', arguments: { environment: DEV } });
  const legacyBody = await readJson(legacy);
  answers.push(JSON.stringify(legacyBody));
  expect(legacy.status === 200 && (legacyBody.result as { isError?: boolean } | undefined)?.isError !== true, `a 2025-11-25 tools/call answered ${legacy.status}`, legacyBody);

  checkAnswers('a Read tool answered with a secret value');
  const connections = new Set<unknown>();
  const entries = await awaitAudit(people.admin.api, { actor: people.reader.member, detail: '1', limit: 500 }, 'the connection on the log', (list) => {
    for (const entry of list) if (entry.action === 'mcp.connect' && entry.metadata.client === clientId) connections.add(entry.metadata.connection);
    return connections.size > 0;
  });
  expect(connections.size === 1, 'the connection is not in the log under its client', connections.size);
  const own = new Set(['oauth.register', 'mcp.connect', 'mcp.token']);
  const mine = entries.filter((entry) => (entry.metadata.client === clientId && !own.has(entry.action)) || connections.has(entry.metadata.via));
  expect(mine.length === 0, 'a read-only tools/call left an entry under the client', mine.map((entry) => entry.action));
  const waiting = (await using(deployment.database(), logBodies)).filter((body) => (body.detail.client === clientId && !own.has(body.action)) || connections.has(body.detail.via));
  expect(waiting.length === 0, 'a read-only tools/call left an entry under the client, signed or waiting to be', waiting.map((body) => body.action));
  return `on 2026-07-28 and 2025-11-25, the Read tools as the reader: ${DEV} listed, ${PROD} refused, no value in any answer; headers held to the body; no entry for the calls, which read names alone`;
}

export async function mcpChanges(deployment: Deployment, people: People, canaries: Canaries): Promise<string> {
  const { admin } = people;
  const place = `${PROJECT}-mcp/dev`;
  await admin.api.projects.create(`${PROJECT}-mcp`, { name: 'MCP changes' });
  await admin.api.environments.create(place, { name: 'Development' });
  const values = { KEEP: canary(), OLD: canary() };
  for (const [key, value] of Object.entries(values)) canaries[`${place}/${key}`] = value;
  await admin.api.secrets.set(place, values);
  const changer = await personaOn(deployment, admin, 'changer', { [`${PROJECT}-mcp`]: 'maintainer' });
  const clientId = await register(deployment);
  const { call, checkAnswers } = tools(deployment, canaries);
  const archived = async (key: string) => (await admin.api.secrets.history(`${place}/${key}`)).archived;

  const reading = (await redeem(deployment, clientId, await connect(deployment, changer, clientId))).access_token;
  const stepUp = await call(reading, 'archive_secret', { secret: `${place}/OLD` });
  expect(stepUp.status === 403 && stepUp.challenge.includes('error="insufficient_scope"') && stepUp.challenge.includes('scope="read write"'), `archive_secret with Read answered ${stepUp.status}, not a step-up to Write`, stepUp.challenge);
  expect(stepUp.result?.isError === true && stepUp.result.content?.[0]?.text?.includes("ticking Write on coffre's consent page") === true, 'archive_secret with Read does not say, as its result, how to grant Write', stepUp.result);
  expect(!(await archived('OLD')), 'archive_secret with Read archived the secret');

  const granted = await redeem(deployment, clientId, await connect(deployment, changer, clientId, 'read', ['write']));
  expect(granted.scope === 'read write', `a connection ticked Write answered scope "${granted.scope}", not "read write"`, granted.scope);
  const write = granted.access_token;

  const linked = await call(write, 'archive_secret', { secret: `${place}/OLD` });
  const approval = linked.result?.structuredContent?.approval;
  expect(linked.status === 200 && linked.result?.structuredContent?.status === 'pending' && approval?.url === `${deployment.origin}/approvals/${approval?.id}`, 'a change without URL elicitation was not answered with its approval link', linked.result);
  expect(linked.result?.content?.[0]?.text?.includes(approval!.url) === true, 'the link is not in the text the model reads', linked.result);
  expect(!(await archived('OLD')), 'a change was made before its approval');

  await expectRefused("another person opened someone else's approval", people.reader.api.approvals.get(approval!.id), { status: 403 });
  expect((await changer.browser.fetch(`/approvals/${approval!.id}`)).status === 200, 'the approval page did not answer 200');
  const shown = (await changer.api.approvals.get(approval!.id)).approval;
  expect(shown.status === 'pending' && shown.summary === `archive ${place}/OLD` && shown.client.name === NAME, 'the approval page does not show the change asked for', shown);
  await expectRefused('a decision on a change the page did not show was taken', changer.api.approvals.decide(approval!.id, { approve: true, digest: '0'.repeat(64) }), { status: 409 });
  await crossSiteApproval(changer, `/api/approvals/${approval!.id}`, { approve: true, digest: shown.digest });
  const cli = bearer(deployment.origin, await deviceLogin(deployment, changer.browser));
  await expectMatrix([
    ['a CLI session opened an approval', () => cli.approvals.get(approval!.id), { status: 403 }],
    ['a CLI session decided an approval', () => cli.approvals.decide(approval!.id, { approve: true, digest: shown.digest }), { status: 403 }],
  ]);
  expect(!(await archived('OLD')), 'a refused decision changed something');

  const decided = await changer.api.approvals.decide(approval!.id, { approve: true, digest: shown.digest, basis: shown.basis });
  expect(decided.status === 'approved' && (await archived('OLD')), 'Approve did not make the change', decided);
  await expectRefused('an approval was decided twice', changer.api.approvals.decide(approval!.id, { approve: true, digest: shown.digest, basis: shown.basis }), { status: 409 });
  const reported = await call(write, 'archive_secret', { secret: `${place}/OLD`, approval: approval!.id });
  expect(reported.result?.structuredContent?.status === 'approved' && reported.result.isError !== true, 'calling again does not report the approved change', reported.result);

  const elicits = { elicitation: { url: {} } };
  const asked = await call(write, 'rename_secret', { secret: `${place}/KEEP`, newKey: 'KEPT' }, {}, elicits);
  const request = asked.result?.inputRequests?.approve;
  expect(asked.result?.resultType === 'input_required' && request?.method === 'elicitation/create' && request.params.mode === 'url' && typeof asked.result.requestState === 'string', 'a change with URL elicitation was not answered with an input_required URL elicitation', asked.result);
  const id = request!.params.url.split('/').at(-1)!;
  const replayed = await call(write, 'rename_secret', { secret: `${place}/KEEP`, newKey: 'OTHER' }, { requestState: asked.result!.requestState, inputResponses: { approve: { action: 'accept' } } }, elicits);
  expect(replayed.error?.code === -32602, 'a requestState was accepted for another call', replayed);
  expect((await admin.api.secrets.list(place)).keys.some((key) => key.key === 'KEEP'), 'a change was made before its approval');
  const second = (await changer.api.approvals.get(id)).approval;
  expect((await changer.api.approvals.decide(id, { approve: true, digest: second.digest, basis: second.basis })).status === 'approved', 'the second approval was not made');
  const retried = await call(write, 'rename_secret', { secret: `${place}/KEEP`, newKey: 'KEPT' }, { requestState: asked.result!.requestState, inputResponses: { approve: { action: 'accept' } } }, elicits);
  expect(retried.result?.structuredContent?.status === 'approved', 'the retry does not report the approved change', retried.result);

  const typed = canary();
  canaries[`${place}/TYPED`] = typed;
  const valueId = (await call(write, 'request_secret_value', { secret: `${place}/TYPED` })).result!.structuredContent!.approval!.id;
  const valuePage = (await changer.api.approvals.get(valueId)).approval;
  expect(valuePage.asks?.value !== undefined, 'the approval page does not ask for the value');
  await changer.api.approvals.decide(valueId, { approve: true, digest: valuePage.digest, basis: valuePage.basis, value: typed });
  expect((await admin.api.secrets.reveal(`${place}/TYPED`)).values.TYPED === typed, 'the value typed on the page was not written');
  await call(write, 'request_secret_value', { secret: `${place}/TYPED` });

  const generatedId = (await call(write, 'generate_secret_value', { secret: `${place}/GENERATED`, alphabet: 'hex' })).result!.structuredContent!.approval!.id;
  const generatedPage = (await changer.api.approvals.get(generatedId)).approval;
  const generated = await changer.api.approvals.decide(generatedId, { approve: true, digest: generatedPage.digest, basis: generatedPage.basis });
  const made = (await admin.api.secrets.reveal(`${place}/GENERATED`)).values.GENERATED ?? '';
  canaries[`${place}/GENERATED`] = made;
  expect(/^[0-9a-f]{64}$/.test(made) && generated.shown.length === 0 && !JSON.stringify(generated).includes(made), 'generate_secret_value did not make a 64-character hex value, shown to no one');
  await call(write, 'generate_secret_value', { secret: `${place}/GENERATED`, alphabet: 'hex' });

  checkAnswers('a change tool answered with a secret value');
  let once = {};
  const changed = (list: AuditEntryView[]) => {
    const connections = new Set(list.filter((entry) => entry.action === 'mcp.connect' && entry.metadata.client === clientId).map((entry) => entry.metadata.connection));
    const viaApproval = (action: string) => list.filter((entry) => entry.action === action && entry.decision === 'allow' && connections.has(entry.metadata.via) && typeof entry.metadata.approval === 'string');
    const archives = (entry: AuditEntryView) => Array.isArray(entry.metadata.keys) && entry.metadata.keys.some((line: { archived?: unknown }) => line.archived === true);
    const writes = viaApproval('secret.write');
    once = { archive: writes.filter(archives).length, rename: viaApproval('secret.rename').length, write: writes.filter((entry) => !archives(entry)).length };
    return sameJson(once, { archive: 1, rename: 1, write: 2 });
  };
  const entries = await awaitAudit(admin.api, { actor: changer.member, limit: 500 }, 'the changes on the log', changed);
  expect(changed(entries), 'the changes are not each made once, via the client and its approval', once);
  const decisions = entries.filter((entry) => entry.action === 'mcp.approve' || entry.action === 'mcp.deny').map((entry) => `${entry.action} ${entry.decision} ${entry.reason ?? ''}`.trim());
  expect(decisions.length === 0, 'an approved change or a refused decision wrote an entry of its own', decisions);
  return `Read stepped up to Write, saying how as its result; Write ticked beyond what was asked; with Write, the link without URL elicitation and an elicitation with it; nothing changed until ${changer.email} approved on coffre's page, another person, another site and a CLI session refused, a replayed requestState refused; each change made once, via the client and its approval; a value typed on the page only, and one coffre made reaching no one`;
}

export async function mcpValues(deployment: Deployment, people: People, canaries: Canaries): Promise<string> {
  const { reader } = people;
  const clientId = await register(deployment);
  const { call, checkAnswers } = tools(deployment, canaries);
  const dev = valuesIn(canaries, DEV);

  const reading = (await redeem(deployment, clientId, await connect(deployment, reader, clientId))).access_token;
  const stepUp = await call(reading, 'reveal_secret_values', { path: DEV });
  expect(stepUp.status === 403 && stepUp.challenge.includes('scope="read reveal"'), `reveal_secret_values with Read answered ${stepUp.status}, not a step-up`, stepUp.challenge);
  const show = await call(reading, 'show_secret_value', { secret: `${DEV}/API_KEY` });
  const id = show.result?.structuredContent?.approval?.id;
  expect(show.result?.structuredContent?.status === 'pending' && id !== undefined, 'show_secret_value did not open an approval', show.result);
  const page = (await reader.api.approvals.get(id!)).approval;
  expect(page.kind === 'reveal', 'the approval page does not say it shows a value', page);
  const shown = await reader.api.approvals.decide(id!, { approve: true, digest: page.digest, basis: page.basis });
  expect(shown.shown.some((line) => line.value === dev.API_KEY), 'Reveal did not show the person the value');
  expect((await call(reading, 'show_secret_value', { secret: `${DEV}/API_KEY`, approval: id })).result?.structuredContent?.status === 'approved', 'show_secret_value does not report the value as shown');
  checkAnswers('a Read answer held a value');

  const revealing = (await redeem(deployment, clientId, await connect(deployment, reader, clientId, 'read reveal'))).access_token;
  const read = await call(revealing, 'reveal_secret_values', { path: DEV });
  expect(sameJson(read.result?.structuredContent?.values, dev), `reveal_secret_values on ${DEV} did not answer its values`);
  expect(read.result?.content?.[0]?.text?.startsWith('These values are now part of this conversation') === true, 'reveal_secret_values does not warn first', read.result?.content);
  const prod = await call(revealing, 'reveal_secret_values', { path: PROD });
  expect(prod.result?.isError === true && !JSON.stringify(prod.result).includes(canaries[`${PROD}/API_KEY`]!), `the reader read ${PROD} through MCP`, prod.result);
  return `Read stepped up for values and showed ${DEV}/API_KEY to ${reader.email} on coffre's page only; Reveal values answered ${DEV}'s values, warning first, and refused ${PROD}`;
}
