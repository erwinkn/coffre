import test from 'node:test';
import assert from 'node:assert/strict';

import { LOG_ACTIONS, type LogAction } from '@coffre/core/vault';
import { normalDefinition, ROLES } from '@coffre/core/access';

import {
  decidedBy,
  describe,
  leadOf,
  lines,
  perSecret,
  plain,
  reasonInWords,
  runLabel,
  who,
  type AuditEntry,
} from '../src/lib/audit-sentences.ts';

function entry(action: string, overrides: Partial<AuditEntry> = {}): AuditEntry {
  return {
    seq: 1,
    author: 'vault',
    actorType: 'user',
    actorId: 'ada@acme.example',
    action,
    decision: 'allow',
    reason: null,
    detail: false,
    subject: null,
    project: 'market',
    environment: 'prod',
    key: null,
    version: null,
    secrets: null,
    operationId: null,
    metadata: {},
    ...overrides,
  };
}

const say = (...batch: AuditEntry[]) => {
  const result = describe(batch);
  return { text: plain(result.parts), refused: result.refused };
};

test('every LogAction produces exact golden sentences across allowed and refused cases', () => {
  const cases: readonly [LogAction, Partial<AuditEntry>, string, string][] = [
    ['secret.read', { key: 'API_KEY', metadata: { purpose: 'reveal' } }, 'revealed market/prod/API_KEY', 'tried to read secrets at market/prod: no grant'],
    ['secret.write', { key: 'API_KEY', version: 1, metadata: { version: 1, made: true } }, 'added market/prod/API_KEY', 'tried to write secrets at market/prod: no grant'],
    ['secret.loosen', { key: 'API_KEY', version: 2, metadata: { was: 'sensitive', kept: 1, nature: 'secret' } }, 'marked market/prod/API_KEY secret, from sensitive, its value kept', 'tried to make a sensitive value secret in place at market/prod: no grant'],
    ['secret.prune', { key: 'API_KEY', metadata: { key: 'API_KEY', minVersion: 3 } }, 'pruned older versions of market/prod/API_KEY, minimum version now 3', 'tried to prune older versions of a key at market/prod: no grant'],
    ['secret.rename', { key: 'OLD', metadata: { key: 'OLD', to: 'NEW' } }, 'renamed market/prod/OLD to NEW', 'tried to rename a key at market/prod: no grant'],
    ['secret.refile', { metadata: { keys: ['A', 'B'], folder: null, to: 'db' } }, 'moved A and B in market/prod to the folder db', 'tried to move keys between folders at market/prod: no grant'],
    ['reference.break', { key: 'LINK' }, 'broke the reference market/prod/LINK', 'tried to break a reference at market/prod: no grant'],
    ['missing.dismiss', { metadata: { dismissed: ['A'], restored: ['B'] } }, 'dismissed A in market/prod as not needed, and restored B to the missing keys', 'tried to change which missing keys are dismissed at market/prod: no grant'],
    ['passkey.confirm', { project: null, environment: null }, 'confirmed a browser session with a passkey', 'tried to confirm a browser session with a passkey: no grant'],
    ['passkey.extend', { project: null, environment: null }, 'extended a browser session’s passkey confirmation', 'tried to extend a browser session’s passkey confirmation: no grant'],
    ['passkey.add', { project: null, environment: null }, 'added a passkey', 'tried to add a passkey: no grant'],
    ['passkey.remove', { project: null, environment: null }, 'removed a passkey', 'tried to remove a passkey: no grant'],
    ['passkey.rename', { project: null, environment: null }, 'renamed a passkey', 'tried to rename a passkey: no grant'],
    ['passkey.reset', { project: null, environment: null }, 'reset a member’s passkeys', 'tried to reset a member’s passkeys: no grant'],
    ['proxy.save', { project: null, environment: null, metadata: { name: 'payments', definition: {} } }, 'saved proxy route payments', 'tried to edit a proxy route: no grant'],
    ['project.create', { environment: null }, 'created project market', 'tried to create a project at market: no grant'],
    ['project.update', { environment: null, metadata: { from: 'shop', slug: 'market' } }, 'renamed project market, was shop', 'tried to change a project at market: no grant'],
    ['project.archive', { environment: null }, 'archived project market', 'tried to archive a project at market: no grant'],
    ['project.restore', { environment: null }, 'restored project market', 'tried to restore a project at market: no grant'],
    ['project.delete', { environment: null }, 'deleted project market', 'tried to delete a project at market: no grant'],
    ['project.move', { environment: null, metadata: { from: null, to: 'core' } }, 'moved project market to the folder core', 'tried to move a project between folders at market: no grant'],
    ['folder.refile', { project: null, environment: null, metadata: { folder: 'old', to: 'new', projects: ['a', 'b'] } }, 'renamed the folder old to new, 2 projects', 'tried to change a folder: no grant'],
    ['environment.create', { metadata: { inherits: 'dev' } }, 'created environment market/prod, inheriting from dev', 'tried to create an environment at market/prod: no grant'],
    ['environment.update', { metadata: { from: 'qa', slug: 'prod' } }, 'renamed environment market/prod, was qa', 'tried to change an environment at market/prod: no grant'],
    ['environment.archive', {}, 'archived environment market/prod', 'tried to archive an environment at market/prod: no grant'],
    ['environment.restore', {}, 'restored environment market/prod', 'tried to restore an environment at market/prod: no grant'],
    ['environment.delete', {}, 'deleted environment market/prod', 'tried to delete an environment at market/prod: no grant'],
    ['environment.protect', {}, 'protected market/prod', 'tried to protect an environment at market/prod: no grant'],
    ['environment.unprotect', {}, 'unprotected market/prod', 'tried to unprotect an environment at market/prod: no grant'],
    ['upstream.freeze', { metadata: { upstream: 'stripe' } }, 'froze the upstream credential stripe in market/prod', 'tried to freeze an upstream credential at market/prod: no grant'],
    ['upstream.thaw', { metadata: { upstream: 'stripe' } }, 'unfroze the upstream credential stripe in market/prod', 'tried to unfreeze an upstream credential at market/prod: no grant'],
    ['access.grant', { subject: 'user:bo@acme.example', metadata: { changes: [{ role: 'viewer', was: null, expiresAt: '2027-01-02T00:00:00Z' }] } }, 'gave bo@acme.example viewer on market/prod, until 2027-01-02', 'tried to change access at market/prod: no grant'],
    ['access.revoke', { subject: 'user:bo@acme.example', metadata: { changes: [{ role: null, was: 'viewer' }] } }, 'took viewer on market/prod from bo@acme.example', 'tried to take away access at market/prod: no grant'],
    ['member.add', { project: null, environment: null, subject: 'user:bo@acme.example', metadata: { role: 'auditor' } }, 'added bo@acme.example as an Auditor', 'tried to change a membership: no grant'],
    ['member.restore', { project: null, environment: null, subject: 'user:bo@acme.example', metadata: { role: 'member' } }, 'brought back bo@acme.example', 'tried to change a membership: no grant'],
    ['member.remove', { project: null, environment: null, subject: 'user:bo@acme.example', metadata: { revoked: ['a', 'b'] } }, 'removed bo@acme.example, who held 2 grants', 'tried to remove a member: no grant'],
    ['member.role', { project: null, environment: null, subject: 'user:bo@acme.example', metadata: { role: 'admin', scope: { projects: { only: ['market'] }, environments: 'all' } } }, 'made bo@acme.example an Admin, with a scope', "tried to change a member's instance role: no grant"],
    ['settings.change', { project: null, environment: null, metadata: { serviceAccounts: { projects: 'all', environments: { only: ['dev'] } }, was: { projects: 'all', environments: 'all' } } }, 'set where people set up service accounts: All projects · dev only, was All projects', 'tried to change where people set up service accounts: no grant'],
    ['policy.change', { project: null, environment: null, metadata: { role: 'developer', instance: false, definition: normalDefinition(ROLES.developer), was: {} } }, 'reset the Developer role', 'tried to change a role: no grant'],
    ['token.bind', { project: null, environment: null, subject: 'token:ci', metadata: { profile: 'github', claims: { environment: 'production' }, scope: [{ role: 'viewer' }] } }, 'trusted CI runs to sign in as service:ci, in GitHub environment production, reaching viewer on 1 place', 'tried to change a trust binding: no grant'],
    ['token.unbind', { project: null, environment: null, subject: 'token:ci' }, 'removed a trust binding of service:ci', 'tried to remove a trust binding: no grant'],
    ['enrollment.mint', { project: null, environment: null, subject: 'token:ci' }, 'minted an enrollment code for service:ci', 'tried to mint an enrollment code: no grant'],
    ['enrollment.promote', { project: null, environment: null, subject: 'token:ci' }, 'promoted an enrollment code for service:ci', 'tried to promote an enrollment code: no grant'],
    ['workload.freeze', { project: null, environment: null, subject: 'token:ci', metadata: { target: 'token:ci', reason: 'leaked' } }, 'froze the workloads of service:ci: leaked', 'tried to freeze workloads: no grant'],
    ['workload.unfreeze', { project: null, environment: null, metadata: { target: 'instance' } }, 'unfroze every workload', 'tried to unfreeze workloads: no grant'],
    ['mcp.connect', { project: null, environment: null, metadata: { host: 'claude.ai' } }, 'connected claude.ai', 'tried to connect an MCP client: no grant'],
    ['mcp.ask', { project: null, environment: null, metadata: { tool: 'set_secret', names: ['API_KEY'] } }, 'was asked by an MCP client for set_secret on API_KEY', 'tried to ask for a change through MCP: no grant'],
    ['mcp.approve', { project: null, environment: null, metadata: { tool: 'set_secret', names: ['API_KEY'] } }, 'approved set_secret on API_KEY', 'tried to approve a change asked through MCP: no grant'],
    ['mcp.deny', { project: null, environment: null, metadata: { tool: 'set_secret' } }, 'turned down set_secret', 'tried to turn down a change asked through MCP: no grant'],
    ['mcp.disconnect', { project: null, environment: null, actorType: 'system', actorId: 'vault', metadata: { host: 'claude.ai', principal: 'user:ada@acme.example', reason: 'refresh_reused' } }, 'disconnected claude.ai of ada@acme.example: a refresh token it had replaced was used again', 'tried to disconnect an MCP client: no grant'],
    ['upkeep.expire', { project: null, environment: null }, 'removed what had lapsed', 'tried to remove what had lapsed: no grant'],
    ['vault.adopt', { project: null, environment: null, metadata: { archive: { seq: 42 } } }, 'took over the 0.14 database, its log archived through entry 42', 'tried to take over the database: no grant'],
    ['sign_in', { project: null, environment: null, metadata: { kind: 'cli', provider: 'github', owner: 'made' } }, 'signed in to the CLI with github, made an Owner: the deployment names them one', 'tried to sign in: no grant'],
    ['sign_out', { project: null, environment: null }, 'signed out', 'tried to sign out: no grant'],
    ['token.create', { project: null, environment: null, subject: 'token:ci', metadata: { kind: 'service', scope: [{ role: 'viewer' }, { role: 'viewer' }] } }, 'issued a bearer token to service:ci, reaching viewer on 2 places', 'tried to issue a credential: no grant'],
    ['token.revoke', { project: null, environment: null, subject: 'user:ada@acme.example', metadata: { kind: 'personal', principal: 'user:ada@acme.example' } }, 'revoked a personal token of their own', 'tried to end a credential: no grant'],
    ['device.start', { project: null, environment: null, metadata: { label: 'laptop' } }, 'was asked for a CLI sign-in, “laptop”', 'tried to start a CLI sign-in: no grant'],
    ['device.approve', { project: null, environment: null, metadata: { label: 'laptop' } }, 'approved a CLI sign-in, “laptop”', 'tried to approve a CLI sign-in: no grant'],
    ['device.deny', { project: null, environment: null, metadata: { label: 'laptop' } }, 'turned down a CLI sign-in, “laptop”', 'tried to turn down a CLI sign-in: no grant'],
    ['token.exchange', { project: null, environment: null, metadata: { kind: 'workload' } }, 'started a workload session', 'tried to start a session from a CI run or a workload: no grant'],
    ['workload.renew', { project: null, environment: null }, 'renewed its workload session', 'tried to renew a workload session: no grant'],
    ['oauth.register', { project: null, environment: null }, 'registered an MCP client', 'tried to register an MCP client: no grant'],
    ['mcp.token', { project: null, environment: null, metadata: { host: 'claude.ai', grant: 'refresh_token' } }, 'refreshed the tokens of claude.ai', 'tried to get tokens for an MCP client: no grant'],
    ['account.link', { project: null, environment: null, metadata: { provider: 'google' } }, 'linked a google account', 'tried to link a sign-in account: no grant'],
    ['account.unlink', { project: null, environment: null, metadata: { provider: 'google' } }, 'unlinked a google account', 'tried to unlink a sign-in account: no grant'],
  ];

  assert.deepEqual(
    cases.map(([action]) => action).sort(),
    [...LOG_ACTIONS].sort(),
  );

  for (const [action, overrides, allowed, refused] of cases) {
    assert.deepEqual(say(entry(action, overrides)), { text: allowed, refused: false }, `allowed ${action}`);
    assert.deepEqual(
      say(entry(action, { ...overrides, decision: 'deny', reason: 'no_grant' })),
      { text: refused, refused: true },
      `refused ${action}`,
    );
  }
});

test('variants, batching, unchanged, personal configs, MCP approval, and helpers keep exact output', () => {
  assert.equal(say(entry('secret.read', { key: 'A', metadata: { purpose: 'run', through: 'x', personal: 'dev' } })).text, 'ran market/dev/A through a reference, in their personal config');
  assert.equal(
    say(
      entry('secret.read', { key: 'A', metadata: { purpose: 'copy', through: 'x' } }),
      entry('secret.read', { key: 'B', metadata: { purpose: 'copy' } }),
    ).text,
    'copied market/prod: 2 secrets, 1 through a reference',
  );
  assert.equal(say(entry('secret.write', { key: 'A', version: 2, metadata: { version: 2, nature: 'plain', via: 'mcp' } })).text, 'changed market/prod/A, now version 2, as a plain value, no secret, approved through MCP');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { refers: 'x/y/Z' } })).text, 'made market/prod/A a reference');
  assert.equal(say(entry('secret.write', { key: 'A', version: 3, metadata: { restored: 1 } })).text, 'restored market/prod/A to version 1, now 3');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { archived: true } })).text, 'archived market/prod/A');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { archived: false } })).text, 'brought back market/prod/A');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { reset: true } })).text, 'reset market/prod/A');
  assert.equal(say(entry('secret.write', { key: 'A', version: 2, metadata: { version: 2, source: 'dev' } })).text, 'gave a value of its own to market/prod/A, now version 2');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { folder: 'db' } })).text, 'moved market/prod/A to the folder db');
  assert.equal(say(entry('secret.write', { key: 'A', metadata: { folder: null } })).text, 'moved market/prod/A out of its folder');
  assert.equal(say(entry('secret.write', { metadata: { keys: [] } })).text, 'wrote to market/prod, unchanged');
  assert.equal(say(entry('secret.prune', { decision: 'deny', reason: 'looser' })).text, 'tried to prune older versions of a key at market/prod: minimum version cannot be lowered');
  assert.equal(say(entry('proxy.save', { project: null, environment: null, metadata: { name: 'p', definition: null } })).text, 'deleted proxy route p');
  assert.equal(say(entry('environment.create', { metadata: { from: 'dev' } })).text, 'created environment market/prod, a copy of dev');
  assert.equal(say(entry('environment.create', { metadata: { personal: 'dev' } })).text, 'created a personal config of market/dev');
  assert.equal(say(entry('environment.delete', { metadata: { personal: true, path: 'market/dev@me' } })).text, 'deleted a personal config, market/dev@me');
  assert.equal(say(entry('folder.refile', { project: null, environment: null, metadata: { folder: 'old', to: null, projects: ['a'] } })).text, 'emptied the folder old, 1 project');
  assert.equal(say(entry('token.bind', { project: null, environment: null, subject: 'token:ci', metadata: { reason: 'keys_replaced', bindings: ['a', 'b'] } })).text, 'replaced the keys of 2 trust bindings of service:ci');
  assert.equal(say(entry('token.bind', { project: null, environment: null, subject: 'token:ci', metadata: { profile: 'custom', issuer: 'https://idp.example' } })).text, 'trusted tokens from https://idp.example to sign in as service:ci');
  assert.equal(say(entry('token.bind', { project: null, environment: null, subject: 'token:ci', metadata: { profile: 'aws' } })).text, 'trusted aws workloads to sign in as service:ci');
  assert.equal(say(entry('workload.freeze', { project: null, environment: null, subject: 'token:ci', metadata: { target: 'binding:1' } })).text, 'froze the workloads of a trust binding of service:ci');
  assert.equal(say(entry('vault.adopt', { project: null, environment: null })).text, 'started the log');
  assert.equal(say(entry('token.create', { project: null, environment: null, metadata: { kind: 'personal' } })).text, 'made a personal token');
  assert.equal(say(entry('token.create', { project: null, environment: null, metadata: { kind: 'handle' } })).text, 'made a handle');
  assert.equal(say(entry('token.exchange', { project: null, environment: null, metadata: { kind: 'ci' } })).text, 'signed in for a CI run');
  assert.equal(say(entry('mcp.token', { project: null, environment: null, metadata: { host: 'claude.ai', grant: 'authorization_code' } })).text, 'gave its first tokens to claude.ai');
  assert.equal(say(entry('policy.change', { project: null, environment: null, metadata: { role: 'custom', instance: false, definition: null, was: { name: 'Custom' } } })).text, 'deleted the Custom role');
  assert.equal(say(entry('policy.change', { project: null, environment: null, metadata: { role: 'custom', instance: false, definition: { name: 'Custom' }, was: null } })).text, 'made the Custom role');
  assert.equal(say(entry('policy.change', { project: null, environment: null, metadata: { role: 'auditor', instance: true, definition: { name: 'Auditor', permissions: [] }, was: { name: 'Auditor' } } })).text, 'edited the Auditor instance role');
  assert.equal(say(entry('access.grant', { subject: 'user:bo@acme.example', metadata: { changes: [] } })).text, 'set the access of bo@acme.example on market/prod, unchanged');
  assert.equal(say(entry('access.grant', { subject: 'user:bo@acme.example', metadata: { changes: [{ role: 'viewer', was: 'editor' }, { role: 'viewer', was: 'editor' }], admitted: 'member.add' } })).text, 'gave bo@acme.example viewer on market/prod, was editor, and on 1 other place, added to coffre with it');
  assert.equal(say(entry('unknown.action')).text, 'unknown.action market/prod');

  assert.equal(reasonInWords(null), 'refused');
  assert.equal(reasonInWords('missing_secret_read'), 'no grant to read it');
  assert.equal(reasonInWords('missing_other'), 'no grant');
  assert.equal(reasonInWords('some_custom_code'), 'some custom code');
  assert.deepEqual(who(entry('sign_in', { actorType: 'system', actorId: 'cron' })), 'the scheduler');
  assert.deepEqual(who(entry('sign_in', { actorType: 'service', actorId: 'ci' })), { member: 'token:ci' });
  assert.equal(decidedBy([entry('sign_in', { author: 'app' }), entry('sign_in', { author: 'vault' })]), 'vault, app');
  assert.equal(leadOf([entry('member.add'), entry('secret.write')]).action, 'secret.write');
  assert.equal(perSecret(entry('secret.write', { secrets: [{ key: 'A', version: 1 }, { key: 'B', version: 2 }], metadata: { keys: [{ made: true }, { made: true }] } })).length, 2);
  assert.equal(lines([entry('sign_in', { seq: 1, operationId: 'op1' }), entry('sign_out', { seq: 2, operationId: 'op1' }), entry('sign_in', { seq: 3 })]).length, 2);
  assert.equal(runLabel({ claims: { repository: 'acme/api', run_id: 99, sha: 'abcdef123456' } }), 'acme/api run 99 at abcdef1');
  assert.equal(runLabel({ claims: { project_path: 'acme/api', pipeline_id: 7 } }), 'acme/api pipeline 7');
  assert.equal(runLabel({ claims: { sub: 'job-1' } }), 'CI run job-1');
  assert.equal(runLabel({ claims: {} }), 'a CI run');
  assert.equal(runLabel(null), null);
});
