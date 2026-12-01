import test from 'node:test';
import assert from 'node:assert/strict';

import { CoffreError, type CoffreClient } from '@coffre/client';
import { checkBinding, checkPolicy, claimPrefix } from '@coffre/core/workloads';

import {
  answered,
  askedScope,
  bindingOf,
  claimRows,
  claimInWords,
  shownClaim,
  EMPTY_FORM,
  githubTarget,
  keySetOf,
  notAscii,
  keysOf,
  lookupable,
  listedIds,
  listingGap,
  lookupFailure,
  lookupOf,
  planned,
  reached,
  repeatsInWords,
  summary,
  type ClaimField,
  type ClaimMatch,
  type Form,
  type GitHubIds,
  type GitHubLookups,
  type ScopeChoice,
} from '../src/lib/bindings.ts';
import { removeBinding } from '../src/lib/changes.ts';

const SHA = 'c'.repeat(40);
const form = (changes: Partial<Form>): Form => ({ ...EMPTY_FORM, ...changes });
/** The other issuer's claim rows, `sub` first: each `[name, value]`, exactly, or `[name, value, 'prefix']`. */
const rows = (...claims: [string, string, ClaimMatch?][]): ClaimField[] => claims.map(([name, value, match = 'exact']) => ({ name, match, value }));
/** `acme/api` as GitHub's lookup finds it, and its owner. */
const API: GitHubIds = { github: 'acme/api', repositoryId: '41532', ownerId: '9919' };
const ACME: GitHubIds = { github: 'acme', ownerId: '9919' };

test('the GitHub form fills in a workflow of the repository, or a reusable workflow at its commit', () => {
  const workflow = bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml' }), API);
  assert.deepEqual(workflow, {
    profile: 'github',
    issuer: null,
    claims: {
      repository_owner_id: '9919',
      repository_id: '41532',
      workflow_ref: 'acme/api/.github/workflows/deploy.yml@refs/heads/main',
      ref: 'refs/heads/main',
      event_name: ['push'],
    },
  });
  checkBinding(workflow);
  // Several events, one binding.
  const ci = bindingOf(form({ repository: 'acme/api', workflow: 'ci.yml', events: ['push', 'pull_request'] }), API);
  assert.deepEqual(checkBinding(ci).claims.event_name, ['push', 'pull_request']);
  assert.throws(() => bindingOf(form({ repository: 'acme/api', workflow: 'ci.yml', events: [] }), API), /Choose at least one event/);

  const called = 'acme/deploy/.github/workflows/release.yml@refs/heads/main';
  const reusable = bindingOf(form({ reusable: true, repository: 'acme/api', called, sha: SHA, refKind: 'tag', refName: 'v3', events: ['release'] }), API);
  assert.equal(reusable.profile, 'github-reusable');
  assert.deepEqual([reusable.claims.ref, reusable.claims.event_name, reusable.claims.workflow_ref], ['refs/tags/v3', ['release'], undefined]);
  checkBinding(reusable);
  // Called from any repository of the organization: the owner's ID alone, and no calling workflow, which would name one repository.
  const anywhere = bindingOf(form({ reusable: true, anyRepository: true, owner: 'acme', repository: 'acme/api', workflow: 'ship.yml', called, sha: SHA }), ACME);
  assert.equal(anywhere.profile, 'github-reusable-organization');
  assert.deepEqual([anywhere.claims.repository_owner_id, anywhere.claims.workflow_ref], ['9919', undefined]);
  checkBinding(anywhere);

  assert.throws(() => bindingOf(form({ reusable: true, repository: 'acme/api', called }), API), /The called workflow's commit is needed/);
});

test('the GitHub form takes the IDs GitHub found for the name in the field, or those typed in for a private repository', () => {
  // Typed in another case: the workflow is named as GitHub names it, as its tokens do.
  assert.equal(bindingOf(form({ repository: 'Acme/API', workflow: 'deploy.yml' }), API).claims.workflow_ref, 'acme/api/.github/workflows/deploy.yml@refs/heads/main');
  // Not found yet, or found for a name since changed: no IDs.
  assert.throws(() => bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml' })), /The repository's IDs are needed: wait for GitHub to find acme\/api, or enter them/);
  assert.throws(() => bindingOf(form({ repository: 'acme/web', workflow: 'deploy.yml' }), API), /wait for GitHub to find acme\/web/);
  assert.throws(() => bindingOf(form({ repository: '', workflow: 'deploy.yml' }), API), /The repository is needed/);
  assert.throws(() => bindingOf(form({ reusable: true, anyRepository: true, owner: 'acme' }), API), /The organization's IDs are needed/);

  // Typed in: they win over any lookup, and a repository needs both.
  const typed = bindingOf(form({ repository: 'acme/secret', typedIds: true, repositoryId: '7', ownerId: '9919', workflow: 'deploy.yml' }), null);
  assert.deepEqual([typed.claims.repository_id, typed.claims.workflow_ref], ['7', 'acme/secret/.github/workflows/deploy.yml@refs/heads/main']);
  assert.throws(() => bindingOf(form({ repository: 'acme/secret', typedIds: true, ownerId: '9919', workflow: 'deploy.yml' })), /The repository's ID is needed/);
  const organization = bindingOf(form({ reusable: true, anyRepository: true, owner: 'acme', typedIds: true, ownerId: '9919', called: 'acme/deploy/.github/workflows/release.yml@refs/heads/main', sha: SHA }));
  assert.equal(organization.claims.repository_owner_id, '9919');

  // What the dialog looks up: the repository, or the organization; only once it reads as one.
  assert.deepEqual(githubTarget(form({ repository: ' acme/api ', owner: 'acme' })), { kind: 'repository', name: 'acme/api' });
  assert.deepEqual(githubTarget(form({ reusable: true, anyRepository: true, repository: 'acme/api', owner: 'acme' })), { kind: 'owner', name: 'acme' });
  for (const name of ['acme/api', 'Acme-Inc/api.js', 'a/b_c']) assert.equal(lookupable({ kind: 'repository', name }), true, name);
  for (const name of ['', 'acme', 'acme/', '/api', 'acme/api/x', '../users', 'acme/a b']) assert.equal(lookupable({ kind: 'repository', name }), false, name);
  assert.equal(lookupable({ kind: 'owner', name: 'acme' }), true);
  assert.equal(lookupable({ kind: 'owner', name: 'acme/api' }), false);
});

test('a GitHub environment narrows the binding, left out when empty', () => {
  assert.equal(bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml' }), API).claims.environment, undefined);
  const deploy = bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml', environment: ' production ' }), API);
  assert.equal(deploy.claims.environment, 'production');
  checkBinding(deploy);
  const reusable = bindingOf(form({ reusable: true, repository: 'acme/api', called: 'acme/deploy/.github/workflows/release.yml@refs/heads/main', sha: SHA, environment: 'prod/eu' }), API);
  assert.equal(checkBinding(reusable).claims.environment, 'prod/eu');
});

test('the page keeps each lookup by name: IDs found stand, and a late failure replaces only its own lookup', () => {
  const owner = { kind: 'owner' as const, name: 'acme' };
  let known: GitHubLookups = new Map();
  // An owner named like an object's own property is a name like any other: not known before it is asked.
  assert.equal(lookupOf(known, { kind: 'owner', name: 'constructor' }), null);
  assert.equal(lookupOf(known, { kind: 'owner', name: '__proto__' }), null);
  known = answered(known, 'acme', { state: 'looking' });
  // The repository's answer names its owner while the owner's own lookup is under way.
  known = answered(known, 'acme/api', { state: 'found', ids: API });
  known = answered(known, 'acme', { state: 'found', ids: ACME });
  // Then the owner's lookup fails, the hour's spent: the IDs found stand.
  known = answered(known, 'ACME', { state: 'failed', message: 'spent' });
  assert.deepEqual(lookupOf(known, owner), { state: 'found', ids: ACME });
  // A failure over its own lookup is recorded, under the name in any case.
  known = answered(known, 'acme/web', { state: 'looking' });
  known = answered(known, 'Acme/Web', { state: 'missing', message: 'nothing' });
  assert.deepEqual(lookupOf(known, { kind: 'repository', name: 'acme/web' }), { state: 'missing', message: 'nothing' });
  // A name that does not read as one is never looked up, whatever the page knows.
  assert.equal(lookupOf(known, { kind: 'repository', name: 'acme' }), null);
});

test("a lookup that fails says why: nothing public there, final; the hour's lookups spent, or no answer, worth asking again", () => {
  assert.deepEqual(lookupFailure('acme/secret', new CoffreError(404, 'not_found', 'api.github.com did not find it')), {
    state: 'missing',
    message: 'GitHub shows nothing public at acme/secret.',
  });
  const notInstalled = 'GitHub did not find it, and the GitHub App is not installed on it: install it on globex, or type its IDs';
  assert.deepEqual(lookupFailure('globex/secret', new CoffreError(404, 'not_found', notInstalled, 'not_installed')), { state: 'missing', message: notInstalled });
  assert.deepEqual(lookupFailure('acme/api', new CoffreError(429, 'too_many_requests', "this hour's are spent")), {
    state: 'failed',
    message: "GitHub's hourly limit on lookups without signing in is spent. Enter the IDs, or try again later.",
  });
  assert.deepEqual(lookupFailure('acme/api', new CoffreError(503, 'unavailable', 'api.github.com did not answer')), { state: 'failed', message: 'api.github.com did not answer' });
  assert.deepEqual(lookupFailure('acme/api', 'boom'), { state: 'failed', message: 'GitHub could not be asked.' });
});

test('the GitLab form names the namespace and the project, and the other issuer its subject and claims', () => {
  const gitlab = bindingOf(form({ platform: 'gitlab', projectId: '345', namespaceId: '12', refName: 'main' }));
  assert.deepEqual(gitlab, {
    profile: 'gitlab',
    issuer: null,
    claims: { namespace_id: '12', project_id: '345', ref_type: 'branch', ref: 'main', pipeline_source: ['push'] },
  });
  checkBinding(gitlab);
  assert.equal(bindingOf(form({ platform: 'gitlab', gitlabUrl: 'https://gitlab.acme.example', projectId: '1', namespaceId: '2' })).issuer, 'https://gitlab.acme.example');

  const other = bindingOf(form({ platform: 'other', issuer: 'https://idp.acme.example', claims: rows(['sub', '104'], ['email_verified', 'true'], ['', ''], [' hd ', ' acme.example ']) }));
  // A name is trimmed; a value goes as typed, as `--claim hd=" acme.example "` sends it.
  assert.deepEqual(other, { profile: 'custom', issuer: 'https://idp.acme.example', claims: { sub: '104', email_verified: 'true', hd: ' acme.example ' } });
  // A row added and left empty asks for nothing; one with a value and no name, or a name and no value, is refused.
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: 'https://idp.acme.example', claims: rows(['sub', 'x'], ['', 'oops']) })), /"oops" needs its claim's name/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: 'https://idp.acme.example', claims: rows(['sub', 'x'], ['hd', '']) })), /The claim hd is needed/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: 'https://idp.acme.example' })), /The subject is needed/);

  // A private cluster's keys, pasted: sent with it, for the server to check.
  const cluster = 'https://kubernetes.default.svc.cluster.local';
  const keys = { keys: [{ kty: 'RSA', kid: 'k8s', n: 'AQAB', e: 'AQAB' }] };
  const pasted = bindingOf(form({ platform: 'other', issuer: cluster, claims: rows(['sub', 'system:serviceaccount:ci:deploy'], ['kubernetes.io.serviceaccount.uid', '4f1c']), jwks: JSON.stringify(keys) }));
  assert.deepEqual(pasted, { profile: 'custom', issuer: cluster, claims: { sub: 'system:serviceaccount:ci:deploy', 'kubernetes.io.serviceaccount.uid': '4f1c' }, jwks: keys });
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: cluster, claims: rows(['sub', 'x']), jwks: '{ keys' })), /not JSON/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: cluster, claims: rows(['sub', 'x']), jwks: '{"kty":"RSA"}' })), /a key set/);
  assert.equal(keySetOf('  '), undefined);
});

const CAPY = 'https://api.capy.ai/oidc/orgs/org_7Q';

test("the other issuer's claims match exactly, or by a prefix of whole segments, which one that stops inside a segment is told", () => {
  const prefix = bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/org_7Q/project/prj_42/', 'prefix'], ['project', 'prj_42']) }));
  assert.deepEqual(prefix, { profile: 'custom', issuer: CAPY, claims: { sub: { prefix: 'org/org_7Q/project/prj_42/' }, project: 'prj_42' } });
  checkBinding(prefix);
  // Any claim, not the subject alone, as `--claim-prefix <name>=…` takes it.
  const other = bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'agent'], ['repo', 'acme/', 'prefix']) }));
  assert.deepEqual(other.claims, { sub: 'agent', repo: { prefix: 'acme/' } });
  checkBinding(other);
  // Without its last "/", it would take prj_423's threads too: the field says the spelling that works.
  assert.throws(
    () => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/org_7Q/project/prj_42', 'prefix']) })),
    (error: Error) => error.message === 'claim sub\'s prefix ends at a "/": "org/org_7Q/project/prj_42" would also take org/org_7Q/project/prj_420/…; "org/org_7Q/project/prj_42/" takes only what is under it',
  );
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org//project/', 'prefix']) })), /^BindingInvalid: claim sub's prefix is whole segments/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], ['repo', 'acme', 'prefix']) })), /^BindingInvalid: claim repo's prefix ends at a "\/"/);
  // A prefix goes as typed, as `--claim-prefix sub=" team/jobs/"` sends it: trimmed, it would take other subjects.
  assert.deepEqual(bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', ' team/jobs/', 'prefix']) })).claims, { sub: claimPrefix('sub', ' team/jobs/') });
  // Exact, the same text is the sub itself.
  assert.deepEqual(bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/org_7Q/project/prj_42']) })).claims, { sub: 'org/org_7Q/project/prj_42' });
  // Mixed, each as typed: `--claim 'sub= worker' --claim-prefix repo=team/` names a subject a trimmed one would not.
  const mixed = bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', ' worker'], ['repo', 'team/', 'prefix']), repeats: true }));
  assert.deepEqual(mixed.claims, { sub: ' worker', repo: { prefix: 'team/' } });
  checkBinding(mixed);
  // A row named __proto__ is refused before the review: the API's parser would drop it, and the binding match less than the form says.
  for (const match of ['exact', 'prefix'] as const) {
    assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], ['__proto__', 'team/', match]) })), /^Error: "__proto__" is not a claim name a binding can match$/);
  }
  assert.equal(JSON.parse('{"__proto__":"x"}').__proto__, 'x');
  assert.throws(() => checkBinding({ profile: 'custom', issuer: CAPY, claims: JSON.parse('{"sub":"x","__proto__":"x"}') }), /"__proto__" is not a claim name/);
  // A name or a value is printable ASCII on one line, typed or pasted: anything else is refused, named by its code point, and the CLI sends it.
  assert.equal(notAscii(' worker/west ~!'), null);
  for (const [text, code] of [['worker\nwest', 'U+000A'], ['project_\r\nid', 'U+000D'], ['a\tb', 'U+0009'], ['caf\u00e9', 'U+00E9'], ['a1\u05d0/', 'U+05D0'], ['x\u{1f600}', 'U+1F600'], ['\x7f', 'U+007F']]) {
    assert.match(notAscii(text) ?? '', new RegExp(`printable ASCII only .*${code.replace('+', '\\+')} is not; coffre trust --claim sends any value`));
  }
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/caf\u00e9/', 'prefix']) })), /^Error: Claim 1's value: .*U\+00E9 is not/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], ['project_\nid', 'y']) })), /^Error: Claim 2's name: .*U\+000A is not/);
  // A row whose name is only a non-ASCII space is refused, not taken for an empty row and dropped.
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], ['\u00a0', '']) })), /^Error: Claim 2's name: .*U\+00A0 is not/);
  // The form trims a name, a stray space typed around it; a value goes as typed, spaces and all.
  assert.deepEqual(bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], [' hd ', ' acme ']) })).claims, { sub: 'x', hd: ' acme ' });
  // A claim named twice, the sub among them, is refused rather than one silently replacing the other.
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/org_7Q/', 'prefix'], ['sub', 'x']) })), /sub is named twice/);
  assert.throws(() => bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x'], ['hd', 'a'], ['hd', 'b', 'prefix']) })), /hd is named twice/);
});

test("repeats makes the other issuer's binding a key-bound session's, never spent; GitHub's and GitLab's forms never send it, and their profiles refuse it", () => {
  const capy = bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'org/org_7Q/project/prj_42/', 'prefix'], ['project', 'prj_42']), repeats: true }));
  // What `coffre trust --issuer … --workload --claim-prefix sub=… --claim project=… --repeats` sends.
  assert.deepEqual(capy.policy, { repeats: true });
  assert.deepEqual(checkPolicy(capy.profile, capy.policy, { service: 'token:capy-agent' }), { repeats: true });
  assert.equal('policy' in bindingOf(form({ platform: 'other', issuer: CAPY, claims: rows(['sub', 'x']) })), false);

  // Ticked under Other issuer, then GitHub or GitLab chosen: the checkbox is gone, and so is what it said.
  const github = bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml', repeats: true }), API);
  const gitlab = bindingOf(form({ platform: 'gitlab', projectId: '345', namespaceId: '12', repeats: true }));
  assert.equal('policy' in github || 'policy' in gitlab, false);
  for (const profile of ['github', 'gitlab'] as const) {
    assert.throws(() => checkPolicy(profile, { repeats: true }, { service: 'token:ci' }), new RegExp(`a ${profile} binding's policy holds .*, not repeats`));
  }
});

test("a binding's claims table shows a prefix as one, and says what a repeating binding's tokens do", () => {
  const binding = { issuer: CAPY, jwksUri: `${CAPY}/.well-known/jwks.json`, keys: null, claims: { sub: { prefix: 'org/org_7Q/project/prj_42/' }, project: 'prj_42' } };
  assert.deepEqual(claimRows({ ...binding, policy: { repeats: true } }), [
    { key: 'iss', name: 'iss', value: CAPY },
    { key: 'claim:sub', name: 'sub', match: 'starts with', value: 'org/org_7Q/project/prj_42/' },
    { key: 'claim:project', name: 'project', match: 'is', value: 'prj_42' },
    { key: 'keys', name: 'Signing keys', value: `${CAPY}/.well-known/jwks.json` },
    { key: 'repeats', name: 'Repeating tokens', value: repeatsInWords({ repeats: true }), words: true },
  ]);
  // Claims called keys or tokens are claims, keyed apart from the rows that are not.
  const named = claimRows({ ...binding, claims: { ...binding.claims, keys: 'k', tokens: 't' }, policy: { repeats: true } });
  assert.equal(new Set(named.map((row) => row.key)).size, named.length);
  assert.match(repeatsInWords({}), /a copy of one signs in again, for any key, until it expires, an hour at most/);
  // A binding made with --token-minutes says its own lifetime, never the default's.
  const longer = claimRows({ ...binding, policy: { repeats: true, tokenMinutes: 70 } }).find((row) => row.key === 'repeats')!;
  assert.match(longer.value, /70 minutes at most/);
  assert.match(repeatsInWords({ tokenMinutes: 120 }), /2 hours at most/);
  assert.match(repeatsInWords({ tokenMinutes: 1 }), /a minute at most/);
  // A bearer binding, or a key-bound one whose tokens are spent, has no such row.
  for (const policy of [null, { sessionHours: 4 }]) assert.equal(claimRows({ ...binding, policy }).some((row) => row.key === 'repeats'), false);
});

test("a claim shows how it matches apart from its value, and a value that could read two ways quoted, so the matcher reviewed is the one saved", () => {
  assert.deepEqual(shownClaim({ prefix: 'team/jobs/' }), { match: 'starts with', value: 'team/jobs/' });
  // The exact value "starts with team/jobs/" is no prefix: its operator says so.
  assert.deepEqual(shownClaim('starts with team/jobs/'), { match: 'is', value: 'starts with team/jobs/' });
  assert.equal(claimInWords('starts with team/jobs/'), 'is starts with team/jobs/');
  assert.equal(claimInWords({ prefix: ' team/jobs/' }), 'starts with " team/jobs/"');
  assert.equal(claimInWords({ prefix: 'team/a  b/' }), 'starts with "team/a  b/"');
  // A tab, and the six characters "a\tb" typed, read apart: a bare value never holds a quote or a backslash.
  assert.equal(claimInWords('a\tb'), 'is "a\\tb"');
  assert.equal(claimInWords('"a\\tb"'), 'is "\\"a\\\\tb\\""');
  // Anything but printable ASCII is spelled out; a comma is quoted, so a list never reads as one value.
  assert.equal(claimInWords('a\u200bb'), 'is "a\\u200bb"');
  assert.equal(claimInWords('a\u00a0b'), 'is "a\\u00a0b"');
  assert.equal(claimInWords(['push', 'pull_request ']), 'is one of push, "pull_request "');
  assert.equal(claimInWords(['a, b']), 'is "a, b"');
  assert.equal(claimInWords('acme corp'), 'is acme corp');
  // A binding the CLI made with any other character, which may look like another value, shows in escaped ASCII:
  // a decomposed é, a composed one, the ohm sign, right-to-left letters in either order, a character that renders as nothing.
  assert.equal(claimInWords({ prefix: 'org/cafe\u0301/' }), 'starts with "org/cafe\\u0301/"');
  assert.equal(claimInWords({ prefix: 'org/caf\u00e9/' }), 'starts with "org/caf\\u00e9/"');
  assert.equal(claimInWords('\u2126'), 'is "\\u2126"');
  assert.equal(claimInWords('a1\u05d0/'), 'is "a1\\u05d0/"');
  assert.equal(claimInWords('a\u05d01/'), 'is "a\\u05d01/"');
  assert.equal(claimInWords('wor\u034fker'), 'is "wor\\u034fker"');
  assert.equal(claimInWords('x\u{1f600}\x7f'), 'is "x\\u{1f600}\\u007f"');
  const shown = ['a\tb', '"a\\tb"', 'starts with x/', ' x/', 'x/', 'worker', 'wor\u034fker', 'wor\u2060ker', 'org/cafe\u0301/', 'org/caf\u00e9/', 'a1\u05d0/', 'a\u05d01/'].flatMap((value) => [
    claimInWords(value),
    claimInWords({ prefix: value }),
  ]);
  // Every one reads apart, in ASCII alone.
  assert.ok(shown.every((text) => /^[\x20-\x7e]*$/.test(text)));
  assert.equal(new Set(shown).size, shown.length);
  const listed = summary({ profile: 'custom', issuer: CAPY, claims: { sub: { prefix: ' team/jobs/' } } });
  assert.equal(listed.detail, 'sub starts with " team/jobs/"');
  assert.deepEqual(claimRows({ issuer: CAPY, jwksUri: null, keys: null, claims: { sub: { prefix: ' team/jobs/' } }, policy: null })[1], {
    key: 'claim:sub',
    name: 'sub',
    match: 'starts with',
    value: '" team/jobs/"',
  });
});

test('a binding reads in a line: what it trusts, and at which ref', () => {
  const issuer = 'https://token.actions.githubusercontent.com';
  assert.deepEqual(
    summary({ profile: 'github', issuer, claims: bindingOf(form({ repository: 'acme/api', workflow: 'deploy.yml' }), API).claims }),
    { title: 'acme/api · deploy.yml', detail: 'push at main' },
  );
  assert.deepEqual(
    summary({ profile: 'github', issuer, claims: { workflow_ref: 'acme/api/.github/workflows/deploy.yml@refs/heads/main', event_name: 'push', environment: 'production' } }),
    { title: 'acme/api · deploy.yml', detail: 'push at main, in environment production' },
  );
  assert.deepEqual(
    summary({ profile: 'github', issuer, claims: { workflow_ref: 'acme/api/.github/workflows/ci.yml@refs/heads/main', event_name: ['push', 'pull_request'] } }),
    { title: 'acme/api · ci.yml', detail: 'push, pull_request at main' },
  );
  assert.deepEqual(
    summary({ profile: 'github-reusable', issuer, claims: { repository_id: '41532', ref: 'refs/heads/main', event_name: 'push', job_workflow_ref: 'acme/deploy/.github/workflows/release.yml@refs/heads/main', job_workflow_sha: SHA } }),
    { title: 'acme/deploy · release.yml @ ccccccc', detail: 'push at main, from repository 41532' },
  );
  assert.deepEqual(
    summary({ profile: 'gitlab', issuer: 'https://gitlab.com', claims: { project_id: '345', pipeline_source: 'push', ref_type: 'tag', ref: 'v1' } }),
    { title: 'GitLab project 345', detail: 'push at tag v1' },
  );
  assert.deepEqual(summary({ profile: 'custom', issuer: 'https://idp.acme.example', claims: { sub: '104' } }), { title: 'idp.acme.example', detail: 'sub is 104' });
  // A binding that carries its keys may name any issuer, a URL or not.
  assert.deepEqual(summary({ profile: 'custom', issuer: 'kapsule:fr-par', claims: { sub: 'x' } }), { title: 'kapsule:fr-par', detail: 'sub is x' });
  assert.deepEqual(summary({ profile: 'custom', issuer: 'https://api.capy.ai/oidc/orgs/org_7Q', claims: { sub: { prefix: 'org/org_7Q/project/prj_42/' } } }), {
    title: 'api.capy.ai',
    detail: 'sub starts with org/org_7Q/project/prj_42/',
  });
  assert.equal(keysOf({ jwksUri: 'https://idp.acme.example/keys', keys: null }), 'https://idp.acme.example/keys');
  assert.equal(keysOf({ jwksUri: 'sha256:00', keys: [{ kid: 'k8s', alg: 'RS256', thumbprint: 't1' }, { kid: null, alg: 'ES256', thumbprint: 't2' }] }), 'Uploaded: k8s (RS256), t2 (ES256)');
});

test("a custom binding names GitHub's claims as any others: matched by a prefix, it lists, and it removes", async () => {
  // Only a GitHub binding's workflow_ref is parsed: a custom binding's may be a prefix, an object, which has no split.
  const binding = { id: 'b1', label: null, profile: 'custom' as const, issuer: CAPY, jwksUri: `${CAPY}/jwks`, keys: null, policy: null, claims: { sub: 'run', workflow_ref: { prefix: 'acme/api/' } } };
  assert.deepEqual(summary(binding), { title: 'api.capy.ai', detail: 'sub is run' });
  assert.deepEqual(
    claimRows(binding).filter((row) => row.key.startsWith('claim:')).map(({ name, match, value }) => [name, match, value]),
    [['sub', 'is', 'run'], ['workflow_ref', 'starts with', 'acme/api/']],
  );
  const removed: [string, string][] = [];
  const client = { bindings: { remove: async (member: string, id: string) => void removed.push([member, id]) } } as unknown as CoffreClient;
  const change = removeBinding(client, 'ci-deploy');
  assert.equal(change.label(binding), 'the binding');
  assert.deepEqual(change.targets(binding), [{ id: 'b1', kind: 'removing' }]);
  await change.run(binding);
  assert.deepEqual(removed, [['token:ci-deploy', 'b1']]);
});

test('a binding with no scope, one 0.4 made and never sealed, reads as reaching nothing, as its exchange gives', () => {
  assert.equal(reached(null), 'nothing');
  assert.equal(reached({}), 'nothing');
  assert.equal(reached({ 'market/dev': 'developer', 'market/prod': 'viewer' }), 'developer on market/dev; viewer on market/prod');
});

test("the Trust dialog leaves a binding's scope to the server until the person chooses: one that replaces others reaches what they did, and the picker says so", () => {
  const whole: ScopeChoice = { scope: { market: 'developer', 'billing/dev': 'viewer' }, chosen: false };
  assert.deepEqual(askedScope(whole), {}, 'the server decides: what the bindings it replaces reached, or all the account holds');
  // The plan replaces a binding that reached market/dev: the picker shows that, still the server's.
  const inherited = planned(whole, { scope: { 'market/dev': 'viewer' } });
  assert.deepEqual(inherited, { scope: { 'market/dev': 'viewer' }, chosen: false });
  assert.deepEqual(askedScope(inherited), {});
  // Chosen in the picker, it is asked for, and no plan changes it.
  const chosen: ScopeChoice = { scope: { market: 'viewer' }, chosen: true };
  assert.deepEqual(askedScope(chosen), { scope: { market: 'viewer' } });
  assert.equal(planned(chosen, { scope: { 'market/dev': 'viewer' } }), chosen);
});

test("a GitHub App's listing tells each repository's IDs, and each owner's once, so that picking either asks GitHub nothing", () => {
  const listed = [
    { github: 'acme/api', repositoryId: '41532', ownerId: '9919', private: false },
    { github: 'acme/infra', repositoryId: '41540', ownerId: '9919', private: true },
    { github: 'octo-dev/dotfiles', repositoryId: '70001', ownerId: '583231', private: true },
  ];
  assert.deepEqual(listedIds(listed), [
    { github: 'acme/api', repositoryId: '41532', ownerId: '9919' },
    { github: 'acme/infra', repositoryId: '41540', ownerId: '9919' },
    { github: 'octo-dev/dotfiles', repositoryId: '70001', ownerId: '583231' },
    { github: 'acme', ownerId: '9919' },
    { github: 'octo-dev', ownerId: '583231' },
  ]);
  // What the form then binds: the picked repository's IDs, found without a lookup.
  const known = listedIds(listed).reduce((map, ids) => answered(map, ids.github, { state: 'found', ids }), new Map() as GitHubLookups);
  assert.deepEqual(lookupOf(known, { kind: 'repository', name: 'ACME/infra' }), { state: 'found', ids: { github: 'acme/infra', repositoryId: '41540', ownerId: '9919' } });
  assert.deepEqual(lookupOf(known, { kind: 'owner', name: 'octo-dev' }), { state: 'found', ids: { github: 'octo-dev', ownerId: '583231' } });
});

test('a listing that stopped short says so before saying the app is installed nowhere or reaches nothing', () => {
  const repo = { github: 'acme/api' };
  // GitHub's first 100 installations suspended, an active one past them: nothing listed, and partial.
  assert.equal(listingGap({ installations: [], repositories: [], truncated: true }, false), 'partial');
  assert.equal(listingGap({ installations: Array(20).fill('org'), repositories: [], truncated: true }, false), 'partial');
  assert.equal(listingGap({ installations: [], repositories: [], truncated: false }, false), 'not_installed');
  assert.equal(listingGap({ installations: [], repositories: [], truncated: false }, true), 'not_installed');
  assert.equal(listingGap({ installations: ['acme'], repositories: [], truncated: false }, false), 'no_repositories');
  // The organization field offers accounts, which it has.
  assert.equal(listingGap({ installations: ['acme'], repositories: [], truncated: false }, true), null);
  assert.equal(listingGap({ installations: ['acme'], repositories: [repo], truncated: false }, false), null);
});
