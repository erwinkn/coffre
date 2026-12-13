import assert from 'node:assert/strict';
import test from 'node:test';

import { checkBinding, checkPolicy, defaultIssuer, PROFILE_SPECS, WORKLOAD_PROFILES } from '@coffre/core/identity';
import { CoreSchemas } from '@coffre/core/schemas';

test('profile defaults distinguish mandatory policy, forced values and optional fields', () => {
  const options = { service: 'token:worker' };
  assert.equal(WORKLOAD_PROFILES.length, 13);
  for (const profile of WORKLOAD_PROFILES) {
    const { profile: name, issuer, requiredPolicy, defaults } = PROFILE_SPECS[profile];
    assert.equal(name, profile);
    assert.equal(defaultIssuer(profile), 'url' in issuer ? issuer.url : null);
    if (requiredPolicy) assert.throws(() => checkPolicy(profile, {}, options), new RegExp(requiredPolicy));
    const input = requiredPolicy === 'replicas' ? { replicas: 1 } : requiredPolicy === 'audience' ? { audience: 'api' } : {};
    const policy = checkPolicy(profile, input, options);
    assert.equal(policy.keyAudience, defaults.keyAudience || undefined);
  }
  assert.deepEqual(PROFILE_SPECS.cloudflare.defaults, {});
  assert.deepEqual(PROFILE_SPECS.azure.defaults, { sessionHours: 24, unsignedUploads: false, repeats: true });
  assert.equal(PROFILE_SPECS.custom.defaults.keyAudience, false);
  assert.equal(PROFILE_SPECS.github.defaults.keyAudience, true);
  assert.equal(PROFILE_SPECS.enrollment.defaults.onContention, 'freeze');
});

test('GitHub orders events by the advertised choices and allows a private issuer', () => {
  const claims = {
    repository_owner_id: '17', repository_id: '43', ref: 'refs/heads/main',
    workflow_ref: 'org/repo/.github/workflows/test.yml@refs/heads/main',
    event_name: ['schedule', 'push', 'schedule'],
  };
  const binding = checkBinding({ profile: 'github', issuer: 'https://github.acme.example', claims });
  assert.deepEqual(binding.claims.event_name, ['push', 'schedule']);
  assert.equal(PROFILE_SPECS.github.eventClaim?.name, 'event_name');
  assert.equal(PROFILE_SPECS.gitlab.eventClaim?.name, 'pipeline_source');
});

test('scope paths exclude personal suffixes and require an environment only for reads', () => {
  assert.ok(CoreSchemas.scopeByPath.safeParse({ market: 'viewer', 'market/dev': 'contributor' }).success);
  for (const scope of [{}, { 'market/dev@me': 'viewer' }, { 'market/': 'viewer' }, { 'a/b/c': 'viewer' }, { a: 'Unknown' }]) {
    assert.ok(!CoreSchemas.scopeByPath.safeParse(scope).success);
  }
  assert.ok(CoreSchemas.environmentPath.safeParse('dev@me').success);
  assert.ok(!CoreSchemas.projectEnvironmentPath.safeParse('dev').success);
  assert.ok(CoreSchemas.projectEnvironmentPath.safeParse('market/dev').success);
  assert.ok(CoreSchemas.labelText.safeParse('🚀 release').success);
  for (const value of ['\0', '\ud800', ' space', 'end ', 'line\nbreak']) assert.ok(!CoreSchemas.labelText.safeParse(value).success);
});
