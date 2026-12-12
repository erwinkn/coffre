import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

import { boot } from '../src/harness.ts';
import { deviceLogin, personaOn, signInAdmin } from '../src/checks/people.ts';

const { values } = parseArgs({ options: { port: { type: 'string', default: '3482' } } });
const port = Number(values.port);
if (!Number.isInteger(port) || port < 1 || port > 65_533) throw new Error('--port takes a port, with the two after it free');

const local = (login: string) => `postgresql://${login}@127.0.0.1:${process.env.COFFRE_POSTGRES_PORT ?? '55432'}/postgres`;
const deployment = await boot('workers', fileURLToPath(new URL('../../../examples/workers', import.meta.url)), {
  port,
  postgres: local('coffre_owner:local-dev-only'),
  runtime: local('coffre_runtime:local-runtime-only'),
  vaultRuntime: local('coffre_vault_runtime:local-vault-only'),
});
const stopped = new Promise<void>((resolve) => {
  process.once('SIGTERM', resolve);
  process.once('SIGINT', resolve);
  process.stdin.once('end', resolve);
  process.stdin.once('close', resolve);
  process.stdin.resume();
});
try {
  const { value: admin } = await signInAdmin(deployment);
  await admin.api.projects.create('tf', { name: 'Terraform' });
  await admin.api.environments.create('tf/prod', { name: 'Production' });
  await admin.api.environments.create('tf/staging', { name: 'Staging', from: 'prod', inherit: true });
  await admin.api.projects.create('cfg', { name: 'Configuration' });
  await admin.api.environments.create('cfg/prod', { name: 'Production' });
  const service = 'token:terraform';
  await admin.api.members.add(service);
  await admin.api.access.set(service, { tf: 'maintainer', cfg: 'maintainer' });
  const { token } = await admin.api.tokens.issue(service, { label: 'Terraform acceptance', expiresInDays: 1 });
  await admin.api.bindings.create(service, {
    profile: 'github',
    issuer: deployment.idp.workloads.issuer,
    claims: { repository_owner_id: '9919', repository_id: '41532', workflow_ref: 'acme/api/.github/workflows/deploy.yml@refs/heads/main', ref: 'refs/heads/main', event_name: 'push' },
    label: 'Terraform acceptance',
  });
  const other = 'token:someone';
  await admin.api.members.add(other);
  await admin.api.access.set(other, { tf: 'developer' });
  const { token: otherToken } = await admin.api.tokens.issue(other, { label: 'Terraform acceptance, outside', expiresInDays: 1 });
  const grants = 'token:grants';
  await admin.api.members.add(grants);
  await admin.api.access.set(grants, { cfg: 'access-manager' });
  const { token: grantsToken } = await admin.api.tokens.issue(grants, { label: 'Terraform acceptance, grants', expiresInDays: 1 });
  const member = 'user:eli@conformance.example';
  await admin.api.members.add(member);
  const dana = await personaOn(deployment, admin, 'dana', { cfg: 'developer' });
  const sessions = {
    owner: { member: admin.member, token: await deviceLogin(deployment, admin.browser) },
    dana: { member: dana.member, token: await deviceLogin(deployment, dana.browser) },
  };
  console.log(`fixture ${JSON.stringify({
    url: deployment.origin,
    service,
    token,
    other: { member: other, token: otherToken },
    grants: { member: grants, token: grantsToken },
    member,
    sessions,
    issuer: deployment.idp.workloads.issuer,
    actions: { url: `${deployment.idp.origin}/workloads/actions`, token: deployment.idp.workloads.requestToken },
  })}`);
  await stopped;
} catch (error) {
  console.error(error);
  console.error(deployment.output(4000));
  process.exitCode = 1;
} finally {
  await deployment.stop();
}
