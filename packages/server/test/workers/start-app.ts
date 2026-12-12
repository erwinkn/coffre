// Both the connection tests and the local workload benchmark run this Worker.
import { randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { unstable_dev } from 'wrangler';

export async function startAppWorker(VAULT_KEY: string, app: string, vault: string, port = 0) {
  const dir = mkdtempSync(join(tmpdir(), 'coffre-app-worker-'));
  const name = 'coffre-app-workers-test';
  writeFileSync(
    join(dir, 'wrangler.json'),
    JSON.stringify({
      name,
      compatibility_date: '2026-08-06',
      compatibility_flags: ['nodejs_compat'],
      vars: { VAULT_KEY, APP_KEY: randomBytes(32).toString('base64') },
      hyperdrive: [
        { binding: 'HYPERDRIVE', id: 'app-workers-test', localConnectionString: app },
        { binding: 'VAULT_HYPERDRIVE', id: 'app-workers-test-vault', localConnectionString: vault },
      ],
      // As a deployment's two Workers: the app binds the vault's entrypoint, and the vault its signer.
      services: [
        { binding: 'VAULT', service: name, entrypoint: 'Vault' },
        // As another Worker of the account binds coffre: the entrypoint, with props naming its service.
        { binding: 'COFFRE_EDGE', service: name, entrypoint: 'CoffreWorkload', props: { service: 'edge' } },
        { binding: 'COFFRE_TOKEN_EDGE', service: name, entrypoint: 'CoffreWorkload', props: { service: 'token:edge' } },
        { binding: 'COFFRE_KEYS', service: name, entrypoint: 'CoffreWorkload', props: { service: 'keys' } },
        { binding: 'COFFRE_GHOST', service: name, entrypoint: 'CoffreWorkload', props: { service: 'ghost' } },
        { binding: 'COFFRE_NO_PROPS', service: name, entrypoint: 'CoffreWorkload' },
      ],
      durable_objects: { bindings: [{ name: 'SIGNER', class_name: 'CoffreSigner' }, { name: 'GATES', class_name: 'CoffreGates' }, { name: 'SOCKETS', class_name: 'CoffreSockets' }] },
      migrations: [{ tag: 'signer', new_sqlite_classes: ['CoffreSigner'] }, { tag: 'gates', new_sqlite_classes: ['CoffreGates'] }, { tag: 'sockets', new_sqlite_classes: ['CoffreSockets'] }],
    }),
  );
  // Bundled from the packages' sources, as the tests read them.
  process.env.WRANGLER_BUILD_CONDITIONS = 'coffre:source,workerd,worker,browser';
  const clean = () => rmSync(dir, { recursive: true, force: true });
  const worker = await unstable_dev(fileURLToPath(new URL('./app-worker.ts', import.meta.url)), {
    config: join(dir, 'wrangler.json'),
    local: true, ip: '127.0.0.1', port, inspectorPort: 0, persist: false, logLevel: 'error',
    experimental: { disableExperimentalWarning: true, disableDevRegistry: true },
  }).catch(error => { clean(); throw error; });
  return { address: worker.address, port: worker.port, fetch: worker.fetch.bind(worker), stop: () => worker.stop().finally(clean) };
}
