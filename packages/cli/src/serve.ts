// `coffre serve`: a
// workload's sidecar, for any language in any container. It signs in once
// with the platform's proof, holds the session and its key in memory, and
// forwards what the app sends its local listener, signed; each `--tunnel`
// is a Postgres listener of its own. The app's config names those URLs:
//
//   coffre serve --url https://secrets.acme.example --service api-prod \
//     --proof kubernetes:/var/run/secrets/coffre/token --listen 127.0.0.1:7300 --tunnel db=127.0.0.1:7432
//
//   OPENAI_BASE_URL=http://127.0.0.1:7300/use/openai
//   DATABASE_URL=postgres://app@127.0.0.1:7432/app?sslmode=disable
//
// and the values the app keeps in memory, read at boot: `GET
// http://127.0.0.1:7300/read/market/prod/ROOT_ENCRYPTION_KEY`.
//
// Anything that can reach the listener uses the session, as anything in a
// process can use the SDK's key: its boundary is the pod's network
// namespace, or, on a shared machine, a Unix socket only its owner opens.
import { workload, type Workload } from '@coffre/client/workload';
import { tunnelUrl } from '@coffre/client/workload/postgres';

import { instanceOrigin } from './instance.ts';
import { parse, UsageError } from './manage.ts';
import { listen } from './tunnels.ts';
import { addressOf, forwarder, proofOf, PROOFS } from './workload.ts';

/**
 * `coffre serve --url <url> --service <name> --proof <proof> [--place <project>/<env>] [--listen <address>] [--tunnel <name>=<address>]…`;
 * `url`, the session flag's, if given before the command; `fetching`, the
 * fetch for the instance at an origin, timed under `--verbose`, which ends
 * the process on Cloudflare Access's answer until `serving` says it serves;
 * `refuseKnown`, what stops it before the proof is read, behind Cloudflare
 * Access as a session saved here knows.
 */
export async function serve(
  args: string[],
  sessionUrl: string | undefined,
  fetching: (instance: string, serving: () => boolean, places: () => readonly string[]) => typeof fetch,
  refuseKnown: (origin: string) => void,
): Promise<void> {
  const { values } = parse(
    args,
    { url: { type: 'string' }, service: { type: 'string' }, proof: { type: 'string' }, place: { type: 'string' }, listen: { type: 'string' }, tunnel: { type: 'string', multiple: true } },
    [],
  );
  const given = values.url ?? sessionUrl;
  if (given === undefined || values.service === undefined) throw new UsageError(`coffre serve --url <url> --service <name> --proof <proof>: which instance, as which service, proved how (${PROOFS})`);
  // Before any proof is read or sent: https, or http on this machine, as every command talks to coffre.
  const origin = instanceOrigin(given);
  const address = addressOf(values.listen ?? '127.0.0.1:7300', '--listen');
  const tunnels = (values.tunnel ?? []).map((spec) => {
    const [name, at] = spec.split(/=(.*)/s);
    if (!name || at === undefined) throw new UsageError(`--tunnel ${spec}: a tunnel is <name>=<host>:<port>, as db=127.0.0.1:7432`);
    const where = addressOf(at, '--tunnel');
    if ('path' in where) throw new UsageError(`--tunnel ${spec}: a tunnel listens on a host and port`);
    return { name, where };
  });
  // Behind Cloudflare Access, as a 0.14 session saved here for it says, the proof is not read (`browsersOnly`).
  refuseKnown(origin);
  const proof = await proofOf(values.proof, process.env);
  const say = (line: string) => process.stderr.write(`${line}\n`);

  // Signed in, it serves: Access in front of coffre from then on fails the request it answers, never the sidecar.
  let session: Workload | undefined;
  const coffre: Workload = await workload({ url: origin, service: values.service, proof, place: values.place, log: say, sigterm: false, fetch: fetching(origin, () => session !== undefined, () => session?.places ?? []) });
  session = coffre;
  const opened: { url: string; close: () => void }[] = [];
  const stop = async (code: number) => {
    for (const each of opened) each.close();
    // Its logout waits 3 seconds at most; unconfirmed, the session ends by itself at its expiry.
    await coffre.close().catch((error: unknown) => say(`coffre: ${error instanceof Error ? error.message : String(error)}`));
    process.exit(code);
  };
  // A sidecar stops with its pod: it logs out first, so the session ends with it.
  for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => void stop(0));
  try {
    const local = await forwarder(coffre, origin, address, values.place);
    opened.push(local);
    const lines = [`coffre: ${values.service} in ${coffre.places.join(', ')}, key-bound: ${local.url}/use/<credential>/… forwards to ${origin}, signed; ${local.url}/read/<key> answers a value it reads`];
    for (const { name, where } of tunnels) {
      // Coffre's end of a tunnel, as the plan names it: a database by name, under the session's environment.
      const listener = await listen({ key: name, url: tunnelUrl(coffre, name) }, coffre, { address: where });
      opened.push(listener);
      lines.push(`coffre: ${name} on ${listener.url}`);
    }
    say(lines.join('\n'));
  } catch (error) {
    say(`coffre: ${error instanceof Error ? error.message : String(error)}`);
    await stop(1);
  }
}
