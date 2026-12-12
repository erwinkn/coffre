import { workload, type Workload } from '@coffre/client/workload';
import { tunnelUrl } from '@coffre/client/workload/postgres';

import { instanceOrigin } from './instance.ts';
import { parse, UsageError } from './manage.ts';
import { listen } from './tunnels.ts';
import { addressOf, forwarder, proofOf, PROOFS } from './workload.ts';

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
  const origin = instanceOrigin(given);
  const address = addressOf(values.listen ?? '127.0.0.1:7300', '--listen');
  const tunnels = (values.tunnel ?? []).map((spec) => {
    const [name, at] = spec.split(/=(.*)/s);
    if (!name || at === undefined) throw new UsageError(`--tunnel ${spec}: a tunnel is <name>=<host>:<port>, as db=127.0.0.1:7432`);
    const where = addressOf(at, '--tunnel');
    if ('path' in where) throw new UsageError(`--tunnel ${spec}: a tunnel listens on a host and port`);
    return { name, where };
  });
  refuseKnown(origin);
  const proof = await proofOf(values.proof, process.env);
  const say = (line: string) => process.stderr.write(`${line}\n`);

  let session: Workload | undefined;
  const coffre: Workload = await workload({ url: origin, service: values.service, proof, place: values.place, log: say, sigterm: false, fetch: fetching(origin, () => session !== undefined, () => session?.places ?? []) });
  session = coffre;
  const opened: { url: string; close: () => void }[] = [];
  const stop = async (code: number) => {
    for (const each of opened) each.close();
    await coffre.close().catch((error: unknown) => say(`coffre: ${error instanceof Error ? error.message : String(error)}`));
    process.exit(code);
  };
  for (const signal of ['SIGTERM', 'SIGINT'] as const) process.on(signal, () => void stop(0));
  try {
    const local = await forwarder(coffre, origin, address, values.place);
    opened.push(local);
    const lines = [`coffre: ${values.service} in ${coffre.places.join(', ')}, key-bound: ${local.url}/use/<credential>/… forwards to ${origin}, signed; ${local.url}/read/<key> answers a value it reads`];
    for (const { name, where } of tunnels) {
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
