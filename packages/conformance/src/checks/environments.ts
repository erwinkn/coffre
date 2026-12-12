import { randomUUID } from 'node:crypto';

import { CoffreError, parseJson, type AuditEntryView, type JsonObject } from '@coffre/client';

import { using } from '../database.ts';
import type { Deployment } from '../harness.ts';
import { expect, refused, until, PUBLISHED_SECONDS } from '../report.ts';
import { canary, DEV, PROD, PROJECT, valuesIn, type Canaries, type People, type Person } from './people.ts';
import { query } from './storage.ts';

const FORKED = `${PROJECT}/forked`;

export async function folders({ admin, reader }: People, canaries: Canaries): Promise<string> {
  const keys = Object.keys(valuesIn(canaries, DEV));
  const key = keys[0];
  expect(key !== undefined, 'dev holds no secret to file');
  await admin.api.projects.update(PROJECT, { folder: 'Conformance' });
  await admin.api.secrets.update(`${DEV}/${key}`, { folder: 'filed' });
  try {
    const project = (await reader.api.projects.list()).projects.find((each) => each.slug === PROJECT);
    expect(project?.folder === 'Conformance', 'a project filed in a folder is not listed in it', project);
    const listed = (await reader.api.secrets.list(DEV)).keys.find((each) => each.key === key);
    expect(listed?.folder === 'filed', 'a secret filed in a folder is not listed in it', listed);
    const read = await reader.api.secrets.reveal(DEV);
    expect(JSON.stringify(Object.keys(read.values).sort()) === JSON.stringify([...keys].sort()), 'filing a secret changed the names a run injects', Object.keys(read.values));
    expect(read.values[key] === canaries[`${DEV}/${key}`], 'filing a secret changed its value');
    await refused('a viewer filed a secret', reader.api.secrets.update(`${DEV}/${key}`, { folder: 'elsewhere' }));
    await refused('a viewer filed a project', reader.api.projects.update(PROJECT, { folder: 'Elsewhere' }));
    await refused('a folder name with a slash was taken', admin.api.secrets.update(`${DEV}/${key}`, { folder: 'a/b' }));
  } finally {
    await admin.api.secrets.update(`${DEV}/${key}`, { folder: null });
    await admin.api.projects.update(PROJECT, { folder: null });
  }
  return 'a filed secret is read and run by its own name, by the same people; only writers file it';
}

export async function forks({ admin, reader }: People, canaries: Canaries): Promise<string> {
  const dev = valuesIn(canaries, DEV);
  await refused('a viewer forked an environment', reader.api.environments.create(FORKED, { name: 'Forked', from: DEV.split('/')[1]! }));
  const made = await admin.api.environments.create(FORKED, { name: 'Forked', from: DEV.split('/')[1]! });
  try {
    expect(made.forked?.keys === Object.keys(dev).length, "the fork did not copy each of dev's keys", made);
    const read = await admin.api.secrets.reveal(FORKED);
    expect(JSON.stringify(Object.entries(read.values).sort()) === JSON.stringify(Object.entries(dev).sort()), "the fork's values are not dev's");
    const history = await admin.api.secrets.history(`${FORKED}/${Object.keys(dev)[0]}`);
    expect(history.versions.length === 1, 'the fork carried history', history.versions);
    await refused("a viewer on dev read dev's fork", reader.api.secrets.reveal(FORKED));
  } finally {
    await admin.api.environments.update(FORKED, { archived: true });
  }
  return "a fork holds dev's values and no history, and a viewer on dev neither makes one nor reads it";
}

const INHERITS = `${PROJECT}/prod-inherits`;

export async function inheritance({ admin, reader }: People, canaries: Canaries): Promise<string> {
  const prod = valuesIn(canaries, PROD);
  const [key] = Object.keys(prod);
  expect(key !== undefined, 'prod holds no secret to inherit');
  const made = await admin.api.environments.create(INHERITS, { from: PROD.split('/')[1]!, inherit: true });
  try {
    expect(made.forked?.inherits === true && made.forked.keys === 0, 'a fork that inherits copied something', made);
    const read = await admin.api.secrets.reveal(INHERITS);
    expect(JSON.stringify(Object.entries(read.values).sort()) === JSON.stringify(Object.entries(prod).sort()), "the fork does not read prod's values");
    const listed = await admin.api.secrets.list(INHERITS);
    expect(listed.keys.every((each) => each.parent?.state === 'inherited'), 'a key the fork inherits is not listed as inherited', listed.keys);

    await admin.api.access.set(reader.member, { [INHERITS]: 'viewer' });
    try {
      await refused("a reader of the fork alone read what it inherits from prod", reader.api.secrets.reveal(INHERITS));
      await refused("a reader of the fork alone read one key it inherits from prod", reader.api.secrets.reveal(`${INHERITS}/${key}`));
    } finally {
      await admin.api.access.set(reader.member, { [INHERITS]: null });
    }
  } finally {
    await admin.api.environments.update(INHERITS, { archived: true });
  }
  return "a fork that inherits prod reads prod's values, copies none, and lends none to a reader of the fork alone";
}

const PERSONAL = 'CONFORMANCE_PERSONAL';

export async function personalConfigs(deployment: Deployment, { admin, reader }: People): Promise<string> {
  const mine = `${DEV}@me`;
  const value = canary();
  await reader.api.secrets.set(mine, { [PERSONAL]: value });
  try {
    expect((await reader.api.secrets.reveal(`${mine}/${PERSONAL}`)).values[PERSONAL] === value, 'the reader did not read their own personal value');
    const config = (await admin.api.environments.personal(PROJECT)).configs.find((each) => each.owner === reader.member);
    expect(config?.keys.includes(PERSONAL) === true, "the reader's personal config, or its key's name, is not listed to the admin", config);
    expect((await outcome(admin.api.secrets.reveal(`${PROJECT}/${config!.slug}`))).startsWith('403 '), "an Owner of the instance read a member's personal config");
    const theirs = await admin.api.secrets.reveal(mine);
    expect(!(PERSONAL in theirs.values), "the admin's dev@me read the reader's personal value");

    const owner = async (member: string) => using(deployment.database(), (sql) =>
      query(sql, 'UPDATE environments SET owner = $1 WHERE slug = $2', [member, config!.slug]));
    await owner(admin.member);
    try {
      const forged = await outcome(admin.api.secrets.reveal(`${mine}/${PERSONAL}`));
      expect(forged !== 'let through', 'a personal config made the admin\'s in the database opened for them');
    } finally {
      await owner(reader.member);
    }
  } finally {
    await reader.api.environments.delete(mine);
  }
  return "a personal value is read by its owner alone: an Owner sees its key's name, reads none of it, and a forged owner opens nothing";
}

const HELD = 'CONFORMANCE_REFERENCE';
const FORGED = 'CONFORMANCE_FORGED';

async function outcome(call: Promise<unknown>): Promise<string> {
  try {
    await call;
    return 'let through';
  } catch (error) {
    if (!(error instanceof CoffreError)) throw error;
    return `${error.status} ${error.reason ?? error.code}`;
  }
}

export async function references(deployment: Deployment, { admin, reader, leaver }: People, canaries: Canaries): Promise<string> {
  const [sourceKey] = Object.keys(valuesIn(canaries, PROD));
  expect(sourceKey !== undefined, 'prod holds no secret to refer to');
  const source = `${PROD}/${sourceKey}`;
  await refused('a viewer on dev read prod directly', reader.api.secrets.reveal(source));
  const made = await outcome(leaver.api.secrets.set(DEV, { [HELD]: { ref: source } }));
  expect(made === '403 no_access', "a developer on dev who cannot read prod made a reference to prod's secret", made);

  await admin.api.secrets.set(DEV, { [HELD]: { ref: source } });
  try {
    const read = await reader.api.secrets.reveal(`${DEV}/${HELD}`);
    expect(read.values[HELD] === canaries[source], "a viewer on dev did not read prod's value through dev's reference");
    const through = (entry: AuditEntryView) => entry.requestId === read.operationId && entry.action === 'secret.read'
      && entry.actorType === 'user' && entry.actorId === reader.email
      && Array.isArray(entry.metadata.keys) && entry.metadata.keys.some((key: unknown) => typeof key === 'object' && key !== null && 'through' in key);
    const seen: Record<string, boolean> = { [PROD]: false, [DEV]: false, [source]: false };
    const shown: Record<string, AuditEntryView[]> = {};
    await until('the read through the reference on the logs', async () => {
      for (const path of Object.keys(seen)) seen[path] ||= (shown[path] = (await admin.api.audit.list({ path, limit: 200 })).entries).some(through);
      return Object.values(seen).every(Boolean);
    }, PUBLISHED_SECONDS).catch(() => undefined);
    expect(seen[PROD] && seen[DEV], "the reader's read through the reference is not in both the source's log and the holder's",
      { seen, shown: Object.fromEntries(Object.entries(shown).map(([path, entries]) => [path, entries.slice(0, 5).map((entry) => `${entry.seq} ${entry.action} ${entry.actorId} ${entry.requestId}`)])) });

    const archives: [string, (archived: boolean) => ReturnType<typeof admin.api.secrets.update | typeof admin.api.environments.update>][] = [
      [source, (archived) => admin.api.secrets.update(source, { archived })],
      [PROD, (archived) => admin.api.environments.update(PROD, { archived })],
    ];
    for (const [what, archive] of archives) {
      const refusal = await archive(true).then(() => null, (error: unknown) => error);
      if (refusal === null) await archive(false);
      expect(refusal instanceof CoffreError && refusal.status === 409 && refusal.reason === 'referenced',
        `${what} was archived, or refused other than as referenced, while a reference read it`, refusal instanceof Error ? refusal.message : refusal);
      const holders = (await admin.api.references.list(what)).references.filter((reference) => reference.source === source).map((reference) => reference.holder);
      expect(holders.includes(`${DEV}/${HELD}`), `${what}'s references do not name ${DEV}/${HELD}, the reference that blocks its archive`, holders);
    }
    await admin.api.secrets.update(`${DEV}/${HELD}`, { archived: true });
    const underArchived = await outcome(admin.api.secrets.update(source, { archived: true })).finally(() => admin.api.secrets.update(`${DEV}/${HELD}`, { archived: false }));
    try {
      expect(underArchived === 'let through', `${source} could not be archived while only an archived key referred to it: ${underArchived}`);
      const restored = await outcome(reader.api.secrets.reveal(`${DEV}/${HELD}`));
      expect(restored.startsWith('409 '), `a reference read a source archived while its holder was: ${restored}`);
    } finally {
      if (underArchived === 'let through') await admin.api.secrets.update(source, { archived: false });
    }
    const back = await reader.api.secrets.reveal(`${DEV}/${HELD}`);
    expect(back.values[HELD] === canaries[source], 'a reference did not read its source again once both were restored');

    const forged = await using(deployment.database(), async (sql) => {
      const [holder] = await query<{ project_id: string; environment_id: string }>(sql,
        'SELECT project_id, environment_id FROM secrets WHERE key = $1', [HELD]);
      const [target] = await query<{ id: string }>(sql,
        'SELECT s.id FROM secrets s JOIN environments e ON e.id = s.environment_id WHERE s.key = $1 AND e.slug = $2', [sourceKey, PROD.split('/')[1]]);
      const id = randomUUID();
      const now = new Date();
      await query(sql, `INSERT INTO secrets (id, project_id, environment_id, key, created_at, updated_at, versions, source_id, source_set_at, source_set_by)
        VALUES ($1, $2, $3, $4, $5, $5, 0, $6, $5, $7)`, [id, holder!.project_id, holder!.environment_id, FORGED, now, target!.id, admin.member]);
      return id;
    });
    try {
      const forgedRead = await outcome(reader.api.secrets.reveal(`${DEV}/${FORGED}`));
      expect(forgedRead === '404 unknown_key', `a reference row the vault never made was read: ${forgedRead}`);
    } finally {
      await using(deployment.database(), (sql) => query(sql, 'DELETE FROM secrets WHERE id = $1', [forged]));
    }

    await admin.api.references.break(`${DEV}/${HELD}`);
    const broken = await reader.api.secrets.reveal(`${DEV}/${HELD}`).then((answer) => answer, (error: unknown) => error);
    const said = broken instanceof CoffreError ? `${broken.status} ${broken.reason ?? broken.code}` : 'let through';
    expect(said === '404 no_value' && !JSON.stringify(broken instanceof Error ? { ...broken, message: broken.message } : broken).includes(canaries[source]!),
      `a broken reference still read, or was refused other than as holding no value: ${said}`, broken instanceof Error ? broken.message : broken);
  } finally {
    await admin.api.secrets.update(`${DEV}/${HELD}`, { archived: true });
  }
  return "a viewer on dev reads prod's value through a reference, logged in both; prod and its key cannot be archived while it reads them, but can once its holder is archived, which then reads nothing until they are back; a forged row is refused, a broken one reads no more, and none is made without read on the source";
}

const PROD_ONLY = 'CONFORMANCE_PROD_ONLY';

const LOOSE = 'CONFORMANCE_LOOSENED';

export async function loosening({ admin, reader, leaver }: People): Promise<string> {
  const value = canary();
  const path = `${DEV}/${LOOSE}`;
  await admin.api.secrets.set(DEV, { [LOOSE]: { value, sensitivity: 'sensitive' } });
  try {
    await refused('a viewer read a sensitive value', reader.api.secrets.reveal(path));
    expect((await leaver.api.secrets.list(DEV)).loosenable === false, 'a developer on dev is told they make a sensitive value a secret in place');
    const theirs = await loosen(leaver);
    expect(theirs.status >= 400 && theirs.status < 500, `a developer on dev made a sensitive value a secret in place, answered ${theirs.status}`, await theirs.text());
    expect((await admin.api.secrets.list(DEV)).loosenable === true, 'the admin, an Owner of the whole instance, is told they do not loosen');
    const answer = await loosen(admin);
    const text = await answer.text();
    expect(answer.ok, `the admin's loosening answered ${answer.status}`, text);
    expect(!text.includes(value), "the admin's loosening answered the value", text);
    const marked = parseJson(text) as { keys: JsonObject };
    expect(JSON.stringify(marked.keys[LOOSE]) === JSON.stringify({ version: 2, sensitivity: 'secret' }), 'the loosening made no new secret version', marked.keys);
    const read = await reader.api.secrets.reveal(path);
    expect(read.values[LOOSE] === value, "the reader did not read the loosened value as dev's secret");
    const versions = (await admin.api.secrets.history(path)).versions.map((version) => version.sensitivity);
    expect(versions.join() === 'secret,sensitive', 'the loosening changed the old version too, or made none', versions);
    let logged: AuditEntryView[] = [];
    await until('the loosening on the audit page', async () => {
      logged = (await admin.api.audit.list({ path, limit: 50 })).entries.filter((entry) => entry.action === 'secret.loosen');
      return logged.length > 0;
    }, PUBLISHED_SECONDS).catch(() => undefined);
    const lines = (logged.length === 1 ? logged[0]!.metadata.keys : undefined) as { key?: unknown; was?: unknown; nature?: unknown }[] | undefined;
    expect(lines?.some((line) => line.key === LOOSE && line.was === 'sensitive' && line.nature === 'secret') === true, 'the loosening is not its own entry, saying both levels', logged);
  } finally {
    await admin.api.secrets.set(DEV, { [LOOSE]: null });
  }
  return 'the admin makes a sensitive value a secret in place, answered no value, as a new version, logged as secret.loosen; a developer on dev may not';
}

function loosen(person: Person): Promise<Response> {
  return person.browser.send('PATCH', `/api/secrets/${DEV}`, { [LOOSE]: { sensitivity: 'secret' } });
}

export async function missingKeys({ admin, reader }: People): Promise<string> {
  const value = canary();
  await admin.api.secrets.set(PROD, { [PROD_ONLY]: value });
  try {
    const seen = await admin.api.environments.missing(DEV);
    expect(seen.missing.some((key) => key.key === PROD_ONLY), "the admin was not told dev lacks prod's key", seen);
    const told = await reader.api.environments.missing(DEV);
    expect(told.missing.some((key) => key.key === PROD_ONLY && key.in.includes('prod')), "a viewer on dev was not told dev lacks prod's key, by name", told);
    expect(!JSON.stringify(told).includes(value), "a viewer on dev was told prod's value with its key's name");
    await refused('a viewer dismissed a missing key', reader.api.environments.dismiss(DEV, { [PROD_ONLY]: true }));
    await admin.api.environments.dismiss(DEV, { [PROD_ONLY]: true });
    const dismissed = await admin.api.environments.missing(DEV);
    expect(dismissed.dismissed.some((key) => key.key === PROD_ONLY) && !dismissed.missing.some((key) => key.key === PROD_ONLY), 'a dismissed key was still listed as missing', dismissed);
    await admin.api.environments.dismiss(DEV, { [PROD_ONLY]: null });
    expect((await admin.api.environments.missing(DEV)).missing.some((key) => key.key === PROD_ONLY), 'a restored key was not missing again');
  } finally {
    await admin.api.secrets.update(`${PROD}/${PROD_ONLY}`, { archived: true });
  }
  return "a viewer on dev learns prod's key name, not its value, and dismisses nothing; a dismissal is listed, and restored";
}
