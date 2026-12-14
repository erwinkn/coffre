import { describeRecipe, generateWrite, parseRecipe, publicKeyName, regenerateWrite, type Generation, type GeneratedWrite, type Recipe } from '@coffre/core/recipe';

import { messageOf } from './boundary.ts';
import { UsageError } from './flags.ts';

const KEY_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

export type Listed = { key: string; archived: boolean; versionId?: string | null; generated?: Generation | null };

export function recipeFlag(text: string, flag = '--generate'): Recipe {
  try {
    return parseRecipe(text);
  } catch (error) {
    throw new UsageError(`${flag}: ${messageOf(error)}`);
  }
}

export async function generatedPatch(key: string, recipe: Recipe, publicKey?: string): Promise<GeneratedWrite> {
  if (recipe.kind !== 'pair') {
    if (publicKey !== undefined) throw new UsageError(`--public-key names a key pair's public key, and this recipe makes one value`);
    return generateWrite(key, recipe);
  }
  const publicName = publicKey ?? publicKeyName(key);
  if (!KEY_NAME.test(publicName)) throw new UsageError(`--public-key: "${publicName}" is no key name: letters, digits and underscores`);
  if (publicName === key) throw new UsageError(`a key pair's two keys need different names: --public-key names the other`);
  return generateWrite(key, recipe, publicName);
}

export async function regeneratedPatch(path: string, key: string, listed: readonly Listed[], recipe?: Recipe): Promise<GeneratedWrite> {
  const entry = listed.find((each) => each.key === key);
  if (entry === undefined) throw new Error(`${path} has no key ${key}`);
  if (entry.archived) throw new Error(`${path}/${key} is archived: unarchive it before regenerating it`);
  if (entry.generated === undefined) {
    throw new Error(`this instance is older than recipes (coffre 0.7) and keeps none to regenerate by: upgrade it`);
  }
  if (recipe === undefined) {
    if (entry.generated === null) {
      throw new Error(
        `${path}/${key} has no recipe: its value was typed, or written by hand since it was generated. ` +
          `\`coffre set ${path}/${key} --generate <recipe>\` gives it one`,
      );
    }
    return regenerateWrite(key, entry.generated, (name) => listed.find((each) => each.key === name && !each.archived)?.versionId ?? null);
  }
  if (recipe.kind !== 'pair') {
    const version = entry.versionId ?? null;
    if (version === null) throw new Error(`${key} is not listed with a version to regenerate`);
    const write = await generateWrite(key, recipe);
    for (const written of Object.values(write)) written.replaces = version;
    return write;
  }
  const existingPair = entry.generated?.pair;
  const pair = existingPair ?? { private: key, public: publicKeyName(key) };
  if (!KEY_NAME.test(pair.public)) throw new Error(`"${pair.public}" is no key name: letters, digits and underscores, 128 characters at most`);
  if (pair.private === pair.public) throw new Error(`a key pair's two keys need different names`);
  if (existingPair === undefined && listed.some((each) => each.key === pair.public)) {
    throw new Error(`${path}/${pair.public} already exists: cannot create it as the public key for ${key}`);
  }
  const write = await generateWrite(pair.private, recipe, pair.public);
  for (const [name, written] of Object.entries(write)) {
    const found = listed.find((each) => each.key === name);
    if (found?.archived) throw new Error(`${path}/${name} is archived: unarchive it before regenerating it`);
    if (name === key || existingPair !== undefined) {
      const version = found?.versionId ?? null;
      if (version === null) throw new Error(`${name} is not listed with a version to regenerate`);
      written.replaces = version;
    } else {
      written.replaces = null;
    }
  }
  return write;
}

export function generatedLines(patch: GeneratedWrite, versions: Record<string, number | null>, verb: string): string[] {
  return Object.entries(patch).map(([key, { generated }]) => {
    const version = versions[key] ?? '?';
    const recipe = parseRecipe(generated.recipe);
    if (recipe.kind !== 'pair' || generated.pair === undefined) {
      return `${key} ${verb} as version ${version}: ${describeRecipe(recipe)} (${generated.recipe})`;
    }
    const [half, other] = key === generated.pair.private ? ['private', generated.pair.public] : ['public', generated.pair.private];
    const name = recipe.algorithm === 'Ed25519' ? recipe.algorithm : `${recipe.algorithm} ${recipe.curve}`;
    return `${key} ${verb} as version ${version}: the ${half} key of a new ${name} pair with ${other} (${generated.recipe})`;
  });
}
