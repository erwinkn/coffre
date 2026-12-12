export function byFolder<T extends { folder: string | null }>(rows: readonly T[]): [string | null, T[]][] {
  const groups = new Map<string | null, T[]>([[null, []]]);
  for (const folder of [...new Set(rows.flatMap((row) => (row.folder === null ? [] : [row.folder])))].sort()) groups.set(folder, []);
  for (const row of rows) groups.get(row.folder)!.push(row);
  return [...groups].filter(([, inFolder]) => inFolder.length > 0);
}

export function foldersOf(rows: readonly { folder: string | null }[]): string[] {
  return [...new Set(rows.flatMap((row) => (row.folder === null ? [] : [row.folder])))].sort();
}
