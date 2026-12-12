export type ClipboardLike = {
  writeText(text: string): Promise<void>;
  write?(items: unknown[]): Promise<void>;
};

type ClipboardItemConstructor = new (items: Record<string, Promise<string>>) => unknown;

export async function copyText(
  text: string | Promise<string>,
  {
    clipboard = globalThis.navigator?.clipboard as ClipboardLike | undefined,
    item = (globalThis as { ClipboardItem?: ClipboardItemConstructor }).ClipboardItem,
  }: { clipboard?: ClipboardLike; item?: ClipboardItemConstructor } = {},
): Promise<void> {
  if (typeof text !== 'string') void Promise.allSettled([text]);
  if (clipboard === undefined) throw new Error('The clipboard is not available here.');
  if (typeof text !== 'string' && item !== undefined && clipboard.write !== undefined) {
    await clipboard.write([new item({ 'text/plain': text })]);
    return;
  }
  await clipboard.writeText(await text);
}
