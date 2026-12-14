export type ClipboardLike = {
  writeText(text: string): Promise<void>;
  write?(items: ClipboardItem[]): Promise<void>;
};

type ClipboardItemConstructor = new (items: Record<string, string | Blob | PromiseLike<string | Blob>>) => ClipboardItem;

export async function copyText(
  text: string | Promise<string>,
  {
    clipboard = typeof navigator === 'undefined' ? undefined : navigator.clipboard,
    item = typeof ClipboardItem === 'undefined' ? undefined : ClipboardItem,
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
