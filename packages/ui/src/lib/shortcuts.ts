export function inDialog(target: EventTarget | null): boolean {
  const element = target as { closest?: (selector: string) => unknown } | null;
  return typeof element?.closest === 'function' && element.closest('[role="dialog"], [role="alertdialog"]') !== null;
}
