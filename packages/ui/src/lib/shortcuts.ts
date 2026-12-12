export function inDialog(target: EventTarget | null): boolean {
  const element = target as { closest?: (selector: string) => Element | null } | null;
  return typeof element?.closest === 'function' && element.closest('[role="dialog"], [role="alertdialog"]') !== null;
}
