function hasClosest(value: object): value is { closest: (selector: string) => object | null } {
  return 'closest' in value && typeof value.closest === 'function';
}

export function inDialog(target: EventTarget | null): boolean {
  return target !== null && hasClosest(target) && target.closest('[role="dialog"], [role="alertdialog"]') !== null;
}
