import type { SecretKey, Sensitivity } from '../shared/models.ts';
import type { SecretChange } from './secret-edit-batch.ts';

export const SENSITIVITIES = ['plain', 'secret', 'sensitive'] as const satisfies readonly Sensitivity[];

export const LEVELS: Record<Sensitivity, { label: string; hint: string }> = {
  plain: { label: 'Plain', hint: 'Visible to anyone who can see this environment' },
  secret: { label: 'Secret', hint: 'Visible to people whose role can read secrets' },
  sensitive: { label: 'Sensitive', hint: 'Never shown to anyone, Owners included. Used through the proxy or by services' },
};

const PERSONAL_LEVELS: Record<Sensitivity, { label: string; hint: string }> = {
  plain: { label: 'Plain', hint: 'Visible to you alone, as it is' },
  secret: { label: 'Secret', hint: 'Visible to you alone, when you reveal it' },
  sensitive: { label: 'Sensitive', hint: 'Never shown, you included. Your app uses it through the proxy' },
};

export function levelsIn(personal: boolean): Record<Sensitivity, { label: string; hint: string }> {
  return personal ? PERSONAL_LEVELS : LEVELS;
}

export function stricter(a: Sensitivity, b: Sensitivity): boolean {
  return SENSITIVITIES.indexOf(a) > SENSITIVITIES.indexOf(b);
}

export function markable(entry: SecretKey): boolean {
  return entry.sensitivity !== null && entry.reference === null && (entry.parent === null || entry.parent.state === 'overridden');
}

export function waitsForValue(entry: SecretKey, change: SecretChange | undefined): boolean {
  if (change === undefined || change.archived || change.value !== null || change.sensitivity === undefined) return false;
  return entry.sensitivity === null || !markable(entry) || stricter(entry.sensitivity, change.sensitivity);
}
