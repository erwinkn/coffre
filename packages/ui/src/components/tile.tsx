const HUES = ['blue', 'green', 'amber', 'violet'] as const;

export function tileHue(name: string): (typeof HUES)[number] {
  let hash = 0x811c9dc5;
  for (const char of name) hash = Math.imul(hash ^ char.charCodeAt(0), 0x01000193) >>> 0;
  return HUES[hash % HUES.length] ?? 'blue';
}

export function Tile({ name, size = 'sm' }: { name: string; size?: 'sm' | 'lg' }) {
  return (
    <span className={`tile tile-${tileHue(name)}${size === 'lg' ? ' tile-lg' : ''}`} aria-hidden>
      {name.slice(0, 1)}
    </span>
  );
}
