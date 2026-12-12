export const MARK_PATH = 'M24.17 12.23A9 9 0 1 0 24.93 14.91L18.39 16.27A3.6 3.6 0 1 1 17.84 14.07Z';

export const MARK_PATH_SMALL = 'M25.77 10.94A11 11 0 1 0 26.95 14.9L17.92 16.81A4 4 0 1 1 17.08 13.45Z';

export const TILE = '#000';

export const INK = '#fff';

export const TILE_RADIUS = 7;

export function markPath(size: number): string {
  return size <= 48 ? MARK_PATH_SMALL : MARK_PATH;
}

export function markSvg(size: number, { square = false, adaptive = false } = {}): string {
  const dark = adaptive ? `<style>@media (prefers-color-scheme:dark){rect{fill:${INK}}path{fill:${TILE}}}</style>` : '';
  const radius = square ? '' : ` rx="${TILE_RADIUS}"`;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">${dark}` +
    `<rect width="32" height="32"${radius} fill="${TILE}"/>` +
    `<path d="${markPath(size)}" fill="${INK}"/></svg>`
  );
}
