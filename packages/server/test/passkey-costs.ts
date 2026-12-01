// Measured in passkeys.test.ts with a passkey-enabled vault. The shared cost suite runs with policy off.
export const passkeyCosts = {
  'GET /auth/passkey': [[], 0],
  'POST /auth/passkey': [['change'], 0],
  'POST /auth/challenge': [['caller'], 0],
  'POST /auth/confirm': [['caller', 'change'], 0],
  'POST /passkeys': [['caller', 'change'], 0],
  'GET /passkeys': [['caller'], 2],
  'PATCH /passkeys/:id': [['caller', 'change'], 0],
  'DELETE /passkeys/:id': [['caller', 'change'], 0],
  'DELETE /members/:member/passkeys': [['caller', 'change'], 0],
} as const;
