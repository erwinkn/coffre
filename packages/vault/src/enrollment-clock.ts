/** An enrolled root and every credential below it use the database clock that counts its slot. */
export function hasEnrollment(credentials?: readonly object[], ancestors?: readonly object[]): boolean {
  const enrolled = (row: object) => 'enrollmentId' in row && row.enrollmentId != null;
  return credentials?.some(enrolled) === true || ancestors?.some(enrolled) === true;
}

/** Carry a database timestamp across an isolate's cached decisions. Start measuring before the read so latency can only shorten a session. */
export type DatabaseTime = { timestamp: number; started: number };

export function databaseNow(time: DatabaseTime): number {
  return Math.floor(time.timestamp + Math.max(0, performance.now() - time.started));
}
