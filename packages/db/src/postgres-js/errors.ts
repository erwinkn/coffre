export type Notice = Partial<Record<(typeof FIELDS)[keyof typeof FIELDS], string>>;

export const FIELDS = {
  83: 'severity_local',
  86: 'severity',
  67: 'code',
  77: 'message',
  68: 'detail',
  72: 'hint',
  80: 'position',
  112: 'internal_position',
  113: 'internal_query',
  87: 'where',
  115: 'schema_name',
  116: 'table_name',
  99: 'column_name',
  100: 'data type_name',
  110: 'constraint_name',
  70: 'file',
  76: 'line',
  82: 'routine',
} as const;

export class PostgresError extends Error {
  declare readonly severity_local: string;
  declare readonly severity: string;
  declare readonly code: string;
  declare readonly detail?: string;
  declare readonly hint?: string;
  declare readonly position?: string;
  declare readonly internal_position?: string;
  declare readonly internal_query?: string;
  declare readonly where?: string;
  declare readonly schema_name?: string;
  declare readonly table_name?: string;
  declare readonly column_name?: string;
  declare readonly constraint_name?: string;
  declare readonly file?: string;
  declare readonly line?: string;
  declare readonly routine?: string;

  constructor(fields: Notice) {
    super(fields.message);
    this.name = this.constructor.name;
    Object.assign(this, fields);
  }
}

export type DriverError = Error & { code: string };

export function connection(code: string, options: { host: string; port: number; path?: string | undefined }): DriverError {
  const where = options.path ?? options.host + ':' + options.port;
  const error = Object.assign(new Error('write ' + code + ' ' + where), {
    code,
    errno: code,
    address: options.path ?? options.host,
    ...(options.path ? {} : { port: options.port }),
  });
  Error.captureStackTrace(error, connection);
  return error;
}

export function postgres(fields: Notice): PostgresError {
  const error = new PostgresError(fields);
  Error.captureStackTrace(error, postgres);
  return error;
}

export function generic(code: string, message: string): DriverError {
  const error = Object.assign(new Error(code + ': ' + message), { code });
  Error.captureStackTrace(error, generic);
  return error;
}

export function notSupported(name: string): DriverError {
  const error = Object.assign(new Error(name + ' (B) is not supported'), { code: 'MESSAGE_NOT_SUPPORTED', name });
  Error.captureStackTrace(error, notSupported);
  return error;
}
