import { Buffer } from 'node:buffer';

import * as platform from '#postgres/platform';

import { b, N } from './bytes.ts';
import * as Errors from './errors.ts';
import { FIELDS, type Notice } from './errors.ts';
import type { Settings } from './index.ts';
import type { Socket, TlsOptions } from './platform.ts';
import type { Member, Query, Statement } from './query.ts';
import { Queue } from './queue.ts';
import { Result, type Backend, type Column } from './result.ts';
import { inferType } from './types.ts';

export interface Reservation {
  reserve(connection: Connection): void;
  reject(error: unknown): void;
}

export type Waiting = Query | Reservation;

const isReservation = (waiting: Waiting): waiting is Reservation => 'reserve' in waiting;

export interface Reserved {
  next(): void;
}

export interface Connection {
  readonly id: number;
  queue: Queue<Connection>;
  readonly idleTimer: Timer;
  reserved: Reserved | null;
  onclose: ((error: Error) => void) | null;
  connect(first: Waiting): void;
  execute(query: Query): boolean;
  end(): Promise<void>;
  release(): void;
  terminate(force?: boolean): void;
}

export interface Events {
  onopen(connection: Connection): void;
  onend(connection: Connection): void;
  onclose(connection: Connection, error: Error): void;
}

interface Timer {
  start(unref?: boolean): void;
  cancel(): void;
}

let uid = 1;

const Sync = b.typed('S').end();
const Flush = b.typed('H').end();
const SSLRequest = b.untyped().inc(4).i32(80877103).end(0);
const ExecuteOnly = b.typed('E').str(N).i32(0).end();
const ExecuteUnnamed = Buffer.concat([ExecuteOnly, Sync]);
const BindNothing = b.typed('B').str(N).str(N).i16(0).i16(0).i16(0).end();
const DescribeUnnamed = b.typed('D').str('S').str(N).end();

function statementName(key: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < key.length; i += 1) hash = Math.imul(hash ^ key.charCodeAt(i), 0x01000193) >>> 0;
  return `coffre_${hash.toString(16).padStart(8, '0')}`;
}
const noop = () => {};

export function createConnection(options: Settings, queue: Queue<Connection>, { onopen, onend, onclose }: Events): Connection {
  const { sslnegotiation, ssl, max, user, database, parsers, serializers, onnotice, max_pipeline, keep_alive, backoff } = options;

  const sent = new Queue<Query>();
  const named = new Map<string, { key: string; parsed: boolean }>();
  const id = uid++;
  const backend: Backend = { pid: null, secret: null };
  const idleTimeout = timer(() => {
    void end();
  }, options.idle_timeout);
  const idleTimer: Timer = {
    start() {
      idleTimeout.start(true);
      socket?.unref?.();
    },
    cancel() {
      idleTimeout.cancel();
      socket?.ref?.();
    },
  };
  const lifeTimer = timer(() => {
    void end();
  }, options.max_lifetime);
  const connectTimer = timer(connectTimedOut, options.connect_timeout);

  let socket: Socket | null = null;
  let errorResponse: Error | null = null;
  let result = new Result();
  let results: Result[] | null = null;
  let incoming: Buffer = Buffer.alloc(0);
  let incomings: Buffer[] | null = null;
  let closedTime = 0;
  let remaining = 0;
  let length = 0;
  let delay = 0;
  let rows = 0;
  let serverSignature: string | null = null;
  let nextWriteTimer: unknown = null;
  let terminated = false;
  let redial: ReturnType<typeof setTimeout> | null = null;
  let initial: Waiting | null = null;
  let ending: Promise<void> | null = null;
  let chunk: Buffer | null = null;
  let ended: (() => void) | null = null;
  let nonce: string | null = null;
  let query: Query | null = null;

  const connection: Connection = {
    queue,
    idleTimer,
    reserved: null,
    onclose: null,
    connect(first) {
      initial = first;
      reconnect();
    },
    terminate,
    execute,
    end,
    release,
    id,
  };

  queue.push(connection);

  return connection;

  async function createSocket(): Promise<Socket | null> {
    let x: Socket;
    try {
      x = options.socket
        ? await options.socket()
        : platform.tcp(options.path ? { path: options.path } : { host: options.host, port: options.port, tls: ssl !== false }, ssl ? () => void secure().catch(openingFailed) : connected);
    } catch (e) {
      error(e);
      void closed(true);
      return null;
    }
    x.on('error', error);
    x.on('close', () => {
      void closed();
    });
    x.on('drain', drain);
    return x;
  }

  function execute(q: Query): boolean {
    if (terminated) {
      queryError(q, Errors.connection('CONNECTION_DESTROYED', options));
      return false;
    }

    let message: Buffer;
    try {
      build(q);
      message = toBuffer(q);
      if (typeof options.debug === 'function') {
        if (q.begin !== null) options.debug(id, q.begin, [], []);
        for (const member of q.group ?? [q]) options.debug(id, member.text, member.args, member.statement!.types);
      }
    } catch (e) {
      queryError(q, e);
      if (query === null) {
        query = q;
        write(Sync);
      }
      return true;
    }
    if (query) sent.push(q);
    else query = q;
    return write(message) && !q.describeFirst && q.begin === null && sent.length < max_pipeline;
  }

  function toBuffer(q: Query): Buffer {
    if (q.parameters.length >= 65534) throw Errors.generic('MAX_PARAMETERS_EXCEEDED', 'Max number of parameters (65534) exceeded');

    if (q.options.simple) return b.typed('Q').str((q.begin === null ? '' : q.begin + ';\n') + q.statement!.string + N).end();
    if (q.group !== null) {
      const members = q.group.flatMap((member) => [Parse(member), DescribeUnnamed, Bind(member.parameters, member.statement!.types), ExecuteOnly]);
      return Buffer.concat([...(q.begin === null ? [] : [b.typed('P').str(N).str(q.begin + N).i16(0).end(), BindNothing, ExecuteOnly]), ...members, Sync]);
    }
    if (q.options.prepare === true && !q.describeFirst && q.begin === null) {
      const key = statementKey(q.statement!);
      const name = statementName(key);
      const held = named.get(name);
      if (held === undefined || (held.parsed && held.key === key)) {
        if (held === undefined) {
          named.set(name, { key, parsed: false });
          q.parsing = name;
        }
        const parse = held === undefined ? [Parse(q, name)] : [];
        return Buffer.concat([...parse, b.typed('D').str('S').str(name + N).end(), Bind(q.parameters, q.statement!.types, name), ExecuteUnnamed]);
      }
    }
    const statement = q.describeFirst ? [Parse(q), DescribeUnnamed, Flush] : [Parse(q), DescribeUnnamed, bound(q)];
    return Buffer.concat(q.begin === null ? statement : [b.typed('P').str(N).str(q.begin + N).i16(0).end(), BindNothing, ExecuteOnly, ...statement]);
  }

  function bound(q: Query): Buffer {
    return Buffer.concat([Bind(q.parameters, q.statement!.types), ExecuteUnnamed]);
  }

  function build(q: Query): void {
    if (q.group !== null) {
      for (const [index, member] of q.group.entries()) {
        q.member = index;
        built(member);
        q.parameters = member.parameters;
        if (member.parameters.length >= 65534) throw Errors.generic('MAX_PARAMETERS_EXCEEDED', 'Max number of parameters (65534) exceeded');
        if (typedByServer(member.parameters, member.statement!.types)) throw Errors.generic('GROUP_UNTYPED', 'A statement of a group has a value whose type only the server can say');
      }
      return startMember(q, 0);
    }
    built(q);
    q.describeFirst = q.parameters.length > 0 && typedByServer(q.parameters, q.statement!.types);
  }

  function built(statement: Query | Member): void {
    const parameters: unknown[] = [];
    const types: number[] = [];
    for (const x of statement.args) {
      if (x === undefined) throw Errors.generic('UNDEFINED_VALUE', 'Undefined values are not allowed');
      parameters.push(x);
      types.push(inferType(x));
    }
    statement.parameters = parameters;
    statement.statement = { string: statement.text, types, columns: null };
  }

  function startMember(q: Query, index: number): void {
    const member = q.group![index]!;
    q.member = index;
    q.statement = member.statement;
    q.arrays = member.arrays;
    q.parameters = member.parameters;
  }

  function write(x: Buffer): boolean {
    chunk = chunk ? Buffer.concat([chunk, x]) : Buffer.from(x);
    if (chunk.length >= 1024) return nextWrite();
    if (nextWriteTimer === null) nextWriteTimer = platform.setImmediate(nextWrite);
    return true;
  }

  function nextWrite(): boolean {
    const x = socket!.write(chunk!);
    if (nextWriteTimer !== null) platform.clearImmediate(nextWriteTimer);
    chunk = nextWriteTimer = null;
    return x;
  }

  function connectTimedOut(): void {
    errored(Errors.connection('CONNECT_TIMEOUT', options));
    socket!.destroy();
  }

  async function secure(): Promise<void> {
    if (sslnegotiation !== 'direct') {
      const at = socket!;
      write(SSLRequest);
      await new Promise<void>((resolve) => at.once('data', () => resolve()));
      if (socket !== at) return;
    }

    const tls: TlsOptions = {
      servername: options.socket || options.path || platform.isIP(options.host) ? undefined : options.host,
    };
    if (sslnegotiation === 'direct') tls.ALPNProtocols = ['postgresql'];
    if (ssl) Object.assign(tls, ssl);

    const plain = socket!;
    plain.removeAllListeners();
    try {
      socket = platform.startTls(plain, tls);
    } catch (e) {
      plain.on('close', () => {
        void closed();
      });
      throw e;
    }
    socket.on('secureConnect', connected);
    socket.on('error', error);
    socket.on('close', () => {
      void closed();
    });
    socket.on('drain', drain);
  }

  function drain(): void {
    if (!query && !connection.reserved) onopen(connection);
  }

  function data(x: Buffer): void {
    if (incomings) {
      incomings.push(x);
      remaining -= x.length;
      if (remaining > 0) return;
    }

    incoming = incomings
      ? Buffer.concat(incomings, length - remaining)
      : incoming.length === 0
        ? x
        : Buffer.concat([incoming, x], incoming.length + x.length);

    while (incoming.length > 4) {
      length = incoming.readUInt32BE(1);
      if (length >= incoming.length) {
        remaining = length - incoming.length;
        incomings = [incoming];
        break;
      }

      try {
        handle(incoming.subarray(0, length + 1));
      } catch (e) {
        if (query?.describeFirst) write(Sync);
        if (query !== null && query.unread !== null) query.unread.set(query.member, e);
        else errored(e);
      }
      incoming = incoming.subarray(length + 1);
      remaining = 0;
      incomings = null;
    }
  }

  async function connect(): Promise<void> {
    terminated = false;
    socket ??= await createSocket();
    if (!socket) return;

    connectTimer.start();

    if (options.socket) return ssl ? secure().catch(openingFailed) : connected();
  }

  function reconnect(): void {
    redial = setTimeout(() => {
      redial = null;
      void connect();
    }, closedTime ? Math.max(0, closedTime + delay - platform.now()) : 0);
  }

  function connected(): void {
    named.clear();
    try {
      lifeTimer.start(true);
      socket!.on('data', data);
      if (keep_alive) socket!.setKeepAlive?.(true, 1000 * keep_alive);
      write(StartupMessage());
    } catch (err) {
      openingFailed(err);
    }
  }

  function error(err: unknown): void {
    errored(err);
    while (sent.length) queryError(sent.shift()!, err);
  }

  function errored(err: unknown): void {
    if (query) queryError(query, err);
    if (initial) {
      queryError(initial, err);
      initial = null;
    }
  }

  function queryError(q: Waiting, err: unknown): void {
    if (isReservation(q)) return q.reject(err);
    if (q.parsing !== null) {
      named.delete(q.parsing);
      q.parsing = null;
    }

    const e = err && typeof err === 'object' ? err : new Error(String(err));
    let begin = false;
    if (q.begin !== null && e instanceof Errors.PostgresError) {
      const prefix = q.begin.length + 2;
      const inStatement = q.options.simple && e.position !== undefined && Number(e.position) > prefix;
      if (inStatement) Object.defineProperty(e, 'position', { value: String(Number(e.position) - prefix), enumerable: true });
      begin = !q.began && !inStatement;
    }
    if (!('query' in e) && !('parameters' in e)) {
      const debug = Boolean(options.debug);
      Object.defineProperties(e, {
        stack: { value: ('stack' in e ? String(e.stack) : '') + q.origin.replace(/.*\n/, '\n'), enumerable: debug },
        query: { value: begin ? q.begin : q.group === null ? q.text : q.group[q.member]!.text, enumerable: debug },
        parameters: { value: begin ? [] : q.parameters, enumerable: debug },
        args: { value: q.group === null ? q.args : q.group[q.member]!.args, enumerable: debug },
        types: { value: q.statement?.types, enumerable: debug },
      });
    }
    q.reject(e);
  }

  function end(): Promise<void> {
    if (ending) return ending;
    if (!connection.reserved) onend(connection);
    if (!connection.reserved && !initial && !query && sent.length === 0) {
      terminate();
      return new Promise((resolve) => (socket && socket.readyState !== 'closed' ? socket.once('close', () => resolve()) : resolve()));
    }
    return (ending = new Promise((resolve) => (ended = resolve)));
  }

  function release(): void {
    connection.reserved = null;
    if (ending) terminate();
    else onopen(connection);
  }

  function terminate(force = false): void {
    terminated = true;
    if (query || initial || sent.length) error(Errors.connection('CONNECTION_DESTROYED', options));

    platform.clearImmediate(nextWriteTimer);
    if (socket) {
      socket.removeListener('data', data);
      socket.removeListener('connect', connected);
      if (socket.readyState === 'open' && !force) socket.end(b.typed('X').end());
      else socket.destroy();
    }
    if (force && redial !== null) {
      clearTimeout(redial);
      redial = null;
    }
    if (ended) {
      ended();
      ending = ended = null;
    }
  }

  async function closed(hadError?: boolean): Promise<void> {
    incoming = Buffer.alloc(0);
    remaining = 0;
    incomings = null;
    platform.clearImmediate(nextWriteTimer);
    idleTimer.cancel();
    lifeTimer.cancel();
    connectTimer.cancel();

    socket?.removeAllListeners();
    socket = null;

    if (initial) errored(Errors.connection('CONNECTION_CLOSED', options));

    if (!hadError && (query || sent.length)) error(Errors.connection('CONNECTION_CLOSED', options));
    query = null;
    errorResponse = null;
    rows = 0;
    result = new Result();
    results = null;
    chunk = null;
    nextWriteTimer = null;
    if (ended) {
      ended();
      ending = ended = null;
    }
    closedTime = platform.now();
    if (hadError) options.shared.retries++;
    delay = (typeof backoff === 'function' ? backoff(options.shared.retries) : backoff) * 1000;
    onclose(connection, Errors.connection('CONNECTION_CLOSED', options));
  }

  function handle(x: Buffer): void {
    switch (x[0]) {
      case 68: return DataRow(x);
      case 83: return ParameterStatus(x);
      case 90: return ReadyForQuery(x);
      case 67: return CommandComplete(x);
      case 50: return BindComplete();
      case 49: return ParseComplete();
      case 116: return ParameterDescription(x);
      case 84: return RowDescription(x);
      case 82: return authenticate(x);
      case 110: return NoData();
      case 75: return BackendKeyData(x);
      case 69: return ErrorResponse(x);
      case 78: return NoticeResponse(x);
      case 73: return EmptyQueryResponse();
      case 65: return;
      case 71: return CopyInResponse();
      case 72:
      case 87: return CopyOutResponse();
      case 100: return;
      case 99: return;
      case 86: return errored(Errors.notSupported('FunctionCallResponse'));
      case 118: return errored(Errors.notSupported('NegotiateProtocolVersion'));
      default: console.error('Postgres.js : Unknown Message:', x[0]);
    }
  }

  function DataRow(x: Buffer): void {
    const q = query!;
    const columns = q.statement!.columns!;
    let index = 7;
    const row: unknown[] | Record<string, unknown> = q.arrays ? Array.from({ length: columns.length }) : {};
    for (let i = 0; i < columns.length; i++) {
      const column = columns[i]!;
      const length = x.readInt32BE(index);
      index += 4;

      const value = length === -1
        ? null
        : column.parser === undefined
          ? x.toString('utf8', index, (index += length))
          : column.parser(x.toString('utf8', index, (index += length)));

      if (Array.isArray(row)) row[i] = value;
      else row[column.name] = value;
    }

    result[rows++] = row;
  }

  function ParameterStatus(x: Buffer): void {
    const [k, v] = x.toString('utf8', 5, x.length - 1).split(N);
    options.parameters[k!] = v!;
  }

  function ReadyForQuery(_x: Buffer): void {
    if (query) {
      if (errorResponse && query.group !== null) query.answered = (results ?? []).slice(0, query.member);
      if (errorResponse) errored(errorResponse);
      else query.resolve(results || result);
    } else if (errorResponse) {
      errored(errorResponse);
    }

    query = results = errorResponse = null;
    result = new Result();
    connectTimer.cancel();

    if (initial) {
      options.onconnect?.(id);
      if (!isReservation(initial)) execute(initial);
      options.shared.retries = 0;
      const opened = initial;
      initial = null;
      if (opened !== null && isReservation(opened)) opened.reserve(connection);
      return;
    }

    if (sent.length) query = sent.shift()!;
    if (query) return;

    if (connection.reserved) {
      connection.reserved.next();
    } else if (ending) {
      terminate();
    } else {
      onopen(connection);
    }
  }

  function EmptyQueryResponse(): void {
    const q = query;
    if (q === null || q.group === null) return;
    results ??= [result];
    if (q.member + 1 < q.group.length) {
      results.push((result = new Result()));
      startMember(q, q.member + 1);
    }
  }

  function CommandComplete(x: Buffer): void {
    if (query!.begin !== null && !query!.began) {
      query!.began = true;
      return;
    }
    rows = 0;

    for (let i = x.length - 1; i > 0; i--) {
      if (x[i] === 32 && (x[i + 1] ?? 58) < 58 && result.count === null) result.count = +x.toString('utf8', i + 1, x.length - 1);
      if (x[i - 1]! >= 65) {
        result.command = x.toString('utf8', 5, i);
        result.state = backend;
        break;
      }
    }

    if (result.command === 'BEGIN' && max !== 1 && !connection.reserved) {
      return errored(Errors.generic('UNSAFE_TRANSACTION', 'Only use sql.begin, sql.reserved or max: 1'));
    }

    const q = query!;
    if (q.group !== null) {
      results ??= [result];
      if (q.member + 1 < q.group.length) {
        results.push((result = new Result()));
        startMember(q, q.member + 1);
      }
      return;
    }

    if (query!.options.simple) return BindComplete();
  }

  function ParseComplete(): void {
    if (query?.parsing == null) return;
    const held = named.get(query.parsing);
    if (held !== undefined) held.parsed = true;
    query.parsing = null;
  }

  function BindComplete(): void {
    if (!result.statement) result.statement = query!.statement;
    result.columns = query!.statement!.columns;
  }

  function ParameterDescription(x: Buffer): void {
    const q = query!;
    const types = q.statement!.types;
    const length = x.readUInt16BE(5);

    for (let i = 0; i < length; ++i) if (!types[i]) types[i] = x.readUInt32BE(7 + i * 4);

    if (q.describeFirst) {
      write(bound(q));
      q.describeFirst = false;
    }
  }

  function RowDescription(x: Buffer): void {
    const statement = query!.statement!;
    if (result.command) {
      results = results || [result];
      results.push((result = new Result()));
      result.count = null;
      statement.columns = null;
    }

    const length = x.readUInt16BE(5);
    let index = 7;
    let start: number;

    const columns: Column[] = (statement.columns = Array(length));

    for (let i = 0; i < length; ++i) {
      start = index;
      while (x[index++] !== 0);
      columns[i] = {
        name: x.toString('utf8', start, index - 1),
        parser: parsers[x.readUInt32BE(index + 6)],
        table: x.readUInt32BE(index),
        number: x.readUInt16BE(index + 4),
        type: x.readUInt32BE(index + 6),
      };
      index += 18;
    }

    result.statement = statement;
  }

  function authenticate(x: Buffer): void {
    const at = socket!;
    Authentication(x, at).catch((err: unknown) => {
      if (socket === at) openingFailed(err);
    });
  }

  async function Authentication(x: Buffer, at: Socket): Promise<void> {
    const type = x.readUInt32BE(5);
    switch (type) {
      case 0: return;
      case 3: return AuthenticationCleartextPassword();
      case 5: return AuthenticationMD5Password(x, at);
      case 10: return SASL();
      case 11: return SASLContinue(x, at);
      case 12: return SASLFinal(x);
      default: throw Errors.generic('AUTH_TYPE_NOT_SUPPORTED', `Postgres asked for an authentication the client has not: type ${type}`);
    }
  }

  function openingFailed(err: unknown): void {
    errored(err);
    socket?.destroy();
  }

  function AuthenticationCleartextPassword(): void {
    write(b.typed('p').str(options.pass).z(1).end());
  }

  async function AuthenticationMD5Password(x: Buffer, at: Socket): Promise<void> {
    const payload = 'md5' + (await platform.md5(Buffer.concat([Buffer.from(await platform.md5(options.pass + user)), x.subarray(9)])));
    if (socket !== at) return;
    write(b.typed('p').str(payload).z(1).end());
  }

  function SASL(): void {
    nonce = platform.randomBytes(18).toString('base64');
    b.typed('p').str('SCRAM-SHA-256' + N);
    const i = b.i;
    write(b.inc(4).str('n,,n=*,r=' + nonce).i32(b.i - i - 4, i).end());
  }

  async function SASLContinue(x: Buffer, at: Socket): Promise<void> {
    const res: Record<string, string> = {};
    for (const part of x.toString('utf8', 9).split(',')) res[part[0]!] = part.slice(2);

    const saltedPassword = await platform.pbkdf2(options.pass, Buffer.from(res.s!, 'base64'), parseInt(res.i!), 32);

    const clientKey = await platform.hmac(saltedPassword, 'Client Key');

    const auth = 'n=*,r=' + nonce + ','
      + 'r=' + res.r + ',s=' + res.s + ',i=' + res.i
      + ',c=biws,r=' + res.r;

    const signature = (await platform.hmac(await platform.hmac(saltedPassword, 'Server Key'), auth)).toString('base64');

    const payload = 'c=biws,r=' + res.r + ',p=' + xor(clientKey, await platform.hmac(await platform.sha256(clientKey), auth)).toString('base64');

    if (socket !== at) return;
    serverSignature = signature;
    write(b.typed('p').str(payload).end());
  }

  function SASLFinal(x: Buffer): void {
    if (x.toString('utf8', 9).split(N, 1)[0]!.slice(2) === serverSignature) return;
    errored(Errors.generic('SASL_SIGNATURE_MISMATCH', 'The server did not return the correct signature'));
    socket!.destroy();
  }

  function NoData(): void {
    result.statement = query!.statement;
    result.statement!.columns = [];
  }

  function BackendKeyData(x: Buffer): void {
    backend.pid = x.readUInt32BE(5);
    backend.secret = x.readUInt32BE(9);
  }

  function ErrorResponse(x: Buffer): void {
    if (query) {
      if (query.describeFirst) write(Sync);
      errorResponse = Errors.postgres(parseError(x));
    } else {
      errored(Errors.postgres(parseError(x)));
    }
  }

  function CopyInResponse(): void {
    write(b.typed('f').str('COPY is not supported by this client' + N).end());
    if (!query?.options.simple) write(Sync);
  }

  function CopyOutResponse(): void {
    const refused = Errors.generic('COPY_NOT_SUPPORTED', 'COPY is not supported by this client');
    if (query !== null && query.unread !== null) query.unread.set(query.member, refused);
    else errorResponse ??= refused;
  }

  function NoticeResponse(x: Buffer): void {
    if (onnotice) onnotice(parseError(x));
    else console.log(parseError(x));
  }

  function Bind(parameters: unknown[], types: number[], name = ''): Buffer {
    let prev: number;

    b.typed('B').str(N).str(name + N).i16(0).i16(parameters.length);

    parameters.forEach((x, i) => {
      if (x === null) return void b.i32(0xffffffff);

      const type = types[i]!;
      const serialize = serializers[type];
      parameters[i] = x = serialize
        ? serialize(x)
        : typeof x === 'string'
          ? x
          : typeof x === 'number' || typeof x === 'boolean' || typeof x === 'bigint'
            ? String(x)
            : JSON.stringify(x);

      prev = b.i;
      b.inc(4).str(x as string).i32(b.i - prev - 4, prev);
    });

    b.i16(0);

    return b.end();
  }

  function Parse(q: Query | Member, name = ''): Buffer {
    const { string, types } = q.statement!;
    b.typed('P').str(name + N).str(string + N).i16(q.parameters.length);
    q.parameters.forEach((_, i) => b.i32(types[i] || 0));
    return b.end();
  }

  function StartupMessage(): Buffer {
    return b
      .untyped()
      .inc(4)
      .i16(3)
      .z(2)
      .str(
        Object.entries({ user, database, client_encoding: 'UTF8', ...options.connection })
          .filter(([, v]) => v)
          .map(([k, v]) => k + N + String(v))
          .join(N),
      )
      .z(2)
      .end(0);
  }
}

function parseError(x: Buffer): Notice {
  const error: Record<string, string> = {};
  let start = 5;
  for (let i = 5; i < x.length - 1; i++) {
    if (x[i] === 0) {
      error[FIELDS[x[start] as keyof typeof FIELDS]] = x.toString('utf8', start + 1, i);
      start = i + 1;
    }
  }
  return error;
}

function xor(a: Buffer, b: Buffer): Buffer {
  const length = Math.max(a.length, b.length);
  const buffer = Buffer.allocUnsafe(length);
  for (let i = 0; i < length; i++) buffer[i] = a[i]! ^ b[i]!;
  return buffer;
}

function timer(fn: () => void, seconds: number | null | undefined | (() => number)): Timer {
  const s = typeof seconds === 'function' ? seconds() : seconds;
  if (!s) return { cancel: noop, start: noop };

  let handle: ReturnType<typeof setTimeout> | null = null;
  return {
    cancel() {
      if (handle) {
        clearTimeout(handle);
        handle = null;
      }
    },
    start(unref) {
      if (handle) clearTimeout(handle);
      handle = setTimeout(() => {
        fn();
        handle = null;
      }, s * 1000);
      if (unref) (handle as { unref?: () => void }).unref?.();
    },
  };
}

function statementKey(statement: Statement): string {
  return `${statement.types.join(',')}\0${statement.string}`;
}

function typedByServer(parameters: unknown[], types: number[]): boolean {
  return parameters.some((x, i) => !types[i] && x !== null && typeof x === 'object');
}
