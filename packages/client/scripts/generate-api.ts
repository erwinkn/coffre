import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('../../server/src/', import.meta.url));
const target = fileURLToPath(new URL('../src/api.ts', import.meta.url));

const NAMED = {
  AccessValue: "RouteInput<'PATCH /access/:member'>[string]",
  ApprovalView: 'mcp/approvals.ts',
  AuditEntryView: 'api/audit.ts',
  AuthInfo: 'signin.ts',
  PendingPasskeyInfo: 'signin.ts',
  AuthorizationView: 'mcp/oauth.ts',
  BindingPlan: 'api/routes/bindings.ts',
  BindingView: 'api/routes/bindings.ts',
  ConnectedApp: 'db/queries/mcp.ts',
  Decision: 'mcp/approvals.ts',
  Deletion: 'api/routes/places.ts',
  DeletionResult: 'api/routes/places.ts',
  DismissedKey: "RouteOutput<'GET /projects/:project/:environment/missing'>['dismissed'][number]",
  DryRunOutcome: 'api/routes/secrets.ts',
  DryRunResult: 'api/routes/secrets.ts',
  EnvironmentView: 'api/routes/places.ts',
  IdentityRow: 'db/queries/signin.ts',
  ImpactLine: 'api/routes/roles.ts',
  InheritResult: "RouteOutput<'PATCH /secrets/:project/:environment/:key'>",
  KeysPlan: 'api/routes/bindings.ts',
  ListedReference: "RouteOutput<'GET /references'>['references'][number]",
  Me: "RouteOutput<'GET /me'>",
  Member: 'api/routes/members.ts',
  MemberAccess: 'api/routes/members.ts',
  MissingKey: "RouteOutput<'GET /projects/:project/:environment/missing'>['missing'][number]",
  OffboardingReport: 'api/routes/members.ts',
  PersonalConfig: "RouteOutput<'GET /personal/:project'>['configs'][number]",
  ProjectSummary: "RouteOutput<'GET /projects'>['projects'][number]",
  ReferenceView: 'api/routes/keys.ts',
  RemovedMember: 'api/routes/members.ts',
  RoleImpact: 'api/routes/roles.ts',
  RoleView: 'api/routes/roles.ts',
  RolesView: 'api/routes/roles.ts',
  SecretKey: "RouteOutput<'GET /secrets/:project/:environment'>['keys'][number]",
  SecretVersion: "RouteOutput<'GET /secrets/:project/:environment/:key/versions'>['versions'][number]",
  SessionRow: 'db/queries/signin.ts',
  SetResult: 'api/routes/secrets.ts',
  SettingsView: 'api/routes/settings.ts',
  TokenPlan: 'api/routes/tokens.ts',
  TokenRow: "RouteOutput<'GET /members/:member/tokens'>['tokens'][number]",
  WorkloadIds: 'api/routes/workloads.ts',
} as const;

const PROBE = `${root}__api_probe.ts`;

function probeSource(keys: readonly string[]): string {
  const lines = [
    `import type { RouteInput, RouteOutput } from './api/routes.ts';`,
    ...Object.entries(NAMED).flatMap(([name, from]) =>
      from.endsWith('.ts') ? [`import type { ${name} } from './${from}';`, `type named_${name} = ${name};`] : [`type named_${name} = ${from};`],
    ),
    ...keys.flatMap((key, i) => [
      `type input_${i} = RouteInput<${JSON.stringify(key)}>;`,
      `type output_${i} = RouteOutput<${JSON.stringify(key)}>;`,
    ]),
  ];
  return lines.join('\n');
}

function program(probe: string): ts.Program {
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    types: ['node'],
    typeRoots: [fileURLToPath(new URL('../node_modules/@types', import.meta.url))],
    customConditions: ['coffre:source'],
  };
  const host = ts.createCompilerHost(options);
  const getSourceFile = host.getSourceFile;
  host.getSourceFile = (name, version, ...rest) =>
    name === PROBE ? ts.createSourceFile(name, probe, version) : getSourceFile(name, version, ...rest);
  const fileExists = host.fileExists;
  host.fileExists = (name) => name === PROBE || fileExists(name);
  return ts.createProgram([PROBE], options, host);
}

function aliases(built: ts.Program): Map<string, ts.Type> {
  const checker = built.getTypeChecker();
  const errors = ts.getPreEmitDiagnostics(built).filter((error) => error.file?.fileName === PROBE);
  const firstError = errors[0];
  if (firstError !== undefined) throw new Error(ts.flattenDiagnosticMessageText(firstError.messageText, '\n'));
  const types = new Map<string, ts.Type>();
  for (const statement of built.getSourceFile(PROBE)!.statements) {
    if (ts.isTypeAliasDeclaration(statement)) types.set(statement.name.text, checker.getTypeAtLocation(statement.name));
  }
  return types;
}

function routeKeys(): string[] {
  const keys = aliases(program(`import type { RouteKey } from './api/routes.ts';\ntype keys = RouteKey;`)).get('keys')!;
  return (keys.isUnion() ? keys.types : [keys]).map((type) => (type as ts.StringLiteralType).value).sort();
}

const KEYWORDS = ['string', 'number', 'boolean', 'undefined', 'null'];

function byKind(a: string, b: string): number {
  const rank = (part: string) => (/^["\d-]/.test(part) ? 0 : KEYWORDS.includes(part) ? 1 : 2);
  const ranked = rank(a) - rank(b);
  if (ranked !== 0) return ranked;
  if (rank(a) === 1) return KEYWORDS.indexOf(a) - KEYWORDS.indexOf(b);
  return a < b ? -1 : a > b ? 1 : 0;
}

function printer(checker: ts.TypeChecker) {
  const hints = new Map<string, string>();
  const open = new Set<ts.Type>();
  const recursive = new Map<string, ts.Type>();

  function suggest(type: ts.Type, text: string): string {
    const name = type.aliasSymbol?.name ?? type.symbol?.name;
    if (name && name !== 'Record' && name !== 'JsonObject' && /^[A-Z]\w*$/.test(name) && text.includes('\n')) {
      const key = shapeKey(text);
      const existing = hints.get(key);
      if (existing === undefined || name < existing) hints.set(key, name);
    }
    return text;
  }

  function print(type: ts.Type, indent: string): string {
    const flags = type.flags;
    if (flags & ts.TypeFlags.Any || flags & ts.TypeFlags.Unknown) return 'unknown';
    if (flags & ts.TypeFlags.Never) return 'never';
    if (flags & (ts.TypeFlags.Undefined | ts.TypeFlags.Void)) return 'undefined';
    if (flags & ts.TypeFlags.Null) return 'null';
    if (flags & ts.TypeFlags.String || flags & ts.TypeFlags.TemplateLiteral) return 'string';
    if (flags & ts.TypeFlags.Number) return 'number';
    if (flags & ts.TypeFlags.Boolean) return 'boolean';
    if (flags & ts.TypeFlags.StringLiteral) return JSON.stringify((type as ts.StringLiteralType).value);
    if (flags & ts.TypeFlags.NumberLiteral) return String((type as ts.NumberLiteralType).value);
    if (flags & ts.TypeFlags.BooleanLiteral) return (type as { intrinsicName?: string }).intrinsicName ?? 'boolean';
    if (!type.isUnion() && !(flags & ts.TypeFlags.Object) && !type.isIntersection()) {
      throw new Error(`cannot print ${checker.typeToString(type)} as JSON`);
    }

    if (open.has(type)) {
      const name = type.aliasSymbol?.name;
      if (name === undefined) throw new Error(`a recursive type without a name: ${checker.typeToString(type)}`);
      recursive.set(name, type);
      return name;
    }
    open.add(type);
    try {
      return suggest(type, type.isUnion() ? union(type.types, indent) : object(type, indent));
    } finally {
      open.delete(type);
    }
  }

  function union(types: readonly ts.Type[], indent: string): string {
    const parts = types.map((member) => print(member, indent));
    const merged = parts.includes('false') && parts.includes('true')
      ? [...parts.filter((part) => part !== 'false' && part !== 'true'), 'boolean']
      : parts;
    return [...new Set(merged)].sort(byKind).join(' | ');
  }

  function object(type: ts.Type, indent: string): string {
    if (type.aliasSymbol?.name === 'JsonObject') return `{\n${indent}  [key: string]: unknown;\n${indent}}`;
    if (type.symbol?.name === 'Date') return 'string';
    if (checker.isTupleType(type)) {
      return `[${checker.getTypeArguments(type as ts.TypeReference).map((member) => print(member, indent)).join(', ')}]`;
    }
    if (checker.isArrayType(type)) {
      const element = checker.getTypeArguments(type as ts.TypeReference)[0];
      if (element === undefined) throw new Error(`array type without element: ${checker.typeToString(type)}`);
      const printed = print(element, indent);
      return element.isUnion() && printed.includes(' | ') ? `(${printed})[]` : `${printed}[]`;
    }
    if (type.getCallSignatures().length > 0) throw new Error(`a function is not JSON: ${checker.typeToString(type)}`);

    const inner = `${indent}  `;
    const lines: string[] = [];
    for (const info of checker.getIndexInfosOfType(type)) {
      lines.push(`${inner}[key: ${print(info.keyType, inner)}]: ${print(info.type, inner)};`);
    }
    const properties = [...checker.getPropertiesOfType(type)].sort((a, b) =>
      a.name === 'operationId' ? -1 : b.name === 'operationId' ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const property of properties) {
      const optional = (property.flags & ts.SymbolFlags.Optional) !== 0;
      const value = checker.getTypeOfSymbol(property);
      const members = (value.isUnion() ? value.types : [value]).filter(
        (member) => !optional || !(member.flags & ts.TypeFlags.Undefined),
      );
      if (members.length === 0) continue;
      const name = /^[A-Za-z_$][\w$]*$/.test(property.name) ? property.name : JSON.stringify(property.name);
      lines.push(`${inner}${name}${optional ? '?' : ''}: ${suggest(value, union(members, inner))};`);
    }
    return lines.length === 0 ? '{}' : `{\n${lines.join('\n')}\n${indent}}`;
  }

  function definitions(): string[] {
    const done = new Map<string, string>();
    for (let pending = [...recursive]; pending.length > 0; pending = [...recursive].filter(([name]) => !done.has(name))) {
      for (const [name, type] of pending) {
        open.add(type);
        try {
          done.set(name, `export type ${name} = ${type.isUnion() ? union(type.types, '') : object(type, '')};`);
        } finally {
          open.delete(type);
        }
      }
    }
    return [...done.keys()].sort().map((name) => done.get(name)!);
  }

  return { print, definitions, hints };
}

function shapeKey(text: string): string {
  return text.replaceAll(/\n */g, '\n');
}

function localName(node: ts.Node): string {
  let parent = node.parent;
  while (ts.isParenthesizedTypeNode(parent) || ts.isArrayTypeNode(parent)) parent = parent.parent;
  const property = ts.isPropertySignature(parent) && ts.isIdentifier(parent.name) ? parent.name.text : '';
  const field = node.getText().match(/\n *([a-zA-Z]\w*)\??:/)?.[1];
  const map = node.getText().match(/^\{\n *\[key: string\]: (\w+);\n *\}$/);
  const label = property && property !== 'input' && property !== 'output' ? property : field;
  const name = map ? map[1] + 'Map' : label ?? 'Shape';
  return 'Wire' + name.replace(/(?:^|_)(\w)/g, (_, letter: string) => letter.toUpperCase());
}

export function shareTypes(source: string, hints = new Map<string, string>()): string {
  const file = ts.createSourceFile('api.ts', source, ts.ScriptTarget.Latest, true);
  const names = new Map<string, string>();
  const used = new Set<string>();
  const declarations = file.statements.filter(ts.isTypeAliasDeclaration);
  const routes = declarations.find((alias) => alias.name.text === 'Api')?.type;
  for (const statement of declarations) {
    const key = shapeKey(statement.type.getText());
    if (!names.has(key)) names.set(key, statement.name.text);
    used.add(statement.name.text);
  }

  function candidate(node: ts.Node): string {
    if (!ts.isTypeLiteralNode(node) && !ts.isUnionTypeNode(node)) return '';
    if (node.parent.parent === routes) return '';
    return shapeKey(node.getText());
  }

  const counts = new Map<string, number>();
  function count(node: ts.Node) {
    const key = candidate(node);
    if (key) {
      const uses = (counts.get(key) ?? 0) + 1;
      counts.set(key, uses);
      if (uses > 1) return;
    }
    ts.forEachChild(node, count);
  }
  count(file);

  const locals: string[] = [];
  function render(node: ts.Node): string {
    const key = candidate(node);
    const name = names.get(key);
    if (name && !(ts.isTypeAliasDeclaration(node.parent) && node.parent.name.text === name)) return name;

    let start = node === file ? 0 : node.getStart();
    let text = '';
    ts.forEachChild(node, (child) => {
      text += source.slice(start, child.getStart()) + render(child);
      start = child.end;
    });
    text += source.slice(start, node.end);

    const shareable = text.includes('\n') || (ts.isUnionTypeNode(node) && text.length >= 24);
    if (name || (counts.get(key) ?? 0) < 2 || !shareable) return text;
    const base = hints.get(key) ?? localName(node);
    let local = base;
    for (let i = 2; used.has(local); i++) local = base + i;
    used.add(local);
    names.set(key, local);
    const padding = text.includes('\n') ? text.slice(text.lastIndexOf('\n') + 1).match(/^ */)![0] : '';
    locals.push(`type ${local} = ${padding ? text.replaceAll('\n' + padding, '\n') : text};`);
    return local;
  }
  const output = render(file);
  return [output, ...locals.sort().map((local) => local + '\n')].join('\n').replaceAll(/\(([A-Za-z_$][\w$]*)\)\[\]/g, '$1[]');
}

function compactTypes(source: string): string {
  const file = ts.createSourceFile('api.ts', source, ts.ScriptTarget.Latest, true);
  const routes = file.statements.filter(ts.isTypeAliasDeclaration).find((alias) => alias.name.text === 'Api')?.type;
  let usedWithOp = false;

  function render(node: ts.Node): string {
    if (ts.isTypeLiteralNode(node) && node !== routes && node.members.length > 0) {
      const members = node.members.map((member) => render(member).trim());
      const opIndex = members.indexOf('operationId: string | null;');
      const wrapOp = opIndex !== -1 && members.length > 1;
      const kept = wrapOp ? members.filter((_, i) => i !== opIndex) : members;
      if (wrapOp) usedWithOp = true;
      const single = kept.every((member) => !member.includes('\n')) && kept.length <= 4;
      const flat = single ? `{ ${kept.join(' ')} }` : '';
      if (single && flat.length <= 120) return wrapOp ? `WithOp<${flat}>` : flat;
      const close = source.slice(source.lastIndexOf('\n', node.end - 1) + 1, node.end - 1);
      const inner = `${close}  `;
      const body = `{\n${kept.map((member) => `${inner}${member}`).join('\n')}\n${close}}`;
      return wrapOp ? `WithOp<${body}>` : body;
    }
    let start = node === file ? 0 : node.getStart();
    let text = '';
    ts.forEachChild(node, (child) => {
      text += source.slice(start, child.getStart()) + render(child);
      start = child.end;
    });
    return text + source.slice(start, node.end);
  }

  const out = render(file);
  return usedWithOp ? `${out}\ntype WithOp<T> = { operationId: string | null } & T;\n` : out;
}

export function generate(): string {
  const keys = routeKeys();
  const built = program(probeSource(keys));
  const types = aliases(built);
  const { print, definitions, hints } = printer(built.getTypeChecker());
  const typeOf = (name: string) => types.get(name)!;

  const out = ['export type Api = {'];
  keys.forEach((key, i) => {
    out.push(`  ${JSON.stringify(key)}: {`);
    out.push(`    input: ${print(typeOf(`input_${i}`), '    ')};`);
    out.push(`    output: ${print(typeOf(`output_${i}`), '    ')};`);
    out.push('  };');
  });
  out.push('};', '');
  for (const name of Object.keys(NAMED)) {
    out.push(`export type ${name} = ${print(typeOf(`named_${name}`), '')};`, '');
  }
  for (const definition of definitions()) out.push(definition, '');
  return compactTypes(shareTypes(out.join('\n'), hints));
}

if (import.meta.main) {
  const text = generate();
  if (process.argv.includes('--check')) {
    if (readFileSync(target, 'utf8') !== text) {
      console.error('packages/client/src/api.ts is out of date: run `pnpm --filter @coffre/client generate`');
      process.exit(1);
    }
  } else {
    writeFileSync(target, text);
  }
}
