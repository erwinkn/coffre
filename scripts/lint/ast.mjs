const WRAPPERS = new Set([
  'ChainExpression',
  'ParenthesizedExpression',
  'TSAsExpression',
  'TSInstantiationExpression',
  'TSNonNullExpression',
  'TSSatisfiesExpression',
  'TSTypeAssertion',
]);

export const unwrap = (node) =>
  WRAPPERS.has(node?.type) ? unwrap(node.expression) : node;

export const isFunction = (node) =>
  node?.type === 'FunctionDeclaration' ||
  node?.type === 'ArrowFunctionExpression' ||
  node?.type === 'FunctionExpression';

export const keyName = (key) =>
  key?.type === 'Identifier'
    ? key.name
    : key?.type === 'Literal' && typeof key.value === 'string'
      ? key.value
      : undefined;

export const memberName = (node) =>
  node?.type === 'MemberExpression' && !node.computed
    ? keyName(node.property)
    : undefined;

export const rootOf = (node) => {
  for (;;) {
    if (node.type === 'MemberExpression') node = node.object;
    else if (node.type === 'CallExpression') node = node.callee;
    else if (node.type === 'TaggedTemplateExpression') node = node.tag;
    else return node;
  }
};

export const literalSource = (node) =>
  node?.type === 'Literal' && typeof node.value === 'string'
    ? node.value
    : node?.type === 'TemplateLiteral' && !node.expressions.length
      ? node.quasis[0].value.cooked
      : undefined;

const referencesByProgram = new WeakMap();

export const bindingOf = (sourceCode, identifier) => {
  const program = sourceCode.ast;
  let index = referencesByProgram.get(program);
  if (!index) {
    index = new Map();
    for (const scope of sourceCode.scopeManager.scopes)
      for (const ref of scope.references)
        index.set(ref.identifier, ref.resolved);
    referencesByProgram.set(program, index);
  }
  return index.get(identifier);
};

export const callOf = (node) =>
  (node.parent?.type === 'CallExpression' ||
    node.parent?.type === 'NewExpression') &&
  node.parent.callee === node
    ? node.parent
    : node;

export const chainEnd = (call) => {
  while (
    call.parent.type === 'MemberExpression' &&
    call.parent.object === call &&
    call.parent.parent.type === 'CallExpression' &&
    call.parent.parent.callee === call.parent
  )
    call = call.parent.parent;
  return call;
};

export const consumerOf = (call) => {
  const { parent } = chainEnd(call);
  return parent.type === 'ChainExpression' ? parent.parent : parent;
};

export const staticMember = (node) =>
  node?.type === 'MemberExpression'
    ? node.computed
      ? literalSource(node.property)
      : keyName(node.property)
    : undefined;

export const GLOBAL_HOSTS = new Set(['globalThis', 'global', 'window', 'self']);

export const globalName = (node, sourceCode) => {
  node = unwrap(node);
  if (node?.type === 'Identifier')
    return bindingOf(sourceCode, node)?.defs.length ? undefined : node.name;
  const name = staticMember(node);
  if (name && GLOBAL_HOSTS.has(globalName(node.object, sourceCode)))
    return name;
  return undefined;
};

const ESCAPES =
  /\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|\r?\n)|&#(?:x([0-9a-fA-F]+)|([0-9]+));/g;
const ESCAPED = /\\[ux\r\n]|&#/;

export const mentions = (text, pattern) =>
  pattern.test(text) ||
  (ESCAPED.test(text) &&
    pattern.test(
      text.replace(
        ESCAPES,
        (match, braced, unicode, hex, entityHex, entity) => {
          if (match.startsWith('\\\n') || match.startsWith('\\\r')) return '';
          const code =
            entity === undefined
              ? parseInt(braced ?? unicode ?? hex ?? entityHex, 16)
              : parseInt(entity, 10);
          return code <= 0x10ffff ? String.fromCodePoint(code) : '';
        },
      ),
    ));

export const nameOf = (node) => {
  node = unwrap(node);
  return node?.type === 'Identifier' ? node.name : staticMember(node);
};

export const importOf = (sourceCode, identifier) => {
  if (identifier?.type !== 'Identifier' && identifier?.type !== 'JSXIdentifier')
    return undefined;
  const def = bindingOf(sourceCode, identifier)?.defs[0];
  if (def?.type !== 'ImportBinding' || def.parent.type !== 'ImportDeclaration')
    return undefined;
  return {
    source: def.parent.source.value,
    name:
      def.node.type === 'ImportSpecifier'
        ? keyName(def.node.imported)
        : def.node.type === 'ImportDefaultSpecifier'
          ? 'default'
          : '*',
  };
};

