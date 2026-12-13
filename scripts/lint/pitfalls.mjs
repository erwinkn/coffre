import {
  consumerOf,
  globalName,
  importOf,
  isFunction,
  literalSource,
  mentions,
  nameOf,
  rootOf,
  staticMember,
  unwrap,
} from './ast.mjs';
import { docs, rule } from './upstream.mjs';

const PARSE_GLOBALS = new Set(['decodeURIComponent', 'decodeURI', 'atob']);

const constantArguments = (node) =>
  node.arguments.every((argument) => literalSource(argument) !== undefined);

const isJson = (callee, sourceCode, method) =>
  staticMember(callee) === method &&
  globalName(callee.object, sourceCode) === 'JSON';

const throwingParse = (node, sourceCode) => {
  if (constantArguments(node)) return false;
  const callee = unwrap(node.callee);
  if (isJson(callee, sourceCode, 'parse')) {
    const input = unwrap(node.arguments[0]);
    return !(
      input?.type === 'CallExpression' &&
      isJson(unwrap(input.callee), sourceCode, 'stringify')
    );
  }
  return PARSE_GLOBALS.has(globalName(callee, sourceCode));
};

const noUnguardedThrowingParseCall = rule(
  'pitfalls/no-unguarded-throwing-parse-call',
  'Guard parse calls that throw on malformed input.',
  'This call throws on malformed input, and nothing catches it here: wrap it in try/catch, or parse with a schema that returns a result.',
  (context) => {
    const { sourceCode } = context;
    if (!mentions(sourceCode.text, /\bJSON\b|decodeURI|\batob\b/)) return {};
    return {
      CallExpression(node) {
        if (!throwingParse(node, sourceCode)) return;
        for (
          let child = node, up = node.parent;
          up && !isFunction(up);
          child = up, up = up.parent
        )
          if (up.type === 'TryStatement' && up.handler && up.block === child)
            return;
        context.report({ node, messageId: 'message' });
      },
    };
  },
);

const ARITHMETIC = new Set(['+', '-', '*', '/', '%', '**']);

const IDENTITY_DEFAULTS = new Set([0, 1, '']);

const noNullishCoalescingArithmeticPrecedence = rule(
  'pitfalls/no-nullish-coalescing-arithmetic-precedence',
  'Parenthesize arithmetic that `??` would otherwise swallow.',
  {
    deadFallback:
      '`a + b ?? c` means `(a + b) ?? c`, and arithmetic is never null or undefined, so the fallback never applies: parenthesize the operand that can be missing, `a + (b ?? c)`.',
    swallowedDefault:
      '`a ?? 0 + b` means `a ?? (0 + b)`, so `b` is dropped whenever `a` is set: write `(a ?? 0) + b`.',
  },
  (context) => {
    const { text } = context.sourceCode;
    if (!text.includes('??')) return {};
    const arithmetic = (side) => {
      if (side.type !== 'BinaryExpression' || !ARITHMETIC.has(side.operator))
        return false;
      let before = (side.start ?? side.range[0]) - 1;
      while (/\s/.test(text[before] ?? '')) before--;
      let after = side.end ?? side.range[1];
      while (/\s/.test(text[after] ?? '')) after++;
      return text[before] !== '(' || text[after] !== ')';
    };
    return {
      LogicalExpression(node) {
        if (node.operator !== '??') return;
        if (arithmetic(node.left))
          context.report({ node: node.left, messageId: 'deadFallback' });
        let fallback = node.right;
        while (fallback.type === 'BinaryExpression')
          fallback = unwrap(fallback.left);
        if (
          arithmetic(node.right) &&
          fallback.type === 'Literal' &&
          IDENTITY_DEFAULTS.has(fallback.value)
        )
          context.report({ node: node.right, messageId: 'swallowedDefault' });
      },
    };
  },
);

const PATH_NAME = /(?:path|dir|directory|root|folder|cwd)$/i;
const PATH_MODULE = /^(?:node:)?(?:path|fs|url)(?:\/|$)/;
const PATH_CALLS = new Set([
  'resolve',
  'join',
  'normalize',
  'dirname',
  'realpath',
  'realpathSync',
  'cwd',
  'fileURLToPath',
]);

const CASE_FOLDS = new Set(['toLowerCase', 'toUpperCase', 'toLocaleLowerCase']);

const endsWithSeparator = (wrapped) => {
  const node = unwrap(wrapped);
  const literal = literalSource(node);
  if (literal !== undefined) return /[/\\]$/.test(literal);
  if (node.type === 'CallExpression' && nameOf(node.callee) === 'join')
    return (
      node.arguments.length > 0 && endsWithSeparator(node.arguments.at(-1))
    );
  if (node.type === 'TemplateLiteral')
    return /[/\\]$/.test(node.quasis.at(-1).value.cooked ?? '');
  if (node.type === 'BinaryExpression' && node.operator === '+')
    return nameOf(node.right) === 'sep' || endsWithSeparator(node.right);
  return false;
};

const noPathPrefixContainment = rule(
  'pitfalls/no-path-prefix-containment',
  'Check path containment with a trailing separator, not a bare string prefix.',
  "A bare prefix check lets a sibling through: '/data-evil'.startsWith('/data') is true. Compare against the base plus a separator (base + path.sep), or check path.relative(base, target).",
  (context) => {
    if (!mentions(context.sourceCode.text, /startsWith/)) return {};
    return {
      CallExpression(node) {
        const callee = unwrap(node.callee);
        if (staticMember(callee) !== 'startsWith') return;
        const [prefix] = node.arguments;
        if (!prefix || literalSource(prefix) !== undefined) return;
        const receiver = unwrap(callee.object);
        if (
          receiver.type === 'CallExpression' &&
          CASE_FOLDS.has(nameOf(receiver.callee))
        )
          return;
        const path = unwrap(prefix);
        const owner = path.type === 'CallExpression' && rootOf(path.callee);
        const pathLike = owner
          ? PATH_CALLS.has(nameOf(path.callee)) &&
            (owner.name === 'process' ||
              PATH_MODULE.test(importOf(context.sourceCode, owner)?.source))
          : PATH_NAME.test(nameOf(path) ?? '');
        if (pathLike && !endsWithSeparator(prefix))
          context.report({ node, messageId: 'message' });
      },
    };
  },
);

const IMPURE_MEMBERS = new Map([
  ['Date', new Set(['now'])],
  ['Math', new Set(['random'])],
  ['performance', new Set(['now'])],
  ['crypto', new Set(['randomUUID', 'getRandomValues'])],
]);

const isImpure = (node, sourceCode) => {
  if (node.type === 'NewExpression')
    return (
      node.arguments.length === 0 &&
      globalName(node.callee, sourceCode) === 'Date'
    );
  const callee = unwrap(node.callee);
  const owner = globalName(callee.object, sourceCode);
  return IMPURE_MEMBERS.get(owner)?.has(staticMember(callee)) === true;
};

const noImpureCallAtModuleScope = rule(
  'pitfalls/no-impure-call-at-module-scope',
  'Read the clock or randomness when it is needed, not once at module scope.',
  'This value is computed once, when the module loads, and then shared by every render and request for the life of the process: compute it where it is used.',
  (context) => {
    const { sourceCode } = context;
    if (
      !mentions(sourceCode.text, /\bDate\b|random|getRandomValues|performance/)
    )
      return {};
    const check = (node) => {
      if (!isImpure(node, sourceCode)) return;
      for (let up = node.parent; up; up = up.parent)
        if (
          isFunction(up) ||
          ((up.type === 'PropertyDefinition' ||
            up.type === 'AccessorProperty') &&
            !up.static)
        )
          return;
      context.report({ node, messageId: 'message' });
    };
    return { CallExpression: check, NewExpression: check };
  },
);

const isEmptyValue = (wrapped) => {
  const node = unwrap(wrapped);
  return (
    (node?.type === 'Identifier' && node.name === 'undefined') ||
    (node?.type === 'Literal' && node.value === null) ||
    (node?.type === 'UnaryExpression' &&
      node.operator === 'void' &&
      (node.argument.type === 'Literal' || node.argument.type === 'Identifier'))
  );
};

const isSilentHandler = (wrapped) => {
  const handler = unwrap(wrapped);
  if (!isFunction(handler)) return false;
  const { body } = handler;
  return body.type === 'BlockStatement'
    ? body.body.length === 0 ||
        (body.body.length === 1 &&
          body.body[0].type === 'ReturnStatement' &&
          (!body.body[0].argument || isEmptyValue(body.body[0].argument)))
    : isEmptyValue(body);
};

const isDiscarded = (call) => {
  const parent = consumerOf(call);
  return (
    parent.type === 'ExpressionStatement' ||
    (parent.type === 'UnaryExpression' && parent.operator === 'void')
  );
};

const noSilentCatch = {
  meta: {
    type: 'problem',
    docs: docs(
      'pitfalls/no-silent-catch',
      'Never discard or silence a rejection or exception behind an empty handler.',
    ),
    schema: [
      {
        type: 'object',
        properties: {
          catchClause: { type: 'boolean' },
          kept: { enum: ['none', 'empty-block', 'all'] },
        },
        additionalProperties: false,
      },
    ],
    messages: {
      empty:
        'Handle the exception explicitly or propagate it.',
      handler:
        'Handle the rejection explicitly or propagate it.',
    },
  },
  create(context) {
    const { catchClause = false, kept = 'none' } = context.options[0] ?? {};
    if (!mentions(context.sourceCode.text, /catch|then/)) return {};
    return {
      ...(catchClause && {
        CatchClause(node) {
          if (node.body.body.length === 0)
            context.report({ node, messageId: 'empty' });
        },
      }),
      CallExpression(node) {
        const method = staticMember(unwrap(node.callee));
        if (method === 'catch') {
          const handler = unwrap(node.arguments[0]);
          const silent =
            isDiscarded(node) || kept === 'all'
              ? isSilentHandler(handler)
              : kept === 'empty-block' &&
                isFunction(handler) &&
                handler.body.type === 'BlockStatement' &&
                handler.body.body.length === 0;
          if (silent) context.report({ node, messageId: 'handler' });
        } else if (
          method === 'then' &&
          node.arguments.length > 1 &&
          isSilentHandler(node.arguments[1]) &&
          isDiscarded(node)
        )
          context.report({ node, messageId: 'handler' });
      },
    };
  },
};

export default {
  meta: { name: 'pitfalls' },
  rules: {
    'no-unguarded-throwing-parse-call': noUnguardedThrowingParseCall,
    'no-nullish-coalescing-arithmetic-precedence':
      noNullishCoalescingArithmeticPrecedence,
    'no-path-prefix-containment': noPathPrefixContainment,
    'no-impure-call-at-module-scope': noImpureCallAtModuleScope,
    'no-silent-catch': noSilentCatch,
  },
};
