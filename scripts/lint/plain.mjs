import {
  bindingOf,
  callOf,
  staticMember,
  isFunction,
  keyName,
} from './ast.mjs';

const nameOf = (node) =>
  node?.type === 'Identifier'
    ? node.name
    : node?.type === 'MemberExpression' &&
        (!node.computed || node.property.type === 'Literal')
      ? keyName(node.property)
      : undefined;

const OBJECT_TRAPS = new Set([
  'defineProperty',
  'defineProperties',
  'setPrototypeOf',
]);

const names = { type: 'array', items: { type: 'string' }, uniqueItems: true };

const noMetaprogramming = {
  meta: {
    type: 'problem',
    schema: [{ type: 'object', properties: { allow: names }, additionalProperties: false }],
    messages: {
      refused:
        '{{what}} rewrites how objects or code behave behind the type checker. Write the behaviour out: a plain object, a function, a class field, a Map.',
    },
  },
  create(context) {
    const report = (node, what) => {
      if (context.options[0]?.allow?.includes(what)) return;
      context.report({
        node: callOf(node),
        messageId: 'refused',
        data: { what },
      });
    };
    const isGlobal = (node, name) =>
      node.type === 'Identifier' &&
      node.name === name &&
      context.sourceCode.isGlobalReference(node);
    const constructsFunction = (node) => {
      if (isGlobal(node.callee, 'Function')) report(node, 'Function');
    };
    return {
      Identifier(node) {
        if (isGlobal(node, 'Proxy') || isGlobal(node, 'eval'))
          report(node, node.name);
      },
      NewExpression: constructsFunction,
      CallExpression: constructsFunction,
      MemberExpression(node) {
        const name = nameOf(node);
        if (name === '__proto__') report(node, '`__proto__`');
        else if (OBJECT_TRAPS.has(name) && isGlobal(node.object, 'Object'))
          report(node, `Object.${name}`);
      },
      Property(node) {
        if (
          node.parent.type === 'ObjectExpression' &&
          node.kind === 'init' &&
          !node.computed &&
          !node.shorthand &&
          !node.method &&
          keyName(node.key) === '__proto__'
        )
          report(node, '`__proto__`');
      },
      WithStatement: (node) => report(node, '`with`'),
    };
  },
};

const ALLOWED_BASES = new Set(['Component', 'PureComponent', 'DurableObject']);
const ERROR_NAME = /(?:Error|Exception)$/;

const plainClasses = {
  meta: {
    type: 'problem',
    schema: [{ type: 'object', properties: { bases: names, getters: names }, additionalProperties: false }],
    messages: {
      extends:
        'No class inheritance: compose, pass the collaborator in, or share a plain function. Only errors (Error, *Error, *Exception, TaggedError), a React error boundary and Cloudflare WorkerEntrypoint or DurableObject classes extend a base.',
      accessor:
        'No `{{kind}}` accessor on a class: a read or write looks like a plain field but runs code. Use a plain property or an explicit method.',
    },
  },
  create(context) {
    const { bases = [], getters = [] } = context.options[0] ?? {};
    const checkClass = (node) => {
      let base = node.superClass;
      while (base?.type === 'CallExpression') base = base.callee;
      const name = nameOf(base) ?? '';
      if (
        node.superClass &&
        !ERROR_NAME.test(name) &&
        !ALLOWED_BASES.has(name) &&
        !bases.includes(name)
      ) {
        const member = staticMember(node.superClass);
        const binding = member ? node.superClass.object : node.superClass;
        const definition = bindingOf(context.sourceCode, binding)?.defs[0];
        const allowed =
          definition?.parent?.source?.value === 'cloudflare:workers' &&
          (member
            ? definition.node.type === 'ImportNamespaceSpecifier' &&
              member === 'WorkerEntrypoint'
            : keyName(definition.node.imported) === 'WorkerEntrypoint');
        if (!allowed)
          context.report({ node: node.superClass, messageId: 'extends' });
      }
      for (const member of node.body.body) {
        const kind =
          member.type === 'AccessorProperty'
            ? 'accessor'
            : member.type === 'MethodDefinition' &&
                (member.kind === 'get' || member.kind === 'set')
              ? member.kind
              : undefined;
        const property = member.computed ? context.sourceCode.getText(member.key) : keyName(member.key);
        if (kind === 'get' && getters.includes(`${node.id?.name}.${property}`)) continue;
        if (kind)
          context.report({
            node: member,
            messageId: 'accessor',
            data: { kind },
          });
      }
    };
    return { ClassDeclaration: checkClass, ClassExpression: checkClass };
  },
};

const MAX_USE_STATE = 2;

const maxUseState = {
  meta: {
    type: 'suggestion',
    messages: {
      refused:
        'This component or hook keeps {{count}} useState (at most {{max}}): fold the state that changes together into one useReducer, keep what the address shows in the URL, or split the component.',
    },
  },
  create(context) {
    const calls = new Map();
    return {
      CallExpression(node) {
        if (nameOf(node.callee) !== 'useState') return;
        let owner = node.parent;
        while (owner && !isFunction(owner)) owner = owner.parent;
        if (owner) calls.set(owner, [...(calls.get(owner) ?? []), node]);
      },
      'Program:exit'() {
        for (const found of calls.values())
          if (found.length > MAX_USE_STATE)
            for (const node of found)
              context.report({
                node,
                messageId: 'refused',
                data: { count: found.length, max: MAX_USE_STATE },
              });
      },
    };
  },
};

const passthroughWrapper = {
  meta: {
    type: 'problem',
    messages: {
      forward: 'Use the forwarded function directly.',
    },
  },
  create(context) {
    const check = (node) => {
      const declaration =
        node.type === 'FunctionDeclaration' ? node : node.parent;
      const id = declaration.id;
      if (
        !id ||
        id.type !== 'Identifier' ||
        id.typeAnnotation ||
        /^[A-Z]/.test(id.name) ||
        !node.body ||
        node.generator ||
        node.returnType?.typeAnnotation?.type === 'TSTypePredicate' ||
        node.async
      )
        return;
      if (declaration !== node && declaration.type !== 'VariableDeclarator')
        return;
      const variable = context.sourceCode
        .getDeclaredVariables(declaration)
        .find((v) => v.name === id.name);
      if (variable?.defs.length !== 1) return;
      const statements = node.body.body;
      const expression =
        node.body.type !== 'BlockStatement'
          ? node.body
          : statements.length === 1 && statements[0].type === 'ReturnStatement'
            ? statements[0].argument
            : null;
      const binding =
        expression?.callee?.type === 'Identifier' &&
        bindingOf(context.sourceCode, expression.callee);
      const def = binding?.defs?.[0]?.node;
      const target = def?.init ?? def;
      if (
        binding?.defs?.length === 1 &&
        isFunction(target) &&
        !target.typeParameters &&
        target.returnType?.typeAnnotation?.type !== 'TSTypePredicate' &&
        (def.type === 'FunctionDeclaration' ||
          (node.type !== 'FunctionDeclaration' &&
            def.parent.kind === 'const' &&
            (def.end ?? def.range[1]) < (node.start ?? node.range[0]) &&
            !def.id.typeAnnotation)) &&
        !binding.references.some((ref) => !ref.init && ref.isWrite()) &&
        !/\b(?:arguments|this)\b/.test(
          context.sourceCode.getText(target.body),
        ) &&
        target.params.length === node.params.length &&
        target.params.every(
          (param) => param.type === 'Identifier' && !param.optional,
        ) &&
        !node.returnType &&
        !node.typeParameters &&
        expression?.type === 'CallExpression' &&
        !expression.optional &&
        !expression.typeArguments &&
        expression.callee.type === 'Identifier' &&
        expression.callee.name !== id.name &&
        expression.arguments.length === node.params.length &&
        node.params.every(
          (param, i) =>
            param.type === 'Identifier' &&
            (!param.typeAnnotation ||
              (target.params[i].typeAnnotation &&
                context.sourceCode.getText(param.typeAnnotation) ===
                  context.sourceCode.getText(
                    target.params[i].typeAnnotation,
                  ))) &&
            !param.optional &&
            expression.arguments[i].type === 'Identifier' &&
            expression.arguments[i].name === param.name,
        )
      ) {
        context.report({ node, messageId: 'forward' });
        return;
      }
    };
    return {
      FunctionDeclaration: check,
      ArrowFunctionExpression: check,
      FunctionExpression: check,
    };
  },
};

export default {
  meta: { name: 'plain' },
  rules: {
    'no-ts-enum': {
      meta: {
        type: 'problem',
        messages: {
          refused: 'Use a string literal union, an as const value or z.enum().',
        },
      },
      create(context) {
        return {
          TSEnumDeclaration(node) {
            context.report({ node, messageId: 'refused' });
          },
        };
      },
    },
    'no-passthrough-wrapper': passthroughWrapper,
    'no-metaprogramming': noMetaprogramming,
    'plain-classes': plainClasses,
    'max-use-state': maxUseState,
  },
};
